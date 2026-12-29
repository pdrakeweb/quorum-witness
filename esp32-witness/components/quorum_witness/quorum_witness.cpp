#include "quorum_witness.h"

#include "esphome/components/hmac_sha256/hmac_sha256.h"
#include "esphome/components/wifi/wifi_component.h"
#include "esphome/core/hal.h"
#include "esphome/core/log.h"

#ifdef USE_API
#include "esphome/components/api/api_server.h"
#endif

#include <cerrno>
#include <cstring>
#include <fcntl.h>

#include "esp_heap_caps.h"
#include "esp_random.h"
#include "lwip/inet.h"
#include "lwip/netdb.h"

namespace esphome {
namespace quorum_witness {

static const char *const TAG = "quorum_witness";

// Defer witness work this long after an API client connect/disconnect
// transition, so probing never competes with session setup/teardown.
static constexpr uint32_t API_SETTLE_MS = 5000;
// Hostname resolution is blocking and allocates; retry at most this
// often per endpoint. IPv4 literals never resolve and are preferred.
static constexpr uint32_t RESOLVE_RETRY_MS = 300000;
// First cycle delay after boot: let Wi-Fi/API/BLE roles settle first.
static constexpr uint32_t INITIAL_DELAY_MS = 10000;

static bool due(uint32_t now, uint32_t deadline) {
  return static_cast<int32_t>(now - deadline) >= 0;
}

static void put_u16le(uint8_t *p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
}

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
  p[2] = static_cast<uint8_t>(v >> 16);
  p[3] = static_cast<uint8_t>(v >> 24);
}

void QuorumWitnessComponent::add_destination(const char *host, uint16_t port) {
  if (destination_count_ >= MAX_DESTINATIONS)
    return;
  Endpoint &e = destinations_[destination_count_++];
  e.host = host;
  e.port = port;
}

void QuorumWitnessComponent::add_target(const char *name, const char *host,
                                       uint16_t port) {
  if (target_count_ >= MAX_TARGETS)
    return;
  Target &t = targets_[target_count_++];
  t.name = name;
  t.endpoint.host = host;
  t.endpoint.port = port;
}

float QuorumWitnessComponent::get_setup_priority() const {
  return setup_priority::AFTER_WIFI;
}

void QuorumWitnessComponent::setup() {
  boot_id_ = esp_random();
  if (boot_id_ == 0)
    boot_id_ = 1;
  device_id_len_ =
      device_id_ != nullptr ? static_cast<uint8_t>(std::strlen(device_id_)) : 0;
  hmac_key_len_ =
      hmac_key_ != nullptr ? static_cast<uint8_t>(std::strlen(hmac_key_)) : 0;
  next_cycle_ms_ = millis() + INITIAL_DELAY_MS;
#ifdef USE_OTA_STATE_LISTENER
  ota::get_global_ota_callback()->add_global_state_listener(this);
#endif
}

void QuorumWitnessComponent::dump_config() {
  ESP_LOGCONFIG(TAG, "Quorum witness:");
  ESP_LOGCONFIG(TAG, "  Device ID: %s", device_id_ != nullptr ? device_id_ : "?");
  ESP_LOGCONFIG(TAG, "  Destinations: %u, targets: %u",
                static_cast<unsigned>(destination_count_),
                static_cast<unsigned>(target_count_));
  ESP_LOGCONFIG(TAG, "  Interval: %ums, probe timeout: %ums, gap: %ums",
                static_cast<unsigned>(interval_ms_),
                static_cast<unsigned>(probe_timeout_ms_),
                static_cast<unsigned>(probe_gap_ms_));
  ESP_LOGCONFIG(TAG, "  Heap guard threshold: %u bytes (0 = disabled)",
                static_cast<unsigned>(heap_guard_threshold_));
  // Key itself is never logged; length only, to catch a truncated secret.
  ESP_LOGCONFIG(TAG, "  HMAC key length: %u", static_cast<unsigned>(hmac_key_len_));
}

#ifdef USE_OTA_STATE_LISTENER
void QuorumWitnessComponent::on_ota_global_state(ota::OTAState state,
                                                 float /*progress*/,
                                                 uint8_t /*error*/,
                                                 ota::OTAComponent * /*component*/) {
  // Flag writes only; sockets are closed from loop() so this stays safe
  // regardless of which task the OTA backend notifies from.
  if (state == ota::OTA_STARTED || state == ota::OTA_IN_PROGRESS) {
    ota_active_ = true;
  } else {
    ota_active_ = false;
    next_cycle_ms_ = millis() + INITIAL_DELAY_MS;
  }
}
#endif

bool QuorumWitnessComponent::enabled_now_() {
  if (!enabled_fn_)
    return enabled_;
  uint32_t now = millis();
  if (!enabled_checked_once_ || now - enabled_checked_ms_ >= 1000) {
    enabled_cached_ = enabled_fn_();
    enabled_checked_ms_ = now;
    enabled_checked_once_ = true;
  }
  return enabled_cached_;
}

bool QuorumWitnessComponent::capture_now_() {
  return capture_fn_ ? capture_fn_() : capture_mode_;
}

bool QuorumWitnessComponent::wifi_connected_() const {
  return wifi::global_wifi_component != nullptr &&
         wifi::global_wifi_component->is_connected();
}

int8_t QuorumWitnessComponent::wifi_rssi_() const {
  return wifi::global_wifi_component != nullptr
             ? wifi::global_wifi_component->wifi_rssi()
             : 0;
}

bool QuorumWitnessComponent::api_recently_changed_(uint32_t now) {
#ifdef USE_API
  bool connected = api::global_api_server != nullptr &&
                   api::global_api_server->is_connected();
  if (!api_state_known_ || connected != api_connected_last_) {
    api_state_known_ = true;
    api_connected_last_ = connected;
    api_changed_ms_ = now;
  }
  return now - api_changed_ms_ < API_SETTLE_MS;
#else
  (void) now;
  return false;
#endif
}

uint32_t QuorumWitnessComponent::largest_free_block_() const {
  return static_cast<uint32_t>(heap_caps_get_largest_free_block(
      MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
}

uint32_t QuorumWitnessComponent::heap_min_free_() const {
  return static_cast<uint32_t>(heap_caps_get_minimum_free_size(
      MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
}

bool QuorumWitnessComponent::heap_guard_passes_() const {
  return heap_guard_threshold_ == 0 ||
         largest_free_block_() >= heap_guard_threshold_;
}

bool QuorumWitnessComponent::resolve_(Endpoint *endpoint, uint32_t now) {
  if (endpoint->resolved)
    return true;
  if (endpoint->resolve_attempted &&
      now - endpoint->last_resolve_ms < RESOLVE_RETRY_MS)
    return false;
  endpoint->resolve_attempted = true;
  endpoint->last_resolve_ms = now;

  std::memset(&endpoint->addr, 0, sizeof(endpoint->addr));
  endpoint->addr.sin_family = AF_INET;
  endpoint->addr.sin_port = lwip_htons(endpoint->port);

  // Fast path: IPv4 literal, no DNS, no allocation.
  if (inet_aton(endpoint->host, &endpoint->addr.sin_addr) != 0) {
    endpoint->resolved = true;
    return true;
  }

  // Hostname: blocking getaddrinfo, cached on success, retried at most
  // every RESOLVE_RETRY_MS on failure. Prefer IP literals in config.
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *res = nullptr;
  if (lwip_getaddrinfo(endpoint->host, nullptr, &hints, &res) != 0 ||
      res == nullptr) {
    if (res != nullptr)
      lwip_freeaddrinfo(res);
    ESP_LOGW(TAG, "Cannot resolve %s (retry in %us)", endpoint->host,
             static_cast<unsigned>(RESOLVE_RETRY_MS / 1000));
    return false;
  }
  std::memcpy(&endpoint->addr.sin_addr,
              &reinterpret_cast<sockaddr_in *>(res->ai_addr)->sin_addr,
              sizeof(endpoint->addr.sin_addr));
  lwip_freeaddrinfo(res);
  endpoint->resolved = true;
  return true;
}

void QuorumWitnessComponent::close_udp_() {
  if (udp_sock_ >= 0) {
    lwip_close(udp_sock_);
    udp_sock_ = -1;
  }
}

void QuorumWitnessComponent::close_probe_() {
  if (probe_sock_ >= 0) {
    lwip_close(probe_sock_);
    probe_sock_ = -1;
  }
}

void QuorumWitnessComponent::abort_cycle_(uint32_t now, uint32_t retry_in_ms) {
  close_probe_();
  phase_ = Phase::IDLE;
  next_cycle_ms_ = now + retry_in_ms;
}

void QuorumWitnessComponent::loop() {
  uint32_t now = millis();

  if (ota_active_) {
    if (phase_ != Phase::IDLE)
      abort_cycle_(now, INITIAL_DELAY_MS);
    close_udp_();
    return;
  }
  if (!enabled_now_()) {
    // Disabled = silent. No packet, no probes, no sockets held.
    if (phase_ != Phase::IDLE)
      abort_cycle_(now, 1000);
    close_udp_();
    next_cycle_ms_ = now + 1000;
    return;
  }
  if (!wifi_connected_()) {
    if (phase_ != Phase::IDLE)
      abort_cycle_(now, 2000);
    close_udp_();
    next_cycle_ms_ = now + 2000;
    return;
  }

  bool api_settling = api_recently_changed_(now);
  if (api_settling && phase_ != Phase::IDLE) {
    // API session just came up or dropped: abandon this cycle silently
    // rather than compete with reconnect work. Receivers see a gap,
    // which is an abstention, never a false down vote.
    abort_cycle_(now, API_SETTLE_MS + 1000);
    return;
  }

  switch (phase_) {
    case Phase::IDLE:
      if (!api_settling && due(now, next_cycle_ms_))
        start_cycle_(now);
      break;
    case Phase::PROBING:
      poll_probe_(now);
      break;
    case Phase::GAP:
      if (due(now, gap_until_ms_))
        start_probe_(now);
      break;
  }
}

void QuorumWitnessComponent::start_cycle_(uint32_t now) {
  for (uint8_t i = 0; i < target_count_; i++) {
    targets_[i].state = STATE_UNKNOWN;
    targets_[i].latency_ms = 0;
  }
  bool capture = capture_now_();
  heap_guard_ok_ = heap_guard_passes_();
  if (capture || !heap_guard_ok_) {
    // Explicit abstain: alive, but not voting. No probes run, so a
    // capture window or a low heap is never made worse by witnessing.
    send_packet_(capture, heap_guard_ok_, now);
    phase_ = Phase::IDLE;
    next_cycle_ms_ = now + interval_ms_;
    return;
  }
  probe_index_ = 0;
  start_probe_(now);
}

void QuorumWitnessComponent::start_probe_(uint32_t now) {
  while (probe_index_ < target_count_) {
    if (!heap_guard_passes_()) {
      heap_guard_ok_ = false;
      ESP_LOGW(TAG, "Heap guard tripped mid-cycle (largest block %u < %u); "
                    "remaining targets abstain",
               static_cast<unsigned>(largest_free_block_()),
               static_cast<unsigned>(heap_guard_threshold_));
      break;
    }
    Target &target = targets_[probe_index_];
    if (!resolve_(&target.endpoint, now)) {
      // DNS failure is not evidence the target is down.
      target.state = STATE_UNKNOWN;
      probe_index_++;
      continue;
    }
    probe_sock_ = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (probe_sock_ < 0) {
      ESP_LOGW(TAG, "Probe socket failed (errno %d); target %s abstains",
               errno, target.name);
      target.state = STATE_UNKNOWN;
      probe_index_++;
      break;  // local resource pressure: stop probing this cycle
    }
    int flags = lwip_fcntl(probe_sock_, F_GETFL, 0);
    lwip_fcntl(probe_sock_, F_SETFL, flags | O_NONBLOCK);
    probe_started_ms_ = now;
    int rc = lwip_connect(probe_sock_,
                          reinterpret_cast<sockaddr *>(&target.endpoint.addr),
                          sizeof(target.endpoint.addr));
    if (rc == 0) {
      finish_probe_(STATE_UP, now);
      return;
    }
    if (errno == EINPROGRESS || errno == EWOULDBLOCK || errno == EALREADY) {
      phase_ = Phase::PROBING;
      return;
    }
    finish_probe_(STATE_DOWN, now);
    return;
  }
  // All targets done (or probing stopped early): report what we have.
  send_packet_(false, heap_guard_ok_, now);
  phase_ = Phase::IDLE;
  next_cycle_ms_ = now + interval_ms_;
}

void QuorumWitnessComponent::finish_probe_(uint8_t state, uint32_t now) {
  Target &target = targets_[probe_index_];
  target.state = state;
  uint32_t elapsed = now - probe_started_ms_;
  target.latency_ms =
      state == STATE_UP
          ? static_cast<uint16_t>(elapsed > 65535 ? 65535 : elapsed)
          : 0;
  close_probe_();
  probe_index_++;
  if (probe_index_ >= target_count_) {
    send_packet_(false, heap_guard_ok_, now);
    phase_ = Phase::IDLE;
    next_cycle_ms_ = now + interval_ms_;
    return;
  }
  phase_ = Phase::GAP;
  gap_until_ms_ = now + probe_gap_ms_;
}

void QuorumWitnessComponent::poll_probe_(uint32_t now) {
  if (now - probe_started_ms_ >= probe_timeout_ms_) {
    finish_probe_(STATE_DOWN, now);
    return;
  }
  fd_set write_fds;
  fd_set except_fds;
  FD_ZERO(&write_fds);
  FD_ZERO(&except_fds);
  FD_SET(probe_sock_, &write_fds);
  FD_SET(probe_sock_, &except_fds);
  timeval tv{};
  tv.tv_sec = 0;
  tv.tv_usec = 0;
  int rc = lwip_select(probe_sock_ + 1, nullptr, &write_fds, &except_fds, &tv);
  if (rc <= 0)
    return;  // still connecting (or EINTR); timeout above bounds this
  int so_error = 0;
  socklen_t len = sizeof(so_error);
  if (lwip_getsockopt(probe_sock_, SOL_SOCKET, SO_ERROR, &so_error, &len) != 0)
    so_error = errno;
  finish_probe_(so_error == 0 ? STATE_UP : STATE_DOWN, now);
}

void QuorumWitnessComponent::send_packet_(bool capture_mode, bool heap_guard_ok,
                                          uint32_t now) {
  uint8_t *p = packet_;
  std::memcpy(p, "QWIT", 4);
  p[4] = 1;  // version
  p[5] = device_id_len_;
  put_u32le(p + 6, boot_id_);
  put_u32le(p + 10, sequence_);
  put_u32le(p + 14, now);  // uptime_ms (millis since boot, wraps at ~49.7 d)
  put_u32le(p + 18, heap_min_free_());
  put_u32le(p + 22, largest_free_block_());
  p[26] = static_cast<uint8_t>(wifi_rssi_());
  p[27] = static_cast<uint8_t>((capture_mode ? 0x01 : 0x00) |
                               (heap_guard_ok ? 0x02 : 0x00));
  p[28] = target_count_;
  size_t offset = 29;
  std::memcpy(p + offset, device_id_, device_id_len_);
  offset += device_id_len_;
  for (uint8_t i = 0; i < target_count_; i++) {
    const Target &target = targets_[i];
    uint8_t name_len = static_cast<uint8_t>(std::strlen(target.name));
    // Config validation guarantees this fits; check anyway so a future
    // schema change can never overrun the fixed buffer.
    if (offset + 4 + name_len + HMAC_LEN > PACKET_BUFFER)
      return;
    p[offset] = name_len;
    p[offset + 1] = target.state;
    put_u16le(p + offset + 2, target.latency_ms);
    std::memcpy(p + offset + 4, target.name, name_len);
    offset += 4 + name_len;
  }

  // ESPHome's helper: mbedtls on IDF < 6, PSA on IDF >= 6.
  hmac_sha256::HmacSHA256 hmac;
  hmac.init(reinterpret_cast<const uint8_t *>(hmac_key_), hmac_key_len_);
  hmac.add(p, offset);
  hmac.calculate();
  uint8_t digest[32];
  hmac.get_bytes(digest);
  std::memcpy(p + offset, digest, HMAC_LEN);
  offset += HMAC_LEN;

  if (udp_sock_ < 0) {
    udp_sock_ = lwip_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp_sock_ < 0) {
      ESP_LOGW(TAG, "UDP socket failed (errno %d); packet dropped", errno);
      sequence_++;
      return;
    }
    int flags = lwip_fcntl(udp_sock_, F_GETFL, 0);
    lwip_fcntl(udp_sock_, F_SETFL, flags | O_NONBLOCK);
  }

  uint8_t sent = 0;
  for (uint8_t i = 0; i < destination_count_; i++) {
    Endpoint &dest = destinations_[i];
    if (!resolve_(&dest, now))
      continue;
    ssize_t rc = lwip_sendto(udp_sock_, p, offset, 0,
                             reinterpret_cast<sockaddr *>(&dest.addr),
                             sizeof(dest.addr));
    if (rc == static_cast<ssize_t>(offset)) {
      sent++;
    } else {
      ESP_LOGW(TAG, "UDP send to %s:%u failed (errno %d)", dest.host,
               static_cast<unsigned>(dest.port), errno);
      // A broken socket (e.g. interface changed under us) is recreated
      // next cycle instead of failing every send forever.
      close_udp_();
      break;
    }
  }
  ESP_LOGD(TAG, "seq %u sent to %u/%u destinations (%u bytes, capture=%d "
                "heap_ok=%d)",
           static_cast<unsigned>(sequence_), static_cast<unsigned>(sent),
           static_cast<unsigned>(destination_count_),
           static_cast<unsigned>(offset), capture_mode ? 1 : 0,
           heap_guard_ok ? 1 : 0);
  // Sequence advances per packet built for transmission, sent or not;
  // receivers must tolerate gaps and dedupe on (device, boot, sequence).
  sequence_++;
}

}  // namespace quorum_witness
}  // namespace esphome
