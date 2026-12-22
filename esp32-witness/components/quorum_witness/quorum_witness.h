#pragma once

// quorum_witness: low-weight signed-UDP witness for dual-mode ESP32
// proxy/capture images (reference board class: M5Stack ATOM Lite,
// ESP32-PICO-D4, 4 MB flash, 520 KB SRAM, no PSRAM).
//
// Budgets (see ../../README.md): flash <= 32 KB target / 64 KB hard,
// static RAM <= 1 KB, steady heap <= 4 KB, one UDP socket, at most one
// TCP probe socket at a time. All buffers are fixed-size members of
// the statically-allocated component object; the only heap use is
// lwIP PCBs and one-time hostname resolution.
//
// Wire protocol v1 (all integers little-endian):
//   magic "QWIT" (4), version u8=1, device_id_len u8, boot_id u32,
//   sequence u32, uptime_ms u32, heap_min_free u32,
//   heap_largest_block u32, wifi_rssi i8, flags u8
//   (bit0 capture_mode, bit1 heap_guard_ok), target_count u8,
//   device_id bytes, then per target: name_len u8, state u8
//   (0 unknown, 1 up, 2 down), latency_ms u16, name bytes;
//   finally HMAC-SHA256 truncated to 16 bytes over all preceding bytes.
// Max packet 512 bytes, max 8 targets, max 3 destinations.
//
// Abstention semantics: a packet is decisive only when capture_mode=0,
// heap_guard_ok=1, and the target state is up/down. Capture mode and a
// tripped heap guard send explicit abstain packets (all targets
// unknown, no probes run) so receivers can tell "alive but abstaining"
// from "dead". enabled=false, Wi-Fi down, OTA in progress, and the
// seconds around an API reconnect send nothing at all.

#include "esphome/core/component.h"
#include "esphome/core/defines.h"

#include <cstdint>
#include <functional>

#ifdef USE_OTA_STATE_LISTENER
#include "esphome/components/ota/ota_backend.h"
#endif

// lwIP socket types only; no ESPHome socket abstraction (it churns
// between releases and this component needs exactly two socket shapes).
#include "lwip/sockets.h"

namespace esphome {
namespace quorum_witness {

static constexpr uint8_t MAX_TARGETS = 8;
static constexpr uint8_t MAX_DESTINATIONS = 3;
static constexpr uint16_t MAX_PACKET = 512;  // protocol limit
static constexpr uint8_t HMAC_LEN = 16;
// Config caps device_id and target names at 32 chars each, so the
// largest packet this component can build is 29 + 32 + 8*(4+32) + 16
// = 365 bytes. Buffer is sized to that, not the protocol max, to keep
// the statically-allocated component object inside the 1 KB budget.
static constexpr uint16_t PACKET_BUFFER = 368;
static_assert(PACKET_BUFFER >= 29 + 32 + MAX_TARGETS * (4 + 32) + HMAC_LEN,
              "packet buffer smaller than config-capped maximum packet");

enum TargetState : uint8_t {
  STATE_UNKNOWN = 0,
  STATE_UP = 1,
  STATE_DOWN = 2,
};

// Field order is deliberate packing for the 1 KB static-RAM budget:
// 28 bytes on a 32-bit target.
struct Endpoint {
  // Pointers to codegen-emitted string literals (flash, static lifetime).
  // Setters below must only be called from generated code with literals.
  const char *host{nullptr};
  sockaddr_in addr{};
  uint32_t last_resolve_ms{0};
  uint16_t port{0};
  bool resolved{false};
  bool resolve_attempted{false};
};

// 36 bytes on a 32-bit target.
struct Target {
  const char *name{nullptr};  // string literal, see Endpoint::host
  Endpoint endpoint{};
  uint16_t latency_ms{0};
  uint8_t state{STATE_UNKNOWN};
};

class QuorumWitnessComponent : public Component
#ifdef USE_OTA_STATE_LISTENER
    ,
                               public ota::OTAGlobalStateListener
#endif
{
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override;
  // Polling only while a probe connect is in flight or a cycle is due;
  // ESPHome's loop still calls us every iteration, so keep loop() cheap.
  bool can_proceed() override { return true; }

  // Codegen setters. String arguments are string literals; stored as
  // pointers, never copied (zero DRAM, zero heap).
  void set_device_id(const char *device_id) { device_id_ = device_id; }
  void set_hmac_key(const char *key) { hmac_key_ = key; }
  void add_destination(const char *host, uint16_t port);
  void add_target(const char *name, const char *host, uint16_t port);
  void set_interval_ms(uint32_t ms) { interval_ms_ = ms; }
  void set_probe_timeout_ms(uint32_t ms) { probe_timeout_ms_ = ms; }
  void set_probe_gap_ms(uint32_t ms) { probe_gap_ms_ = ms; }
  void set_heap_guard_threshold(uint32_t bytes) { heap_guard_threshold_ = bytes; }
  void set_enabled(bool enabled) { enabled_ = enabled; }
  void set_enabled(std::function<bool()> fn) { enabled_fn_ = std::move(fn); }
  void set_capture_mode(bool capture) { capture_mode_ = capture; }
  void set_capture_mode(std::function<bool()> fn) { capture_fn_ = std::move(fn); }

  // Read-only state for lambdas / diagnostics in the host config.
  uint32_t sequence() const { return sequence_; }
  uint32_t boot_id() const { return boot_id_; }
  bool heap_guard_ok() const { return heap_guard_ok_; }
  bool ota_suspended() const { return ota_active_; }

#ifdef USE_OTA_STATE_LISTENER
  void on_ota_global_state(ota::OTAState state, float progress, uint8_t error,
                           ota::OTAComponent *component) override;
#endif

 protected:
  enum class Phase : uint8_t { IDLE, PROBING, GAP };

  bool enabled_now_();
  bool capture_now_();
  bool wifi_connected_() const;
  int8_t wifi_rssi_() const;
  bool api_recently_changed_(uint32_t now);
  uint32_t largest_free_block_() const;
  uint32_t heap_min_free_() const;
  bool heap_guard_passes_() const;

  bool resolve_(Endpoint *endpoint, uint32_t now);
  void close_udp_();
  void close_probe_();
  void abort_cycle_(uint32_t now, uint32_t retry_in_ms);
  void start_cycle_(uint32_t now);
  void start_probe_(uint32_t now);
  void finish_probe_(uint8_t state, uint32_t now);
  void poll_probe_(uint32_t now);
  void send_packet_(bool capture_mode, bool heap_guard_ok, uint32_t now);

  // Member order is deliberate packing: ESPHome codegen allocates the
  // component in static storage, so sizeof(*this) is static RAM and
  // must stay <= 1 KB (see README budget). Estimated ~0.9 KB total:
  // packet 368 + targets 8*36 + destinations 3*28 + lambdas 2*32 +
  // scalars/base ~100.
  const char *device_id_{nullptr};
  const char *hmac_key_{nullptr};
  Endpoint destinations_[MAX_DESTINATIONS]{};
  Target targets_[MAX_TARGETS]{};
  std::function<bool()> enabled_fn_{};
  std::function<bool()> capture_fn_{};
  uint32_t interval_ms_{30000};
  uint32_t probe_timeout_ms_{1500};
  uint32_t probe_gap_ms_{250};
  uint32_t heap_guard_threshold_{16384};
  uint32_t enabled_checked_ms_{0};
  uint32_t boot_id_{0};
  uint32_t sequence_{0};
  uint32_t next_cycle_ms_{0};
  uint32_t probe_started_ms_{0};
  uint32_t gap_until_ms_{0};
  uint32_t api_changed_ms_{0};
  int probe_sock_{-1};
  int udp_sock_{-1};
  uint8_t device_id_len_{0};
  uint8_t hmac_key_len_{0};
  uint8_t destination_count_{0};
  uint8_t target_count_{0};
  uint8_t probe_index_{0};
  Phase phase_{Phase::IDLE};
  bool enabled_{true};
  bool capture_mode_{false};
  bool enabled_cached_{true};
  bool enabled_checked_once_{false};
  bool ota_active_{false};
  bool heap_guard_ok_{true};
  bool api_state_known_{false};
  bool api_connected_last_{false};
  // The one packet buffer; sized to the config-capped maximum packet.
  uint8_t packet_[PACKET_BUFFER]{};
};

}  // namespace quorum_witness
}  // namespace esphome
