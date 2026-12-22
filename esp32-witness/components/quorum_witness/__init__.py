"""ESPHome external component: quorum_witness.

Low-weight signed-UDP witness for dual-mode ESP32 proxy/capture images.
Proxy image: probes targets with staggered nonblocking TCP connects and
sends one HMAC-SHA256-signed UDP packet per interval.
Capture image: do not include this component at all (preferred), or include
it with ``capture_mode: true`` to emit explicit abstain packets only.

The HMAC key must come from an ESPHome secret substitution
(``hmac_key: !secret quorum_witness_hmac_key``). Never hardcode a real key
in a config that is committed or shared; the compiled image necessarily
contains the key, so compiled binaries are secrets too.
"""

import logging
import re

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.const import CONF_ID, CONF_NAME, CONF_PORT

CONF_HOST = "host"
from esphome.core import CORE

_LOGGER = logging.getLogger(__name__)

DEPENDENCIES = ["esp32", "wifi"]
# ESPHome's hmac_sha256 helper wraps mbedtls (IDF < 6) / PSA (IDF >= 6),
# so this component never touches a crypto API directly.
AUTO_LOAD = ["hmac_sha256"]

CONF_DEVICE_ID = "device_id"
CONF_HMAC_KEY = "hmac_key"
CONF_DESTINATIONS = "destinations"
CONF_TARGETS = "targets"
CONF_INTERVAL = "interval"
CONF_PROBE_TIMEOUT = "probe_timeout"
CONF_PROBE_GAP = "probe_gap"
CONF_HEAP_GUARD_THRESHOLD = "heap_guard_threshold"
CONF_ENABLED = "enabled"
CONF_CAPTURE_MODE = "capture_mode"

MAX_TARGETS = 8
MAX_DESTINATIONS = 3
MAX_PACKET = 512
HEADER_LEN = 29
HMAC_LEN = 16
MAX_DEVICE_ID_LEN = 32
MAX_TARGET_NAME_LEN = 32
MAX_HOST_LEN = 63

quorum_witness_ns = cg.esphome_ns.namespace("quorum_witness")
QuorumWitnessComponent = quorum_witness_ns.class_(
    "QuorumWitnessComponent", cg.Component
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _validate_id(max_len):
    def validator(value):
        value = cv.string_strict(value)
        if not (1 <= len(value) <= max_len) or not _ID_RE.match(value):
            raise cv.Invalid(
                f"must be 1-{max_len} chars of [A-Za-z0-9._-] starting "
                f"with an alphanumeric, got {value!r}"
            )
        return value

    return validator


def _validate_host(value):
    value = cv.string_strict(value)
    if not (1 <= len(value) <= MAX_HOST_LEN) or any(c.isspace() for c in value):
        raise cv.Invalid(
            f"host must be 1-{MAX_HOST_LEN} chars with no whitespace "
            "(IPv4 literal preferred on constrained devices)"
        )
    return value


def _validate_hmac_key(value):
    value = cv.string_strict(value)
    if not (16 <= len(value) <= 128):
        raise cv.Invalid(
            "hmac_key must be 16-128 characters; use 32+ random "
            "characters from a secret substitution, never a hardcoded key"
        )
    return value


def _time_range(min_ms, max_ms, label):
    def validator(value):
        value = cv.positive_time_period_milliseconds(value)
        ms = int(value.total_milliseconds)
        if not (min_ms <= ms <= max_ms):
            raise cv.Invalid(f"{label} must be {min_ms}ms..{max_ms}ms, got {ms}ms")
        return value

    return validator


DESTINATION_SCHEMA = cv.Schema(
    {
        cv.Required(CONF_HOST): _validate_host,
        cv.Required(CONF_PORT): cv.port,
    }
)

TARGET_SCHEMA = cv.Schema(
    {
        cv.Required(CONF_NAME): _validate_id(MAX_TARGET_NAME_LEN),
        cv.Required(CONF_HOST): _validate_host,
        cv.Required(CONF_PORT): cv.port,
    }
)

# A plain bool, or a lambda returning bool evaluated on-device
# (e.g. `enabled: !lambda 'return id(dual_mode).is_proxy_mode();'`).
_BOOL_OR_LAMBDA = cv.Any(cv.boolean, cv.returning_lambda)


def _validate_whole(config):
    names = [t[CONF_NAME] for t in config[CONF_TARGETS]]
    if len(set(names)) != len(names):
        raise cv.Invalid(f"target names must be unique, got {names}")
    packet_len = (
        HEADER_LEN
        + len(config[CONF_DEVICE_ID])
        + sum(4 + len(name) for name in names)
        + HMAC_LEN
    )
    if packet_len > MAX_PACKET:
        raise cv.Invalid(
            f"packet would be {packet_len} bytes, protocol max is {MAX_PACKET}"
        )
    interval_ms = int(config[CONF_INTERVAL].total_milliseconds)
    worst_cycle_ms = len(names) * (
        int(config[CONF_PROBE_TIMEOUT].total_milliseconds)
        + int(config[CONF_PROBE_GAP].total_milliseconds)
    )
    if worst_cycle_ms >= interval_ms:
        raise cv.Invalid(
            f"worst-case probe cycle {worst_cycle_ms}ms must fit inside "
            f"interval {interval_ms}ms; raise interval or lower "
            "probe_timeout/probe_gap/target count"
        )
    return config


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(QuorumWitnessComponent),
            cv.Required(CONF_DEVICE_ID): _validate_id(MAX_DEVICE_ID_LEN),
            cv.Required(CONF_HMAC_KEY): _validate_hmac_key,
            cv.Required(CONF_DESTINATIONS): cv.All(
                cv.ensure_list(DESTINATION_SCHEMA),
                cv.Length(min=1, max=MAX_DESTINATIONS),
            ),
            cv.Required(CONF_TARGETS): cv.All(
                cv.ensure_list(TARGET_SCHEMA),
                cv.Length(min=1, max=MAX_TARGETS),
            ),
            cv.Optional(CONF_INTERVAL, default="30s"): _time_range(
                5_000, 3_600_000, "interval"
            ),
            cv.Optional(CONF_PROBE_TIMEOUT, default="1500ms"): _time_range(
                100, 10_000, "probe_timeout"
            ),
            cv.Optional(CONF_PROBE_GAP, default="250ms"): _time_range(
                0, 5_000, "probe_gap"
            ),
            # Largest-free-block floor (bytes) below which probing is
            # suspended and an abstain packet is sent instead. 0 disables.
            cv.Optional(CONF_HEAP_GUARD_THRESHOLD, default=16384): cv.int_range(
                min=0, max=262144
            ),
            cv.Optional(CONF_ENABLED, default=True): _BOOL_OR_LAMBDA,
            cv.Optional(CONF_CAPTURE_MODE, default=False): _BOOL_OR_LAMBDA,
        }
    ).extend(cv.COMPONENT_SCHEMA),
    _validate_whole,
)


async def _add_bool_or_lambda(var, setter_name, value):
    setter = getattr(var, setter_name)
    if isinstance(value, bool):
        cg.add(setter(value))
    else:
        lam = await cg.process_lambda(value, [], return_type=cg.bool_)
        cg.add(setter(lam))


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    # String arguments are emitted as C string literals (flash); the C++
    # setters store pointers only and never copy. See quorum_witness.h.
    cg.add(var.set_device_id(config[CONF_DEVICE_ID]))
    cg.add(var.set_hmac_key(config[CONF_HMAC_KEY]))
    for dest in config[CONF_DESTINATIONS]:
        cg.add(var.add_destination(dest[CONF_HOST], dest[CONF_PORT]))
    for target in config[CONF_TARGETS]:
        cg.add(
            var.add_target(target[CONF_NAME], target[CONF_HOST], target[CONF_PORT])
        )
    cg.add(
        var.set_interval_ms(int(config[CONF_INTERVAL].total_milliseconds))
    )
    cg.add(
        var.set_probe_timeout_ms(
            int(config[CONF_PROBE_TIMEOUT].total_milliseconds)
        )
    )
    cg.add(var.set_probe_gap_ms(int(config[CONF_PROBE_GAP].total_milliseconds)))
    cg.add(var.set_heap_guard_threshold(config[CONF_HEAP_GUARD_THRESHOLD]))
    await _add_bool_or_lambda(var, "set_enabled", config[CONF_ENABLED])
    await _add_bool_or_lambda(var, "set_capture_mode", config[CONF_CAPTURE_MODE])

    # Suspend probing while an OTA update is in flight, when the ota
    # component is present. Older ESPHome without the global OTA state
    # listener API simply loses this guard; the enabled lambda remains
    # available as a manual gate.
    if "ota" in CORE.loaded_integrations:
        try:
            from esphome.components import ota

            ota.request_ota_state_listeners()
        except (ImportError, AttributeError):
            _LOGGER.warning(
                "quorum_witness: ESPHome OTA state listener API not "
                "available; OTA suspension guard disabled"
            )
