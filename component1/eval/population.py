"""
Synthetic device population for the Component 1 evaluation.

Each connection attempt is drawn from one of ten DEVICE-STATUS classes.
Every class describes a real-world device condition in terms of what the
gateway can observe (certificate, hardware ID, MAC, health report, recent
telemetry) and says which tier a correct engine SHOULD give it:

  class           what the device looks like                         expected
  legitimate      genuine, healthy, normal traffic                   FULL_TRUST
  repaired        genuine, healthy, but MAC changed (NIC swap)       FULL_TRUST
  degraded        genuine, struggling: low battery, some sensor
                  errors, slow heartbeat, unstable link              CONDITIONAL
  failing         genuine, near failure: flat battery, many errors,
                  silent heartbeat, heavy packet loss, MAC changed   BLOCKED
  compromised     valid identity, but the stream is abnormal
                  (replay, flood, impersonation, inflated payloads)  CONDITIONAL
  clone           stolen certificate + key on different hardware     BLOCKED
  forged          certificate signed by an attacker's CA             BLOCKED
  expired         certificate past its end date                      BLOCKED
  revoked         certificate on the CRL                             BLOCKED
  unknown         device ID not on the Authorised Device List        REJECTED

Values inside each class are randomised within the stated ranges, so the
engine is tested on thousands of different device states, not 13 fixed ones.
"""
import random
from dataclasses import dataclass

from trust.engine import DeviceClaim
from trust.health_factor import HealthReport
from trust.simulation import FLEET_BY_ID, cert
from trust.telemetry import generate_stream, profile_for

EXPECTED = {
    "legitimate": "FULL_TRUST", "repaired": "FULL_TRUST",
    "degraded": "CONDITIONAL", "compromised": "CONDITIONAL",
    "failing": "BLOCKED", "clone": "BLOCKED", "forged": "BLOCKED",
    "expired": "BLOCKED", "revoked": "BLOCKED", "unknown": "REJECTED",
}
CLASSES = list(EXPECTED)
# Decisions counted as correct. Fixed before the run. Only one class allows two:
# a repaired device (new MAC) is genuine, but the engine reports "re-registration
# needed", so admitting it with monitoring is also a correct response.
ACCEPT = {c: {t} for c, t in EXPECTED.items()}
ACCEPT["repaired"] = {"FULL_TRUST", "CONDITIONAL"}
# what "correct" means at the access level: is telemetry admitted at all?
ADMIT = {"FULL_TRUST", "CONDITIONAL"}
GENUINE = ["ECG-01", "SPO2-02", "RR-05"]    # devices whose certificate is valid


@dataclass
class Attempt:
    cls: str
    expected: str
    claim: DeviceClaim
    status: dict          # the device status that produced the claim (for reports)


def _health(rng, kind):
    if kind == "good":
        return HealthReport(rng.uniform(50, 100), rng.uniform(0, 0.01),
                            rng.choice(["2.1.0", "2.3.0", "2.4.1"]), rng.uniform(0, 30))
    if kind == "degraded":
        return HealthReport(rng.uniform(20, 45), rng.uniform(0.02, 0.06),
                            rng.choice(["2.0.4", "2.3.0"]), rng.uniform(30, 150))
    return HealthReport(rng.uniform(0, 15), rng.uniform(0.07, 0.15),
                        rng.choice(["1.9.0", "2.0.4"]), rng.uniform(180, 400))


def _claim(rng, dev, health, stream, cert_rel=None, mac=None, hwid=None):
    _, _, fmac, fhw = FLEET_BY_ID.get(dev, (dev, "", "02:de:ad:be:ef:99", "HWID-ROGUE"))
    packets = generate_stream(dev, profile_for(dev), 60, stream, seed=rng.randrange(1 << 30))
    return DeviceClaim(dev, cert(cert_rel or f"devices/{dev}.crt"), mac or fmac,
                       hwid or fhw, health, packets)


def make_attempt(cls: str, rng: random.Random) -> Attempt:
    stream, mac, hwid, cert_rel = "normal", None, None, None
    if cls in ("legitimate", "repaired", "degraded", "failing", "compromised"):
        dev = rng.choice(GENUINE)
    elif cls in ("clone", "forged"):
        dev = rng.choice(["ECG-01", "SPO2-02"])
    elif cls == "expired":
        dev = "BP-03"
    elif cls == "revoked":
        dev = "HR-04"
    else:
        dev = rng.choice(["ROGUE-99", "ECG-09", "SPO2-77", "VENT-01"])

    health = _health(rng, "good")
    if cls == "repaired":
        mac = f"02:1a:7c:00:00:{rng.randrange(0x10, 0xff):02x}"
    elif cls == "degraded":
        health, stream = _health(rng, "degraded"), "degraded"
    elif cls == "failing":
        health, stream = _health(rng, "failing"), "failing"
        if rng.random() < 0.5:
            mac = f"02:1a:7c:00:00:{rng.randrange(0x10, 0xff):02x}"
    elif cls == "compromised":
        stream = rng.choice(["replay", "flood", "impersonation", "inflated"])
    elif cls == "clone":
        hwid = f"HWID-XXX-{rng.randrange(1000, 9999)}"
    elif cls == "forged":
        cert_rel = "rogue/ECG-01_forged.crt"
        dev = "ECG-01"
    elif cls == "unknown":
        cert_rel = "rogue/ROGUE-99.crt"

    status = {"device": dev, "battery": round(health.battery_pct, 1),
              "sensor_err": round(health.sensor_error_rate, 4), "firmware": health.firmware_version,
              "heartbeat_s": round(health.heartbeat_age_s, 1), "stream": stream,
              "mac_changed": mac is not None, "hwid_changed": hwid is not None,
              "cert": cert_rel or f"devices/{dev}.crt"}
    return Attempt(cls, EXPECTED[cls], _claim(rng, dev, health, stream, cert_rel, mac, hwid), status)


def population(per_class: int, seed: int = 2026) -> list[Attempt]:
    """per_class attempts of every class, shuffled (devices build history as they go)."""
    rng = random.Random(seed)
    attempts = [make_attempt(c, rng) for c in CLASSES for _ in range(per_class)]
    rng.shuffle(attempts)
    return attempts
