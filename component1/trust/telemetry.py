"""
Telemetry packet model and synthetic stream generator.

Component 1 does not look at the clinical values inside a packet (that is
Component 3's job). It only looks at HOW a device transmits: how often,
how regularly, how big its packets are, whether sequence numbers run in
order, and whether the packet carries the fields its device type should.
These are the inputs to the Behavioural Consistency factor (B).

All streams are synthetic. No real device or patient data is used.

Device profiles (nominal transmission behaviour per device type):

    profile  interval  jitter   size   size sd  fields
    ECG       0.5 s    0.02 s   512 B   16 B    ecg_lead_ii
    SPO2      1.0 s    0.05 s    72 B    4 B    spo2, pulse_rate
    NIBP     15.0 s    0.50 s    80 B    4 B    systolic, diastolic, map
    HR        1.0 s    0.05 s    64 B    3 B    heart_rate
    RR        2.0 s    0.10 s    64 B    3 B    resp_rate

Stream modes (used by the demo, tests and evaluation):

    normal         nominal behaviour
    degraded       genuine but struggling device: 10% dropouts and 3x jitter
    failing        genuine device close to failure: 30% dropouts and 6x jitter
    flood          injection / flooding: 5x the normal packet rate
    replay         15% of packets are re-sent copies of earlier packets
    impersonation  a different device type's packets sent under this identity
    inflated       payloads 3x normal size (injected data / exfiltration)
"""
import random
from dataclasses import dataclass, replace


@dataclass(frozen=True)
class TelemetryPacket:
    device_id: str
    seq: int
    ts: float                 # arrival time, seconds
    size: int                 # payload size, bytes
    fields: tuple             # names of the vital-sign fields carried


@dataclass(frozen=True)
class Profile:
    interval: float
    jitter: float
    size: int
    size_sd: float
    fields: tuple


PROFILES = {
    "ECG":  Profile(0.5, 0.02, 512, 16, ("ecg_lead_ii",)),
    "SPO2": Profile(1.0, 0.05, 72, 4, ("spo2", "pulse_rate")),
    "NIBP": Profile(15.0, 0.50, 80, 4, ("systolic", "diastolic", "map")),
    "HR":   Profile(1.0, 0.05, 64, 3, ("heart_rate",)),
    "RR":   Profile(2.0, 0.10, 64, 3, ("resp_rate",)),
}

MODES = ("normal", "degraded", "failing", "flood", "replay", "impersonation", "inflated")


def generate_stream(device_id: str, profile: str, n: int, mode: str = "normal",
                    start_ts: float = 0.0, start_seq: int = 0,
                    seed: int | None = None) -> list[TelemetryPacket]:
    """Return about n packets in arrival order."""
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")
    rng = random.Random(seed)
    p = PROFILES[profile]
    interval, jitter, size, size_sd, fields = p.interval, p.jitter, p.size, p.size_sd, p.fields

    if mode == "degraded":
        jitter *= 3
    elif mode == "failing":
        jitter *= 6
    elif mode == "flood":
        interval /= 5
    elif mode == "impersonation":
        other = rng.choice([k for k in PROFILES if k != profile])
        o = PROFILES[other]
        interval, jitter, size, size_sd, fields = o.interval, o.jitter, o.size, o.size_sd, o.fields
    elif mode == "inflated":
        size, size_sd = size * 3, size_sd * 3

    packets, ts, seq = [], start_ts, start_seq
    while len(packets) < n:
        ts += max(0.001, rng.gauss(interval, jitter))
        seq += 1
        loss = {"degraded": 0.10, "failing": 0.30}.get(mode, 0.0)
        if loss and rng.random() < loss:
            continue                                   # packet lost: sequence gap
        pkt = TelemetryPacket(device_id, seq, round(ts, 3),
                              max(16, int(rng.gauss(size, size_sd))), fields)
        packets.append(pkt)
        if mode == "replay" and len(packets) > 5 and rng.random() < 0.15:
            old = rng.choice(packets[:-1])
            ts += 0.01
            packets.append(replace(old, ts=round(ts, 3)))   # same seq, new arrival
    return packets[:n]


def profile_for(device_id: str) -> str:
    """Map the demo fleet's device IDs (ECG-01, SPO2-02, BP-03 ...) to a profile."""
    prefix = device_id.split("-")[0].upper()
    return {"BP": "NIBP"}.get(prefix, prefix if prefix in PROFILES else "HR")
