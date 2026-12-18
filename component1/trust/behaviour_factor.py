"""
Behavioural Consistency factor (B) - weight 0.15.

Compares how a device is transmitting NOW against the transmission
baseline learned for that device when it was enrolled. A genuine device
behaves like itself; a clone, a hijacked device or a failing device
drifts away from its own baseline.

Baseline (learned once per device at enrolment, stored in SQLite):
    mean and standard deviation of the packet interval
    mean and standard deviation of the payload size
    the set of fields the device sends

Five sub-scores over the recent observation window (each 0.0-1.0):

    rate      how far the mean interval has moved from the baseline
              (flooding, throttling, a different device type)
    jitter    how much more irregular the timing is than the baseline
              (unstable link, failing hardware)
    payload   share of packets whose size is outside baseline mean +/- 4 sd
              (injected data, wrong device type)
    sequence  gaps (lenient: links drop packets) and reused sequence numbers,
              i.e. duplicates or out of order (strict: an honest sender never
              reuses one). The lower of the two scores is used.
              (dropouts, replayed packets)
    schema    share of packets carrying fields this device never sends
              (impersonation by another device type)

    B = 0.25 rate + 0.15 jitter + 0.20 payload + 0.20 sequence + 0.20 schema

Every sub-score is a straight line between an "ok" value (scores 1.0)
and a "bad" value (scores 0.0), set in config.py. No machine learning:
each point lost traces to a named rule.

Baseline poisoning: the baseline is learned at enrolment, in a controlled
setting. Afterwards it only adapts slowly (EWMA, alpha in config.py) and
only from windows that earned FULL_TRUST with B >= B_UPDATE_MIN, so an
attacker cannot drag the baseline toward malicious behaviour.
"""
import json
import statistics
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import config
from .telemetry import TelemetryPacket

BASELINE_SCHEMA = """
CREATE TABLE IF NOT EXISTS device_baselines (
    device_id      TEXT PRIMARY KEY,
    mean_interval  REAL NOT NULL,
    sd_interval    REAL NOT NULL,
    mean_size      REAL NOT NULL,
    sd_size        REAL NOT NULL,
    fields         TEXT NOT NULL,      -- JSON list
    n_packets      INTEGER NOT NULL,
    learned_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);
"""


@dataclass
class Baseline:
    mean_interval: float
    sd_interval: float
    mean_size: float
    sd_size: float
    fields: list
    n_packets: int


@dataclass
class BehaviourResult:
    score: float
    parts: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    measures: dict = field(default_factory=dict)   # the raw values each sub-score came from


def _intervals(packets):
    ts = [p.ts for p in packets]
    return [b - a for a, b in zip(ts, ts[1:]) if b - a > 0]


def learn_baseline(packets: list[TelemetryPacket]) -> Baseline:
    if len(packets) < config.B_MIN_BASELINE_PACKETS:
        raise ValueError(f"need at least {config.B_MIN_BASELINE_PACKETS} packets "
                         f"to learn a baseline, got {len(packets)}")
    iv = _intervals(packets)
    sizes = [p.size for p in packets]
    fields = sorted({f for p in packets for f in p.fields})
    return Baseline(statistics.fmean(iv), statistics.pstdev(iv),
                    statistics.fmean(sizes), statistics.pstdev(sizes),
                    fields, len(packets))


def _line(x: float, ok: float, bad: float) -> float:
    """1.0 at or below ok, 0.0 at or above bad, linear in between."""
    if x <= ok:
        return 1.0
    if x >= bad:
        return 0.0
    return 1.0 - (x - ok) / (bad - ok)


def _sequence_anomalies(packets) -> tuple[int, int, int]:
    """(missing, duplicate, out_of_order) counts in arrival order."""
    seen, missing, dup, ooo = set(), 0, 0, 0
    highest = None
    for p in packets:
        if p.seq in seen:
            dup += 1
            continue
        seen.add(p.seq)
        if highest is not None:
            if p.seq < highest:
                ooo += 1
                continue
            missing += p.seq - highest - 1
        highest = p.seq
    return missing, dup, ooo


def evaluate_behaviour(baseline: Baseline | None,
                       packets: list[TelemetryPacket] | None) -> BehaviourResult:
    if baseline is None:
        return BehaviourResult(config.B_NO_BASELINE, reasons=["NO_BASELINE: device not enrolled"])
    if not packets or len(packets) < config.B_MIN_WINDOW:
        n = len(packets) if packets else 0
        return BehaviourResult(config.B_NO_DATA,
                               reasons=[f"INSUFFICIENT_TELEMETRY: {n} packets in window"])

    iv = _intervals(packets)
    mean_iv = statistics.fmean(iv) if iv else 0.0
    sd_iv = statistics.pstdev(iv) if len(iv) > 1 else 0.0
    n = len(packets)

    rate_dev = abs(mean_iv - baseline.mean_interval) / baseline.mean_interval
    jitter_floor = max(baseline.sd_interval, 0.01 * baseline.mean_interval)
    jitter_ratio = sd_iv / jitter_floor
    size_band = config.B_SIZE_SD_BAND * max(baseline.sd_size, 0.02 * baseline.mean_size)
    size_out = sum(abs(p.size - baseline.mean_size) > size_band for p in packets) / n
    missing, dup, ooo = _sequence_anomalies(packets)
    gap_frac = missing / (n + missing)
    reuse_frac = (dup + ooo) / n
    expected = set(baseline.fields)
    schema_frac = sum(set(p.fields) != expected for p in packets) / n

    parts = {
        "rate": _line(rate_dev, *config.B_RATE),
        "jitter": _line(jitter_ratio, *config.B_JITTER),
        "payload": _line(size_out, *config.B_PAYLOAD),
        "sequence": min(_line(gap_frac, *config.B_SEQUENCE),
                        _line(reuse_frac, *config.B_SEQ_REUSE)),
        "schema": _line(schema_frac, *config.B_SCHEMA),
    }
    score = sum(config.B_WEIGHTS[k] * v for k, v in parts.items())

    reasons = []
    if parts["rate"] < 1:
        reasons.append(f"RATE_DEVIATION {rate_dev:.0%} "
                       f"({mean_iv:.2f}s vs {baseline.mean_interval:.2f}s)")
    if parts["jitter"] < 1:
        reasons.append(f"JITTER x{jitter_ratio:.1f} baseline")
    if parts["payload"] < 1:
        reasons.append(f"PAYLOAD_SIZE_ANOMALY {size_out:.0%} of packets")
    if parts["sequence"] < 1:
        reasons.append(f"SEQUENCE_ANOMALY gaps={missing} dup={dup} out_of_order={ooo}")
    if parts["schema"] < 1:
        reasons.append(f"SCHEMA_MISMATCH {schema_frac:.0%} of packets carry unexpected fields")
    measures = {"packets": n, "mean_interval": mean_iv, "rate_dev": rate_dev,
                "jitter_ratio": jitter_ratio, "size_out": size_out, "gap_frac": gap_frac,
                "reuse_frac": reuse_frac, "schema_frac": schema_frac,
                "missing": missing, "dup": dup, "ooo": ooo}
    return BehaviourResult(round(score, 4), parts, reasons or ["CONSISTENT_WITH_BASELINE"],
                           measures)


class BaselineStore:
    """Per-device baselines kept in the same SQLite database as the ADL."""

    def __init__(self, conn):
        self.conn = conn
        self.conn.executescript(BASELINE_SCHEMA)

    def enrol(self, device_id: str, packets: list[TelemetryPacket]) -> Baseline:
        b = learn_baseline(packets)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.conn.execute(
            "INSERT OR REPLACE INTO device_baselines VALUES (?,?,?,?,?,?,?,?,?)",
            (device_id, b.mean_interval, b.sd_interval, b.mean_size, b.sd_size,
             json.dumps(b.fields), b.n_packets, now, now))
        self.conn.commit()
        return b

    def get(self, device_id: str) -> Baseline | None:
        row = self.conn.execute(
            "SELECT mean_interval, sd_interval, mean_size, sd_size, fields, n_packets"
            " FROM device_baselines WHERE device_id = ?", (device_id,)).fetchone()
        if row is None:
            return None
        r = tuple(row)
        return Baseline(r[0], r[1], r[2], r[3], json.loads(r[4]), r[5])

    def adapt(self, device_id: str, packets: list[TelemetryPacket]):
        """Slow EWMA drift toward a trusted window (called only on FULL_TRUST)."""
        old = self.get(device_id)
        if old is None or len(packets) < config.B_MIN_WINDOW:
            return
        new = learn_baseline(packets) if len(packets) >= config.B_MIN_BASELINE_PACKETS \
            else None
        if new is None:
            return
        a = config.B_EWMA_ALPHA
        mix = {k: (1 - a) * getattr(old, k) + a * getattr(new, k)
               for k in ("mean_interval", "sd_interval", "mean_size", "sd_size")}
        self.conn.execute(
            "UPDATE device_baselines SET mean_interval=?, sd_interval=?, mean_size=?,"
            " sd_size=?, updated_at=? WHERE device_id=?",
            (mix["mean_interval"], mix["sd_interval"], mix["mean_size"], mix["sd_size"],
             datetime.now(timezone.utc).isoformat(timespec="seconds"), device_id))
        self.conn.commit()

    def as_dict(self, device_id: str) -> dict | None:
        b = self.get(device_id)
        return asdict(b) if b else None
