"""
Historical Reputation factor (R) - weight 0.10.

R summarises a device's track record from the trust_decisions audit log
that the engine already writes. It answers: "has this device identity
behaved well over the past weeks?"

How it is computed (all values in config.py):

 1. Take the device's decisions from the last R_WINDOW_DAYS up to now.
    R is computed before the current decision is logged, so the current
    decision never counts toward its own reputation.
 2. Group them into 1-hour buckets and keep the WORST outcome per bucket,
    so a device re-checked every 5 minutes does not get 12 "good" votes
    per hour, and one bad event in an hour is not hidden by good ones.
 3. Each bucket has an outcome value and a severity weight:

        outcome                              value  weight
        FULL_TRUST                            1.0      1
        CONDITIONAL                           0.6      1
        BLOCKED by score                      0.2      3
        REJECTED (device suspended)           0.0      3
        BLOCKED by identity gate (cert/clone) 0.0     24

    One identity-gate event weighs as much as a full day of good hours.

 4. Older buckets fade: weight x 0.5 ** (age / R_HALF_LIFE_DAYS).
 5. A prior of R_PRIOR (weight R_PRIOR_WEIGHT) is mixed in, so a new
    device starts at a neutral-good 0.8 instead of a perfect 1.0, and a
    single early event cannot swing R to an extreme.

        R = (prior_w * prior + sum(w_i * v_i)) / (prior_w + sum(w_i))

 6. Incident cap: if an identity-gate event happened in the last
    R_INCIDENT_HOURS, R is capped at R_INCIDENT_CAP. A clone or forged
    certificate attempt on this ID means its credentials may be stolen.

Recovery is gradual: as good hours accumulate and the incident fades,
R climbs back without anyone resetting it by hand.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import config

GATE_EVENTS = ("CERTIFICATE", "FINGERPRINT")


@dataclass
class ReputationResult:
    score: float
    buckets: int = 0
    reasons: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)     # hours per outcome
    uncapped: float | None = None                  # R before the incident cap


def _outcome(tier: str, gate: str | None) -> str:
    if gate in GATE_EVENTS:
        return "GATE"
    return tier


def compute_reputation(conn, device_id: str, now: datetime) -> ReputationResult:
    since = (now - timedelta(days=config.R_WINDOW_DAYS)).isoformat(timespec="seconds")
    rows = conn.execute(
        "SELECT ts, tier, gate FROM trust_decisions WHERE device_id = ? AND ts >= ?"
        " AND ts <= ? ORDER BY ts",
        (device_id, since, now.isoformat(timespec="seconds"))).fetchall()

    # worst outcome per 1-hour bucket
    buckets: dict[str, tuple[str, datetime]] = {}
    for ts, tier, gate in rows:
        t = datetime.fromisoformat(ts)
        key = t.strftime("%Y-%m-%dT%H")
        out = _outcome(tier, gate)
        cur = buckets.get(key)
        if cur is None or config.R_OUTCOMES[out][0] < config.R_OUTCOMES[cur[0]][0]:
            buckets[key] = (out, t)

    num = config.R_PRIOR * config.R_PRIOR_WEIGHT
    den = config.R_PRIOR_WEIGHT
    counts: dict[str, int] = {}
    last_gate = None
    for out, t in buckets.values():
        value, weight = config.R_OUTCOMES[out]
        age_days = (now - t).total_seconds() / 86400
        w = weight * 0.5 ** (age_days / config.R_HALF_LIFE_DAYS)
        num += w * value
        den += w
        counts[out] = counts.get(out, 0) + 1
        if out == "GATE" and (last_gate is None or t > last_gate):
            last_gate = t

    score = num / den
    uncapped = score
    reasons = []
    if not buckets:
        reasons.append(f"NO_HISTORY: prior {config.R_PRIOR}")
    else:
        reasons.append("HISTORY " + ", ".join(f"{k}={v}h" for k, v in sorted(counts.items())))
    if last_gate is not None:
        hours = (now - last_gate).total_seconds() / 3600
        if hours < config.R_INCIDENT_HOURS:
            if score > config.R_INCIDENT_CAP:
                score = config.R_INCIDENT_CAP
            reasons.append(f"RECENT_IDENTITY_INCIDENT {hours:.1f}h ago: "
                           f"R capped at {config.R_INCIDENT_CAP}")
    return ReputationResult(round(score, 4), len(buckets), reasons, counts, round(uncapped, 4))
