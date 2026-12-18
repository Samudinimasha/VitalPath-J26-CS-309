"""
Trust Scoring Engine - Component 1 decision point.

    T = 0.30C + 0.25F + 0.20H + 0.15B + 0.10R

Decision pipeline for one connection attempt:

  1. ADL gate      device_id not registered / suspended  -> REJECTED
  2. Factors       compute C, F, H, B, R (each 0.0-1.0) and T
  3. Identity gate C or F hard fail (forged/expired/revoked
                   cert, cloned hardware)                -> BLOCKED
     Health floor  H < 0.35 (device unfit to send clinical data) -> BLOCKED
     Behaviour     B < 0.70, or any B check at 0, caps FULL_TRUST at
                   CONDITIONAL (never blocks)
  4. Tiers         T >= 0.80 FULL_TRUST
                   T >= 0.60 CONDITIONAL (monitoring flags, faster recheck)
                   T <  0.60 BLOCKED (alert raised)

T is still computed and logged for gated devices ("score_tier"), so the
evaluation can show what the plain weighted formula would have decided
without the identity gate.

Every decision is written to the trust_decisions table: this is the
audit trail, and the history the Reputation factor (R) is computed from.

All five factors are computed by Component 1 itself:
  C  cert_factor.py         certificate validity
  F  fingerprint_factor.py  hardware ID + MAC match
  H  health_factor.py       device health report
  B  behaviour_factor.py    recent telemetry vs the device's enrolled baseline
  R  reputation_factor.py   decay-weighted history from trust_decisions

After a FULL_TRUST decision with high B, the device's baseline adapts
slowly toward the trusted window (see behaviour_factor.py).
"""
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

# Bring in the scoring rules and the factor evaluators used by the engine.
from . import config
from .behaviour_factor import BaselineStore, evaluate_behaviour
from .cert_factor import CertificateValidator
from .fingerprint_factor import evaluate_fingerprint
from .health_factor import HealthReport, evaluate_health
from .registry import DeviceRegistry
from .reputation_factor import compute_reputation
from .telemetry import TelemetryPacket

# Create the audit table if it does not exist yet. One row stores each decision.
DECISIONS_SCHEMA = """
CREATE TABLE IF NOT EXISTS trust_decisions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    device_id   TEXT NOT NULL,
    tier        TEXT NOT NULL,
    T           REAL,
    C REAL, F REAL, H REAL, B REAL, R REAL,
    gate        TEXT,
    reasons     TEXT
);
"""


@dataclass
class DeviceClaim:
    """Capture the identity and status details supplied for a connection attempt."""
    device_id: str
    cert_pem: bytes
    mac: str | None
    hardware_id: str | None
    health: HealthReport | None
    # Recent telemetry from this device; B compares it with the enrolled baseline.
    packets: list[TelemetryPacket] | None = None   # recent telemetry window, for B


@dataclass
class TrustDecision:
    """Collect the score, outcome, and audit details produced by evaluation."""
    device_id: str
    tier: str                    # FULL_TRUST | CONDITIONAL | BLOCKED | REJECTED
    T: float | None
    # Keep the raw factor values and the tier before any identity gate overrides it.
    factors: dict = field(default_factory=dict)
    score_tier: str | None = None   # tier from T alone, ignoring the identity gate
    gate: str | None = None         # which gate fired, if any
    # Record explanations and any follow-up actions required for this decision.
    reasons: list = field(default_factory=list)
    monitoring_flags: list = field(default_factory=list)
    recheck_after_s: int | None = None
    alert: bool = False
    # Timestamp the decision for the audit trail.
    timestamp: str = ""

    def to_json(self) -> str:
        """Message handed to Component 2 (transmission) and Component 4 (ledger)."""
        # Convert the dataclass and its fields to JSON for downstream components.
        return json.dumps(asdict(self))


def tier_for(t: float) -> str:
    # Map the weighted score to its tier, checking the highest threshold first.
    if t >= config.FULL_TRUST_MIN:
        return "FULL_TRUST"
    if t >= config.CONDITIONAL_MIN:
        return "CONDITIONAL"
    return "BLOCKED"


# The decision point: takes one connection attempt (DeviceClaim), runs it
# through the gates and factor checks, and returns a logged TrustDecision.
class TrustEngine:
    def __init__(self, registry: DeviceRegistry, validator: CertificateValidator):
        # Retain the collaborators and ensure the decision audit table is ready.
        self.registry = registry
        self.validator = validator
        self.registry.conn.executescript(DECISIONS_SCHEMA)
        self.baselines = BaselineStore(self.registry.conn)

    def enrol(self, device_id: str, packets: list[TelemetryPacket]):
        """Learn a device's transmission baseline (done once, at registration)."""
        return self.baselines.enrol(device_id, packets)

    def evaluate(self, claim: DeviceClaim, at: datetime | None = None) -> TrustDecision:
        """Score one connection attempt. `at` lets simulations replay time."""
        # Use one UTC timestamp throughout this connection's decision.
        at = at or datetime.now(timezone.utc)
        now = at.isoformat(timespec="seconds")

        # 1. ADL gate - unknown devices never reach scoring
        ok, why = self.registry.is_authorised(claim.device_id)
        if not ok:
            # Reject unauthorized devices immediately and record the reason.
            d = TrustDecision(claim.device_id, "REJECTED", None, gate="ADL",
                              reasons=[why], alert=True, timestamp=now)
            return self._log(d)

        # Load the registered device details needed to validate its identity.
        record = self.registry.lookup(claim.device_id)

        # 2. Factors
        # Evaluate the certificate and hardware fingerprint against the registry.
        c = self.validator.evaluate(claim.cert_pem, claim.device_id, record)
        f = evaluate_fingerprint(record, claim.mac, claim.hardware_id, self.registry)
        # A missing health report contributes zero; otherwise score the report.
        if claim.health is None:
            h_score, h_reasons = 0.0, ["NO_HEALTH_REPORT"]
        else:
            h = evaluate_health(claim.health)
            h_score, h_reasons = h.score, h.reasons
        # B: compare this device's recent telemetry with its enrolled baseline.
        b = evaluate_behaviour(self.baselines.get(claim.device_id), claim.packets)
        # R: decay-weighted track record from the trust_decisions table.
        r = compute_reputation(self.registry.conn, claim.device_id, at)

        # Combine all factor values using the configured weights and round the score.
        factors = {"C": c.score, "F": f.score, "H": h_score, "B": b.score, "R": r.score}
        T = round(sum(config.WEIGHTS[k] * v for k, v in factors.items()), 4)
        # Save the score-based tier and explanatory messages before applying gates.
        score_tier = tier_for(T)
        reasons = ([f"C: {x}" for x in c.reasons] + [f"F: {x}" for x in f.reasons]
                   + [f"H: {x}" for x in h_reasons] + [f"B: {x}" for x in b.reasons]
                   + [f"R: {x}" for x in r.reasons])

        # Start with the tier from the score; identity checks may override it below.
        d = TrustDecision(claim.device_id, score_tier, T, factors, score_tier,
                          reasons=reasons, timestamp=now)

        # 3. Identity gate
        if c.hard_fail or f.hard_fail:
            # A certificate or fingerprint hard failure blocks the device regardless
            # of its weighted score, and raises an alert.
            d.tier = "BLOCKED"
            d.gate = "CERTIFICATE" if c.hard_fail else "FINGERPRINT"
            d.alert = True
            return self._log(d)

        # 3a. Health floor - a genuine but failing device is not fit to send vitals.
        #     Identity-valid devices never fall below T = 0.60 on their own (C + F = 0.55),
        #     so this rule, not the score, is what blocks them.
        if h_score < config.H_FLOOR:
            d.tier = "BLOCKED"
            d.gate = "HEALTH"
            d.alert = True
            d.reasons.append(f"H: BELOW HEALTH FLOOR ({h_score:.2f} < {config.H_FLOOR})")
            d.recheck_after_s = config.RECHECK_INTERVAL_S.get("CONDITIONAL")
            return self._log(d)

        # 3b. Behaviour downgrade - an anomalous stream cannot keep full trust:
        #     B below the threshold, or any single B check failed completely.
        failed = [k for k, v in b.parts.items() if v == 0.0]
        if d.tier == "FULL_TRUST" and (b.score < config.B_DOWNGRADE_BELOW or (
                config.B_DOWNGRADE_ON_ZERO_PART and failed)):
            d.tier = "CONDITIONAL"
            d.gate = "BEHAVIOUR"
            why = (f"B {b.score:.2f} < {config.B_DOWNGRADE_BELOW}"
                   if b.score < config.B_DOWNGRADE_BELOW else f"{', '.join(failed)} check failed")
            d.reasons.append(f"B: DOWNGRADED to CONDITIONAL ({why})")

        # 4. Tier actions
        # Conditional devices are monitored for factors below the configured limit.
        if d.tier == "CONDITIONAL":
            d.monitoring_flags = [k for k, v in factors.items()
                                  if v < config.MONITOR_FLAG_BELOW]
        # A score-based block raises an alert; every tier gets its configured recheck.
        if d.tier == "BLOCKED":
            d.alert = True
        d.recheck_after_s = config.RECHECK_INTERVAL_S.get(d.tier)
        if d.tier == "FULL_TRUST" and b.score >= config.B_UPDATE_MIN and claim.packets:
            self.baselines.adapt(claim.device_id, claim.packets)
        return self._log(d)

    def _log(self, d: TrustDecision) -> TrustDecision:
        # Extract factor values and persist the decision and reasons in the audit table.
        # For REJECTED devices `factors` is empty, so f.get() stores NULL for each factor.
        f = d.factors
        self.registry.conn.execute(
            "INSERT INTO trust_decisions (ts, device_id, tier, T, C, F, H, B, R, gate, reasons)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (d.timestamp, d.device_id, d.tier, d.T, f.get("C"), f.get("F"), f.get("H"),
             f.get("B"), f.get("R"), d.gate, json.dumps(d.reasons)))
        # Commit immediately so the audit record is durable before returning it.
        self.registry.conn.commit()
        return d
