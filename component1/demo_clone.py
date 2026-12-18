"""
Step-by-step demo: one stolen-identity (clone) attempt on ECG-01.

Shows each stage of the Component 1 pipeline separately, then confirms
the real TrustEngine gives the same decision and logs it.

    bash pki/setup_ca.sh
    python3 demo_clone.py
"""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from trust import config
from trust.behaviour_factor import evaluate_behaviour
from trust.cert_factor import CertificateValidator
from trust.engine import DeviceClaim, TrustEngine, tier_for
from trust.fingerprint_factor import evaluate_fingerprint
from trust.health_factor import HealthReport, evaluate_health
from trust.registry import DeviceRegistry
from trust.reputation_factor import compute_reputation
from trust.telemetry import generate_stream

ROOT = Path(__file__).parent
PKI = ROOT / "pki" / "out"
# Separate database file so this demo doesn't touch demo.py's adl.db.
DB = ROOT / "data" / "clone_demo.db"

# The attack: the clone uses the real MAC and the real (stolen) certificate,
# but it can't fake the hardware ID, so its hardware ID differs.
REAL_HWID = "HWID-ECG-7731"
CLONE_HWID = "HWID-XXX-0666"
MAC = "02:1a:7c:00:00:01"
HEALTHY = HealthReport(85, 0.00, "2.3.0", 5)


def step(n, title):
    # Print a numbered step heading.
    print(f"\n[{n}] {title}")


def main():
    # Fresh database containing only the genuine ECG-01.
    DB.parent.mkdir(exist_ok=True)
    DB.unlink(missing_ok=True)
    reg = DeviceRegistry(DB)
    reg.register("ECG-01", "ECG monitor", "AMB-CMB-07",
                 PKI / "devices/ECG-01.crt", MAC, REAL_HWID)
    validator = CertificateValidator(PKI / "ca/root_ca.crt", PKI / "ca/root_ca.crl")
    engine = TrustEngine(reg, validator)
    engine.enrol("ECG-01", generate_stream("ECG-01", "ECG", 120, seed=1))
    # the clone copies the genuine device's stream format, so B looks normal
    packets = generate_stream("ECG-01", "ECG", 60, seed=2)
    cert_pem = (PKI / "devices/ECG-01.crt").read_bytes()   # the GENUINE certificate

    print("Stolen-identity attack on ECG-01")
    print(f"  Registered hardware ID : {REAL_HWID}")
    print(f"  Attacker's hardware ID : {CLONE_HWID}")
    print("  Certificate presented  : genuine ECG-01 certificate (stolen)")

    # Each step below calls one part of the pipeline by hand, in the same
    # order TrustEngine.evaluate() uses.

    # ECG-01 is registered, so the clone gets past this gate.
    step(1, "Registration check (Authorised Device List)")
    ok, why = reg.is_authorised("ECG-01")
    print(f"    {'PASS' if ok else 'FAIL'} - {why}")
    record = reg.lookup("ECG-01")

    # The certificate is genuine, so C = 1.0. The certificate check alone can't catch this clone.
    step(2, "Certificate check (C)")
    c = validator.evaluate(cert_pem, "ECG-01", record)
    print(f"    C = {c.score:.2f}   hard fail = {c.hard_fail}   {', '.join(c.reasons)}")

    # The hardware ID doesn't match, so F = 0 and this is a hard fail.
    step(3, "Fingerprint check (F)")
    f = evaluate_fingerprint(record, MAC, CLONE_HWID, reg)
    print(f"    F = {f.score:.2f}   hard fail = {f.hard_fail}")
    for r in f.reasons:
        print(f"    {r}")

    step(4, "Health check (H)")
    h = evaluate_health(HEALTHY)
    print(f"    H = {h.score:.2f}   {', '.join(h.reasons)}")

    # B and R are computed by the engine's own factor modules.
    step(5, "Behaviour (B) and reputation (R)")
    B = evaluate_behaviour(engine.baselines.get("ECG-01"), packets).score
    R = compute_reputation(reg.conn, "ECG-01", datetime.now(timezone.utc)).score
    print(f"    B = {B:.2f}   (clone mimics the genuine stream format)")
    print(f"    R = {R:.2f}   (new device, no history yet: prior)")

    # Work out T by hand to show that the score alone would still allow the clone.
    step(6, "Total score T")
    w = config.WEIGHTS
    T = w["C"] * c.score + w["F"] * f.score + w["H"] * h.score + w["B"] * B + w["R"] * R
    print(f"    T = 0.30({c.score:g}) + 0.25({f.score:g}) + 0.20({h.score:g})"
          f" + 0.15({B:.2f}) + 0.10({R:.2f})")
    print(f"    T = {T:.3f}  ->  score alone says: {tier_for(T)}")

    # Now run the real engine: its identity gate sees F's hard fail and blocks.
    step(7, "Final decision (real TrustEngine)")
    d = engine.evaluate(DeviceClaim("ECG-01", cert_pem, MAC, CLONE_HWID, HEALTHY, packets))
    print(f"    Decision: {d.tier}  (gate: {d.gate})   alert raised: {d.alert}")
    print(f"    Identity gate overrides the score {d.T:.3f} ({d.score_tier}).")

    # Read the newest row from the audit table to prove the decision was saved.
    row = sqlite3.connect(DB).execute(
        "SELECT ts, device_id, tier, T, gate FROM trust_decisions ORDER BY id DESC LIMIT 1"
    ).fetchone()
    print(f"\n    Saved to database (trust_decisions): {row}")


if __name__ == "__main__":
    main()
