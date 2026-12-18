"""Tests for F, H, the scoring engine, tiers and the identity gates.
Run from project root:  python3 -m unittest discover -s tests -v
Requires:  bash pki/setup_ca.sh
"""
import json
from datetime import datetime, timedelta, timezone
import sys
import tempfile
import unittest
from pathlib import Path

# Add the project folder to the import path so `trust` can be imported.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from trust import config                                      # noqa: E402
from trust.cert_factor import CertificateValidator            # noqa: E402
from trust.engine import DeviceClaim, TrustEngine, tier_for   # noqa: E402
from trust.fingerprint_factor import evaluate_fingerprint     # noqa: E402
from trust.health_factor import HealthReport, evaluate_health  # noqa: E402
from trust.registry import DeviceRegistry                     # noqa: E402
from trust.telemetry import generate_stream, profile_for       # noqa: E402

PKI = ROOT / "pki" / "out"
HEALTHY = HealthReport(85, 0.0, "2.3.0", 5)
# Registered devices used by the tests: device_id -> (MAC, hardware ID).
FLEET = {"ECG-01": ("02:1a:7c:00:00:01", "HWID-ECG-7731"),
         "SPO2-02": ("02:1a:7c:00:00:02", "HWID-SPO-2214"),
         "RR-05": ("02:1a:7c:00:00:05", "HWID-RRS-5521"),
         "HR-04": ("02:1a:7c:00:00:04", "HWID-HRS-4410")}


# Shared setup for test classes that need a registry and an engine.
class Base(unittest.TestCase):
    # Runs before EVERY test: fresh temp database, fleet registered, new engine.
    # So one test's logged decisions can't affect another test.
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.reg = DeviceRegistry(Path(self.tmp.name) / "adl.db")
        for d, (mac, hw) in FLEET.items():
            self.reg.register(d, "t", "AMB-T", PKI / f"devices/{d}.crt", mac, hw)
        self.engine = TrustEngine(self.reg, CertificateValidator(
            PKI / "ca/root_ca.crt", PKI / "ca/root_ca.crl"))

    # Runs after every test: clean up.
    def tearDown(self):
        self.reg.conn.close()
        self.tmp.cleanup()

    def claim(self, dev="ECG-01", cert=None, mac=None, hw=None, health=HEALTHY,
              mode=None):
        # Build a DeviceClaim that is legitimate by default; each test overrides
        # only the field it wants to make wrong (e.g. hw="HWID-FAKE").
        # Devices not in FLEET get placeholder MAC/hardware values.
        # mode=None sends no telemetry window; otherwise the device is enrolled
        # and sends 60 packets in that stream mode (normal, flood, replay ...).
        fmac, fhw = FLEET.get(dev, ("00:00:00:00:00:00", "HW-NONE"))
        cert = cert or f"devices/{dev}.crt"
        packets = None
        if mode is not None:
            self.engine.enrol(dev, generate_stream(dev, profile_for(dev), 120, seed=1))
            packets = generate_stream(dev, profile_for(dev), 60, mode, seed=2)
        return DeviceClaim(dev, (PKI / cert).read_bytes(), mac or fmac, hw or fhw,
                           health, packets)


# ---- Fingerprint factor (F) ----
class TestFingerprint(Base):
    def test_full_match(self):
        r = evaluate_fingerprint(self.reg.lookup("ECG-01"), "02:1A:7C:00:00:01", "HWID-ECG-7731")
        self.assertEqual(r.score, 1.0)   # MAC comparison is case-insensitive

    def test_mac_changed_is_soft(self):
        r = evaluate_fingerprint(self.reg.lookup("ECG-01"), "02:1a:7c:00:00:99", "HWID-ECG-7731")
        self.assertEqual(r.score, config.F_MAC_CHANGED)
        self.assertFalse(r.hard_fail)

    def test_hwid_mismatch_is_hard_fail(self):
        r = evaluate_fingerprint(self.reg.lookup("ECG-01"), "02:1a:7c:00:00:01", "HWID-FAKE")
        self.assertTrue(r.hard_fail)
        self.assertEqual(r.score, 0.0)

    # Claims to be ECG-01 but presents SPO2-02's hardware ID: the reasons
    # should name SPO2-02 as the real owner.
    def test_identity_swap_names_real_owner(self):
        r = evaluate_fingerprint(self.reg.lookup("ECG-01"), "02:1a:7c:00:00:01",
                                 "HWID-SPO-2214", self.reg)
        self.assertTrue(any("SPO2-02" in x for x in r.reasons))

    def test_missing_fingerprint(self):
        r = evaluate_fingerprint(self.reg.lookup("ECG-01"), None, "HWID-ECG-7731")
        self.assertTrue(r.hard_fail)


# ---- Health factor (H) ----
class TestHealth(unittest.TestCase):
    def test_healthy_is_one(self):
        self.assertEqual(evaluate_health(HEALTHY).score, 1.0)

    def test_dead_device_near_zero(self):
        self.assertLess(evaluate_health(HealthReport(0, 0.5, "1.0.0", 9999)).score, 0.1)

    # Exactly 50% -> 1.0 and exactly 20% -> 0.5 (the edges of the battery formula).
    def test_battery_boundaries(self):
        self.assertEqual(evaluate_health(HealthReport(50, 0, "2.3.0", 0)).parts["battery"], 1.0)
        self.assertEqual(evaluate_health(HealthReport(20, 0, "2.3.0", 0)).parts["battery"], 0.5)

    def test_firmware_comparison_is_numeric(self):
        # "2.10.0" must count as newer than "2.1.0" (string compare would fail)
        self.assertEqual(evaluate_health(HealthReport(90, 0, "2.10.0", 0)).parts["firmware"], 1.0)

    # Less battery must never give a higher score.
    def test_degradation_is_monotonic(self):
        scores = [evaluate_health(HealthReport(b, 0, "2.3.0", 0)).score for b in (90, 40, 10)]
        self.assertEqual(scores, sorted(scores, reverse=True))


# ---- Weights and tier thresholds ----
class TestTiers(unittest.TestCase):
    def test_weights_sum_to_one(self):
        self.assertAlmostEqual(sum(config.WEIGHTS.values()), 1.0)

    # Values exactly on and just below each threshold.
    def test_threshold_boundaries(self):
        self.assertEqual(tier_for(0.80), "FULL_TRUST")
        self.assertEqual(tier_for(0.7999), "CONDITIONAL")
        self.assertEqual(tier_for(0.60), "CONDITIONAL")
        self.assertEqual(tier_for(0.5999), "BLOCKED")


# ---- Full engine: end-to-end decisions ----
class TestEngine(Base):
    def test_legitimate_full_trust(self):
        d = self.engine.evaluate(self.claim(mode="normal"))
        self.assertEqual(d.tier, "FULL_TRUST")
        self.assertEqual(d.factors["B"], 1.0)
        self.assertEqual(d.factors["R"], config.R_PRIOR)     # no history yet
        self.assertAlmostEqual(d.T, 0.90 + 0.10 * config.R_PRIOR, 4)
        self.assertFalse(d.alert)
        self.assertEqual(d.recheck_after_s, config.RECHECK_INTERVAL_S["FULL_TRUST"])

    # Poor health lands in CONDITIONAL, with H flagged for monitoring.
    def test_degraded_conditional_with_flags(self):
        d = self.engine.evaluate(self.claim("RR-05", health=HealthReport(25, 0.05, "2.0.4", 60),
                                            mode="degraded"))
        self.assertEqual(d.tier, "CONDITIONAL")
        self.assertIn("H", d.monitoring_flags)
        self.assertEqual(d.recheck_after_s, config.RECHECK_INTERVAL_S["CONDITIONAL"])

    def test_low_score_blocked_with_alert(self):
        # Several soft problems at once: expiring cert, changed MAC, weak (but above
        # the floor) health, failing stream and a poor track record. No gate fires;
        # the score itself falls below 0.60.
        now = datetime.now(timezone.utc)
        for h in (2, 3, 4):
            self.reg.conn.execute(
                "INSERT INTO trust_decisions (ts, device_id, tier) VALUES (?,?,?)",
                ((now - timedelta(hours=h)).isoformat(timespec="seconds"), "RR-05", "BLOCKED"))
        d = self.engine.evaluate(self.claim("RR-05", mac="02:1a:7c:00:00:55",
                                            health=HealthReport(15, 0.05, "1.9.0", 120),
                                            mode="failing"))
        self.assertLess(d.factors["R"], 0.5)
        self.assertGreaterEqual(d.factors["H"], config.H_FLOOR)
        self.assertEqual(d.tier, "BLOCKED")
        self.assertIsNone(d.gate)          # blocked by score, not by a gate
        self.assertTrue(d.alert)

    # The key test: T alone would allow the clone (CONDITIONAL), but the
    # fingerprint gate overrides it to BLOCKED.
    def test_clone_blocked_although_score_is_conditional(self):
        d = self.engine.evaluate(self.claim(hw="HWID-XXX-0666"))
        self.assertEqual(d.score_tier, "CONDITIONAL")
        self.assertEqual(d.tier, "BLOCKED")
        self.assertEqual(d.gate, "FINGERPRINT")

    def test_forged_cert_blocked_by_certificate_gate(self):
        d = self.engine.evaluate(self.claim(cert="rogue/ECG-01_forged.crt"))
        self.assertEqual(d.tier, "BLOCKED")
        self.assertEqual(d.gate, "CERTIFICATE")

    def test_revoked_blocked(self):
        d = self.engine.evaluate(self.claim("HR-04"))
        self.assertEqual(d.gate, "CERTIFICATE")

    # Unknown devices stop at the ADL gate, so T is never calculated.
    def test_unknown_rejected_without_scoring(self):
        d = self.engine.evaluate(self.claim("ROGUE-99", cert="rogue/ROGUE-99.crt"))
        self.assertEqual(d.tier, "REJECTED")
        self.assertIsNone(d.T)

    def test_missing_health_report_scores_zero(self):
        d = self.engine.evaluate(self.claim(health=None))
        self.assertEqual(d.factors["H"], 0.0)
        self.assertEqual((d.tier, d.gate), ("BLOCKED", "HEALTH"))   # below the health floor

    # A genuine, correctly identified but failing device: T alone stays above 0.60
    # (identity is perfect), so the health floor is what blocks it.
    def test_failing_device_blocked_by_health_floor(self):
        d = self.engine.evaluate(self.claim("SPO2-02", health=HealthReport(5, 0.12, "1.9.0", 350),
                                            mode="failing"))
        self.assertIn(d.score_tier, ("CONDITIONAL", "FULL_TRUST"))
        self.assertEqual((d.tier, d.gate), ("BLOCKED", "HEALTH"))
        self.assertTrue(d.alert)

    # Valid credentials and health, but an anomalous stream: the formula alone
    # says FULL_TRUST, the behaviour downgrade caps it at CONDITIONAL.
    def test_behaviour_downgrade_caps_full_trust(self):
        d = self.engine.evaluate(self.claim("ECG-01", mode="impersonation"))
        self.assertGreaterEqual(d.T, config.FULL_TRUST_MIN)   # formula alone says full
        self.assertEqual(d.score_tier, "FULL_TRUST")
        self.assertEqual(d.tier, "CONDITIONAL")
        self.assertEqual(d.gate, "BEHAVIOUR")
        self.assertIn("B", d.monitoring_flags)
        self.assertFalse(d.alert)

    # A flood or oversized packets fail one B check completely (rate / payload = 0).
    # B stays above 0.70, but a check at 0 also triggers the downgrade.
    def test_single_failed_b_check_also_downgrades(self):
        for mode, part in (("flood", "rate"), ("inflated", "payload")):
            d = self.engine.evaluate(self.claim("SPO2-02", mode=mode))
            self.assertGreaterEqual(d.factors["B"], config.B_DOWNGRADE_BELOW, mode)
            self.assertEqual(d.tier, "CONDITIONAL", mode)
            self.assertTrue(any(f"{part} check failed" in r for r in d.reasons), mode)

    # Never enrolled and no packets: B falls back to the neutral 0.5.
    def test_no_telemetry_window_gives_neutral_b(self):
        d = self.engine.evaluate(self.claim())
        self.assertEqual(d.factors["B"], config.B_NO_BASELINE)

    # Whatever the stream does, every factor stays within 0-1.
    def test_all_factors_in_range(self):
        for mode in ("normal", "degraded", "failing", "flood", "replay", "impersonation", "inflated"):
            d = self.engine.evaluate(self.claim("SPO2-02", mode=mode))
            for k, v in d.factors.items():
                self.assertTrue(0.0 <= v <= 1.0, f"{mode} {k}={v}")

    # Every decision, including rejections, must be written to the audit table.
    def test_decisions_logged(self):
        self.engine.evaluate(self.claim())
        self.engine.evaluate(self.claim("ROGUE-99", cert="rogue/ROGUE-99.crt"))
        n = self.reg.conn.execute("SELECT COUNT(*) FROM trust_decisions").fetchone()[0]
        self.assertEqual(n, 2)

    # The JSON sent to Components 2 and 4 must contain these fields.
    def test_json_message(self):
        msg = json.loads(self.engine.evaluate(self.claim()).to_json())
        for key in ("device_id", "tier", "T", "factors", "alert", "timestamp"):
            self.assertIn(key, msg)


if __name__ == "__main__":
    unittest.main()
