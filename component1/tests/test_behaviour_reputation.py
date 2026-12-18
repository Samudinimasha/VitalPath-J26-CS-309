"""Tests for the Behavioural Consistency (B) and Historical Reputation (R) factors.
Run from project root:  python3 -m unittest discover -s tests -v
Requires:  bash pki/setup_ca.sh
"""
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from trust import config                                             # noqa: E402
from trust.behaviour_factor import (BaselineStore, evaluate_behaviour,  # noqa: E402
                                    learn_baseline)
from trust.cert_factor import CertificateValidator                   # noqa: E402
from trust.engine import DECISIONS_SCHEMA, DeviceClaim, TrustEngine  # noqa: E402
from trust.health_factor import HealthReport                         # noqa: E402
from trust.registry import DeviceRegistry                            # noqa: E402
from trust.reputation_factor import compute_reputation               # noqa: E402
from trust.telemetry import PROFILES, generate_stream                # noqa: E402

PKI = ROOT / "pki" / "out"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def window(mode, profile="SPO2", n=60, seed=7):
    return generate_stream("D", profile, n, mode, seed=seed)


class TestBehaviour(unittest.TestCase):
    def setUp(self):
        self.base = learn_baseline(generate_stream("D", "SPO2", 200, seed=1))

    def test_normal_window_is_fully_consistent(self):
        for seed in range(20):
            r = evaluate_behaviour(self.base, window("normal", seed=seed))
            self.assertEqual(r.score, 1.0, r.reasons)

    def test_every_attack_mode_lowers_b(self):
        for mode in ("degraded", "failing", "flood", "replay", "impersonation", "inflated"):
            r = evaluate_behaviour(self.base, window(mode))
            self.assertLess(r.score, 0.9, f"{mode}: {r.score} {r.reasons}")

    def test_mode_hits_the_right_sub_score(self):
        expect = {"flood": "rate", "replay": "sequence", "inflated": "payload",
                  "impersonation": "schema", "degraded": "jitter"}
        for mode, part in expect.items():
            r = evaluate_behaviour(self.base, window(mode))
            self.assertLess(r.parts[part], 1.0, f"{mode} should hit {part}")

    def test_reused_sequence_numbers_are_strict_gaps_are_lenient(self):
        from dataclasses import replace
        pk = window("normal")
        one_gap = [x for x in pk if x.seq != 30]                  # one lost packet
        dups = pk + [replace(pk[i], ts=pk[-1].ts + 0.5 * (j + 1))
                           for j, i in enumerate((10, 20, 30, 40))]  # 4 re-sent (6%)
        self.assertEqual(evaluate_behaviour(self.base, one_gap).parts["sequence"], 1.0)
        self.assertEqual(evaluate_behaviour(self.base, dups).parts["sequence"], 0.0)

    def test_impersonation_by_every_other_type(self):
        for seed in range(10):
            r = evaluate_behaviour(self.base, window("impersonation", seed=seed))
            self.assertEqual(r.parts["schema"], 0.0)

    def test_no_baseline_and_no_data(self):
        self.assertEqual(evaluate_behaviour(None, window("normal")).score, config.B_NO_BASELINE)
        self.assertEqual(evaluate_behaviour(self.base, []).score, config.B_NO_DATA)
        self.assertEqual(evaluate_behaviour(self.base, window("normal", n=5)).score,
                         config.B_NO_DATA)

    def test_baseline_needs_enough_packets(self):
        with self.assertRaises(ValueError):
            learn_baseline(generate_stream("D", "SPO2", 10, seed=1))

    def test_baselines_learned_for_all_profiles(self):
        for prof, p in PROFILES.items():
            b = learn_baseline(generate_stream("D", prof, 200, seed=3))
            self.assertAlmostEqual(b.mean_interval, p.interval, delta=p.interval * 0.05)
            self.assertEqual(tuple(b.fields), tuple(sorted(p.fields)))


class TestBaselineStore(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.store = BaselineStore(self.conn)
        self.store.enrol("D", generate_stream("D", "HR", 120, seed=1))

    def test_roundtrip(self):
        self.assertEqual(self.store.get("D").fields, ["heart_rate"])
        self.assertIsNone(self.store.get("X"))

    def test_adapt_is_slow(self):
        before = self.store.get("D").mean_interval
        self.store.adapt("D", generate_stream("D", "HR", 60, "flood", seed=2))
        after = self.store.get("D").mean_interval
        # 5x faster window moves the baseline only by alpha * difference
        self.assertAlmostEqual(after, before * (1 - config.B_EWMA_ALPHA)
                               + config.B_EWMA_ALPHA * before / 5, delta=0.01)

    def test_adapt_never_changes_schema(self):
        self.store.adapt("D", generate_stream("D", "HR", 60, "impersonation", seed=2))
        self.assertEqual(self.store.get("D").fields, ["heart_rate"])


class TestReputation(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.executescript(DECISIONS_SCHEMA)

    def log(self, hours_ago, tier, gate=None, dev="D"):
        ts = (NOW - timedelta(hours=hours_ago)).isoformat(timespec="seconds")
        self.conn.execute("INSERT INTO trust_decisions (ts, device_id, tier, gate)"
                          " VALUES (?,?,?,?)", (ts, dev, tier, gate))

    def R(self, at=NOW):
        return compute_reputation(self.conn, "D", at).score

    def test_new_device_gets_prior(self):
        self.assertEqual(self.R(), config.R_PRIOR)

    def test_good_history_rises_toward_one(self):
        for h in range(1, 24 * 7):
            self.log(h, "FULL_TRUST")
        self.assertGreater(self.R(), 0.97)

    def test_rechecks_in_one_hour_count_once(self):
        for m in range(12):                       # 12 re-checks inside 10:00-10:59
            self.log(1.95 - m / 15, "FULL_TRUST")
        r = compute_reputation(self.conn, "D", NOW)
        self.assertEqual(r.buckets, 1)

    def test_worst_outcome_in_bucket_wins(self):
        self.log(1.5, "FULL_TRUST")
        self.log(1.4, "BLOCKED", "FINGERPRINT")
        self.log(1.3, "FULL_TRUST")
        r = compute_reputation(self.conn, "D", NOW)
        self.assertIn("GATE=1h", r.reasons[0])

    def test_gate_incident_caps_and_then_recovers(self):
        for h in range(1, 24 * 7):
            self.log(h + 24 * 3, "FULL_TRUST")    # a good week, ending 3 days ago
        self.log(2, "BLOCKED", "FINGERPRINT")     # clone attempt 2 hours ago
        self.assertLessEqual(self.R(), config.R_INCIDENT_CAP)
        later = NOW + timedelta(days=4)
        for h in range(1, 24 * 4):                # four good days after the incident
            self.log(-h, "FULL_TRUST")
        self.assertGreater(self.R(later), 0.85)

    def test_score_blocks_weigh_more_than_good_hours(self):
        self.log(1, "FULL_TRUST")
        self.log(2, "BLOCKED")
        self.assertLess(self.R(), config.R_PRIOR)

    def test_old_events_outside_window_ignored(self):
        self.log(24 * (config.R_WINDOW_DAYS + 1), "BLOCKED", "CERTIFICATE")
        self.assertEqual(self.R(), config.R_PRIOR)

    def test_future_decisions_excluded(self):
        self.log(-1, "BLOCKED", "CERTIFICATE")    # an hour after "now"
        self.assertEqual(self.R(), config.R_PRIOR)

    def test_same_second_event_counts(self):
        self.log(0, "BLOCKED", "FINGERPRINT")     # clone attempt this very second
        self.assertLessEqual(self.R(), config.R_INCIDENT_CAP)


class TestEngineHistory(unittest.TestCase):
    """End to end: R is built from the engine's own decision log."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.reg = DeviceRegistry(Path(self.tmp.name) / "adl.db")
        self.reg.register("ECG-01", "ECG", "AMB-T", PKI / "devices/ECG-01.crt",
                          "02:1a:7c:00:00:01", "HWID-ECG-7731")
        self.engine = TrustEngine(self.reg, CertificateValidator(
            PKI / "ca/root_ca.crt", PKI / "ca/root_ca.crl"))
        self.engine.enrol("ECG-01", generate_stream("ECG-01", "ECG", 120, seed=1))
        self.cert = (PKI / "devices/ECG-01.crt").read_bytes()

    def tearDown(self):
        self.reg.conn.close()
        self.tmp.cleanup()

    def claim(self, hw="HWID-ECG-7731", seed=0):
        return DeviceClaim("ECG-01", self.cert, "02:1a:7c:00:00:01", hw,
                           HealthReport(90, 0, "2.3.0", 5),
                           generate_stream("ECG-01", "ECG", 60, seed=seed))

    def test_reputation_follows_history(self):
        start = NOW - timedelta(days=5)
        for h in range(48):
            self.engine.evaluate(self.claim(seed=h), at=start + timedelta(hours=h))
        good = self.engine.evaluate(self.claim(), at=start + timedelta(hours=48))
        self.assertGreater(good.factors["R"], 0.95)
        self.engine.evaluate(self.claim(hw="HWID-CLONE"), at=start + timedelta(hours=49))
        after = self.engine.evaluate(self.claim(), at=start + timedelta(hours=50))
        self.assertLessEqual(after.factors["R"], config.R_INCIDENT_CAP)
        self.assertTrue(any("RECENT_IDENTITY_INCIDENT" in r for r in after.reasons))


if __name__ == "__main__":
    unittest.main()
