"""
Component 1 demo - full trust pipeline (ADL gate, C, F, H, B, R, T, tiers).

1. Registers the 5-device fleet on the Authorised Device List and learns
   each device's transmission baseline (enrolment).
2. Replays one week of hourly checks so Historical Reputation (R) has a
   track record to work from.
3. Runs the TAF evaluation scenarios: legitimate, degraded, compromised,
   cloned, forged, expired, revoked and unknown devices.

    bash pki/setup_ca.sh
    python3 demo.py
"""
from trust.simulation import FLEET, ROOT, build_engine, scenarios, simulate_history

# Database file for this demo (rebuilt on every run).
DB = ROOT / "data" / "adl.db"


def main():
    # Fresh database: register the fleet (pins each certificate and hardware ID)
    # and learn each device's transmission baseline for B.
    engine = build_engine(DB)
    # Replay a week of hourly checks so R has a track record to work from.
    simulate_history(engine, days=7)
    n_hist = engine.registry.conn.execute("SELECT COUNT(*) FROM trust_decisions").fetchone()[0]

    # Print the header and table column titles.
    print("VitalPath C1 - Trusted Device Score   T = 0.30C + 0.25F + 0.20H + 0.15B + 0.10R")
    print(f"Authorised Device List: {len(FLEET)} devices, baselines enrolled, "
          f"{n_hist} historical decisions (7 days)\n")
    head = (f"{'Device':<9}{'Scenario':<36}{'C':>5}{'F':>5}{'H':>6}{'B':>6}{'R':>6}"
            f"{'T':>7}  {'T alone':<12}{'DECISION'}")
    print(head)
    print("-" * len(head) + "-" * 26)

    # Run every scenario through the engine and print one table row each.
    # The scenarios are defined in trust/simulation.py.
    results = []
    for s in scenarios():
        d = engine.evaluate(s.claim)
        results.append((s, d))
        if d.T is None:
            # Rejected by the ADL gate: no scores were computed, so show dashes.
            nums = f"{'-':>5}{'-':>5}{'-':>6}{'-':>6}{'-':>6}{'-':>7}  {'-':<12}"
        else:
            f = d.factors
            nums = (f"{f['C']:>5.2f}{f['F']:>5.2f}{f['H']:>6.3f}{f['B']:>6.3f}{f['R']:>6.3f}"
                    f"{d.T:>7.3f}  {d.score_tier:<12}")
        # Final decision, plus which gate decided it and any monitoring flags.
        verdict = d.tier + (f" ({d.gate})" if d.gate else "")
        if d.monitoring_flags:
            verdict += f" monitor {','.join(d.monitoring_flags)}"
        # Mark any row where the engine disagrees with the expected outcome.
        ok = "" if d.tier == s.expected else f"   <- expected {s.expected}"
        print(f"{s.claim.device_id:<9}{s.name:<36}{nums}{verdict}{ok}")

    # Print the reasons for each decision, leaving out the "everything OK" messages.
    print("\nReasons:")
    quiet = ("ALL_CHECKS_PASSED", "FINGERPRINT_MATCH", "HEALTHY", "CONSISTENT_WITH_BASELINE")
    for s, d in results:
        key = [r for r in d.reasons if not r.endswith(quiet) and not r.startswith("R: HISTORY")]
        if key:
            print(f"  {d.device_id:<9}{s.name:<36}{' | '.join(key)}")

    # Count correct decisions and alerts (True counts as 1).
    correct = sum(d.tier == s.expected for s, d in results)
    alerts = sum(d.alert for _, d in results)
    print(f"\nCorrect decisions: {correct}/{len(results)}   Alerts raised: {alerts}   "
          f"Decisions logged to {DB.relative_to(ROOT)} (trust_decisions table)")

    # Show the JSON message for the first CONDITIONAL decision as an example.
    cond = next(d for _, d in results if d.tier == "CONDITIONAL")
    print("\nExample decision message passed to Components 2 and 4:")
    print(cond.to_json())


# Only run main() when this file is executed directly, not when imported.
if __name__ == "__main__":
    main()
