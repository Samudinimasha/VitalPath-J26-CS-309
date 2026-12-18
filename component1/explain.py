"""
How each device's score comes from its status (PP2 panel request).

Prints a step-by-step trace for every device in the ambulance fleet, each in
a typical status, showing the raw status, the rule applied to it, every
sub-score, the weighted contribution to T, the gates and the final tier.

    python3 explain.py                 # all devices in their typical status
    python3 explain.py RR-05           # one device
"""
import sys

from trust.explain import as_text, explain
from trust.simulation import (DEGRADED, FAILING, ROOT, build_engine, claim,
                              simulate_history)

# One typical status per registered device (what the panel sees on the website too)
FLEET_STATUS = [
    ("ECG-01", "healthy, normal traffic", claim("ECG-01", seed=11)),
    ("SPO2-02", "network card replaced (new MAC)", claim("SPO2-02", mac="02:1a:7c:00:00:99", seed=12)),
    ("BP-03", "certificate expired", claim("BP-03", seed=13)),
    ("HR-04", "certificate revoked (key stolen)", claim("HR-04", seed=14)),
    ("RR-05", "degraded: low battery, unstable link, cert expiring",
     claim("RR-05", "degraded", DEGRADED, seed=15)),
    ("RR-05", "failing: flat battery, many errors, MAC changed",
     claim("RR-05", "failing", FAILING, mac="02:1a:7c:00:00:55", seed=16)),
    ("ECG-01", "compromised: replaying packets", claim("ECG-01", "replay", seed=17)),
]


def main():
    want = sys.argv[1] if len(sys.argv) > 1 else None
    engine = build_engine(ROOT / "data" / "explain.db")
    simulate_history(engine, days=7)
    for dev, status, c in FLEET_STATUS:
        if want and dev != want:
            continue
        e = explain(engine, c)
        print(f"\n### {dev}: {status}")
        print(as_text(e))


if __name__ == "__main__":
    main()
