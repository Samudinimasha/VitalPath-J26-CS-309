# VitalPath - Component 1: Device Trust Verification Engine

IT23298408 · J26-CS-309

Trusted Device Score: `T = 0.30C + 0.25F + 0.20H + 0.15B + 0.10R`
(≥ 0.80 full trust · ≥ 0.60 conditional with monitoring · < 0.60 blocked + alert)

## Status

| Part | Status |
|---|---|
| VitalPath Root CA + device certificates (OpenSSL, ECDSA P-256) | Done |
| Authorised Device List (SQLite) + unknown-device rejection | Done |
| **C** Certificate validity (chain, expiry, CRL, CN binding, pinning, EKU) | Done |
| **F** Fingerprint match (hardware ID + MAC) | Done |
| **H** Device health (battery, sensor errors, firmware, heartbeat) | Done (rule-based) |
| Scoring engine, three tiers, monitoring flags, alerts, decision log | Done |
| **B** Behavioural consistency vs enrolled transmission baseline | Done |
| **R** Historical reputation from the decision log (decay-weighted) | Done |
| Behaviour downgrade (B < 0.70 or a failed B check caps at CONDITIONAL) | Done |
| Demo website on the real engine (`web/server.py`), computed B and R | Done |
| Health floor (H < 0.35 blocks a genuine but failing device) | Done |
| Evaluation: 2,000 attempts, baselines, threshold/weight sweeps (`eval/`) | Done |
| Per-device scoring trace (`explain.py`, website Device scoring tab) | Done |
| Shared scenario simulator (fleet, 7-day history, 13 TAF scenarios) | Done |

## Run (WSL2 Ubuntu)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
bash pki/setup_ca.sh                       # build CA, certs, CRL, attacker certs
python3 demo.py                            # full pipeline, 13 scenarios
python3 -m unittest discover -s tests -v   # 58 tests
python3 explain.py                         # how each device's score comes from its status
python3 eval/run_evaluation.py             # evaluation + threshold evidence -> eval/results/
python3 web/server.py                      # demo website -> http://localhost:8000
```

## Layout

```
pki/setup_ca.sh              CA build, 5 device certs, revocation, attacker certs
trust/config.py              Weights, thresholds, tuning values (one place)
trust/registry.py            Authorised Device List (SQLite), pre-scoring gate
trust/cert_factor.py         C - certificate validity
trust/fingerprint_factor.py  F - hardware ID + MAC match
trust/health_factor.py       H - device health status
trust/behaviour_factor.py    B - recent telemetry vs enrolled baseline
trust/reputation_factor.py   R - decay-weighted history from trust_decisions
trust/telemetry.py           Packet model + synthetic stream generator (7 modes)
trust/engine.py              T, identity gates, behaviour downgrade, tiers, log
trust/simulation.py          Fleet, enrolment, 7-day history, TAF scenarios
demo.py                      Full scenario demo (legitimate / degraded / compromised / cloned)
demo_day1.py                 Certificate-factor-only demo
web/server.py, web/index.html  Demo website (live Python engine, or browser copy offline)
trust/explain.py             Step-by-step scoring trace (status -> rule -> score)
explain.py                   Trace for every device in a typical status
eval/population.py           10 device-status classes, randomised attempts
eval/run_evaluation.py       Accuracy, baselines, sweeps, latency, 8 figures
eval/THRESHOLDS.md           Evidence for every threshold (PP2), with sources
tests/                       58 unit tests
```

## Design decision: identity gates

The weighted formula alone lets attackers through. C and F together are
only 55% of T, so a device with a forged, expired or revoked certificate
(C = 0) or cloned hardware (F = 0) but healthy H, B, R still scores
0.675-0.735, which is conditional access. `demo.py` shows this in the
"T alone" column.

So identity failures are gates, not just low scores:

- **Certificate gate:** forged, expired, revoked or wrong-identity certificate → BLOCKED
- **Fingerprint gate:** hardware ID differs from the registered one (clone) → BLOCKED

Softer problems stay inside the weighted score and produce the graduated
behaviour: certificate near expiry (C = 0.75), MAC changed after repair
(F = 0.60), and degraded health, behaviour or reputation. T is still
computed and logged for gated devices for evaluation.

## B - behavioural consistency

Component 1 never reads clinical values (that is Component 3). B looks
only at *how* a device transmits, compared with the baseline learned for
that device at enrolment:

| Sub-score | Weight | Catches |
|---|---|---|
| rate - mean packet interval vs baseline | 0.25 | flooding, a different device type |
| jitter - timing irregularity vs baseline | 0.15 | failing hardware, unstable link |
| payload - packets outside size band (mean +/- 4 sd) | 0.20 | injected data, wrong device type |
| sequence - gaps (lenient) and reused sequence numbers (strict) | 0.20 | dropouts, replayed packets |
| schema - packets with fields this device never sends | 0.20 | impersonation |

The baseline only adapts slowly (EWMA, alpha 0.05) and only from FULL_TRUST
windows with B >= 0.90, so an attacker cannot poison it.

**Behaviour downgrade.** B is only 15% of T, so a device with B = 0 but
perfect C, F, H still reaches T = 0.85. If B < 0.70, or any one of the five
checks fails completely (a 5x flood, 3x payloads), the device is capped at
CONDITIONAL (monitoring, 60 s recheck). It is never blocked on B alone,
because a poor 5G link can also disturb timing.

Measured over 200 windows per device type and stream mode: normal traffic is
never downgraded (0 of 1,000); degraded 96-100%, failing 100%, flood 100%,
replay 98-100%, impersonation 100%, inflated 100%.

## R - historical reputation

Built from the engine's own `trust_decisions` log (last 30 days):
worst outcome per 1-hour bucket (so 5-minute rechecks don't flood it),
severity-weighted (an identity-gate event = 24 good hours), half-life
3 days, prior 0.80 for new devices. For 24 h after a clone / forged-cert
attempt on an ID, R is capped at 0.50: its credentials may be stolen.

`pki/out/` contains private keys for test devices only. It is git-ignored.

## Health floor

With a valid identity (C = F = 1) a device scores at least 0.55 + 0.10R even
when H = B = 0, so the 0.60 tier can never block a genuine but failing
device. If H < 0.35 the device is BLOCKED (gate HEALTH, alert raised): its
readings are not reliable enough to reach clinicians. The evaluation puts
failing devices at H 0.09-0.30 and degraded ones at H 0.49-0.88. A failing
battery is not an attack, so in R it counts as an ordinary blocked hour, not
an identity incident.

## Evaluation and threshold evidence

`python3 eval/run_evaluation.py` runs 2,000 connection attempts across ten
device-status classes and writes `eval/results/`. Full engine: 99.6% decision
accuracy, 0% unsafe devices admitted, 0% genuine devices blocked, median
decision time 3.6 ms. Every threshold is justified in `eval/THRESHOLDS.md`.
