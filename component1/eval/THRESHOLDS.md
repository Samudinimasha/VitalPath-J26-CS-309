# Component 1 - Evidence for the thresholds and how each device is scored

Answers the two PP1 panel comments for PP2:

1. *Show proving values: how were the score threshold values made?*
2. *How is the score given to each device based on its status?*

Numbers below come from `python3 eval/run_evaluation.py` (2,000 attempts,
200 per device-status class, seed 2026). Re-running gives the same numbers.
Figures are in `eval/results/` (300 DPI) and on the website's
**Threshold evidence** tab.

---

## 1. How the thresholds were made

Each value was set in three steps:

1. **Starting value from practice or standards** (table in section 1.2).
2. **Checked against the device-status classes**: does the value fall in the
   gap between the classes it has to separate? (Figures 1, 7, 8)
3. **Sensitivity sweep**: move the value and measure accuracy. A good value
   sits in a stable band, not on a knife edge. (Figures 2, 4, 5)

### 1.1 Evaluation design

Ten device-status classes, each with the decision a correct engine must give.
This is fixed **before** the run, and the engine never sees the label.

| Device status | What the gateway observes | Correct decision |
|---|---|---|
| legitimate | genuine, healthy, normal traffic | FULL_TRUST |
| repaired | genuine, healthy, network card replaced (new MAC) | FULL_TRUST or CONDITIONAL * |
| degraded | battery 20-45%, 2-6% sensor errors, heartbeat 30-150 s, unstable link | CONDITIONAL |
| compromised | valid identity, abnormal stream (replay, flood, impersonation, 3x payloads) | CONDITIONAL |
| failing | battery 0-15%, 7-15% sensor errors, heartbeat 180-400 s, 30% packet loss | BLOCKED |
| clone | stolen certificate + key on different hardware | BLOCKED |
| forged | certificate signed by an attacker's CA | BLOCKED |
| expired / revoked | certificate past its end date / on the CRL | BLOCKED |
| unknown | device ID not on the Authorised Device List | REJECTED |

\* The engine reports "re-registration needed" for a new MAC, so admitting it
with monitoring is also correct. Strict accuracy (FULL_TRUST only) is reported too.

### 1.2 Threshold table

| Threshold | Value | Where the starting value comes from | Evidence from the evaluation |
|---|---|---|---|
| Overall design | gates + weighted score + history | NIST SP 800-207 s3.3.1 describes *criteria-based* trust algorithms (all criteria must be met), *score-based* ones (weighted confidence level against a threshold) and *contextual* ones (use the subject's history). Component 1 combines all three. | Formula alone: 35.4% accuracy, 78.5% of unsafe devices admitted. Adding the gates and floor: 99.6%, 0% unsafe admitted (Figure 3). |
| FULL_TRUST | T >= 0.80 | TAF (supervisor-approved) | Legitimate devices T 0.89-0.95. Accuracy stays >= 99.5% for any value from **0.70 to 0.89**; 0.80 is in the middle of that band (Figure 2). |
| CONDITIONAL | T >= 0.60 | TAF | Same accuracy for any value from **0.40 to 0.75**, because hard failures are handled by gates. It decides only when several soft problems combine (tested in `test_low_score_blocked_with_alert`). |
| Identity gates | forged / expired / revoked / wrong-CN cert, different hardware ID -> BLOCKED | NIST criteria-based rules | Without them, attacks score T 0.64-0.74 = CONDITIONAL (admitted). With them: all 800 identity attacks blocked (Figure 1). |
| Health floor | H < 0.35 -> BLOCKED | Added after the PP1-to-PP2 evaluation | With C = F = 1, T >= 0.55 + 0.10R even when H = B = 0, so the 0.60 tier **cannot** block a genuine failing device. Failing devices score **H 0.09-0.30**, degraded **H 0.49-0.88**; 0.35 sits in the gap (Figure 7). Any value 0.26-0.53 gives >= 99.25%. |
| Behaviour downgrade | B < 0.70 or any B check = 0 -> max CONDITIONAL | Same reasoning as the gates: B is only 15% of T | Normal traffic B = 1.00 in all 2,000 windows (no false alarms). Compromised B 0.20-0.80; a single total failure (5x flood) only reaches 0.75-0.80, hence "any check = 0" (Figure 8). |
| Weights | 0.30 / 0.25 / 0.20 / 0.15 / 0.10 | TAF | Moving **any** weight by +/-0.10 (others rescaled) keeps accuracy between **99.5% and 99.7%** (Figure 4). The weights are not a fragile choice. |
| Certificate renewal window | <= 30 days left -> C max 0.75 | Certbot (Let's Encrypt client) renews certificates within 30 days of expiry by default | Near-expiry RR-05 stays admitted but is flagged for renewal. |
| Battery | >= 50% -> 1.0; 20-50% -> 0.5-1.0; < 20% -> 0-0.5 | Medical devices raise low-battery alarms in two stages (medium priority, then high priority as runtime runs out; IEC 60601-1-8 technical alarm conditions) | Moving either cut-off 0.5x-1.5x: accuracy 99.45-99.6% (Figure 5). |
| Heartbeat | <= 30 s -> 1.0; >= 300 s -> 0.0 | IoT keep-alive intervals are typically 30-300 s; brokers treat a device as offline after about 1.5-3x the interval | Moving either cut-off 0.5x-1.5x: accuracy 99.5-99.6%. |
| Sensor errors | 0% -> 1.0, >= 10% -> 0.0 | Design choice: 1 failed reading in 10 makes the stream unreliable | 0.5x-1.5x: 99.3-99.6%. |
| B jitter limit | ok 2x, bad 5x baseline sd | Design choice | The one sensitive cut-off: loosening to 1.5x drops accuracy to 96.4% (degraded devices slip through); tightening to 0.5x reaches 100%. Kept at 1.0x to avoid flagging normal 5G jitter. |
| R incident cap | R <= 0.50 for 24 h after an identity attack on the ID | NIST contextual algorithms: history can flag subverted credentials | Genuine ECG-01 right after a clone attempt: R 0.50, still admitted, attack visible in the reasons. |

### 1.3 Headline results (full engine)

| Measure | Result |
|---|---|
| Decision accuracy | **99.6%** (strict 96.5%) |
| Unsafe devices admitted (failing, clone, forged, expired, revoked, unknown) | **0.0%** |
| Genuine devices blocked (legitimate, repaired, degraded) | **0.0%** |
| Anomalous devices left at full trust (degraded, compromised) | 2.3% (9 of 200 degraded windows that happened to look normal) |
| Decision time per attempt | median **3.6 ms**, p95 6.3 ms |

What each rule adds (same 2,000 attempts):

| Approach | Accuracy | Unsafe admitted | Anomalies at full trust |
|---|---|---|---|
| No authentication | 20.0% | 100% | 100% |
| Binary certificate check (yes/no) | 60.0% | 33.3% | 100% |
| Weighted formula only (TAF) | 35.4% | 78.5% | 87.5% |
| + identity gates | 75.4% | 11.8% | 87.5% |
| + health floor | 82.5% | 0.0% | 87.5% |
| **Full engine (+ behaviour downgrade)** | **99.6%** | **0.0%** | **2.3%** |

### 1.4 Limitations to state honestly

- All devices and traffic are synthetic; class ranges were chosen by us.
  The sweeps show the result does not depend on exact cut-offs, but real
  device data would be needed to confirm the ranges.
- The run is attack-heavy (40% identity attacks on 5 device IDs), so R is
  often capped at 0.50; legitimate devices still reach full trust.
- 9 degraded windows (4.5%) kept full trust: their stream looked normal and
  health was only mildly low. Raising FULL_TRUST to 0.88 or tightening the
  jitter limit catches them; left as is to stay with the TAF value.

---

## 2. How each device is scored from its status

`python3 explain.py` (or the website's **Device scoring** tab) prints the full
trace for every device. Example, RR-05 degraded:

```
[C] 0.750 x 0.30 = 0.225   all hard checks pass; 9 days to expiry -> renewal window -> max 0.75
[F] 1.000 x 0.25 = 0.250   hardware ID and MAC match
[H] 0.583 x 0.20 = 0.117   battery 25%: 0.5 + 0.5 x (25-20)/30 = 0.583
                           sensor errors 5%: 1 - 5/10 = 0.500
                           firmware 2.0.4 < 2.1.0 -> 0.4
                           heartbeat 60 s: 1 - (60-30)/(300-30) = 0.889
                           H = 0.30x0.583 + 0.30x0.500 + 0.20x0.400 + 0.20x0.889 = 0.583
[B] 0.696 x 0.15 = 0.104   rate +13.8% -> 0.905; jitter 7.2x -> 0.000; payload ok;
                           gaps 10.4% -> 0.350; schema ok
[R] 0.747 x 0.10 = 0.075   last 30 days: BLOCKED 6 h, CONDITIONAL 38 h, FULL_TRUST 124 h
[T] 0.225 + 0.250 + 0.117 + 0.104 + 0.075 = 0.771
Rules: T alone -> CONDITIONAL; no identity failure; H >= 0.35; -> CONDITIONAL,
       monitoring flags C, H, B, R, re-check every 60 s
```

Typical status of every device:

| Device | Status | C | F | H | B | R | T | Decision |
|---|---|---|---|---|---|---|---|---|
| ECG-01 | healthy, normal traffic | 1.00 | 1.00 | 1.00 | 1.00 | 0.99 | 0.999 | FULL_TRUST |
| SPO2-02 | network card replaced | 1.00 | 0.60 | 1.00 | 1.00 | 0.99 | 0.899 | FULL_TRUST |
| RR-05 | degraded | 0.75 | 1.00 | 0.58 | 0.70 | 0.75 | 0.771 | CONDITIONAL |
| RR-05 | failing + new MAC | 0.75 | 0.60 | 0.21 | 0.42 | 0.75 | 0.556 | BLOCKED (HEALTH) |
| ECG-01 | replaying packets | 1.00 | 1.00 | 1.00 | 0.63 | 0.99 | 0.944 | CONDITIONAL (BEHAVIOUR) |
| ECG-01 | clone (stolen cert) | 1.00 | 0.00 | 1.00 | 1.00 | 0.99 | 0.749 | BLOCKED (FINGERPRINT) |
| BP-03 | certificate expired | 0.00 | 1.00 | 1.00 | 1.00 | 0.99 | 0.699 | BLOCKED (CERTIFICATE) |
| HR-04 | certificate revoked | 0.00 | 1.00 | 1.00 | 1.00 | 0.99 | 0.699 | BLOCKED (CERTIFICATE) |

(From `python3 explain.py`. On the website B and R vary slightly, because each check there uses a fresh packet window.)

---

## Sources

- NIST SP 800-207, *Zero Trust Architecture*, s3.3.1 Trust Algorithm Variations (2020). https://doi.org/10.6028/NIST.SP.800-207
- IEC 60601-1-8:2006+AMD1:2012+AMD2:2020, alarm systems in medical electrical equipment (technical alarm conditions and priorities). https://www.iso.org/iso/iso_catalogue/catalogue_tc/catalogue_detail.htm?csnumber=41986
- Philips Trilogy 200 clinical manual: two-stage low-battery alarm (medium, then high priority). https://tv.manualsonline.com/manuals/mfg/philips/200_7.html?p=57
- Let's Encrypt community: Certbot renews certificates within 30 days of expiry by default. https://community.letsencrypt.org/t/how-long-before-expiration-does-certbot-automatically-renew-a-certificate/184567/2
- Fleet monitoring: MQTT keep-alive typically 30-300 s; offline after about 1.5x the interval. https://applied-ee.github.io/embedded/docs/iot-systems/device-lifecycle/fleet-monitoring/
- Alibaba Cloud IoT Platform: keep-alive 30-1,200 s, offline after 1.5x interval. https://www.alibabacloud.com/help/doc-detail/130922.html
