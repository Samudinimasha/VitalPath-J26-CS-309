"""
Central configuration for the Trusted Device Score.
All weights and thresholds live here so they can be tuned and
justified in one place (TAF J26-CS-309, Component 1).
"""

# T = 0.30C + 0.25F + 0.20H + 0.15B + 0.10R
# C = Certificate, F = Fingerprint, H = Health, B = Behaviour, R = Reputation.
# Each factor is 0.0-1.0, so T is also 0.0-1.0.
WEIGHTS = {"C": 0.30, "F": 0.25, "H": 0.20, "B": 0.15, "R": 0.10}
# Fail at import time if someone edits the weights and they no longer add up to 1.
assert abs(sum(WEIGHTS.values()) - 1.0) < 1e-9, "weights must sum to 1"

# Trust tiers (TAF): T >= 0.80 full, T >= 0.60 conditional, else blocked
FULL_TRUST_MIN = 0.80
CONDITIONAL_MIN = 0.60

# How often a device must be re-verified, by tier (seconds)
# Conditional devices are checked more often (every 1 min vs every 5 min).
RECHECK_INTERVAL_S = {"FULL_TRUST": 300, "CONDITIONAL": 60}

# A factor below this is listed as a monitoring flag for conditional devices
MONITOR_FLAG_BELOW = 0.80

# ---- Fingerprint factor (F) ----
F_MAC_CHANGED = 0.60      # hardware ID matches, MAC differs (NIC swap / repair)

# ---- Health factor (H) sub-weights and thresholds ----
# H is itself a weighted sum of four sub-scores; these weights must also add up to 1.
H_WEIGHTS = {"battery": 0.30, "sensor_errors": 0.30, "firmware": 0.20, "heartbeat": 0.20}
assert abs(sum(H_WEIGHTS.values()) - 1.0) < 1e-9
BATTERY_OK_PCT = 50          # >= this scores 1.0
BATTERY_LOW_PCT = 20         # below this scores < 0.5
SENSOR_ERROR_MAX = 0.10      # 10% failed readings -> 0.0
MIN_FIRMWARE = "2.1.0"       # firmware older than this scores FIRMWARE_OUTDATED
FIRMWARE_OUTDATED = 0.40
HEARTBEAT_OK_S = 30          # last heartbeat within 30 s scores 1.0
HEARTBEAT_DEAD_S = 300       # 5 min silence scores 0.0
# Health floor: with valid identity (C = F = 1) a device scores at least
# 0.55 + 0.10R even when H = B = 0, so the 0.60 tier can never block a
# genuine but failing device. Below this H the device is BLOCKED (gate HEALTH):
# its readings are not reliable enough to reach clinicians. Chosen from the
# evaluation: failing devices score H <= 0.30, degraded ones H >= 0.49
# (eval/results, Figure 1). A missing health report (H = 0) is also blocked.
H_FLOOR = 0.35

# ---- Behavioural consistency factor (B) ----
B_WEIGHTS = {"rate": 0.25, "jitter": 0.15, "payload": 0.20, "sequence": 0.20, "schema": 0.20}
assert abs(sum(B_WEIGHTS.values()) - 1.0) < 1e-9
# (ok, bad): sub-score is 1.0 at or below ok, 0.0 at or above bad
B_RATE = (0.10, 0.50)        # relative change of mean packet interval
B_JITTER = (2.0, 5.0)        # interval sd as a multiple of the baseline sd
B_PAYLOAD = (0.02, 0.20)     # share of packets outside the size band
B_SEQUENCE = (0.02, 0.15)    # share of gaps (packets lost on the link)
B_SEQ_REUSE = (0.00, 0.05)   # share of duplicate / out-of-order sequence numbers:
                             # an honest sender never reuses one, so this is strict
B_SCHEMA = (0.00, 0.05)      # share of packets with unexpected fields
B_SIZE_SD_BAND = 4           # size band = baseline mean +/- 4 sd
B_MIN_BASELINE_PACKETS = 30  # packets needed to learn a baseline at enrolment
B_MIN_WINDOW = 10            # packets needed in the window to score B
B_NO_BASELINE = 0.50         # device never enrolled: unknown behaviour
B_NO_DATA = 0.75             # enrolled, but no recent telemetry yet (first connect)
B_EWMA_ALPHA = 0.05          # slow baseline adaptation
B_UPDATE_MIN = 0.90          # adapt only from FULL_TRUST windows with B >= this
# Behaviour downgrade: B carries only 15% of T, so B = 0 still leaves T = 0.85
# for an otherwise perfect device. Below this B the device is capped at
# CONDITIONAL (monitoring + fast recheck). Never blocks on B alone.
B_DOWNGRADE_BELOW = 0.70
# Also downgrade when any single B check fails completely (sub-score 0), e.g. a
# 5x flood or 3x payloads: B averages five checks, so one total failure alone
# only brings B down to 0.75-0.80. Set False to use the B threshold only.
B_DOWNGRADE_ON_ZERO_PART = True

# ---- Historical reputation factor (R) ----
R_WINDOW_DAYS = 30
R_HALF_LIFE_DAYS = 3
R_PRIOR = 0.80               # new devices start here
R_PRIOR_WEIGHT = 3           # worth 3 good hours
# outcome: (value, severity weight) - worst outcome per 1-hour bucket
R_OUTCOMES = {
    "FULL_TRUST":  (1.0, 1),
    "CONDITIONAL": (0.6, 1),
    "BLOCKED":     (0.2, 3),
    "REJECTED":    (0.0, 3),
    "GATE":        (0.0, 24),   # forged/expired/revoked cert or cloned hardware
}
R_INCIDENT_HOURS = 24
R_INCIDENT_CAP = 0.50
