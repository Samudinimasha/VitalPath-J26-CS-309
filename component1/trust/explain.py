"""
Step-by-step explanation of one trust decision.

Answers the question "how was THIS device's score worked out from ITS status?"
For each factor it shows the device's raw status, the rule applied (with the
numbers from config.py), the resulting sub-scores, the factor score and its
weighted contribution to T, then every gate and the final tier.

Used by explain.py (command line) and web/server.py (/api/explain).
The explanation re-uses the engine's own factor functions and then calls
TrustEngine.evaluate() once, so it always matches the real decision.
"""
from datetime import datetime, timezone

from . import config
from .behaviour_factor import evaluate_behaviour
from .fingerprint_factor import evaluate_fingerprint
from .health_factor import _battery, evaluate_health
from .reputation_factor import compute_reputation


def _f(x, d=3):
    return f"{x:.{d}f}"


def _line_rule(name, value, ok, bad, unit=""):
    """Text for a straight-line sub-score: 1.0 at/below ok, 0.0 at/above bad."""
    if value <= ok:
        return f"{name} = {value:.3g}{unit} <= {ok:g}{unit} (ok) -> 1.000"
    if value >= bad:
        return f"{name} = {value:.3g}{unit} >= {bad:g}{unit} (bad) -> 0.000"
    s = 1 - (value - ok) / (bad - ok)
    return (f"{name} = {value:.3g}{unit}, between {ok:g}{unit} and {bad:g}{unit}: "
            f"1 - ({value:.3g} - {ok:g}) / ({bad:g} - {ok:g}) = {s:.3f}")


def explain(engine, claim, at: datetime | None = None) -> dict:
    at = at or datetime.now(timezone.utc)
    reg, W = engine.registry, config.WEIGHTS
    steps = []

    ok, why = reg.is_authorised(claim.device_id)
    steps.append({"key": "ADL", "title": "Authorised Device List", "pass": ok,
                  "lines": [f"device ID '{claim.device_id}' -> {why}",
                            "unknown or suspended devices are rejected here and never scored"]})
    if not ok:
        d = engine.evaluate(claim, at=at)
        return {"device_id": claim.device_id, "steps": steps, "decision": d.tier,
                "gate": d.gate, "T": None, "rules": [f"REJECTED at the ADL gate: {why}"]}

    rec = reg.lookup(claim.device_id)

    # ---- C
    c = engine.validator.evaluate(claim.cert_pem, claim.device_id, rec)
    hard = ["trusted_issuer", "in_validity_period", "not_revoked", "cn_matches_id"]
    lines = [f"{k.replace('_', ' ')}: {'pass' if c.checks.get(k) else 'FAIL'}" for k in hard]
    if c.hard_fail:
        lines.append("a hard check failed -> C = 0 and the identity gate will block")
    else:
        lines.append("all hard checks pass -> start at C = 1.0, then soft checks can only lower it")
        lines.append(f"pinned to ADL fingerprint: {'yes' if c.checks.get('pin_match') else 'NO -> max 0.50'}")
        lines.append(f"clientAuth EKU: {'yes' if c.checks.get('client_auth_eku') else 'NO -> max 0.50'}")
        lines.append(f"days to expiry {c.days_to_expiry}: "
                     + ("inside the 30-day renewal window -> max 0.75"
                        if not c.checks.get("outside_renewal_window") else "outside renewal window"))
    steps.append({"key": "C", "title": "Certificate validity", "score": c.score,
                  "weight": W["C"], "hard": c.hard_fail, "lines": lines})

    # ---- F
    f = evaluate_fingerprint(rec, claim.mac, claim.hardware_id, reg)
    lines = [f"hardware ID presented '{claim.hardware_id}', registered '{rec.hardware_id}'",
             f"MAC presented {claim.mac}, registered {rec.mac_address}"]
    if f.hard_fail:
        lines.append("hardware ID differs -> different physical device (clone) -> F = 0, hard fail")
    elif f.score < 1:
        lines.append(f"same hardware, new MAC (network card replaced) -> F = {config.F_MAC_CHANGED}")
    else:
        lines.append("both match -> F = 1.0")
    steps.append({"key": "F", "title": "Fingerprint match", "score": f.score,
                  "weight": W["F"], "hard": f.hard_fail, "lines": lines})

    # ---- H
    if claim.health is None:
        h_score, lines, parts = 0.0, ["no health report sent -> H = 0"], {}
    else:
        h = evaluate_health(claim.health)
        hr, parts, h_score = claim.health, h.parts, h.score
        b = hr.battery_pct
        if b >= config.BATTERY_OK_PCT:
            bl = f"battery {b:.0f}% >= {config.BATTERY_OK_PCT}% -> 1.000"
        elif b >= config.BATTERY_LOW_PCT:
            bl = (f"battery {b:.0f}%, between {config.BATTERY_LOW_PCT}% and {config.BATTERY_OK_PCT}%: "
                  f"0.5 + 0.5 x ({b:.0f} - {config.BATTERY_LOW_PCT}) / "
                  f"{config.BATTERY_OK_PCT - config.BATTERY_LOW_PCT} = {_battery(b):.3f}")
        else:
            bl = f"battery {b:.0f}% < {config.BATTERY_LOW_PCT}%: 0.5 x {b:.0f} / {config.BATTERY_LOW_PCT} = {_battery(b):.3f}"
        lines = [
            bl,
            _line_rule("sensor error rate", hr.sensor_error_rate * 100, 0, config.SENSOR_ERROR_MAX * 100, "%"),
            f"firmware {hr.firmware_version} "
            + (f">= {config.MIN_FIRMWARE} -> 1.000" if parts["firmware"] == 1
               else f"< {config.MIN_FIRMWARE} -> {config.FIRMWARE_OUTDATED}"),
            _line_rule("heartbeat age", hr.heartbeat_age_s, config.HEARTBEAT_OK_S, config.HEARTBEAT_DEAD_S, " s"),
            "H = " + " + ".join(f"{config.H_WEIGHTS[k]:.2f} x {parts[k]:.3f}" for k in parts)
            + f" = {h_score:.3f}",
        ]
    steps.append({"key": "H", "title": "Device health", "score": h_score, "weight": W["H"],
                  "parts": parts, "part_weights": config.H_WEIGHTS, "lines": lines})

    # ---- B
    base = engine.baselines.get(claim.device_id)
    bres = evaluate_behaviour(base, claim.packets)
    m = bres.measures
    if not m:
        lines = [bres.reasons[0]]
    else:
        lines = [
            f"{m['packets']} packets compared with the baseline learned at enrolment "
            f"(interval {base.mean_interval:.2f} s, size {base.mean_size:.0f} B, fields {', '.join(base.fields)})",
            _line_rule("rate: interval change", m["rate_dev"] * 100, config.B_RATE[0] * 100,
                       config.B_RATE[1] * 100, "%"),
            _line_rule("jitter: x baseline", m["jitter_ratio"], *config.B_JITTER),
            _line_rule("payload: outside size band", m["size_out"] * 100, config.B_PAYLOAD[0] * 100,
                       config.B_PAYLOAD[1] * 100, "%"),
            _line_rule("sequence: gaps", m["gap_frac"] * 100, config.B_SEQUENCE[0] * 100,
                       config.B_SEQUENCE[1] * 100, "%")
            + f"; reused numbers {m['reuse_frac'] * 100:.3g}% (strict, ok 0%, bad "
              f"{config.B_SEQ_REUSE[1] * 100:g}%) -> sequence = {bres.parts['sequence']:.3f}",
            _line_rule("schema: unexpected fields", m["schema_frac"] * 100, 0, config.B_SCHEMA[1] * 100, "%"),
            "B = " + " + ".join(f"{config.B_WEIGHTS[k]:.2f} x {bres.parts[k]:.3f}" for k in bres.parts)
            + f" = {bres.score:.3f}",
        ]
    steps.append({"key": "B", "title": "Behavioural consistency", "score": bres.score,
                  "weight": W["B"], "parts": bres.parts, "part_weights": config.B_WEIGHTS,
                  "lines": lines})

    # ---- R
    r = compute_reputation(reg.conn, claim.device_id, at)
    lines = [f"last {config.R_WINDOW_DAYS} days in trust_decisions: "
             + (", ".join(f"{k} {v} h" for k, v in sorted(r.counts.items())) or "no history"),
             "each hour counts its worst outcome; value x weight: "
             + ", ".join(f"{k} {v[0]}x{v[1]}" for k, v in config.R_OUTCOMES.items()),
             f"older hours fade (half-life {config.R_HALF_LIFE_DAYS} days); prior {config.R_PRIOR} "
             f"worth {config.R_PRIOR_WEIGHT} good hours",
             f"weighted average = {r.uncapped:.3f}"]
    if r.uncapped is not None and r.score < r.uncapped:
        lines.append(f"identity attack on this ID in the last {config.R_INCIDENT_HOURS} h -> "
                     f"capped at {config.R_INCIDENT_CAP}")
    steps.append({"key": "R", "title": "Historical reputation", "score": r.score,
                  "weight": W["R"], "lines": lines})

    # ---- T and rules (the real decision)
    d = engine.evaluate(claim, at=at)
    fac = d.factors
    t_formula = " + ".join(f"{W[k]:.2f} x {fac[k]:.3f}" for k in "CFHBR") + f" = {d.T:.3f}"
    rules = [f"T alone -> {d.score_tier} (>= {config.FULL_TRUST_MIN} full, "
             f">= {config.CONDITIONAL_MIN} conditional, else blocked)"]
    if d.gate in ("CERTIFICATE", "FINGERPRINT"):
        rules.append(f"identity gate: {d.gate} hard failure -> BLOCKED whatever T says")
    else:
        rules.append("identity gate: no certificate or fingerprint hard failure")
        if d.gate == "HEALTH":
            rules.append(f"health floor: H {fac['H']:.3f} < {config.H_FLOOR} -> BLOCKED "
                         "(device not fit to send clinical data)")
        else:
            rules.append(f"health floor: H {fac['H']:.3f} >= {config.H_FLOOR} -> passes")
            if d.gate == "BEHAVIOUR":
                rules.append("behaviour downgrade: anomalous stream -> capped at CONDITIONAL")
            elif d.score_tier != "FULL_TRUST":
                rules.append("behaviour downgrade: not needed (T already below full trust)")
            else:
                rules.append(f"behaviour downgrade: B {fac['B']:.3f} >= {config.B_DOWNGRADE_BELOW} "
                             "and no B check at 0 -> not triggered")
    if d.monitoring_flags:
        rules.append(f"monitoring flags on factors below {config.MONITOR_FLAG_BELOW}: "
                     + ", ".join(d.monitoring_flags))
    return {"device_id": claim.device_id, "steps": steps, "T": d.T, "T_formula": t_formula,
            "contributions": {k: round(W[k] * fac[k], 4) for k in "CFHBR"},
            "score_tier": d.score_tier, "decision": d.tier, "gate": d.gate,
            "recheck_after_s": d.recheck_after_s, "alert": d.alert, "rules": rules}


def as_text(e: dict) -> str:
    out = [f"=== {e['device_id']} ==="]
    for s in e["steps"]:
        head = f"[{s['key']}] {s['title']}"
        if "score" in s:
            head += f"   score {s['score']:.3f} x weight {s['weight']:.2f} = {s['score'] * s['weight']:.3f}"
        out.append(head)
        out += [f"      {x}" for x in s["lines"]]
    if e["T"] is not None:
        out.append(f"[T] {e['T_formula']}")
    out.append("[Rules]")
    out += [f"      {x}" for x in e["rules"]]
    out.append(f"DECISION: {e['decision']}" + (f" ({e['gate']})" if e.get("gate") else ""))
    return "\n".join(out)
