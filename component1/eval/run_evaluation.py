"""
Component 1 evaluation: accuracy, baselines, threshold evidence, latency.

    python3 eval/run_evaluation.py            # 200 attempts per class (2,000 total)
    python3 eval/run_evaluation.py --per-class 500

Writes everything to eval/results/:
    attempts.csv        one row per connection attempt (status, factors, T, tier)
    summary.json        every number quoted in the report and on the website
    fig1_T_by_class.png               where each device-status class lands on T
    fig2_tier_threshold_sweep.png     accuracy for every (conditional, full) pair
    fig3_baselines.png                full engine vs simpler approaches
    fig4_weight_sensitivity.png       accuracy when each weight is moved
    fig5_subthreshold_sensitivity.png accuracy when factor cut-offs are moved
    fig6_latency.png                  decision time per attempt
    fig7_H_by_class.png               where the health floor sits
    fig8_B_by_class.png               where the behaviour downgrade line sits

What "correct" means is fixed BEFORE the run, from the device's status
(eval/population.py, EXPECTED). The engine never sees the class label.
"""
import argparse
import csv
import json
import statistics
import sys
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from population import ACCEPT, ADMIT, CLASSES, EXPECTED, population   # noqa: E402

from trust import config                                      # noqa: E402
from trust.behaviour_factor import evaluate_behaviour         # noqa: E402
from trust.health_factor import evaluate_health               # noqa: E402
from trust.simulation import build_engine, simulate_history   # noqa: E402

OUT = ROOT / "eval" / "results"
TIERS = ["FULL_TRUST", "CONDITIONAL", "BLOCKED", "REJECTED"]
MUST_BLOCK = ["failing", "clone", "forged", "expired", "revoked", "unknown"]
GENUINE_OK = ["legitimate", "repaired", "degraded"]
NEEDS_MONITOR = ["degraded", "compromised"]


# ------------------------------------------------------------------ run
def run(per_class: int, seed: int):
    engine = build_engine(ROOT / "data" / "eval.db")
    simulate_history(engine, days=7)
    rows = []
    for a in population(per_class, seed):
        t0 = time.perf_counter()
        d = engine.evaluate(a.claim)
        ms = (time.perf_counter() - t0) * 1000
        b = evaluate_behaviour(engine.baselines.get(a.claim.device_id), a.claim.packets) \
            if d.tier != "REJECTED" else None
        rows.append({
            "cls": a.cls, "expected": a.expected, "tier": d.tier, "score_tier": d.score_tier,
            "gate": d.gate or "", "T": d.T, **{k: d.factors.get(k) for k in "CFHBR"},
            "id_gate": d.gate in ("CERTIFICATE", "FINGERPRINT"),
            "b_zero": bool(b and min(b.parts.values(), default=1) == 0.0),
            "ms": round(ms, 3), **a.status, "_claim": a.claim,
        })
    return engine, rows


# ------------------------------------------------------------------ re-decide
def tier_of(t, full, cond):
    return "FULL_TRUST" if t >= full else "CONDITIONAL" if t >= cond else "BLOCKED"


def decide(r, W=None, full=None, cond=None, gates=True, downgrade=True, factors=None,
           floor=True):
    """Re-run the decision rules on stored factors, with other thresholds/weights."""
    if r["tier"] == "REJECTED":
        return "REJECTED"
    W = W or config.WEIGHTS
    full = config.FULL_TRUST_MIN if full is None else full
    cond = config.CONDITIONAL_MIN if cond is None else cond
    f = factors or {k: r[k] for k in "CFHBR"}
    t = sum(W[k] * f[k] for k in "CFHBR")
    tier = tier_of(t, full, cond)
    if gates and r["id_gate"]:
        return "BLOCKED"
    if floor and f["H"] < config.H_FLOOR:
        return "BLOCKED"
    b_zero = r["b_zero"] if factors is None else factors.get("_b_zero", r["b_zero"])
    if downgrade and tier == "FULL_TRUST" and (f["B"] < config.B_DOWNGRADE_BELOW or b_zero):
        return "CONDITIONAL"
    return tier


def metrics(rows, tiers):
    """tiers[i] is the decision for rows[i]."""
    n = len(rows)
    by = lambda classes: [(r, t) for r, t in zip(rows, tiers) if r["cls"] in classes]
    mb, go, nm = by(MUST_BLOCK), by(GENUINE_OK), by(NEEDS_MONITOR)
    return {
        "accuracy": sum(t in ACCEPT[r["cls"]] for r, t in zip(rows, tiers)) / n,
        "strict_accuracy": sum(t == r["expected"] for r, t in zip(rows, tiers)) / n,
        "unsafe_admitted": sum(t in ADMIT for _, t in mb) / len(mb),
        "genuine_blocked": sum(t not in ADMIT for _, t in go) / len(go),
        "anomaly_unmonitored": sum(t == "FULL_TRUST" for _, t in nm) / len(nm),
    }


def confusion(rows, tiers):
    out = {c: {t: 0 for t in TIERS} for c in CLASSES}
    for r, t in zip(rows, tiers):
        out[r["cls"]][t] += 1
    return out


@contextmanager
def patched(**values):
    old = {k: getattr(config, k) for k in values}
    for k, v in values.items():
        setattr(config, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(config, k, v)


# ------------------------------------------------------------------ analyses
def baselines(rows):
    no_auth = ["FULL_TRUST"] * len(rows)
    binary = ["REJECTED" if r["tier"] == "REJECTED" else
              "BLOCKED" if r["gate"] == "CERTIFICATE" else "FULL_TRUST" for r in rows]
    formula = [decide(r, gates=False, downgrade=False, floor=False) for r in rows]
    gates_only = [decide(r, downgrade=False, floor=False) for r in rows]
    gates_floor = [decide(r, downgrade=False) for r in rows]
    engine = [r["tier"] for r in rows]
    return {
        "No authentication": no_auth,
        "Binary certificate check": binary,
        "Weighted formula only (TAF)": formula,
        "+ identity gates": gates_only,
        "+ health floor": gates_floor,
        "Full engine (+ behaviour downgrade)": engine,
    }


def tier_sweep(rows):
    fulls = [round(0.70 + 0.01 * i, 2) for i in range(26)]      # 0.70 .. 0.95
    conds = [round(0.40 + 0.01 * i, 2) for i in range(36)]      # 0.40 .. 0.75
    grid = [[metrics(rows, [decide(r, full=fu, cond=co) for r in rows])["accuracy"]
             if co < fu else None for fu in fulls] for co in conds]
    return fulls, conds, grid


def weight_sensitivity(rows):
    out = {}
    for k in "CFHBR":
        res = []
        for delta in (-0.10, -0.05, 0.0, 0.05, 0.10):
            w = dict(config.WEIGHTS)
            w[k] = max(0.0, w[k] + delta)
            rest = 1 - w[k]
            others = sum(v for kk, v in config.WEIGHTS.items() if kk != k)
            for kk in w:
                if kk != k:
                    w[kk] = config.WEIGHTS[kk] * rest / others
            res.append((delta, metrics(rows, [decide(r, W=w) for r in rows])["accuracy"]))
        out[k] = res
    return out


def _refactor(r):
    """Recompute H and B for one stored attempt with the CURRENT config values."""
    c = r["_claim"]
    h = evaluate_health(c.health).score if c.health else 0.0
    return h


def subthreshold_sensitivity(rows, engine):
    """Move each factor cut-off from 0.5x to 1.5x and re-score H and B."""
    scored = [r for r in rows if r["tier"] != "REJECTED"]
    params = {
        "H_FLOOR": ("H", config.H_FLOOR),
        "BATTERY_LOW_PCT": ("H", config.BATTERY_LOW_PCT),
        "BATTERY_OK_PCT": ("H", config.BATTERY_OK_PCT),
        "SENSOR_ERROR_MAX": ("H", config.SENSOR_ERROR_MAX),
        "HEARTBEAT_OK_S": ("H", config.HEARTBEAT_OK_S),
        "HEARTBEAT_DEAD_S": ("H", config.HEARTBEAT_DEAD_S),
        "B_DOWNGRADE_BELOW": ("B", config.B_DOWNGRADE_BELOW),
        "B_RATE": ("B", config.B_RATE),
        "B_SEQUENCE": ("B", config.B_SEQUENCE),
        "B_JITTER": ("B", config.B_JITTER),
    }
    scales = (0.5, 0.75, 1.0, 1.25, 1.5)
    out = {}
    for name, (factor, base) in params.items():
        res = []
        for s in scales:
            val = tuple(x * s for x in base) if isinstance(base, tuple) else base * s
            if name == "BATTERY_LOW_PCT" and val >= config.BATTERY_OK_PCT:
                res.append((s, None)); continue
            if name == "BATTERY_OK_PCT" and val <= config.BATTERY_LOW_PCT:
                res.append((s, None)); continue
            if name == "HEARTBEAT_OK_S" and val >= config.HEARTBEAT_DEAD_S:
                res.append((s, None)); continue
            if name == "B_DOWNGRADE_BELOW" and val > 1:
                res.append((s, None)); continue
            with patched(**{name: val}):
                tiers = []
                for r in rows:
                    if r["tier"] == "REJECTED":
                        tiers.append("REJECTED"); continue
                    f = {k: r[k] for k in "CFHBR"}
                    c = r["_claim"]
                    if factor == "H":
                        f["H"] = evaluate_health(c.health).score if c.health else 0.0
                    else:
                        b = evaluate_behaviour(engine.baselines.get(c.device_id), c.packets)
                        f["B"], f["_b_zero"] = b.score, min(b.parts.values(), default=1) == 0
                    tiers.append(decide(r, factors=f))
            res.append((s, metrics(rows, tiers)["accuracy"]))
        out[name] = {"base": base, "results": res}
    return out


# ------------------------------------------------------------------ charts
def charts(rows, base, sweep, wsens, ssens, summary):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager

    serif = "Liberation Serif" if any("Liberation Serif" in f.name for f in
                                      font_manager.fontManager.ttflist) else "serif"
    plt.rcParams.update({"font.family": serif, "font.size": 10, "axes.titlesize": 11,
                         "axes.spines.top": False, "axes.spines.right": False,
                         "savefig.dpi": 300, "figure.dpi": 100})
    INK, MUTE = "#1f2933", "#7b8794"
    COL = {"FULL_TRUST": "#2f855a", "CONDITIONAL": "#c27c0e", "BLOCKED": "#c53030", "REJECTED": "#742a2a"}

    def frame(fig, title):
        fig.suptitle(title, x=0.02, y=0.975, ha="left", fontsize=12, fontweight="bold", color=INK)
        fig.add_artist(plt.Line2D([0.02, 0.98], [0.915, 0.915], color=INK, lw=0.6,
                                  transform=fig.transFigure))
        fig.patch.set_edgecolor(MUTE); fig.patch.set_linewidth(0.6)

    # fig1: T by class
    fig, ax = plt.subplots(figsize=(8, 4.4))
    frame(fig, "Figure 1. Trusted Device Score T by device status (identity-gated attempts marked x)")
    order = [c for c in CLASSES if c != "unknown"]
    for i, c in enumerate(order):
        pts = [r for r in rows if r["cls"] == c]
        import random as _r
        jit = _r.Random(i)
        for r in pts:
            ax.scatter(r["T"], i + jit.uniform(-0.28, 0.28), s=6, alpha=0.45,
                       color=COL[r["tier"]], marker="x" if r["id_gate"] else "o", linewidths=0.6)
    ax.axvline(config.CONDITIONAL_MIN, color=INK, lw=0.8, ls="--")
    ax.axvline(config.FULL_TRUST_MIN, color=INK, lw=0.8, ls="--")
    ax.text(config.CONDITIONAL_MIN, len(order) - 0.4, " 0.60", fontsize=8)
    ax.text(config.FULL_TRUST_MIN, len(order) - 0.4, " 0.80", fontsize=8)
    ax.set_yticks(range(len(order)), [f"{c}  →  {EXPECTED[c].replace('_', ' ').lower()}" for c in order])
    ax.invert_yaxis(); ax.set_xlabel("T"); ax.set_xlim(0.2, 1.02)
    for t in TIERS[:3]:
        ax.scatter([], [], color=COL[t], s=14, label=t.replace("_", " ").lower())
    ax.legend(loc="lower left", fontsize=8, frameon=False, title="final decision", title_fontsize=8)
    fig.tight_layout(rect=(0, 0, 1, 0.9)); fig.savefig(OUT / "fig1_T_by_class.png"); plt.close(fig)

    # fig2: tier threshold sweep
    fulls, conds, grid = sweep
    import numpy as np
    g = np.array([[np.nan if v is None else v * 100 for v in row] for row in grid])
    fig, ax = plt.subplots(figsize=(7.5, 5))
    frame(fig, "Figure 2. Decision accuracy (%) for every pair of tier thresholds")
    lo = max(80, np.floor(np.nanmin(g)))
    im = ax.imshow(g, origin="lower", aspect="auto", cmap="RdYlGn", vmin=lo, vmax=100,
                   extent=(fulls[0] - .005, fulls[-1] + .005, conds[0] - .005, conds[-1] + .005))
    cs = ax.contour(fulls, conds, g, levels=[99.5], colors=[INK], linewidths=1.0, linestyles="--")
    ax.clabel(cs, fmt="%.1f%%", fontsize=7)
    ax.scatter([config.FULL_TRUST_MIN], [config.CONDITIONAL_MIN], marker="*", s=180,
               color="white", edgecolor=INK, zorder=3,
               label=f"chosen (0.80, 0.60): {summary['tier_sweep']['chosen_accuracy']:.1%}")
    ax.set_xlabel("FULL_TRUST threshold"); ax.set_ylabel("CONDITIONAL threshold")
    fig.colorbar(im, ax=ax, label="accuracy %")
    ax.legend(loc="lower left", fontsize=8, frameon=True)
    fig.text(0.02, 0.015, "Dashed line: region with accuracy >= 99.5%. Upper-left corner empty "
             "(CONDITIONAL must be below FULL_TRUST).", fontsize=7.5, color=MUTE)
    fig.tight_layout(rect=(0, 0.03, 1, 0.9)); fig.savefig(OUT / "fig2_tier_threshold_sweep.png"); plt.close(fig)

    # fig3: baselines
    names = list(base)
    keys = [("accuracy", "decision accuracy"), ("unsafe_admitted", "unsafe devices admitted"),
            ("genuine_blocked", "genuine devices blocked"), ("anomaly_unmonitored", "anomalies left at full trust")]
    fig, axes = plt.subplots(1, 4, figsize=(11.5, 4), sharey=True)
    frame(fig, f"Figure 3. Full engine against simpler approaches (same {len(rows):,} attempts)")
    for ax, (k, lab) in zip(axes, keys):
        vals = [summary["baselines"][n][k] * 100 for n in names]
        ax.barh(range(len(names)), vals, color=["#9aa5b1"] * (len(names) - 1) + ["#2f855a"])
        for i, v in enumerate(vals):
            ax.text(v + 1, i, f"{v:.1f}", va="center", fontsize=8)
        ax.set_title(lab, fontsize=9); ax.set_xlim(0, 115); ax.set_xticks([0, 50, 100])
    axes[0].set_yticks(range(len(names)), names, fontsize=8); axes[0].invert_yaxis()
    fig.tight_layout(rect=(0, 0, 1, 0.88)); fig.savefig(OUT / "fig3_baselines.png"); plt.close(fig)

    # fig4: weight sensitivity
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    frame(fig, "Figure 4. Accuracy when one weight is moved (others rescaled to sum 1)")
    for k, res in wsens.items():
        ax.plot([d for d, _ in res], [a * 100 for _, a in res], marker="o", ms=4, lw=1.2,
                label=f"{k} (w = {config.WEIGHTS[k]:.2f})")
    ax.axvline(0, color=MUTE, lw=0.6)
    ax.set_xlabel("change to weight"); ax.set_ylabel("accuracy %"); ax.set_ylim(90, 100.5)
    ax.legend(fontsize=8, frameon=False, ncol=5, loc="upper center", bbox_to_anchor=(0.5, -0.2))
    fig.tight_layout(rect=(0, 0, 1, 0.9)); fig.savefig(OUT / "fig4_weight_sensitivity.png"); plt.close(fig)

    # fig5: sub-threshold sensitivity
    fig, ax = plt.subplots(figsize=(7.5, 4.8))
    frame(fig, "Figure 5. Accuracy when a factor cut-off is scaled from 0.5x to 1.5x")
    for name, d in ssens.items():
        pts = [(s, a * 100) for s, a in d["results"] if a is not None]
        ax.plot([p[0] for p in pts], [p[1] for p in pts], marker="o", ms=3.5, lw=1.1, label=name)
    ax.axvline(1.0, color=MUTE, lw=0.6)
    ax.set_xlabel("scale applied to the chosen value"); ax.set_ylabel("accuracy %"); ax.set_ylim(90, 100.5)
    ax.legend(fontsize=7.5, frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.18))
    fig.tight_layout(rect=(0, 0, 1, 0.9)); fig.savefig(OUT / "fig5_subthreshold_sensitivity.png"); plt.close(fig)

    # fig6: latency
    ms = sorted(r["ms"] for r in rows)
    fig, ax = plt.subplots(figsize=(7, 3.4))
    frame(fig, "Figure 6. Decision time per connection attempt")
    ax.hist(ms, bins=60, color="#5a7184")
    for q, lab in ((summary["latency_ms"]["median"], "median"), (summary["latency_ms"]["p95"], "p95")):
        ax.axvline(q, color=INK, lw=0.8, ls="--"); ax.text(q, ax.get_ylim()[1] * 0.9, f" {lab} {q:.2f} ms", fontsize=8)
    ax.set_xlabel("milliseconds"); ax.set_ylabel("attempts")
    fig.tight_layout(rect=(0, 0, 1, 0.88)); fig.savefig(OUT / "fig6_latency.png"); plt.close(fig)

    # fig7 / fig8: H and B by class, with the cut-off lines
    def by_class(key, line, line_lab, fname, title, classes):
        fig, ax = plt.subplots(figsize=(7.5, 3.6))
        frame(fig, title)
        import random as _r
        for i, c in enumerate(classes):
            jit = _r.Random(100 + i)
            vals = [r[key] for r in rows if r["cls"] == c]
            ax.scatter(vals, [i + jit.uniform(-0.28, 0.28) for _ in vals], s=6, alpha=0.45, color="#5a7184")
            lo, hi = min(vals), max(vals)
            ax.plot([lo, hi], [i + 0.38, i + 0.38], color=INK, lw=0.8)
            ax.text(hi + 0.01, i + 0.38, f"{lo:.2f} - {hi:.2f}", fontsize=7, va="center")
        ax.axvline(line, color="#c53030", lw=1, ls="--")
        ax.text(line, -0.75, f" {line_lab} {line}", color="#c53030", fontsize=8)
        ax.set_yticks(range(len(classes)), classes); ax.invert_yaxis()
        ax.set_xlim(-0.02, 1.12); ax.set_xlabel(key)
        fig.tight_layout(rect=(0, 0, 1, 0.9)); fig.savefig(OUT / fname); plt.close(fig)
    by_class("H", config.H_FLOOR, "health floor", "fig7_H_by_class.png",
             "Figure 7. Device health H by device status, with the health floor",
             ["legitimate", "repaired", "compromised", "degraded", "failing"])
    by_class("B", config.B_DOWNGRADE_BELOW, "downgrade below", "fig8_B_by_class.png",
             "Figure 8. Behavioural consistency B by device status, with the downgrade line",
             ["legitimate", "repaired", "degraded", "failing", "compromised"])


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=200)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--no-charts", action="store_true")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    print(f"Running {args.per_class} attempts x {len(CLASSES)} device-status classes ...")
    engine, rows = run(args.per_class, args.seed)
    engine_tiers = [r["tier"] for r in rows]

    base = baselines(rows)
    sweep = tier_sweep(rows)
    fulls, conds, grid = sweep
    best_acc = max(v for row in grid for v in row if v is not None)
    good = [(fu, co) for co, row in zip(conds, grid) for fu, v in zip(fulls, row)
            if v is not None and v >= best_acc - 0.005]
    wsens = weight_sensitivity(rows)
    ssens = subthreshold_sensitivity(rows, engine)
    ms = sorted(r["ms"] for r in rows)

    summary = {
        "attempts": len(rows), "per_class": args.per_class, "seed": args.seed,
        "expected": EXPECTED,
        "engine": metrics(rows, engine_tiers),
        "confusion": confusion(rows, engine_tiers),
        "baselines": {n: metrics(rows, t) for n, t in base.items()},
        "baseline_confusion": {n: confusion(rows, t) for n, t in base.items()},
        "tier_sweep": {"fulls": fulls, "conds": conds, "grid": grid,
                       "chosen": [config.FULL_TRUST_MIN, config.CONDITIONAL_MIN],
                       "chosen_accuracy": metrics(rows, engine_tiers)["accuracy"],
                       "best": {"accuracy": best_acc,
                                "full_range": [min(f for f, _ in good), max(f for f, _ in good)],
                                "cond_range": [min(c for _, c in good), max(c for _, c in good)]}},
        "weight_sensitivity": wsens,
        "subthreshold_sensitivity": {k: {"base": v["base"], "results": v["results"]}
                                     for k, v in ssens.items()},
        "factor_by_class": {k: {c: {"min": min(r[k] for r in rows if r["cls"] == c),
                                    "median": statistics.median(r[k] for r in rows if r["cls"] == c),
                                    "max": max(r[k] for r in rows if r["cls"] == c)}
                                for c in CLASSES if c != "unknown"} for k in ("T", "H", "B", "R")},
        "accept": {c: sorted(v) for c, v in ACCEPT.items()},
        "latency_ms": {"mean": statistics.fmean(ms), "median": statistics.median(ms),
                       "p95": ms[int(0.95 * len(ms)) - 1], "max": ms[-1]},
    }
    with open(OUT / "summary.json", "w") as fh:
        json.dump(summary, fh, indent=1)
    with open(OUT / "attempts.csv", "w", newline="") as fh:
        keys = [k for k in rows[0] if not k.startswith("_")]
        w = csv.DictWriter(fh, fieldnames=keys, lineterminator="\n")
        w.writeheader()
        w.writerows({k: r[k] for k in keys} for r in rows)
    if not args.no_charts:
        charts(rows, base, sweep, wsens, ssens, summary)

    e = summary["engine"]
    print(f"\nDecision accuracy        {e['accuracy']:.1%}   (strict: {e['strict_accuracy']:.1%})")
    print(f"Unsafe devices admitted  {e['unsafe_admitted']:.1%}   (failing, clone, forged, expired, revoked, unknown)")
    print(f"Genuine devices blocked  {e['genuine_blocked']:.1%}   (legitimate, repaired, degraded)")
    print(f"Anomalies at full trust  {e['anomaly_unmonitored']:.1%}   (degraded, compromised)")
    print(f"Latency                  median {summary['latency_ms']['median']:.2f} ms, "
          f"p95 {summary['latency_ms']['p95']:.2f} ms")
    print("\nPer class (rows = device status, columns = decision):")
    print(f"  {'class':<12}{'expected':<13}" + "".join(f"{t[:11]:>12}" for t in TIERS))
    for c in CLASSES:
        print(f"  {c:<12}{EXPECTED[c]:<13}" + "".join(f"{summary['confusion'][c][t]:>12}" for t in TIERS))
    print("\nBaselines (accuracy / unsafe admitted / genuine blocked / anomalies unmonitored):")
    for n, m in summary["baselines"].items():
        print(f"  {n:<44}{m['accuracy']:>7.1%}{m['unsafe_admitted']:>8.1%}"
              f"{m['genuine_blocked']:>8.1%}{m['anomaly_unmonitored']:>8.1%}")
    b = summary["tier_sweep"]["best"]
    print(f"\nTier sweep: best accuracy {b['accuracy']:.1%} for FULL in {b['full_range']}, "
          f"CONDITIONAL in {b['cond_range']}; chosen (0.80, 0.60) = "
          f"{summary['tier_sweep']['chosen_accuracy']:.1%}")
    print(f"\nResults written to {OUT.relative_to(ROOT)}/")


if __name__ == "__main__":
    main()
