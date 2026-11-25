#!/usr/bin/env python3
"""Summaries of the post-decision review studies (config/review_protocol.json) from their recorded runs.

    python3 scripts/analyse_review_studies.py [--runs results/review_studies_runs.jsonl.gz] [--out results]

Reads results/review_studies_runs.jsonl.gz and results/review_selection.json (scripts/run_review_studies.py),
and, for paired comparisons with the frozen policies on the matched comparison's evaluation seeds, the
recorded runs in results/evaluation_runs.jsonl.gz. Writes results/review_studies.json and
results/review_studies.md. Means with 95 % percentile-bootstrap intervals over seeds; paired differences per
seed; attributable loss against the no-policy arm on the same offered trace. Intervals describe variation
under the generator, not uncertainty about real traffic."""
import argparse
import gzip
import json
import math
import pathlib
import random
import statistics as st
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from otp_guard.evaluation import review_study as X                                    # noqa: E402
from otp_guard.evaluation.calibration import value as cal, legit_fast_share           # noqa: E402
from otp_guard.evaluation.runner import (DEFAULT_SETTING, MATCHED_ATTACKERS, attacker_bill, attributable_loss,  # noqa: E402
                                         paired_difference, summarise, summarise_legit_only)
from otp_guard.evaluation.stats import boot_ci                                        # noqa: E402

SMS = cal("sms_unit_cost_usd")
SHORT = {"concentrated_pumper_no_verify": "NV", "concentrated_pumper_verifies_instantly": "IV",
         "concentrated_pumper_verifies_humanlike": "HL", "concentrated_pumper_solves_challenges": "CB"}


def load(path):
    rows = []
    with gzip.open(path, "rt") as f:
        for line in f:
            rows.append(json.loads(line))
    return rows


def idx(r):
    return tuple(tuple(x) if isinstance(x, list) else x for x in r["index"])


def group(rows, study, key):
    g = {}
    for r in rows:
        if r["study"] == study:
            g.setdefault(key(idx(r)), []).append(r)
    return g


def m(t, d=1):
    return None if t is None or t[0] is None else round(t[0], d)


def ci(t, d=1):
    if t is None or t[0] is None:
        return "n/a"
    return f"{t[0]:.{d}f} [{t[1]:.{d}f}, {t[2]:.{d}f}]"


def leak(rs):
    return boot_ci([r["attack"]["leaked_total"] for r in rs])


def loss(rs, none, group_name=None):
    al = attributable_loss(rs, none)
    if group_name is None:
        return al["net_lost_pct"]
    g = al.get(group_name)
    return g["net_lost_pct_of_group"] if g else None


def per_day(rs, f, minutes):
    return boot_ci([f(r) * 1440.0 / minutes for r in rs])


# ---------------------------------------------------------------- analytic statistics (X1)
def mc_statistics(p_l, p_a, q_l, q_a, h=math.log(1000), credit=1.0, trials=20000, seed=5):
    """The two block statistics alone (Section III-E): per resolved send, a failure adds ln((1-p_a)/(1-p_l)),
    a verification ln(p_a/p_l) and, on the speed statistic, ln(q_a/q_l) if fast else ln((1-q_a)/(1-q_l));
    both floored at -credit*h; a verdict when either exceeds h (three events at least). Returns sends to the
    first verdict for carriers and the chance of a verdict within 30 and 144 legitimate sends."""
    inc_v, inc_f = math.log(p_a / p_l), math.log((1 - p_a) / (1 - p_l))
    inc_fast, inc_slow = math.log(q_a / q_l), math.log((1 - q_a) / (1 - q_l))
    floor = -credit * h
    rng = random.Random(seed)

    def first(conv_p, fast_p, cap):
        c = s = 0.0
        v = n = 0
        for i in range(1, cap + 1):
            if rng.random() < conv_p:
                v += 1
                c = max(floor, c + inc_v)
                s = max(floor, s + (inc_fast if rng.random() < fast_p else inc_slow))
            else:
                c = max(floor, c + inc_f)
            n = i
            if (n >= 3 and c > h) or (v >= 3 and s > h):
                return i
        return None
    out = {"carriers": {}, "legit": {}}
    for label, x, fast in (("never verifies", 0.0, 0.0), ("verifies 30 %, slowly", 0.3, 0.0),
                           ("verifies 60 %, slowly", 0.6, 0.0), ("verifies all, instantly", 1.0, 1.0)):
        hits = [first(x, fast, 2000) for _ in range(trials // 10)]
        got = sorted(t for t in hits if t is not None)
        out["carriers"][label] = {"median_sends": got[len(got) // 2] if len(got) > len(hits) / 2 else None,
                                  "share_detected_within_2000": len(got) / len(hits)}
    phi = legit_fast_share(5.0, 0.2, n=20000)
    for y in (0.5, 0.65, 0.8):
        hits = [first(y, phi, 144) for _ in range(trials)]           # one set of trajectories for both horizons
        out["legit"][str(y)] = {str(n_cap): sum(1 for t in hits if t is not None and t <= n_cap) / trials for n_cap in (30, 144)}
    return out


def x1_params(name):
    base = dict(p_l=0.8, p_a=0.1, q_l=0.2, q_a=0.9, h=math.log(1000), credit=1.0)
    ov = X.X1_SETTINGS[name]
    base["p_l"] = ov.get("sprt_legit_conversion", base["p_l"])
    base["p_a"] = ov.get("sprt_attack_conversion", base["p_a"])
    base["q_l"] = ov.get("sprt_legit_fast", base["q_l"])
    base["q_a"] = ov.get("sprt_attack_fast", base["q_a"])
    if name.startswith("matched to the traffic"):
        base["q_l"] = max(0.005, legit_fast_share(5.0, 0.2, n=20000))
    if "sprt_threshold" in ov:
        base["h"] = math.log(ov["sprt_threshold"])
    if "block_credit_thresholds" in ov:
        base["credit"] = ov["block_credit_thresholds"]
    return base


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default=str(ROOT / "results" / "review_studies_runs.jsonl.gz"))
    ap.add_argument("--selection", default=None)
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    runs_path = pathlib.Path(a.runs)
    out = pathlib.Path(a.out)
    sel_path = pathlib.Path(a.selection) if a.selection else runs_path.with_name("review_selection.json")
    S = json.loads(sel_path.read_text())
    X.set_external(S["external"])
    rows = load(runs_path)
    R = {"meta": S["meta"], "selection": S["external_baseline_selection"], "external": S["external"]}
    md = [f"# Post-decision review studies (release 2.10.0)", "",
          f"Generated by `scripts/run_review_studies.py` and `scripts/analyse_review_studies.py` under `config/review_protocol.json` "
          f"(SHA-256 `{S['meta']['protocol_sha256'][:16]}...`, committed before the runs): {S['meta']['runs']} simulation runs, "
          f"{S['meta']['wall_s']:.0f} s wall time, code hash `{S['meta']['provenance']['code_hash'][:16]}...`. Means with 95 % "
          "percentile-bootstrap intervals over seeds in brackets; paired differences per seed; attributable loss is net "
          "completions lost because of a policy against the no-policy arm on the same offered trace, in points of the group's "
          "offered users (negative: a gain). Intervals describe variation under this generator, not uncertainty about real "
          "traffic. No policy of the earlier protocols was re-tuned; the external baseline is the one setting selected here.", ""]

    # ---------------- X0
    sel = S["external_baseline_selection"]
    md += ["## X0 External baseline: the prefix quarantine of Zaliskyi and Odarchenko (2026)", "",
           "Tuning (seeds 100-102): completion of 24-hour legitimate-only runs at 65 % conversion on 200 blocks, and leakage "
           "summed over the four pumpers' 20-minute runs (sum of per-attacker means). Service target "
           f"{list(sel.values())[0]['target']:.2f} %.", "", "| Setting | Completion, % | Leaked, four pumpers | Selected |", "|---|---:|---:|---|"]
    for d, v in sel.items():
        for n in sorted(v["completion"], key=lambda n: int(n.split()[1].split("/")[0])):
            md.append(f"| {n} | {v['completion'][n]:.2f} | {v['leak_sum'][n]:.1f} | {'yes' if n == v['chosen'] else ''} |")
    md += ["", "Met the service target: " + ", ".join(f"{d}-digit: {'yes' if v['met_target'] else 'no (highest completion taken)'}" for d, v in sel.items()), ""]
    g_leg = group(rows, "X0_eval", lambda i: (i[0], i[1], i[2]) if i[0] == "legit" else (i[0], i[1], i[2]))
    rec = {}
    ev_path = ROOT / "results" / "evaluation_runs.jsonl.gz"
    if ev_path.exists():
        with gzip.open(ev_path, "rt") as f:
            for line in f:
                r = json.loads(line)
                if r.get("study") == "matched_eval" and r["index"][0] == "attack":
                    _, _, setting, att, seed = r["index"]
                    if setting in ("none", DEFAULT_SETTING, X.SEQ_BEST, X.COUNTER, X.DAILY):
                        rec.setdefault((setting, att), []).append(r)
    X0 = {}
    md += ["Evaluation (seeds 0-9), the matched comparison's setup; the frozen policies' rows are the recorded ones of Table 4.", "",
           "| Setting | NV | IV | HL | CB | Completion 65 %, % | Benign cost 65 %, pp | Benign cost 80 %, pp | Challenged, % | Refused, % |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for d, v in sel.items():
        n = v["chosen"]
        row = {"setting": n, "leak": {}, "paired_vs_counter": {}, "paired_vs_default": {}}
        for att in MATCHED_ATTACKERS:
            rs = g_leg.get(("attack", n, att), [])
            row["leak"][SHORT[att]] = leak(rs)
            if rec.get((X.COUNTER, att)):
                row["paired_vs_counter"][SHORT[att]] = paired_difference(rs, rec[(X.COUNTER, att)], ("attack", "leaked_total"))
                row["paired_vs_default"][SHORT[att]] = paired_difference(rs, rec[(DEFAULT_SETTING, att)], ("attack", "leaked_total"))
        for conv in (0.65, 0.8):
            rs, none = g_leg.get(("legit", n, conv), []), g_leg.get(("legit", "none", conv), [])
            row[f"legit_{conv}"] = summarise_legit_only(rs) if rs else None
            row[f"benign_cost_{conv}"] = loss(rs, none) if rs and none else None
            row[f"refused_{conv}"] = boot_ci([r["friction"]["refusal_rate_pct"] for r in rs]) if rs else None
            row[f"completion_{conv}"] = boot_ci([r["friction"]["completed_pct"] for r in rs]) if rs else None
        X0[d] = row
        lg = row["legit_0.65"]
        md.append(f"| {n} | " + " | ".join(ci(row["leak"][k], 0) for k in ("NV", "IV", "HL", "CB")) +
                  f" | {ci(lg['legit_completed_pct'], 2)} | {ci(row['benign_cost_0.65'], 2)} | {ci(row['benign_cost_0.8'], 2)} | "
                  f"{ci(lg['legit_challenge_rate_pct'], 2)} | {ci(row['refused_0.65'], 2)} |")
    md += ["", "Paired against the recorded frozen policies on the same seeds (external minus policy, messages):", "",
           "| Setting | against | NV | IV | HL | CB |", "|---|---|---:|---:|---:|---:|"]
    for d, row in X0.items():
        for lab, key in (("counter 4/10 min", "paired_vs_counter"), ("default tests", "paired_vs_default")):
            md.append(f"| {row['setting']} | {lab} | " + " | ".join(ci(row[key].get(k), 0) for k in ("NV", "IV", "HL", "CB")) + " |")
    rerun = {}
    for conv in (0.65, 0.8):
        rerun[str(conv)] = {"completion": boot_ci([r["friction"]["completed_pct"] for r in g_leg.get(("legit", "none", conv), [])]),
                            "refused": boot_ci([r["friction"]["refusal_rate_pct"] for r in g_leg.get(("legit", "none", conv), [])])}
    R["X0"] = {"evaluation": X0, "none_rerun_completion": rerun}
    md.append("")

    # ---------------- X1
    g = group(rows, "X1", lambda i: i)
    X1 = {}
    md += ["## X1 The sequential tests' assumed probabilities", "",
           "Attack runs: the matched comparison's setup, review seeds 7000-7009; legitimate-only: 6 hours on 200 blocks; events "
           "per day are four times the 6-hour count; benign cost against the no-policy arm on the same trace.", "",
           "| Setting | NV | IV | HL | CB | First verdict NV, min | Events/day 65 % | Events/day 80 % | Benign cost 65 %, pp | Benign cost 80 %, pp |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for name in X.X1_SETTINGS:
        row = {"leak": {}, "first_verdict_min": {}}
        for att in MATCHED_ATTACKERS:
            rs = [r for k, v in g.items() if k[0] == "attack" and k[1] == name and k[2] == att for r in v]
            row["leak"][SHORT[att]] = leak(rs)
            row["first_verdict_min"][SHORT[att]] = boot_ci([r["first_verdict_min"] for r in rs if r["first_verdict_min"] is not None])
        for conv in (0.65, 0.8):
            rs = [r for k, v in g.items() if k[0] == "legit" and k[1] == name and k[2] == conv for r in v]
            none = [r for k, v in g.items() if k[0] == "legit" and k[1] == "none" and k[2] == conv for r in v]
            row[f"events_per_day_{conv}"] = per_day(rs, lambda r: r["block_verdicts"], 360)
            row[f"benign_cost_{conv}"] = loss(rs, none)
            row[f"completion_{conv}"] = boot_ci([r["friction"]["completed_pct"] for r in rs])
        row["analytic"] = mc_statistics(**x1_params(name))
        X1[name] = row
        md.append(f"| {name} | " + " | ".join(ci(row["leak"][k], 0) for k in ("NV", "IV", "HL", "CB")) +
                  f" | {ci(row['first_verdict_min']['NV'])} | {ci(row['events_per_day_0.65'])} | {ci(row['events_per_day_0.8'])} | "
                  f"{ci(row['benign_cost_0.65'], 2)} | {ci(row['benign_cost_0.8'], 2)} |")
    md += ["", "The two statistics alone (20 000 trials per cell; sends to the first verdict, median; chance of a verdict "
           "within 30 and 144 legitimate sends):", "",
           "| Setting | never verifies | 30 %, slowly | 60 %, slowly | all, instantly | 50 %: 30 / 144 | 65 %: 30 / 144 | 80 %: 30 / 144 |",
           "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for name, row in X1.items():
        an = row["analytic"]
        def car(lab):
            c = an["carriers"][lab]
            return "not within 2000" if c["median_sends"] is None else f"{c['median_sends']}"
        md.append(f"| {name} | " + " | ".join(car(l) for l in an["carriers"]) + " | " +
                  " | ".join(f"{100 * an['legit'][y]['30']:.2f} % / {100 * an['legit'][y]['144']:.2f} %" for y in ("0.5", "0.65", "0.8")) + " |")
    R["X1"] = X1
    md.append("")

    # ---------------- X2
    g = group(rows, "X2", lambda i: i[:3])
    X2 = {}
    md += ["## X2 The user model, one parameter at a time", "",
           "Legitimate-only 6 hours on 200 blocks; attack: the never-verifying pumper on three blocks real users share, 60 minutes. "
           "Benign cost and extra harm against the no-policy arm of the same variant.", "",
           "| Variant | Policy | Completion, % | Benign cost, pp | Events/day | Leaked (shared) | Extra harm, all users, pp | Extra harm, attacked blocks, pp |",
           "|---|---|---:|---:|---:|---:|---:|---:|"]
    for vname in X.X2_VARIANTS:
        X2[vname] = {}
        none_l, none_a = g.get(("legit", vname, "none"), []), g.get(("attack", vname, "none"), [])
        for pol in X.X2_ARMS:
            rl, ra = g.get(("legit", vname, pol), []), g.get(("attack", vname, pol), [])
            row = {"completion": boot_ci([r["friction"]["completed_pct"] for r in rl]),
                   "benign_cost": loss(rl, none_l) if pol != "none" else None,
                   "events_per_day": per_day(rl, lambda r: r["block_verdicts"], 360),
                   "leak": leak(ra),
                   "extra_harm_all": loss(ra, none_a) if pol != "none" else None,
                   "extra_harm_attacked": loss(ra, none_a, "attacked_block") if pol != "none" else None}
            X2[vname][pol] = row
            md.append(f"| {vname} | {pol} | {ci(row['completion'], 2)} | {ci(row['benign_cost'], 2)} | {ci(row['events_per_day'])} | "
                      f"{ci(row['leak'], 0)} | {ci(row['extra_harm_all'], 2)} | {ci(row['extra_harm_attacked'], 1)} |")
    R["X2"] = X2
    md.append("")

    # ---------------- X3
    g = group(rows, "X3", lambda i: i[:4])
    X3 = {}
    md += ["## X3 Destination-key granularity", "",
           "Key: digits of the number the policies key on (7: 100 000 numbers, 8: 10 000, 9: 1 000). Range: digits fixed in each of "
           "the pumper's three ranges. Legitimate traffic on 200 eight-digit blocks. Benign cost: 6 hours, against the no-policy "
           "arm at the same key.", "",
           "| Key | Policy | Benign cost, pp | NV, range 7 | NV, range 8 | NV, range 9 | HL, range 7 | HL, range 8 | HL, range 9 |",
           "|---:|---|---:|---:|---:|---:|---:|---:|---:|"]
    for key in (7, 8, 9):
        X3[str(key)] = {}
        none_l = g.get(("legit", key, None, "none"), [])
        for name, _ in X.x3_arms(key):
            rl = g.get(("legit", key, None, name), [])
            row = {"benign_cost": loss(rl, none_l) if name != "none" else None, "leak": {}}
            cells = []
            for att in ("concentrated_pumper_no_verify", "concentrated_pumper_verifies_humanlike"):
                for rd in (7, 8, 9):
                    t = leak(g.get(("attack", key, (rd, att), name), []))
                    row["leak"][f"{SHORT[att]} range {rd}"] = t
                    cells.append(ci(t, 0))
            X3[str(key)][name] = row
            md.append(f"| {key} | {name} | {ci(row['benign_cost'], 2)} | " + " | ".join(cells) + " |")
    R["X3"] = X3
    md.append("")

    # ---------------- X4
    g = group(rows, "X4", lambda i: i[:3])
    X4 = {"day": {}, "attack": {}, "diurnal_multipliers": X.DIURNAL}
    ext = S["external"]
    md += ["## X4 Non-stationary legitimate traffic", "", "24-hour legitimate-only runs on 200 blocks (seeds 7000-7004). "
           f"Diurnal: hourly multipliers {', '.join(f'{x:.2f}' for x in X.DIURNAL)} from midnight; campaigns: four times that "
           f"rate from 11:00 and from 20:00 for an hour. External baseline: {ext}.", "",
           "| Shape | Policy | Completion, % | Benign cost, pp | Challenged, % | Refused, % | Verdict events |",
           "|---|---|---:|---:|---:|---:|---:|"]
    for shape in ("flat", "diurnal", "diurnal with campaigns"):
        X4["day"][shape] = {}
        none = g.get(("day", shape, "none"), [])
        for pol in X.X4_ARMS:
            rs = g.get(("day", shape, pol), [])
            row = {"completion": boot_ci([r["friction"]["completed_pct"] for r in rs]),
                   "benign_cost": loss(rs, none) if pol != "none" else None,
                   "challenged": boot_ci([r["friction"]["challenge_rate_pct"] for r in rs]),
                   "refused": boot_ci([r["friction"]["refusal_rate_pct"] for r in rs]),
                   "events": boot_ci([r["block_verdicts"] for r in rs])}
            X4["day"][shape][pol] = row
            md.append(f"| {shape} | {pol if pol != X.EXTERNAL else 'external baseline'} | {ci(row['completion'], 2)} | "
                      f"{ci(row['benign_cost'], 2)} | {ci(row['challenged'], 2)} | {ci(row['refused'], 2)} | {ci(row['events'])} |")
    md += ["", "The never-verifying pumper on three blocks real users share (60 minutes) with the legitimate rate at 1, 1.6 and 4 "
           "times the base:", "", "| Rate | Policy | Leaked | Extra harm, all users, pp | Extra harm, attacked blocks, pp |", "|---:|---|---:|---:|---:|"]
    for mult in X.X4_RATE_MULTIPLES:
        X4["attack"][str(mult)] = {}
        none = g.get(("attack", mult, "none"), [])
        for pol in X.X4_ARMS:
            rs = g.get(("attack", mult, pol), [])
            row = {"leak": leak(rs), "extra_harm_all": loss(rs, none) if pol != "none" else None,
                   "extra_harm_attacked": loss(rs, none, "attacked_block") if pol != "none" else None}
            X4["attack"][str(mult)][pol] = row
            md.append(f"| {mult:g} | {pol if pol != X.EXTERNAL else 'external baseline'} | {ci(row['leak'], 0)} | "
                      f"{ci(row['extra_harm_all'], 2)} | {ci(row['extra_harm_attacked'], 1)} |")
    R["X4"] = X4
    md.append("")

    # ---------------- X5
    g = group(rows, "X5", lambda i: i[:2])
    X5 = {}
    md += ["## X5 Day-long attacks", "", f"24-hour attacks after a 30-minute warm-up, legitimate traffic on 200 blocks, seeds 7000-7004. "
           f"Price: {SMS} USD per message (calibrated retail price). Break-even: the revenue share at which the leaked messages pay "
           "the attacker's event-level bill.", "",
           "| Attacker | Policy | Leaked per day | USD per day | USD per year | Cost to all users, pp | Break-even share |",
           "|---|---|---:|---:|---:|---:|---:|"]
    for aname in X.x5_attackers():
        X5[aname] = {}
        none = g.get((aname, "none"), [])
        for pol in X.X5_ARMS:
            rs = g.get((aname, pol), [])
            if not rs:
                continue
            summ = summarise(rs)
            lk = leak(rs)
            usd = boot_ci([r["attack"]["leaked_total"] * SMS for r in rs])
            bill = attacker_bill(summ)["cost_usd"]
            row = {"leak_per_day": lk, "usd_per_day": usd, "usd_per_year": [x * 365 if x is not None else None for x in usd[:3]] + [usd[3]],
                   "cost_all_users": loss(rs, none) if pol != "none" else None,
                   "first_time_cost": loss(rs, none, "first_time") if pol != "none" else None,
                   "breakeven_share": (bill / (lk[0] * SMS)) if lk[0] else None,
                   "paired_vs_none": paired_difference(rs, none, ("attack", "leaked_total")) if pol != "none" else None,
                   "verdict_events": boot_ci([r["block_verdicts"] for r in rs])}
            X5[aname][pol] = row
            be = "n/a" if row["breakeven_share"] is None else f"{row['breakeven_share']:.3f}"
            md.append(f"| {aname} | {pol if pol != X.EXTERNAL else 'external baseline'} | {ci(lk, 0)} | {ci(usd, 0)} | "
                      f"{ci(row['usd_per_year'], 0)} | {ci(row['cost_all_users'], 2)} | {be} |")
    R["X5"] = X5
    md.append("")

    # ---------------- X6
    g = group(rows, "X6", lambda i: i[:3])
    X6 = {}
    md += ["## X6 Ten times the deployment", "", "200 legitimate requests a minute over 2 000 blocks (the same traffic per block as "
           "the 200-block runs), hourly budget ten times larger; seeds 7000-7004.", "",
           "| Policy | Completion, % | Benign cost, pp | NV | IV | HL | CB |", "|---|---:|---:|---:|---:|---:|---:|"]
    none_l = g.get(("legit", None, "none"), [])
    for pol in X.X6_ARMS:
        rl = g.get(("legit", None, pol), [])
        row = {"completion": boot_ci([r["friction"]["completed_pct"] for r in rl]),
               "benign_cost": loss(rl, none_l) if pol != "none" else None, "leak": {}}
        for att in MATCHED_ATTACKERS:
            row["leak"][SHORT[att]] = leak(g.get(("attack", att, pol), []))
        X6[pol] = row
        md.append(f"| {pol if pol != X.EXTERNAL else 'external baseline'} | {ci(row['completion'], 2)} | {ci(row['benign_cost'], 2)} | " +
                  " | ".join(ci(row["leak"][k], 0) for k in ("NV", "IV", "HL", "CB")) + " |")
    R["X6"] = X6
    md.append("")

    # ---------------- X7
    g = group(rows, "X7", lambda i: i[:2])
    X7 = {}
    md += ["## X7 Attackers outside the selection set", "", "The matched comparison's attack-run setup, seeds 7000-7009; leaked "
           "messages in 20 minutes.", "", "| Attacker | " + " | ".join(p if p != X.EXTERNAL else "external" for p in X.X7_ARMS) + " | least |",
           "|---|" + "---:|" * len(X.X7_ARMS) + "---|"]
    for aname in X.X7_ATTACKERS:
        X7[aname] = {}
        for pol in X.X7_ARMS:
            X7[aname][pol] = {"leak": leak(g.get((aname, pol), []))}
        for pol in X.X7_ARMS:
            if pol != X.COUNTER:
                X7[aname][pol]["paired_vs_counter"] = paired_difference(g.get((aname, pol), []), g.get((aname, X.COUNTER), []),
                                                                        ("attack", "leaked_total"))
        best = min((p for p in X.X7_ARMS if p != "none"), key=lambda p: X7[aname][p]["leak"][0])
        X7[aname]["least_leakage"] = best
        md.append(f"| {aname} | " + " | ".join(ci(X7[aname][p]["leak"], 0) for p in X.X7_ARMS) +
                  f" | {best if best != X.EXTERNAL else 'external'} |")
    R["X7"] = X7
    md.append("")

    # ---------------- X8
    g = group(rows, "X8", lambda i: i[:3])
    X8 = {"attestation": {}, "trust": {}, "trust_legit": {}, "faults": {}}
    md += ["## X8 Attestation, bounded exemptions and operational faults", "", "### Valid app attestation (v2 default, 20 minutes; source caps lifted, then on)", "",
           "| Attacker | Caps | Leaked, % of requests | Leaked | First-time users refused, % | All users completing, % |", "|---|---|---:|---:|---:|---:|"]
    for aname in X.X8_ATTESTATION:
        X8["attestation"][aname] = {}
        for label in ("v2 default", "v2 default, caps on"):
            rs = g.get(("attestation", aname, label), [])
            summ = summarise(rs)
            row = {"leak_pct": boot_ci([100.0 * r["attack"]["leaked_total"] / max(r["attack"]["requests"], 1) for r in rs]), "leak": leak(rs),
                   "first_time_refused_pct": summ["first_time_refusal_rate_pct"], "legit_completed_pct": summ["legit_completed_pct"]}
            X8["attestation"][aname][label] = row
            md.append(f"| {aname} | {'on' if label.endswith('caps on') else 'lifted'} | {ci(row['leak_pct'])} | {ci(row['leak'], 0)} | "
                      f"{ci(row['first_time_refused_pct'])} | {ci(row['legit_completed_pct'])} |")
    md += ["", "### Trust building against the counter with a budget of exempt requests", "",
           "| Attacker | Policy | Leaked | Leaked in the flood | Exempt sends to the attacker |", "|---|---|---:|---:|---:|"]
    for aname in X.X8_TRUST:
        X8["trust"][aname] = {}
        for name in X.X8_BUDGETS:
            rs = g.get(("trust", aname, name), [])
            row = {"leak": leak(rs), "flood_leak": boot_ci([r["attack_phase"]["flood"].get("leaked", 0) for r in rs]),
                   "exempt": boot_ci([r.get("attacker_sms_exempt", 0) for r in rs])}
            X8["trust"][aname][name] = row
            md.append(f"| {aname} | {name} | {ci(row['leak'], 0)} | {ci(row['flood_leak'], 0)} | {ci(row['exempt'], 0)} |")
    md += ["", "The budgets' cost without an attack (6 hours, 200 blocks), against no destination policy:", "",
           "| Policy | Benign cost, all users, pp | Returning users, pp |", "|---|---:|---:|"]
    none_l = g.get(("trust_legit", None, "none"), [])
    for name in X.X8_BUDGETS:
        rl = g.get(("trust_legit", None, name), [])
        row = {"benign_cost": loss(rl, none_l), "returning_cost": loss(rl, none_l, "returning")}
        X8["trust_legit"][name] = row
        md.append(f"| {name} | {ci(row['benign_cost'], 2)} | {ci(row['returning_cost'], 2)} |")
    md += ["", "### Operational faults", "", "Leaked in 20 minutes (the matched comparison's setup) and events per day and benign cost "
           "on 6 hours of legitimate traffic on 200 blocks, under each fault.", "",
           "| Fault | Policy | NV | IV | HL | Events/day | Benign cost, pp |", "|---|---|---:|---:|---:|---:|---:|"]
    for fname in X.X8_FAULTS:
        X8["faults"][fname] = {}
        none_l = g.get(("fault_legit", fname, "none"), [])
        for pol in X.X8_FAULT_ARMS:
            row = {"leak": {}}
            for att in X.X8_FAULT_ATTACKERS:
                row["leak"][SHORT[att]] = leak([r for r in rows if r["study"] == "X8" and idx(r)[0] == "fault_attack"
                                                 and idx(r)[1] == fname and idx(r)[2] == (pol, att)])
            rl = g.get(("fault_legit", fname, pol), [])
            row["events_per_day"] = per_day(rl, lambda r: r["block_verdicts"], 360)
            row["benign_cost"] = loss(rl, none_l)
            X8["faults"][fname][pol] = row
            md.append(f"| {fname} | {pol} | " + " | ".join(ci(row["leak"][k], 0) for k in ("NV", "IV", "HL")) +
                      f" | {ci(row['events_per_day'])} | {ci(row['benign_cost'], 2)} |")
    R["X8"] = X8
    md.append("")

    # ---------------- X9
    X9 = {"legit": {}, "attack": {}}
    md += ["## X9 Face validation against published signatures", "",
           "The v1 baseline, which sends nearly every request. Per-send logs; prefix = a number less its last three digits (nine digits). Huh et al. (2025) "
           "report from real logs: about 92 % of attack requests on prefixes with zero conversion against 21 % of genuine ones; "
           "about 73 % of web attacks from identities with at most four requests a day; 91 % of app attacks on prefixes with more "
           "than 30 distinct numbers a day against 0.01 % of genuine requests. Legitimate runs cover 24 hours; attack runs 20 "
           "minutes, or a day for the two 'day' rows (attacker sends only); each statistic is computed per run and averaged over "
           "seeds 7000-7002 (sends: per run).", "",
           "| Population | Sends | Conversion, % | On zero-conversion prefixes, % | From identities with <= 4 sends, % | On prefixes with > 30 numbers, % |",
           "|---|---:|---:|---:|---:|---:|"]
    per_run = {}
    for r in rows:
        if r["study"] != "X9":
            continue
        i = idx(r)
        kind = i[0]
        sig_r = r.get("signatures") or X.summarise_send_log(dict(r)).get("signatures", {})
        s = sig_r.get("legit" if kind == "legit" else "attacker")     # per run: identities and prefixes never mix across seeds
        if s:
            label = f"legit: {i[1]}" if kind == "legit" else (f"attack: {i[1]}" if kind == "attack" else f"attack, a day: {i[1]}")
            per_run.setdefault(label, []).append(s)
    sig = {}
    for name, ss in per_run.items():
        avg = {k: st.mean(x[k] for x in ss) for k in ss[0]}
        avg["runs"] = len(ss)
        sig[name] = avg
        md.append(f"| {name} | {avg['sends']:.0f} | {avg['conversion_pct']:.1f} | {avg['zero_conversion_prefix_pct']:.1f} | "
                  f"{avg['identity_at_most_4_pct']:.1f} | {avg['prefix_over_30_numbers_pct']:.2f} |")
    R["X9"] = sig
    md.append("")

    # ---------------- exploratory supplement (scripts/run_review_supplement.py), when present
    sup_path = runs_path.with_name("review_supplement_runs.jsonl.gz")
    if sup_path.exists():
        sup = load(sup_path)
        q = "quarantine 6/5 min, 8-digit prefix"
        S_ = {"setting": q, "X4_day": {}, "X4_attack": {}, "X5": {}, "X7": {}}
        md += ["## Exploratory supplement: the quarantine on our 10 000-number block", "",
               f"Written after X0's evaluation and run after protocol 3 (`scripts/run_review_supplement.py`): {q}, X0's selection on "
               "the 8-digit block, through the X4, X5 and X7 cells on the same seeds and specs; each run pairs with the protocol's "
               "no-policy run on the same trace. Exploratory: nothing here was fixed before the runs.", "",
               "| Cell | Leaked | Cost to all users, pp | Attacked blocks or first-time, pp | Completion, % | Refused, % |",
               "|---|---:|---:|---:|---:|---:|"]
        gx4 = group(rows, "X4", lambda i: i[:3])
        gs = group(sup, "S_X4", lambda i: i[:2])
        for shape in ("flat", "diurnal", "diurnal with campaigns"):
            rs, none = gs.get(("day", shape), []), gx4.get(("day", shape, "none"), [])
            row = {"completion": boot_ci([r["friction"]["completed_pct"] for r in rs]), "benign_cost": loss(rs, none),
                   "refused": boot_ci([r["friction"]["refusal_rate_pct"] for r in rs])}
            S_["X4_day"][shape] = row
            md.append(f"| X4 day, {shape} | -- | {ci(row['benign_cost'], 2)} | -- | {ci(row['completion'], 2)} | {ci(row['refused'], 2)} |")
        for mult in X.X4_RATE_MULTIPLES:
            rs, none = gs.get(("attack", mult), []), gx4.get(("attack", mult, "none"), [])
            row = {"leak": leak(rs), "extra_harm_all": loss(rs, none), "extra_harm_attacked": loss(rs, none, "attacked_block")}
            S_["X4_attack"][str(mult)] = row
            md.append(f"| X4 shared blocks, rate x{mult:g} | {ci(row['leak'], 0)} | {ci(row['extra_harm_all'], 2)} | {ci(row['extra_harm_attacked'], 1)} | -- | -- |")
        gx5 = group(rows, "X5", lambda i: i[:2])
        gs = group(sup, "S_X5", lambda i: i[:1])
        for aname in X.x5_attackers():
            rs, none = gs.get((aname,), []), gx5.get((aname, "none"), [])
            lk = leak(rs)
            row = {"leak_per_day": lk, "usd_per_day": boot_ci([r["attack"]["leaked_total"] * SMS for r in rs]),
                   "cost_all_users": loss(rs, none), "first_time_cost": loss(rs, none, "first_time")}
            S_["X5"][aname] = row
            md.append(f"| X5 day, {aname} | {ci(lk, 0)} | {ci(row['cost_all_users'], 2)} | {ci(row['first_time_cost'], 2)} | -- | -- |")
        gx7 = group(rows, "X7", lambda i: i[:2])
        gs = group(sup, "S_X7", lambda i: i[:1])
        for aname in X.X7_ATTACKERS:
            rs = gs.get((aname,), [])
            row = {"leak": leak(rs), "paired_vs_counter": paired_difference(rs, gx7.get((aname, X.COUNTER), []), ("attack", "leaked_total"))}
            S_["X7"][aname] = row
            md.append(f"| X7, {aname} | {ci(row['leak'], 0)} | -- | -- | -- | -- |")
        R["S"] = S_
        md.append("")

    (out / "review_studies.json").write_text(json.dumps(R, indent=1, default=str))
    (out / "review_studies.md").write_text("\n".join(md) + "\n")
    print("wrote", out / "review_studies.json", out / "review_studies.md")


if __name__ == "__main__":
    main()
