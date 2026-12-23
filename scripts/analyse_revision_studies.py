#!/usr/bin/env python3
"""Turn the recorded runs of the revision studies (config/revision_protocol.json) into results/revision_studies.{json,md}.

    python3 scripts/analyse_revision_studies.py [--runs results]

Reads results/revision_studies_runs.jsonl.gz, results/revision_selection.json and, for the day-long attack and the unseen
attackers, the recorded rows of protocol 3 (results/review_studies.json and its runs). Deterministic."""
import argparse
import collections
import gzip
import json
import pathlib
import statistics as st
import sys

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from otp_guard.evaluation import revision_study as V                                  # noqa: E402
from otp_guard.evaluation.runner import MATCHED_ATTACKERS                             # noqa: E402
from otp_guard.evaluation.sim import unbits                                           # noqa: E402
from otp_guard.evaluation.stats import boot_ci                                        # noqa: E402

A = list(MATCHED_ATTACKERS)
SHORT = dict(zip(A, ("NV", "IV", "HL", "CB")))
LEVELS = [0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0, 1.5, 2.0]


def ci(v):
    m, lo, hi, n = boot_ci(v)
    return {"mean": m, "lo": lo, "hi": hi, "n": n}


def f(c, d=0, sign=False):
    s = "+" if sign else ""
    return f"{c['mean']:{s},.{d}f} [{c['lo']:{s},.{d}f}, {c['hi']:{s},.{d}f}]"


def load(path):
    out = collections.defaultdict(dict)
    with gzip.open(path, "rt") as fh:
        for line in fh:
            r = json.loads(line)
            out[r["study"]][tuple(r["index"])] = r
    return out


leaked = lambda r: r["attack"]["leaked_total"]                                        # noqa: E731


# ---------------------------------------------------------------- V1
def calibration(R, sel):
    """Every setting on the same screening seeds (three attack seeds, one benign day); the finalists also on all tuning seeds."""
    table, final = sel["screening_table"], sel["confirmed_table"]
    out = {"settings": {}, "frontier": {}, "leave_one_out": {}, "selected": sel["selected"], "finalists": sel["finalists"]}
    for n, v in table.items():
        out["settings"][n] = {"family": V.family_of(n), "description": sel["descriptions"][n], **v, "confirmed": final.get(n)}
    for fam in V.FAMILIES:
        mine = {n: v for n, v in table.items() if V.family_of(n) == fam}
        out["frontier"][fam] = [{"level": lv, "sum": min((v["sum"] for v in mine.values() if v["cost"] <= lv), default=None),
                                 "setting": min((n for n, v in mine.items() if v["cost"] <= lv), key=lambda n: mine[n]["sum"], default=None)}
                                for lv in LEVELS]
        out["frontier"][fam + ": range"] = {"cost": [min(v["cost"] for v in mine.values()), max(v["cost"] for v in mine.values())],
                                            "sum": [min(v["sum"] for v in mine.values()), max(v["sum"] for v in mine.values())],
                                            "settings": len(mine), "within_main": sum(v["cost"] <= 0.5 for v in mine.values()),
                                            "within_strict": sum(v["cost"] <= 0.1 for v in mine.values())}
        loo, full = {}, V.rank(table, fam, 0.5)[0]
        for a in A:
            pick = V.rank(table, fam, 0.5, [x for x in A if x != a])[0]
            loo[SHORT[a]] = {"setting": pick, "description": sel["descriptions"][pick], "leaks_to_left_out": table[pick]["leak"][a],
                             "setting_with_all": full, "with_all_leaks": table[full]["leak"][a]}
        out["leave_one_out"][fam] = loo
    out["dominance"] = {}
    for lv in (0.1, 0.5):
        fams = {fam: [v["sum"] for n, v in table.items() if V.family_of(n) == fam and v["cost"] <= lv] for fam in V.FAMILIES}
        out["dominance"][str(lv)] = {"best_sum": {k: min(v) for k, v in fams.items()}, "settings_within": {k: len(v) for k, v in fams.items()},
                                     "counters_below_best_tests": sum(x < min(fams["tests"]) for x in fams["counter"]),
                                     "tests_below_worst_counter": sum(x < max(fams["counter"]) for x in fams["tests"])}
    return out


# ---------------------------------------------------------------- V2
def principal(R, sel):
    P = R["V2_principal"]
    names = [n for n in dict.fromkeys(k[1] for k in P) if n != "none"]
    seeds = sorted({k[3] for k in P if k[0] == "attack"})
    bseeds = sorted({k[3] for k in P if k[0] == "benign"})
    L = {n: {a: np.array([leaked(P[("attack", n, a, s)]) for s in seeds], float) for a in A} for n in names}
    S = {n: sum(L[n][a] for a in A) for n in names}
    none = {s: P[("benign", "none", None, s)] for s in bseeds}
    out = {"attack_seeds": len(seeds), "benign_seeds": len(bseeds), "settings": {}, "none": {}}

    def service(rs):
        return {"completed_pct": ci([r["friction"]["completed_pct"] for r in rs]), "challenged_pct": ci([r["friction"]["challenge_rate_pct"] for r in rs]),
                "refused_pct": ci([r["friction"]["refusal_rate_pct"] for r in rs]), "events_per_day": ci([r["block_verdicts"] for r in rs])}
    out["none"] = service(list(none.values()))
    default = V.DEFAULT_SETTING
    for n in names:
        rs = [P[("benign", n, None, s)] for s in bseeds]
        out["settings"][n] = {"description": V.describe(n), "family": V.family_of(n), "leaked": {SHORT[a]: ci(L[n][a]) for a in A}, "sum": ci(S[n]),
                              "benign_cost": ci([V.attributable_loss_pct(r, none[r["spec"]["seed"]]) for r in rs]), **service(rs),
                              "minus_counter": {**{SHORT[a]: ci(L[n][a] - L[V.COUNTER][a]) for a in A}, "sum": ci(S[n] - S[V.COUNTER])},
                              "minus_default": {**{SHORT[a]: ci(L[n][a] - L[default][a]) for a in A}, "sum": ci(S[n] - S[default])}}
    # convergence over random subsets of the seeds
    rng = np.random.default_rng(20261223)
    order = sorted(names, key=lambda n: S[n].mean())
    ns = [3, 5, 10, 15, 20, 30, 40, 50]
    ns = [k for k in ns if k <= len(seeds)]
    M = np.array([S[n] for n in order])                                                # settings x seeds, best first
    conv = {"order": order, "n": ns, "half_width_pct": {n: {} for n in names}, "half_width": {n: {} for n in names}, "p_same_ranking": {}, "p_same_best": {},
            "p_pairs": {}, "pair_difference": [ci(M[i + 1] - M[i]) for i in range(len(order) - 1)]}
    for k in ns:
        idx = np.array([rng.choice(len(seeds), size=k, replace=False) for _ in range(2000)]) if k < len(seeds) else np.arange(len(seeds))[None, :]
        means = M[:, idx].mean(axis=2)                                                 # settings x draws
        conv["p_same_ranking"][k] = float(np.mean(np.all(np.diff(means, axis=0) > 0, axis=0)))
        conv["p_same_best"][k] = float(np.mean(means.argmin(axis=0) == 0))
        conv["p_pairs"][k] = [float(np.mean(means[i + 1] > means[i])) for i in range(len(order) - 1)]
        for n in names:
            hw = [np.std(S[n][ix], ddof=1) * 1.96 / np.sqrt(k) for ix in idx[:400]]
            conv["half_width"][n][k] = float(np.mean(hw)); conv["half_width_pct"][n][k] = float(100 * np.mean(hw) / S[n].mean())
    conv["half_width_by_attacker"] = {n: {SHORT[a]: {k: float(1.96 * L[n][a].std(ddof=1) / np.sqrt(k)) for k in ns} for a in A} for n in names}
    out["convergence"] = conv
    # does the tuning rule pick the same setting on subsets of the finalists' tuning seeds?
    stab = {}
    both = {**R["V1_screening"], **R["V1_refinement"], **R["V1_confirmation"]}
    for fam in V.FAMILIES:
        fin = sel["finalists"][fam]
        ok = [n for n in fin if sel["confirmed_table"][n]["cost"] <= 0.5]
        ts = sorted({k[3] for k in both if k[0] == "attack" and k[1] == ok[0]}) if ok else []
        T = np.array([[sum(leaked(both[("attack", n, a, s)]) for a in A) for s in ts] for n in ok], float)
        best = T.mean(axis=1).argmin() if len(ok) else None
        row = {"finalists_within_level": ok, "seeds": len(ts), "p_same_choice": {}}
        for k in (1, 2, 3, 5, 7, len(ts)):
            if len(ok) and k <= len(ts):
                idx = np.array([rng.choice(len(ts), size=k, replace=False) for _ in range(2000)])
                row["p_same_choice"][k] = float(np.mean(T[:, idx].mean(axis=2).argmin(axis=0) == best))
        stab[fam] = row
    out["selection_stability"] = stab
    # the recorded ten-seed estimates beside the new ones
    ev = json.loads((ROOT / "results" / "evaluation.json").read_text())["matched"]["attack"]
    rv = json.loads((ROOT / "results" / "review_studies.json").read_text())["X0"]["evaluation"]
    out["ten_seed_estimates"] = {n: ({SHORT[a]: ev[n][a]["leaked_total"] for a in A} if n in ev else None) for n in names}
    out["_external_raw_keys"] = list(rv)[:12]
    return out


# ---------------------------------------------------------------- V2 unseen, V3, V5
def unseen(R):
    out = collections.defaultdict(dict)
    by = collections.defaultdict(list)
    for (a, n, s), r in R["V2_unseen"].items():
        by[(a, n)].append(leaked(r))
    for (a, n), v in by.items():
        out[a][n] = ci(v)
    return dict(out)


def variants(R, sel):
    P = R["V3_variants"]
    names = [n for n in dict.fromkeys(k[1] for k in P)]
    out = {"tuning": sel["variants"]["table"], "chosen": sel["variants"]["chosen"], "evaluation": {}}
    for n in names:
        row = {"leaked": {}, "cost": {}, "refused": {}}
        for a in A + ["reuses numbers"]:
            v = [leaked(r) for k, r in P.items() if k[0] == "attack" and k[1] == n and k[2] == a]
            if v:
                row["leaked"][SHORT.get(a, a)] = ci(v)
        for shape in ("flat", "diurnal", "diurnal with campaigns"):
            rs = {k[3]: r for k, r in P.items() if k[0] == "benign" and k[1] == n and k[2] == shape}
            row["cost"][shape] = ci([V.attributable_loss_pct(r, P[("benign", "none", shape, s)]) for s, r in rs.items()])
            row["refused"][shape] = ci([r["friction"]["refusal_rate_pct"] for r in rs.values()])
        out["evaluation"][n] = row
    # paired differences of each option's completions against the form as run
    base = sel["variants"]["chosen"]["as run (fixed window, one threshold, sends)"]
    out["base"] = base
    return out


def reference(R, path):
    """The runs of scripts/run_revision_reference.py: no policy on the evaluation seeds, and the night variants attacked at noon."""
    if not path.exists():
        return None, {}
    by, camp = collections.defaultdict(dict), collections.defaultdict(dict)
    with gzip.open(path, "rt") as fh:
        for line in fh:
            r = json.loads(line)
            kind, name, a, s = r["index"]
            if kind == "campaign":
                camp[name][s] = r
            else:
                by[(kind, name, a)][s] = leaked(r)
    none = {k[3]: r for k, r in R["V4_harm"].items() if k[1] == "none" and k[2] == "campaign day, no attack"}
    camp_cost = {n: {"cost": ci([V.attributable_loss_pct(r, none[s]) for s, r in v.items()]), "refused_pct": ci([r["friction"]["refusal_rate_pct"] for r in v.values()]),
                     "challenged_pct": ci([r["friction"]["challenge_rate_pct"] for r in v.values()])} for n, v in camp.items()}
    ref = {"campaign_day": camp_cost, "leaked": {SHORT[a]: ci(list(by[("none", "none", a)].values())) for a in A},
           "sum": ci([sum(by[("none", "none", a)][s] for a in A) for s in sorted(by[("none", "none", A[0])])])}
    noon = collections.defaultdict(dict)
    for (kind, name, a), v in by.items():
        if kind == "noon":
            noon[name][SHORT.get(a, a)] = ci(list(v.values()))
    return ref, dict(noon)


def day_long(R):
    from otp_guard.evaluation.revision_study import X5_ARMS
    aname = "concentrated, verifies 60 % after 30 s"
    old = collections.defaultdict(dict)
    with gzip.open(ROOT / "results" / "review_studies_runs.jsonl.gz", "rt") as fh:
        for line in fh:
            r = json.loads(line)
            if r.get("study") == "X5" and r["index"][0] == aname:
                old[r["index"][1]][r["index"][2]] = r
    out = {"attacker": aname, "policies": {}}
    offered = []
    for pol in X5_ARMS:
        new = {k[2]: r for k, r in R["V5_day_long"].items() if k[1] == pol}
        o = {s: leaked(r) for s, r in old[pol].items()}
        nw = {s: leaked(r) for s, r in new.items()}
        out["policies"][pol] = {"protocol_3": ci(list(o.values())), "new": ci(list(nw.values())), "pooled": ci(list(o.values()) + list(nw.values())),
                                "per_seed": {**o, **nw}}
        if pol == "none":
            offered = [r["attack"]["requests"] for r in list(old[pol].values()) + list(new.values())]
    out["offered"] = ci(offered)
    return out


# ---------------------------------------------------------------- V4 the distribution of harm
def users(r):
    n = r["requests"]["n"]
    done, ret, wa = unbits(r["requests"]["completed"]), unbits(r["requests"]["returning"]), unbits(r["groups"]["whatsapp"])
    return n, done, ret, wa, r["groups"]["block_of"], r["groups"]["blocks"], set(r["groups"]["attacked"]), unbits(r["groups"]["challenged"])


GROUPS = [(b, c, w) for b in ("attacked", "other") for c in ("first-time", "returning") for w in ("WhatsApp", "no WhatsApp")]


def harm(R):
    P = R["V4_harm"]
    arms = list(dict.fromkeys(k[1] for k in P))
    cells = list(dict.fromkeys((k[0], k[2]) for k in P))
    seeds = {c: sorted({k[3] for k in P if (k[0], k[2]) == c}) for c in cells}
    ref_of = {"hour": "no attack", "day": "no attack"}
    out = {}
    pooled_cells = [("hour", "four pumpers", [("hour", a) for a in A])] + [(c[0], c[1], [c]) for c in cells if c[0] == "day" or c[1] == "no attack"] \
        + [("hour", a, [("hour", a)]) for a in A]
    for kind, label, members in pooled_cells:
        rows = {}
        attacked_run = label not in ("no attack", "campaign day, no attack")
        for arm in arms:
            per_seed, blocks_vs_none, blocks_vs_free = [], [], []
            comp = collections.defaultdict(lambda: [0, 0, 0, 0])                       # group -> users, completed, completed under none, completed attack-free
            seed_group = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0, 0]))
            leak, chal = [], [0, 0]
            for c in members:
                for s in seeds[c]:
                    r, r0 = P[(c[0], arm, c[1], s)], P[(c[0], "none", c[1], s)]
                    n, done, ret, wa, bo, blocks, att, ch = users(r)
                    done0 = unbits(r0["requests"]["completed"])
                    assert r["legit_workload_digest"] == r0["legit_workload_digest"]
                    rf = P[(c[0], arm, ref_of[c[0]], s)] if attacked_run else None
                    if rf is not None and rf["legit_workload_digest"] == r["legit_workload_digest"]:
                        donef = unbits(rf["requests"]["completed"])
                    else:
                        donef = None
                    leak.append((s, leaked(r)))
                    chal[0] += len(ch); chal[1] += n
                    per_seed.append((s, 100.0 * (len(done0) - len(done)) / n, 100.0 * (len(donef) - len(done)) / n if donef is not None else None))
                    bn, bl, blf = collections.Counter(bo), collections.Counter(), collections.Counter()
                    for i in range(n):
                        d, d0 = i in done, i in done0
                        bl[bo[i]] += d0 - d
                        if donef is not None:
                            blf[bo[i]] += (i in donef) - d
                        g = ("attacked" if bo[i] in att else "other", "returning" if i in ret else "first-time", "WhatsApp" if i in wa else "no WhatsApp")
                        x = comp[g]
                        x[0] += 1; x[1] += d; x[2] += d0; x[3] += (i in donef) if donef is not None else 0
                        y = seed_group[g][s]                                          # the attack types of a seed share their users
                        y[0] += 1; y[1] += d0 - d; y[2] += ((i in donef) - d) if donef is not None else 0
                    for b, k in bn.items():
                        blocks_vs_none.append((100.0 * bl[b] / k, k, bl[b], b in att))
                        blocks_vs_free.append((100.0 * blf[b] / k, k, blf[b], b in att))
            has_free = per_seed[0][2] is not None
            by_seed = lambda rows, j: [st.mean(r[j] for r in rows if r[0] == s) for s in dict.fromkeys(r[0] for r in rows)]        # noqa: E731
            row = {"leaked": ci(by_seed(leak, 1)), "all_vs_none": ci(by_seed(per_seed, 1)), "challenged_pct": 100.0 * chal[0] / chal[1],
                   "blocks": distribution(blocks_vs_none), "runs": len(per_seed)}
            if attacked_run:
                row["all_vs_attack_free"] = ci(by_seed(per_seed, 2)) if has_free else None
                row["blocks_vs_attack_free"] = distribution(blocks_vs_free) if has_free else None
            row["groups"] = {}
            for g in GROUPS:
                if comp[g][0] == 0:
                    continue
                u, d, d0, df = comp[g]
                row["groups"][" / ".join(g)] = {"users": u, "completed_pct": 100.0 * d / u, "loss_vs_none": group_ci(seed_group[g], 1),
                                                "loss_vs_attack_free": group_ci(seed_group[g], 2) if attacked_run and has_free else None}
            for key, name in (("loss_vs_none", "worst_group_vs_none"), ("loss_vs_attack_free", "worst_group_vs_attack_free")):
                cand = {g: v[key]["mean"] for g, v in row["groups"].items() if v[key] is not None and v["users"] >= 100}
                if cand:
                    w = max(cand, key=cand.get)
                    row[name] = {"group": w, "loss": row["groups"][w][key], "users": row["groups"][w]["users"]}
            rows[arm] = row
        out[f"{kind}: {label}"] = rows
    return out


def group_ci(per, j):
    """Loss of a group in points: ratio of sums, bootstrapped over seeds."""
    v = np.array([[x[0], x[j]] for x in per.values()], float)
    m = 100.0 * v[:, 1].sum() / v[:, 0].sum()
    if len(v) < 2:
        return {"mean": m, "lo": m, "hi": m, "n": len(v)}
    rng = np.random.default_rng(12345)
    b = v[rng.integers(0, len(v), size=(2000, len(v)))].sum(axis=1)
    q = 100.0 * b[:, 1] / b[:, 0]
    return {"mean": m, "lo": float(np.quantile(q, 0.025)), "hi": float(np.quantile(q, 0.975)), "n": len(v)}


def distribution(rows):
    """Blocks of all runs, each with its loss in points: how the loss is spread over them."""
    loss = np.array([r[0] for r in rows]); w = np.array([r[1] for r in rows], float); lost = np.array([r[2] for r in rows], float)
    att = np.array([r[3] for r in rows], bool)
    out = {"blocks": len(rows), "users_per_block": float(w.mean()), "mean_loss": float(100 * lost.sum() / w.sum()),
           "percentiles": [float(x) for x in np.percentile(loss, range(0, 101, 2))], "p95": float(np.quantile(loss, 0.95)), "p99": float(np.quantile(loss, 0.99)), "max": float(loss.max())}
    for t in (10, 25, 50):
        out[f"blocks_losing_{t}"] = float(100 * np.mean(loss >= t)); out[f"users_in_blocks_losing_{t}"] = float(100 * w[loss >= t].sum() / w.sum())
    pos = np.sort(np.clip(lost, 0, None))[::-1]
    k = max(1, int(round(0.05 * len(pos))))
    out["share_of_losses_in_worst_5pct"] = float(100 * pos[:k].sum() / pos.sum()) if pos.sum() else 0.0
    if att.any():
        out["attacked"] = {"blocks": int(att.sum()), "mean_loss": float(100 * lost[att].sum() / w[att].sum()), "max": float(loss[att].max()),
                           "blocks_losing_25": float(100 * np.mean(loss[att] >= 25)), "blocks_losing_50": float(100 * np.mean(loss[att] >= 50))}
        out["other"] = {"mean_loss": float(100 * lost[~att].sum() / w[~att].sum()), "max": float(loss[~att].max()),
                        "blocks_losing_25": float(100 * np.mean(loss[~att] >= 25))}
    return out


# ---------------------------------------------------------------- report
def report(D):
    o = ["# Revision studies (release 2.11.0)", "",
         "Under `config/revision_protocol.json`; runs in `revision_studies_runs.jsonl.gz`, selection in `revision_selection.json`. Leakage in messages per "
         "20-minute attack unless stated, costs in points of completion; brackets are 95 % bootstrap intervals over seeds and describe variation under the generator.", ""]
    c = D["calibration"]
    o += ["## V1 Equivalent calibration", "", "| Setting | Description | Benign cost | NV | IV | HL | CB | Sum | All tuning seeds: cost, sum |", "|---|---|---:|---:|---:|---:|---:|---:|---|"]
    for n, v in sorted(c["settings"].items(), key=lambda x: (x[1]["family"], x[1]["sum"])):
        mark = " **(selected, main)**" if n == c["selected"][v["family"]]["main"] else (" **(selected, strict)**" if n == c["selected"][v["family"]]["strict"] else "")
        o.append(f"| {n}{mark} | {v['description']} | {v['cost']:.2f} | " + " | ".join(f"{v['leak'][a]:.0f}" for a in A) + f" | {v['sum']:.0f} | " + (f"{v['confirmed']['cost']:.2f}, {v['confirmed']['sum']:.0f}" if v["confirmed"] else "") + " |")
    o += ["", "Least summed leakage by benign-cost level:", "", "| Level | " + " | ".join(V.FAMILIES) + " |", "|---:|" + "---:|" * len(V.FAMILIES)]
    for i, lv in enumerate(LEVELS):
        o.append(f"| {lv} | " + " | ".join("--" if c["frontier"][m][i]["sum"] is None else f"{c['frontier'][m][i]['sum']:.0f} ({c['frontier'][m][i]['setting']})" for m in V.FAMILIES) + " |")
    o += ["", "Leave one attacker out (rule applied without it):", "", "| Family | Left out | Chosen | Leaks to it | The setting chosen with all four leaks |", "|---|---|---|---:|---:|"]
    for fam, d in c["leave_one_out"].items():
        for a, v in d.items():
            o.append(f"| {fam} | {a} | {v['description']} | {v['leaks_to_left_out']:.0f} | {v['with_all_leaks']:.0f} |")
    p = D["principal"]
    o += ["", f"## V2 Principal comparison ({p['attack_seeds']} attack seeds, {p['benign_seeds']} benign days)", "",
          "| Setting | NV | IV | HL | CB | Sum | Benign cost | Completed % | Challenged % | Refused % | Events/day |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for n, v in p["settings"].items():
        o.append(f"| {n}: {v['description']} | " + " | ".join(f(v["leaked"][a]) for a in SHORT.values()) + f" | {f(v['sum'])} | {f(v['benign_cost'], 2)} | {f(v['completed_pct'], 2)} | "
                 f"{f(v['challenged_pct'], 2)} | {f(v['refused_pct'], 2)} | {f(v['events_per_day'], 1)} |")
    o += ["", "Paired differences against the frozen counter (positive: leaks more):", "", "| Setting | NV | IV | HL | CB | Sum |", "|---|---:|---:|---:|---:|---:|"]
    for n, v in p["settings"].items():
        o.append(f"| {n} | " + " | ".join(f(v["minus_counter"][a], 0, True) for a in list(SHORT.values()) + ["sum"]) + " |")
    k = p["convergence"]
    o += ["", "Convergence: mean half-width of the 95 % interval of the summed leakage, % of its mean; and the chance that n seeds give the ranking of all 50", "",
          "| n | " + " | ".join(k["order"]) + " | same ranking | same best |", "|---:|" + "---:|" * (len(k["order"]) + 2)]
    for n in k["n"]:
        o.append(f"| {n} | " + " | ".join(f"{k['half_width_pct'][m][n]:.1f}" for m in k["order"]) + f" | {k['p_same_ranking'][n]:.3f} | {k['p_same_best'][n]:.3f} |")
    o += ["", "Neighbours in the ranking, difference in summed leakage (50 seeds) and the chance that n seeds give their order:", ""]
    for i, d in enumerate(k["pair_difference"]):
        o.append(f"- {k['order'][i]} < {k['order'][i + 1]}: {f(d, 0, True)}; " + ", ".join(f"n={n} {k['p_pairs'][n][i]:.3f}" for n in k["n"]))
    o += ["", "Selection stability (chance that n of the finalists' tuning seeds choose the same setting):", ""]
    for fam, v in p["selection_stability"].items():
        o.append(f"- {fam}: {len(v['finalists_within_level'])} finalists within the level; " + ", ".join(f"{a} seeds {b:.2f}" for a, b in v["p_same_choice"].items()))
    o += ["", "## V2 Unseen attackers, calibrated settings", "", "| Attacker | " + " | ".join(next(iter(D["unseen"].values()), {})) + " |", "|---|" + "---:|" * len(next(iter(D["unseen"].values()), {}))]
    for a, row in D["unseen"].items():
        o.append(f"| {a} | " + " | ".join(f(v) for v in row.values()) + " |")
    v = D["variants"]
    o += ["", "## V3 The published quarantine's options", "", "Tuning: " + "; ".join(f"{n}: cost {t['cost']:.2f}, sum {t['sum']:.0f}" for n, t in v["tuning"].items()), "",
          "| Option | NV | IV | HL | CB | Reuses numbers | Cost, flat | Cost, diurnal | Cost, campaigns | Refused %, campaigns |", "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for n, r in v["evaluation"].items():
        o.append(f"| {n} | " + " | ".join(f(r["leaked"][a]) if a in r["leaked"] else "--" for a in ("NV", "IV", "HL", "CB", "reuses numbers")) + " | "
                 + " | ".join(f(r["cost"][s], 2) for s in r["cost"]) + f" | {f(r['refused']['diurnal with campaigns'], 1)} |")
    for n, r in v["evaluation"].items():
        if "leaked_at_noon" in r:
            o += ["", f"{n}, attacked at local noon instead of midnight (runs outside the protocol): " + ", ".join(f"{a} {f(x)}" for a, x in r["leaked_at_noon"].items())]
    if D.get("reference"):
        o += ["", "No destination policy on the 50 evaluation seeds (runs outside the protocol): " + ", ".join(f"{a} {f(x)}" for a, x in D["reference"]["leaked"].items())
              + f"; sum {f(D['reference']['sum'])}."]
        o += ["", "Campaign day for the settings that the calibration added (runs outside the protocol): " + "; ".join(
            f"{n}: cost {f(x['cost'], 2)}, refused {f(x['refused_pct'], 1)} %, challenged {f(x['challenged_pct'], 1)} %" for n, x in D["reference"]["campaign_day"].items()) + "."]
    o += ["", "## V4 Who bears the harm", ""]
    for cell, rows in D["harm"].items():
        o += [f"### {cell}", "", "| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---|---|"]
        for arm, r in rows.items():
            b = r["blocks"]
            wg, wf = r.get("worst_group_vs_none"), r.get("worst_group_vs_attack_free")
            o.append(f"| {arm} | {f(r['leaked'])} | {f(r['all_vs_none'], 2)} | " + (f"{b['attacked']['mean_loss']:.1f}" if "attacked" in b else "--") + " | "
                     + (f"{b['other']['mean_loss']:.2f}" if "other" in b else "--") + f" | {b['blocks_losing_10']:.1f} / {b['blocks_losing_25']:.1f} / {b['blocks_losing_50']:.1f} | {b['max']:.0f} | "
                     f"{b['share_of_losses_in_worst_5pct']:.0f} | " + (f"{wg['group']} {f(wg['loss'], 1)}" if wg else "--") + " | " + (f"{wf['group']} {f(wf['loss'], 1)}" if wf else "--") + " |")
        o.append("")
        o += ["| Policy | " + " | ".join(next(iter(rows.values()))["groups"]) + " |", "|---|" + "---:|" * len(next(iter(rows.values()))["groups"])]
        for arm, r in rows.items():
            o.append(f"| {arm} | " + " | ".join(f"{g['completed_pct']:.1f} ({g['loss_vs_none']['mean']:+.1f}" + (f"; {g['loss_vs_attack_free']['mean']:+.1f}" if g["loss_vs_attack_free"] else "") + ")" for g in r["groups"].values()) + " |")
        o += ["", "Completion % (points lost against no policy; points lost against the attack-free run).", ""]
    d = D["day_long"]
    o += ["## V5 The day-long attack of the human-like carrier", "", "| Policy | Protocol 3 (5 seeds) | New (5 seeds) | Pooled (10) |", "|---|---:|---:|---:|"]
    for n, r in d["policies"].items():
        o.append(f"| {n} | {f(r['protocol_3'])} | {f(r['new'])} | {f(r['pooled'])} |")
    o += ["", f"Offered: {f(d['offered'])} requests a day.", ""]
    return "\n".join(o) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default=str(ROOT / "results"))
    a = ap.parse_args()
    d = pathlib.Path(a.runs)
    R = load(d / "revision_studies_runs.jsonl.gz")
    sel = json.loads((d / "revision_selection.json").read_text())
    V.register([(n, u) for n, u in sel["points"].items()])
    D = {"meta": sel["meta"], "calibration": calibration(R, sel), "principal": principal(R, sel), "unseen": unseen(R), "variants": variants(R, sel),
         "harm": harm(R), "day_long": day_long(R)}
    D["reference"], noon = reference(R, d / "revision_reference_runs.jsonl.gz")
    for n, v in noon.items():
        D["variants"]["evaluation"][n]["leaked_at_noon"] = v
    (d / "revision_studies.json").write_text(json.dumps(D, indent=1, default=float) + "\n")
    (d / "revision_studies.md").write_text(report(D))
    print("wrote", d / "revision_studies.md")


if __name__ == "__main__":
    main()
