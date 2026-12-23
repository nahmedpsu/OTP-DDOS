"""The revision studies of release 2.11.0 (config/revision_protocol.json), after the first review at Future Internet.

V1 equivalent calibration: each policy family (sequential tests, counter, quarantine) gets the same number of settings
   drawn from its whole parameter space, the same local refinement, the same tuning seeds, traffic, attackers and rule;
V2 the principal comparison on 50 seeds that no earlier study used, for the frozen and the newly calibrated settings,
   and the convergence of its estimates and rankings;
V3 the parts of the published quarantine that 2.10.0 simplified: rolling windows, distinct recipients, day and night;
V4 the distribution of harm over destination blocks and groups of users;
V5 more seeds for the day-long attack whose estimate varied most.

Builders return (specs, index) like review_study.study_*."""
import json
import math
import pathlib
import random
import statistics as st
from dataclasses import replace

from .review_study import (BOTH, COUNTER, DAILY, SEQ_BEST, X5_ARMS, X7_ATTACKERS, dense_attack, legit, legit_only, mc_attack,
                           policy as _policy, quarantine_name, set_external, shape_bursts, x5_attackers)
from .runner import DEFAULT_SETTING, MATCHED_ATTACKERS, PUMPING_ATTACKERS, _COUNTER_FEATS, _NO_TESTS, randomised
from ..config import ALL_FEATURES
from .sim import SimSpec, LegitSpec

PROTOCOL_PATH = pathlib.Path(__file__).resolve().parents[3] / "config" / "revision_protocol.json"
VP = json.loads(PROTOCOL_PATH.read_text())
CAL = VP["calibration"]
SD = VP["seeds"]


def seeds(name, n=None):
    lo, hi = SD[name]
    out = list(range(lo, hi + 1))
    return out if n is None else out[:n]


Q9, Q8 = quarantine_name(2, 9), quarantine_name(6, 8)
set_external(Q9)                                         # the selection recorded in results/review_selection.json
FROZEN = {"tests": [DEFAULT_SETTING, SEQ_BEST], "counter": [COUNTER, DAILY], "quarantine": [Q9, Q8]}
FAMILIES = list(FROZEN)
DAY = 24 * 60
MIDNIGHT = 6400                                          # the simulated clock starts at 22:13:20; this makes it local midnight


# ---------------------------------------------------------------- V1 settings
def _log(lo, hi, u):
    return math.exp(math.log(lo) + u * (math.log(hi) - math.log(lo)))


HOLDS = [3600, 6 * 3600, 24 * 3600]


def _pick(options, u):
    return options[min(int(u * len(options)), len(options) - 1)]


def decode(family, u):
    """(cfg overrides, SimSpec keywords, description) of a point u of the unit cube of the family's parameter space."""
    if family == "tests":
        t, c, pl, pa = _log(30, 10000, u[0]), 2 * u[1], 0.55 + 0.40 * u[2], 0.02 + 0.38 * u[3]
        fast, qa_u, hold = _log(2, 60, u[4]), u[5], _pick(HOLDS, u[6])
        cfg = {"sprt_threshold": round(t, 1), "block_credit_thresholds": round(c, 2), "sprt_legit_conversion": round(pl, 3),
               "sprt_attack_conversion": round(pa, 3), "sprt_fast_seconds": round(fast, 1), "block_verdict_ttl": hold}
        ql = _legit_fast(cfg["sprt_fast_seconds"])                      # measured on the simulated users, as the quota is
        qa = ql + (0.995 - ql) * (0.3 + 0.7 * qa_u)
        cfg.update(sprt_legit_fast=round(ql, 3), sprt_attack_fast=round(qa, 3))
        d = (f"T {cfg['sprt_threshold']:g}, c {cfg['block_credit_thresholds']:g}, p_l {cfg['sprt_legit_conversion']:g}, "
             f"p_a {cfg['sprt_attack_conversion']:g}, fast below {cfg['sprt_fast_seconds']:g} s, q_l {cfg['sprt_legit_fast']:g}, "
             f"q_a {cfg['sprt_attack_fast']:g}, verdict held {hold // 3600} h")
        return ALL_FEATURES, cfg, d
    if family == "counter":
        window = _pick([300, 600, 1200, 1800, 3600, 3 * 3600, 86400], u[0])
        q = max(1, round(_log(0.5, 16, u[1]) * window / 600.0))         # the mean legitimate rate is one send per block per 10 min
        action = _pick(["graded", "graded", "refuse"], u[2])
        cfg = dict(_NO_TESTS, block_count_limit=(q, window), block_count_action=action)
        return _COUNTER_FEATS, cfg, f"{q} sends per {_span(window)}, {action}"
    window, digits, hold = _pick([300, 600, 1800, 3600], u[0]), _pick([9, 8], u[1]), _pick(HOLDS, u[2])
    k = max(1, round(_log(1, 24, u[3]) * (window / 300.0) ** 0.5))
    cfg = dict(_NO_TESTS, block_count_mode="quarantine", block_count_action="refuse", block_count_limit=(k, window),
               block_quarantine_s=hold, block_quarantine_digits=digits)
    return _COUNTER_FEATS, cfg, f"{k} sends per {_span(window)} on {10 ** (12 - digits):,} numbers, held {hold // 3600} h"


def _span(s):
    return "day" if s == 86400 else (f"{s // 3600} h" if s >= 3600 else f"{s // 60} min")


_FAST = {}


def _legit_fast(threshold):
    from .calibration import legit_fast_share
    if threshold not in _FAST:
        _FAST[threshold] = min(0.97, max(0.005, legit_fast_share(threshold, 0.2, n=20_000)))
    return _FAST[threshold]


DIMS = {"tests": 7, "counter": 3, "quarantine": 4}


def screening_points():
    """family -> [(name, point)]: a seeded Latin hypercube of CAL['settings_per_family'] - 2 points; the family's two frozen
    settings complete the set."""
    out = {}
    for fam in FAMILIES:
        rng = random.Random(f"{CAL['design_seed']}:{fam}")
        n = CAL["settings_per_family"] - len(FROZEN[fam])
        cols = []
        for _ in range(DIMS[fam]):
            c = [(i + rng.random()) / n for i in range(n)]
            rng.shuffle(c)
            cols.append(c)
        out[fam] = [(f"{fam}#{i + 1:02d}", tuple(round(c[i], 4) for c in cols)) for i in range(n)]
    return out


def refinement_points(family, best):
    """CAL['refinement_children'] neighbours of each of the best settings: every coordinate moved by a normal step of
    CAL['refinement_step'], reflected into the unit interval. A frozen setting has no point and gets fresh draws."""
    rng = random.Random(f"{CAL['design_seed']}:{family}:refine")
    out = []
    for name in best:
        u0 = POINTS.get(name)
        for _ in range(CAL["refinement_children"]):
            u = []
            for d in range(DIMS[family]):
                x = rng.random() if u0 is None else u0[d] + rng.gauss(0, CAL["refinement_step"])
                x = -x if x < 0 else (2 - x if x > 1 else x)
                u.append(round(min(max(x, 0.0), 1.0), 4))
            out.append((f"{family}+{len(out) + 1:02d}", tuple(u)))
    return out


POINTS = {name: u for pts in screening_points().values() for name, u in pts}


def register(points):
    """Make settings known by name (refinement points, or the selection read back from the results)."""
    for name, u in points:
        POINTS[name] = tuple(u)


def policy(name, extra=None):
    if name in POINTS:
        fam = name.split("#")[0].split("+")[0]
        f, c, _ = decode(fam, POINTS[name])
        return f, dict(c, **(extra or {}))
    if name in VARIANTS:
        f, c = _policy(quarantine_name(VARIANTS[name]["limit"], VARIANTS[name].get("digits", 9)))
        return f, dict(c, **VARIANTS[name]["cfg"], **(extra or {}))
    return _policy(name, extra)


def describe(name):
    if name in POINTS:
        return decode(name.split("#")[0].split("+")[0], POINTS[name])[2]
    return name


def family_of(name):
    for fam, names in FROZEN.items():
        if name in names:
            return fam
    return name.split("#")[0].split("+")[0]


# ---------------------------------------------------------------- spec helpers for any policy above
def benign(name, seed, minutes=None, lspec=None, groups=False):
    f, c = policy(name)
    minutes = minutes or DAY
    s = legit_only("none", seed, minutes, lspec or legit(200, 0.65))
    return replace(s, features=f, cfg_overrides=c, record_groups=groups)


def attack(name, aname, seed, attacker=None):
    f, c = policy(name)
    a = attacker or randomised(PUMPING_ATTACKERS[aname], seed)
    return replace(mc_attack("none", a, seed), features=f, cfg_overrides=c)


def shared(name, aname, seed, minutes=60, lspec=None, active=None):
    f, c = policy(name)
    a = replace(randomised(PUMPING_ATTACKERS[aname], seed), shared_blocks=True, active_minutes=active)
    return replace(dense_attack("none", a, seed, lspec or legit(200), minutes), features=f, cfg_overrides=c, record_groups=True)


# ---------------------------------------------------------------- V1 stages
def _tuning_block(names, attack_seeds, benign_seeds):
    specs, index = [], []
    for n in names:
        for s in benign_seeds:
            specs.append(benign(n, s)); index.append(("benign", n, None, s))
        if n == "none":
            continue
        for s in attack_seeds:
            for a in MATCHED_ATTACKERS:
                specs.append(attack(n, a, s)); index.append(("attack", n, a, s))
    return specs, index


def study_screen(names):
    k = CAL["screening_seeds"]
    return _tuning_block(names, seeds("tuning")[:k["attack"]], seeds("tuning")[:k["benign"]])


def study_confirm(names):
    k0, k1 = CAL["screening_seeds"], CAL["confirmation_seeds"]
    t = seeds("tuning")
    return _tuning_block(names, t[k0["attack"]:k0["attack"] + k1["attack"]], t[k0["benign"]:k0["benign"] + k1["benign"]])


def tuning_table(results):
    """{(kind, name, attacker, seed): result} -> {name: {"cost": mean benign cost in points, "leak": {attacker: mean}, "sum": ...}}."""
    from .runner import attributable_loss
    none = {k[3]: r for k, r in results.items() if k[0] == "benign" and k[1] == "none"}
    names = sorted({k[1] for k in results} - {"none"})
    out = {}
    for n in names:
        cost = [attributable_loss_pct(r, none[k[3]]) for k, r in results.items() if k[0] == "benign" and k[1] == n]
        leak = {a: [r["attack"]["leaked_total"] for k, r in results.items() if k[0] == "attack" and k[1] == n and k[2] == a]
                for a in MATCHED_ATTACKERS}
        means = {a: st.mean(v) for a, v in leak.items()}
        out[n] = {"cost": st.mean(cost), "leak": means, "sum": sum(means.values()), "n_attack": len(leak[MATCHED_ATTACKERS[0]]),
                  "n_benign": len(cost)}
    return out


def attributable_loss_pct(r, ref):
    """Completions lost to the policy, in points of offered users, on one seed (net of completions gained)."""
    from .sim import unbits
    assert r["workload_digest"] == ref["workload_digest"]
    a, b = unbits(r["requests"]["completed"]), unbits(ref["requests"]["completed"])
    return 100.0 * (len(b - a) - len(a - b)) / max(r["requests"]["n"], 1)


def rank(table, family, level, attackers=MATCHED_ATTACKERS):
    """The rule, for one family: settings whose benign cost is at most `level`, least summed leakage first; ties to the lower
    cost. If none qualifies, the settings by benign cost."""
    fam = [n for n in table if family_of(n) == family]
    ok = [n for n in fam if table[n]["cost"] <= level]
    if ok:
        return sorted(ok, key=lambda n: (round(sum(table[n]["leak"][a] for a in attackers), 6), table[n]["cost"], n))
    return sorted(fam, key=lambda n: (table[n]["cost"], n))


# ---------------------------------------------------------------- V2 principal comparison
def study_principal(names, n_attack=None, n_benign=None):
    specs, index = [], []
    ev = seeds("evaluation")
    for n in ["none"] + list(names):
        for s in ev[:n_benign or VP["principal"]["benign_seeds"]]:
            specs.append(benign(n, s)); index.append(("benign", n, None, s))
        if n == "none":
            continue
        for s in ev[:n_attack or VP["principal"]["attack_seeds"]]:
            for a in MATCHED_ATTACKERS:
                specs.append(attack(n, a, s)); index.append(("attack", n, a, s))
    return specs, index


def study_unseen(names):
    specs, index = [], []
    for aname, (a0, rate) in X7_ATTACKERS.items():
        for n in names:
            for s in range(7000, 7010):                                  # the seeds of the recorded rows it is set beside
                a = randomised(a0, s)
                if rate is not None:
                    a = replace(a, rate_per_min=rate)
                specs.append(attack(n, None, s, attacker=a)); index.append((aname, n, s))
    return specs, index


# ---------------------------------------------------------------- V3 the published quarantine's options
_V = VP["quarantine_variants"]
VARIANTS = {}
for _name, _cfg in _V["variants"].items():
    for _k in _V["thresholds"]:
        cfg = dict(_cfg)
        if "night_ratio" in cfg:                                         # a night limit in proportion to the day's
            ratio, h0, h1 = cfg.pop("night_ratio")
            cfg["block_quarantine_night"] = (max(1, round(_k * ratio)), h0, h1)
            cfg["block_quarantine_tz_s"] = MIDNIGHT
        VARIANTS[f"{_name}, {_k}/5 min"] = {"limit": _k, "cfg": cfg}


def variant_settings():
    return list(VARIANTS)


def study_variants_tuning():
    """Benign cost on a day with a day-night cycle (the night limit acts only there) and leakage to the four pumpers."""
    specs, index = [], []
    ts = seeds("tuning")
    for n in ["none"] + variant_settings():
        for s in ts[:1]:
            specs.append(benign(n, s, lspec=legit(200, bursts=shape_bursts("diurnal")))); index.append(("benign", n, None, s))
        if n != "none":
            for s in ts[:2]:
                for a in MATCHED_ATTACKERS:
                    specs.append(attack(n, a, s)); index.append(("attack", n, a, s))
    return specs, index


REUSER = replace(PUMPING_ATTACKERS["concentrated_pumper_no_verify"], name="concentrated_pumper_reuses_numbers", numbers_per_block=20,
                 description="Never verifies; sends to the same 20 numbers in each of its three blocks")


def study_variants_eval(chosen):
    specs, index = [], []
    sh = seeds("variants")
    for n in ["none"] + list(chosen):
        for shape in ("flat", "diurnal", "diurnal with campaigns"):
            for s in sh[:3]:
                specs.append(benign(n, s, lspec=legit(200, bursts=shape_bursts(shape)))); index.append(("benign", n, shape, s))
        for s in sh:
            for a in MATCHED_ATTACKERS if n != "none" else []:
                specs.append(attack(n, a, s)); index.append(("attack", n, a, s))
            specs.append(attack(n, None, s, attacker=randomised(REUSER, s))); index.append(("attack", n, "reuses numbers", s))
    return specs, index


# ---------------------------------------------------------------- V4 who bears the harm
SHARED_ARMS = ["none", DEFAULT_SETTING, SEQ_BEST, COUNTER, BOTH, Q9, Q8]


def study_harm(n_hour=None, n_day=None):
    specs, index = [], []
    hs = seeds("harm")
    for n in SHARED_ARMS:
        for s in hs[:n_hour or VP["harm"]["hour_seeds"]]:
            specs.append(replace(benign(n, s, 60, groups=True), warmup_minutes=30)); index.append(("hour", n, "no attack", s))
            for a in MATCHED_ATTACKERS:
                specs.append(shared(n, a, s)); index.append(("hour", n, a, s))
        for s in hs[:n_day or VP["harm"]["day_seeds"]]:
            specs.append(shared(n, "concentrated_pumper_verifies_humanlike", s, DAY, active=60)); index.append(("day", n, "one-hour attack", s))
            specs.append(benign(n, s, groups=True)); index.append(("day", n, "no attack", s))
            specs.append(benign(n, s, lspec=legit(200, bursts=shape_bursts("diurnal with campaigns")), groups=True))
            index.append(("day", n, "campaign day, no attack", s))
    return specs, index


# ---------------------------------------------------------------- V5 the day-long attack on more seeds
def study_day_long():
    specs, index = [], []
    aname = "concentrated, verifies 60 % after 30 s"
    a0 = x5_attackers()[aname]
    for pol in X5_ARMS:
        for s in seeds("day_long"):
            specs.append(dense_attack(pol, randomised(a0, s), s, legit(200), DAY)); index.append((aname, pol, s))
    return specs, index
