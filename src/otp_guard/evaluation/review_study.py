"""The post-decision review studies of release 2.10.0 (config/review_protocol.json).

X0 an external baseline on the same traffic: the prefix quarantine of Zaliskyi and Odarchenko (2026), tuned
   with the matched comparison's own rule on its tuning seeds, then evaluated on its evaluation seeds;
X1 the sequential tests' assumed probabilities, and the tests matched to the traffic;
X2 the user model, one parameter at a time;
X3 the destination key's granularity against the pumper's range size;
X4 non-stationary legitimate traffic (a diurnal day, sign-up campaigns);
X5 day-long attacks and what they cost;
X6 ten times the deployment;
X7 attackers outside the selection set;
X8 valid app attestation, bounded exemptions against trust building, and operational faults;
X9 face validation of the generator against statistics published from real logs.

Builders return (specs, index) like runner.study_*; no policy of an earlier protocol is re-tuned."""
import json
import pathlib
from dataclasses import replace

from ..config import ALL_FEATURES, V1_FEATURES
from .counter_study import EXPLORATORY, e3_attackers, policy as _frozen_policy
from .runner import (ADAPTIVE_ATTACKERS, ATTACKERS, DEFAULT_SETTING, MATCHED, MATCHED_ATTACKERS, MC, PUMPING_ATTACKERS,
                     _COUNTER_FEATS, _NO_TESTS, randomised)
from .sim import AttackerSpec, LegitSpec, SimSpec

PROTOCOL_PATH = pathlib.Path(__file__).resolve().parents[3] / "config" / "review_protocol.json"
RP = json.loads(PROTOCOL_PATH.read_text())
SEEDS = RP["seeds"]["review"]
LONG = RP["seeds"]["review_long"]
VALID = RP["seeds"]["validation"]
XB = RP["external_baseline"]
SEQ_BEST = "sequential T300 c0"
COUNTER = "counter graded 4/10 min"
DAILY = "counter graded 160/day"
BOTH = "counter 4/10 min + sequential"
EXTERNAL = "external baseline"            # the 9-digit quarantine selected in X0, filled in by set_external()
_SELECTED = {}


# ---------------------------------------------------------------- policies
def quarantine_name(k, digits):
    return f"quarantine {k}/5 min, {digits}-digit prefix"


def quarantine_policy(k, digits):
    return (_COUNTER_FEATS, dict(_NO_TESTS, block_count_mode="quarantine", block_count_action="refuse", block_count_limit=(k, 300),
                                 block_quarantine_s=86400, block_quarantine_digits=digits))


def set_external(name):
    """Record the X0 selection (9-digit prefix) so later builders can use it under the EXTERNAL label."""
    _SELECTED[EXTERNAL] = name


def policy(name, extra=None):
    """(features, cfg overrides): a frozen policy, an exploratory one, a quarantine setting or the selected baseline."""
    if name == EXTERNAL:
        name = _SELECTED[EXTERNAL]
    if name == "v1":                                   # the baseline design: sends nearly every request (X9)
        return V1_FEATURES, dict(extra or {})
    if name.startswith("quarantine "):
        k = int(name.split()[1].split("/")[0])
        d = int(name.split(", ")[1].split("-")[0])
        f, c = quarantine_policy(k, d)
    else:
        f, c = _frozen_policy(name)
    c = dict(c)
    c.update(extra or {})
    return f, c


# ---------------------------------------------------------------- spec helpers
def legit(blocks=200, conversion=0.65, **kw):
    base = dict(conversion=conversion, autofill_fraction=0.2, blocks=blocks, whatsapp_fraction=0.7)
    base.update(kw)
    return LegitSpec(**base)


def legit_only(pol, seed, minutes, lspec, extra=None, **simkw):
    f, c = policy(pol, extra)
    return SimSpec(attacker=ATTACKERS["naive_single_client"], legit=lspec, legit_only=True, features=f, cfg_overrides=c,
                   minutes=minutes, warmup_minutes=0, caps_lifted=True, seed=seed, record_requests=True, **simkw)


def mc_attack(pol, attacker, seed, extra=None, **simkw):
    """The matched comparison's attack-run setup: 20 minutes, 130-minute warm-up, caps lifted, uniform legitimate traffic."""
    f, c = policy(pol, extra)
    ar = MC["attack_runs"]
    return SimSpec(attacker=attacker, minutes=ar["minutes"], features=f, cfg_overrides=c, caps_lifted=ar["caps_lifted"],
                   warmup_minutes=ar["warmup_minutes"], seed=seed, **simkw)


def dense_attack(pol, attacker, seed, lspec, minutes, warmup=30, extra=None, **simkw):
    """The counter study's setup: legitimate traffic on named blocks, paired per request with the no-policy arm."""
    f, c = policy(pol, extra)
    return SimSpec(attacker=attacker, legit=lspec, minutes=minutes, warmup_minutes=warmup, features=f, cfg_overrides=c,
                   caps_lifted=True, seed=seed, record_requests=True, **simkw)


# ---------------------------------------------------------------- X0 external baseline
def x0_settings():
    return [quarantine_name(k, d) for d in XB["prefixes"].values() for k in XB["grid_thresholds_per_5_min"]]


def study_x0_tuning(seeds=None, legit_minutes=None):
    seeds = seeds or RP["seeds"]["external_baseline_tuning"]
    minutes = legit_minutes or MC["legitimate_runs"]["minutes"]
    specs, index = [], []
    for name in x0_settings():
        for s in seeds:
            specs.append(legit_only(name, s, minutes, legit(200, MC["legitimate_runs"]["conversion_tuning"])))
            index.append(("legit", name, None, s))
            for aname in MATCHED_ATTACKERS:
                specs.append(mc_attack(name, randomised(PUMPING_ATTACKERS[aname], s), s))
                index.append(("attack", name, aname, s))
    return specs, index


def select_x0(tuning, target):
    """tuning: {(kind, name): [results]}; target: the recorded service target (completion, %).
    Returns {digits: {"chosen": name, "completion": {...}, "leak_sum": {...}, "met_target": bool}}."""
    import statistics as st
    out = {}
    for label, d in XB["prefixes"].items():
        names = [n for n in x0_settings() if n.endswith(f", {d}-digit prefix")]
        comp = {n: st.mean(r["friction"]["completed_pct"] for r in tuning[("legit", n)]) for n in names}
        leak = {}
        for n in names:
            by_a = {}
            for r in tuning[("attack", n)]:
                by_a.setdefault(r["spec"]["attacker"]["name"], []).append(r["attack"]["leaked_total"])
            leak[n] = sum(st.mean(v) for v in by_a.values())
        ok = [n for n in names if comp[n] >= target]
        chosen = min(ok, key=lambda n: (round(leak[n], 6), -comp[n])) if ok else max(names, key=lambda n: comp[n])
        out[str(d)] = {"label": label, "chosen": chosen, "met_target": bool(ok), "target": target,
                       "completion": comp, "leak_sum": leak}
    return out


def study_x0_eval(chosen_names, seeds=None, legit_minutes=None):
    seeds = seeds or RP["seeds"]["external_baseline_evaluation"]
    minutes = legit_minutes or MC["legitimate_runs"]["minutes"]
    specs, index = [], []
    for name in list(chosen_names) + ["none"]:
        for s in seeds:
            for conv in MC["legitimate_runs"]["conversion_evaluation"]:
                specs.append(legit_only(name, s, minutes, legit(200, conv)))
                index.append(("legit", name, conv, s))
            if name == "none":
                continue
            for aname in MATCHED_ATTACKERS:
                specs.append(mc_attack(name, randomised(PUMPING_ATTACKERS[aname], s), s))
                index.append(("attack", name, aname, s))
    return specs, index


# ---------------------------------------------------------------- X1 test parameters
_RECAL = "matched to the traffic"
X1_SETTINGS = {
    "default": {},
    "p_l 0.65": {"sprt_legit_conversion": 0.65},
    "p_l 0.9": {"sprt_legit_conversion": 0.9},
    "p_a 0.05": {"sprt_attack_conversion": 0.05},
    "p_a 0.3": {"sprt_attack_conversion": 0.3},
    "q_l 0.4": {"sprt_legit_fast": 0.4},
    "q_a 0.7": {"sprt_attack_fast": 0.7},
    _RECAL: {"sprt_legit_conversion": 0.65},
    _RECAL + ", T300 c0": {"sprt_legit_conversion": 0.65, "sprt_threshold": 300.0, "block_credit_thresholds": 0.0},
}


def _x1(name):
    return DEFAULT_SETTING, X1_SETTINGS[name], dict(recalibrate_speed=name.startswith(_RECAL))


def study_x1(seeds=SEEDS, legit_minutes=360):
    specs, index = [], []
    for name in X1_SETTINGS:
        pol, extra, simkw = _x1(name)
        for s in seeds:
            for aname in MATCHED_ATTACKERS:
                specs.append(mc_attack(pol, randomised(PUMPING_ATTACKERS[aname], s), s, extra, **simkw))
                index.append(("attack", name, aname, s))
            for conv in (0.65, 0.8):
                specs.append(legit_only(pol, s, legit_minutes, legit(200, conv), extra, **simkw))
                index.append(("legit", name, conv, s))
    for s in seeds:
        for conv in (0.65, 0.8):
            specs.append(legit_only("none", s, legit_minutes, legit(200, conv)))
            index.append(("legit", "none", conv, s))
    return specs, index


# ---------------------------------------------------------------- X2 user model
X2_VARIANTS = {
    "base": {},
    "conversion 50 %": {"conversion": 0.5},
    "conversion 80 %": {"conversion": 0.8},
    "median entry 10 s": {"verify_median_s": 10.0},
    "median entry 60 s": {"verify_median_s": 60.0},
    "median entry 120 s": {"verify_median_s": 120.0},
    "autofill 0 %": {"autofill_fraction": 0.0},
    "autofill 50 %": {"autofill_fraction": 0.5},
    "WhatsApp 0 %": {"whatsapp_fraction": 0.0},
    "WhatsApp 35 %": {"whatsapp_fraction": 0.35},
    "WhatsApp 90 %": {"whatsapp_fraction": 0.9},
    "challenge completion 70 %": {"solves_challenges": 0.7},
}
X2_ARMS = ["none", DEFAULT_SETTING, SEQ_BEST, COUNTER]


def study_x2(seeds=SEEDS, legit_minutes=360, attack_minutes=60):
    specs, index = [], []
    pumper = PUMPING_ATTACKERS["concentrated_pumper_no_verify"]
    for vname, kw in X2_VARIANTS.items():
        for pol in X2_ARMS:
            for s in seeds:
                specs.append(legit_only(pol, s, legit_minutes, legit(200, **kw)))
                index.append(("legit", vname, pol, s))
                a = replace(randomised(pumper, s), shared_blocks=True)
                specs.append(dense_attack(pol, a, s, legit(200, **kw), attack_minutes))
                index.append(("attack", vname, pol, s))
    return specs, index


# ---------------------------------------------------------------- X3 granularity
def x3_arms(key_digits):
    arms = [("none", {}), (DEFAULT_SETTING, {}), (COUNTER, {})]
    if key_digits == 9:
        arms.append(("counter graded 4/100 min", {"block_count_limit": (4, 6000)}))
    return arms


def _x3_policy(name):
    return COUNTER if name == "counter graded 4/100 min" else name


def study_x3(seeds=SEEDS, legit_minutes=360, attack_minutes=20):
    specs, index = [], []
    for key in (7, 8, 9):
        for name, extra in x3_arms(key):
            cfg = dict(extra, destination_block_digits=key)
            for s in seeds:
                specs.append(legit_only(_x3_policy(name), s, legit_minutes, legit(200), cfg))
                index.append(("legit", key, None, name, s))
                for rng_digits in (7, 8, 9):
                    for aname in ("concentrated_pumper_no_verify", "concentrated_pumper_verifies_humanlike"):
                        a = replace(randomised(PUMPING_ATTACKERS[aname], s), block_range_digits=rng_digits)
                        specs.append(dense_attack(_x3_policy(name), a, s, legit(200), attack_minutes, extra=cfg))
                        index.append(("attack", key, (rng_digits, aname), name, s))
    return specs, index


# ---------------------------------------------------------------- X4 traffic shape
_DAY = [0.45, 0.30, 0.22, 0.20, 0.22, 0.30, 0.50, 0.80, 1.10, 1.30, 1.40, 1.45, 1.50, 1.45, 1.40, 1.35, 1.30, 1.35, 1.45, 1.55,
        1.60, 1.45, 1.10, 0.75]
DIURNAL = [round(x * 24 / sum(_DAY), 4) for x in _DAY]                  # mean 1
CAMPAIGN_HOURS = (11, 20)


def shape_bursts(shape):
    if shape == "flat":
        return ()
    mult = [m * (4.0 if (shape == "diurnal with campaigns" and h in CAMPAIGN_HOURS) else 1.0) for h, m in enumerate(DIURNAL)]
    return tuple((60 * h, 60 * (h + 1), round(m, 4)) for h, m in enumerate(mult))


X4_ARMS = ["none", DEFAULT_SETTING, SEQ_BEST, COUNTER, EXTERNAL]
X4_RATE_MULTIPLES = [1.0, 1.6, 4.0]


def study_x4(long_seeds=LONG, seeds=SEEDS):
    specs, index = [], []
    for shape in ("flat", "diurnal", "diurnal with campaigns"):
        for pol in X4_ARMS:
            for s in long_seeds:
                specs.append(legit_only(pol, s, 24 * 60, legit(200, bursts=shape_bursts(shape))))
                index.append(("day", shape, pol, s))
    base = LegitSpec().rate_per_min
    pumper = PUMPING_ATTACKERS["concentrated_pumper_no_verify"]
    for m in X4_RATE_MULTIPLES:
        for pol in X4_ARMS:
            for s in seeds:
                a = replace(randomised(pumper, s), shared_blocks=True)
                specs.append(dense_attack(pol, a, s, legit(200, rate_per_min=base * m), 60))
                index.append(("attack", m, pol, s))
    return specs, index


# ---------------------------------------------------------------- X5 day-long attacks
def x5_attackers():
    e3 = e3_attackers()
    return {"concentrated, never verifies": PUMPING_ATTACKERS["concentrated_pumper_no_verify"],
            "concentrated, verifies 60 % after 30 s": PUMPING_ATTACKERS["concentrated_pumper_verifies_humanlike"],
            "spread over 30 blocks, never verifies": e3["spread over 30 blocks, never verifies"],
            "paced to the quota over 30 blocks": e3["quota-aware over 30 blocks (4 per 10 min each)"],
            "trust building, then flooding (concentrated)": ADAPTIVE_ATTACKERS["trust_building_concentrated"]}


X5_ARMS = ["none", DEFAULT_SETTING, COUNTER, BOTH, EXTERNAL]


def study_x5(seeds=LONG, minutes=24 * 60):
    specs, index = [], []
    for aname, a0 in x5_attackers().items():
        for pol in X5_ARMS:
            for s in seeds:
                specs.append(dense_attack(pol, randomised(a0, s), s, legit(200), minutes))
                index.append((aname, pol, s))
    return specs, index


# ---------------------------------------------------------------- X6 scale
SCALE = 10
X6_ARMS = ["none", DEFAULT_SETTING, COUNTER, EXTERNAL]
X6_BUDGET = {"global_sms_per_hour": 10_000 * SCALE, "global_spend_units_per_hour": 10_000 * SCALE}


def x6_legit():
    return legit(200 * SCALE, rate_per_min=LegitSpec().rate_per_min * SCALE, returning_population=5000 * SCALE)


def study_x6(seeds=LONG, legit_minutes=360, attack_minutes=20):
    specs, index = [], []
    for pol in X6_ARMS:
        for s in seeds:
            specs.append(legit_only(pol, s, legit_minutes, x6_legit(), X6_BUDGET))
            index.append(("legit", None, pol, s))
            for aname in MATCHED_ATTACKERS:
                specs.append(dense_attack(pol, randomised(PUMPING_ATTACKERS[aname], s), s, x6_legit(), attack_minutes, extra=X6_BUDGET))
                index.append(("attack", aname, pol, s))
    return specs, index


# ---------------------------------------------------------------- X7 unseen attackers
def _conc(name, **kw):
    return AttackerSpec(name, numbers="concentrated", n_blocks=kw.pop("n_blocks", 3), fp_mode="aged", captcha_beta=(9, 1.5),
                        earns_revenue=True, **kw)


X7_ATTACKERS = {
    "verifies 30 % after 30 s": (_conc("x7_v30_30s", verify_fraction=0.3, verify_delay_s=30.0), None),
    "verifies 90 % after 30 s": (_conc("x7_v90_30s", verify_fraction=0.9, verify_delay_s=30.0), None),
    "verifies 30 % within 1 s": (_conc("x7_v30_1s", verify_fraction=0.3, verify_delay_s=1.0), None),
    "verifies 90 % after 10 s": (_conc("x7_v90_10s", verify_fraction=0.9, verify_delay_s=10.0), None),
    "never verifies, 10 blocks": (_conc("x7_nv_10b", n_blocks=10), None),
    "never verifies, 5 a minute": (_conc("x7_nv_5pm"), 5.0),
    "never verifies, 120 a minute": (_conc("x7_nv_120pm"), 120.0),
    "buys challenges, verifies 60 % after 30 s": (_conc("x7_cb_v60", solves_challenges=True, verify_fraction=0.6, verify_delay_s=30.0), None),
}
X7_ARMS = ["none", DEFAULT_SETTING, SEQ_BEST, COUNTER, DAILY, BOTH, EXTERNAL]


def study_x7(seeds=SEEDS):
    specs, index = [], []
    for aname, (a0, rate) in X7_ATTACKERS.items():
        for pol in X7_ARMS:
            for s in seeds:
                a = randomised(a0, s)
                if rate is not None:
                    a = replace(a, rate_per_min=rate)
                specs.append(mc_attack(pol, a, s))
                index.append((aname, pol, s))
    return specs, index


# ---------------------------------------------------------------- X8 assumptions and faults
X8_ATTESTATION = {"CAPTCHA farm (web)": ATTACKERS["residential_captcha_farm"],
                  "spoofed platform header": ATTACKERS["spoofed_platform"],
                  "device farm, valid app attestation": replace(ATTACKERS["residential_captcha_farm"], name="attested_device_farm",
                                                                description="Residential pool, fresh fingerprints, genuine app attestation",
                                                                attested=True)}
X8_TRUST = ["trust_building_concentrated", "trust_building_pumper", "trust_building_long"]
X8_BUDGETS = {COUNTER: None, "counter 4/10 min, trust budget 2/min": 2, "counter 4/10 min, trust budget 4/min": 4,
              "counter 4/10 min, trust budget 8/min": 8}
X8_FAULTS = {"none": {}, "callbacks lost 10 %": {"receipt_loss": 0.1}, "callbacks lost 30 %": {"receipt_loss": 0.3},
             "callbacks late, mean 30 s": {"receipt_lag_mean_s": 30.0}, "callbacks late, mean 120 s": {"receipt_lag_mean_s": 120.0},
             "out of order, up to 5 s": {"event_jitter_s": 5.0}, "out of order, up to 30 s": {"event_jitter_s": 30.0}}
X8_FAULT_ARMS = [DEFAULT_SETTING, SEQ_BEST, COUNTER]
X8_FAULT_ATTACKERS = ["concentrated_pumper_no_verify", "concentrated_pumper_verifies_instantly", "concentrated_pumper_verifies_humanlike"]


def _budget_extra(name):
    b = X8_BUDGETS[name]
    return {} if b is None else {"known_good_budget_per_min": b}


def study_x8(seeds=SEEDS, legit_minutes=360):
    from .counter_study import e3_minutes
    specs, index = [], []
    for aname, a0 in X8_ATTESTATION.items():
        for caps_lifted, label in ((True, "v2 default"), (False, "v2 default, caps on")):
            for s in seeds:
                specs.append(SimSpec(attacker=randomised(a0, s), minutes=20, features=ALL_FEATURES, caps_lifted=caps_lifted, seed=s))
                index.append(("attestation", aname, label, s))
    for aname in X8_TRUST:
        a0 = ADAPTIVE_ATTACKERS[aname]
        minutes, warm = e3_minutes(aname, a0)
        for name in X8_BUDGETS:
            for s in seeds:
                specs.append(dense_attack(COUNTER, randomised(a0, s), s, legit(200), minutes, warm, extra=_budget_extra(name)))
                index.append(("trust", aname, name, s))
    for name in list(X8_BUDGETS) + ["none"]:
        for s in seeds:
            specs.append(legit_only(COUNTER if name != "none" else "none", s, legit_minutes, legit(200),
                                    _budget_extra(name) if name != "none" else None))
            index.append(("trust_legit", None, name, s))
    for fname, fkw in X8_FAULTS.items():
        for pol in X8_FAULT_ARMS + ["none"]:
            for s in seeds:
                specs.append(legit_only(pol, s, legit_minutes, legit(200), **fkw))
                index.append(("fault_legit", fname, pol, s))
                if pol == "none":
                    continue
                for aname in X8_FAULT_ATTACKERS:
                    specs.append(mc_attack(pol, randomised(PUMPING_ATTACKERS[aname], s), s, **fkw))
                    index.append(("fault_attack", fname, (pol, aname), s))
    return specs, index


# ---------------------------------------------------------------- X9 face validation
def x9_attackers():
    e3 = e3_attackers()
    out = {n: PUMPING_ATTACKERS[n] for n in MATCHED_ATTACKERS}
    out["residential_captcha_farm"] = ATTACKERS["residential_captcha_farm"]
    out["spread over 30 blocks, never verifies"] = e3["spread over 30 blocks, never verifies"]
    return out


X9_DAY_ATTACKERS = ["concentrated_pumper_no_verify", "concentrated_pumper_verifies_humanlike"]


def study_x9(seeds=VALID, day_minutes=24 * 60):
    """Under the v1 baseline, which sends nearly every request, so that the sends logged approximate the requests
    the generator offers (the destination and outcome layers of v2 would remove most attack sends first)."""
    specs, index = [], []
    for density in (200, None):
        for s in seeds:
            specs.append(legit_only("v1", s, 24 * 60, legit(density), dump_requests=True))
            index.append(("legit", "200 blocks" if density else "uniform", s))
    for aname, a0 in x9_attackers().items():
        for s in seeds:
            specs.append(mc_attack("v1", randomised(a0, s), s, dump_requests=True))
            index.append(("attack", aname, s))
    for aname in X9_DAY_ATTACKERS:                     # a day, so that 'distinct numbers a day' means what it says
        for s in seeds:
            specs.append(dense_attack("v1", randomised(PUMPING_ATTACKERS[aname], s), s, legit(200), day_minutes,
                                      dump_requests=True))
            index.append(("attack_day", aname, s))
    return specs, index


def send_log_signatures(rows, digits=9):
    """The three signatures of Huh et al. (2025) on send-log rows [t, attacker, number, fingerprint, ip, verified]:
    the share of sends to prefixes (a number less its last three digits) with no verified code in the run, the
    share from identities (fingerprints) with at most four sends, and the share to prefixes with more than 30
    distinct numbers in the run; and the conversion of the rows themselves."""
    if not rows:
        return None
    verified, numbers, by_fp = {}, {}, {}
    for t, att, num, fp, ip, ver in rows:
        p = num[:digits]
        verified[p] = verified.get(p, 0) + (1 if ver else 0)
        numbers.setdefault(p, set()).add(num)
        by_fp[fp] = by_fp.get(fp, 0) + 1
    n = len(rows)
    return {"sends": n,
            "zero_conversion_prefix_pct": 100.0 * sum(1 for r in rows if verified[r[2][:digits]] == 0) / n,
            "identity_at_most_4_pct": 100.0 * sum(1 for r in rows if by_fp[r[3]] <= 4) / n,
            "prefix_over_30_numbers_pct": 100.0 * sum(1 for r in rows if len(numbers[r[2][:digits]]) > 30) / n,
            "conversion_pct": 100.0 * sum(1 for r in rows if r[5]) / n}


def summarise_send_log(result):
    """Replace a run's per-send log by the signatures of its attacker's and its legitimate users' sends (the log
    itself stays in the checkpoint; the recorded runs keep only what the analysis reads)."""
    log = result.pop("send_log", None)
    if log is not None:
        result["signatures"] = {"attacker": send_log_signatures([x for x in log if x[1]]),
                                "legit": send_log_signatures([x for x in log if not x[1]])}
    return result
