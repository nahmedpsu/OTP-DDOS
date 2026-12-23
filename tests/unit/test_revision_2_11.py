"""Release 2.11.0: the published quarantine's options, the speed test's own threshold, the record of blocks and groups,
the calibration's settings, and that nothing changes while the new options are off."""
import gzip
import json
import pathlib
from dataclasses import replace

import pytest

from otp_guard.evaluation import revision_study as V
from otp_guard.evaluation.jobs import spec_hash
from otp_guard.evaluation.review_study import dense_attack, legit, mc_attack
from otp_guard.evaluation.runner import MATCHED_ATTACKERS, PUMPING_ATTACKERS, randomised
from otp_guard.evaluation.sim import run_sim, unbits
from otp_guard.store import Clock, MemoryStore
from otp_guard.testing import Harness

ROOT = pathlib.Path(__file__).resolve().parents[2]
PFX = "966501234"


def pipe(**cfg):
    h = Harness()
    h.cfg.block_count_mode, h.cfg.block_count_action, h.cfg.block_count_limit = "quarantine", "refuse", (3, 300)
    for k, v in cfg.items():
        setattr(h.cfg, k, v)
    h.clock.t = 1_700_000_100.0 - 1_700_000_100.0 % 300          # the start of a fixed window
    return h


def number(i):
    return f"{PFX}{i:03d}"


def test_rolling_window_counts_across_the_fixed_boundary():
    fixed, rolling = pipe(block_quarantine_metric="sends", block_quarantine_night=(3, 0, 24)), pipe(block_quarantine_window="rolling")
    for h in (fixed, rolling):
        h.clock.t += 240
        assert [h.p._quarantine_count(number(i)) for i in range(2)] == [True, True]
        h.clock.t += 120                                           # the next fixed window, within five minutes of the first sends
    assert [fixed.p._quarantine_count(number(i)) for i in range(2, 5)] == [True, True, True]
    assert [rolling.p._quarantine_count(number(i)) for i in range(2, 4)] == [True, False]
    rolling.clock.t += 300                                         # the earlier minutes have left the window
    assert rolling.p._quarantine_count(number(9))


def test_distinct_recipients_ignore_repeats():
    h = pipe(block_quarantine_metric="recipients")
    assert all(h.p._quarantine_count(number(1)) for _ in range(10))
    assert h.p._quarantine_count(number(2)) and h.p._quarantine_count(number(3))
    assert not h.p._quarantine_count(number(4))
    assert h.p._quarantine_count(number(1))                        # a number already counted never crosses the threshold


@pytest.mark.parametrize("hour,limit", [(23, 1), (3, 1), (7, 4), (12, 4), (21, 4)])
def test_night_threshold(hour, limit):
    h = pipe(block_count_limit=(4, 300), block_quarantine_night=(1, 22, 7), block_quarantine_tz_s=0)
    h.clock.t = 1_700_006_400.0 + hour * 3600                      # 2023-11-15 00:00 UTC + hour
    assert h.p.quarantine_limit() == limit


def test_variant_quarantines_the_prefix_for_everyone():
    h = pipe(block_quarantine_window="rolling")
    f, c = V.policy("rolling window, 2/5 min")
    a = randomised(PUMPING_ATTACKERS["concentrated_pumper_no_verify"], 1)
    r = run_sim(replace(mc_attack("none", replace(a, rate_per_min=60.0), 1), features=f, cfg_overrides=c, minutes=8, warmup_minutes=2))
    assert 0 < r["attack"]["leaked_total"] <= 2 * 30               # two sends a prefix, thirty prefixes in three blocks
    assert h.cfg.block_quarantine_s == 86400


def test_speed_threshold_of_the_test_leaves_the_risk_score_alone():
    base = replace(mc_attack("sequential T1000 c1", randomised(PUMPING_ATTACKERS["concentrated_pumper_verifies_humanlike"], 2), 2),
                   minutes=10, warmup_minutes=5)
    same = replace(base, cfg_overrides=dict(base.cfg_overrides, sprt_fast_seconds=5.0))
    strip = lambda r: {k: v for k, v in r.items() if k not in ("wall_s", "spec")}
    assert strip(run_sim(base)) == strip(run_sim(same))
    wide = run_sim(replace(base, cfg_overrides=dict(base.cfg_overrides, sprt_fast_seconds=60.0)))
    assert wide["blocks_with_verdict"] >= run_sim(base)["blocks_with_verdict"]


def test_groups_agree_with_the_paired_record():
    a = replace(randomised(PUMPING_ATTACKERS["concentrated_pumper_no_verify"], 3), shared_blocks=True)
    r = run_sim(replace(dense_attack("counter graded 4/10 min", a, 3, legit(50), 15, warmup=5), record_groups=True))
    n, g = r["requests"]["n"], r["groups"]
    assert len(g["block_of"]) == len(g["minute_of"]) == n
    attacked = {i for i, b in enumerate(g["block_of"]) if b in set(g["attacked"])}
    assert attacked == unbits(r["requests"]["attacked_block"])
    assert unbits(r["requests"]["completed"]) <= unbits(g["delivered"])
    assert len(g["attacked"]) <= 3


def test_calibration_gives_every_family_the_same_budget():
    pts = V.screening_points()
    sizes = {f: len(pts[f]) + len(V.FROZEN[f]) for f in V.FAMILIES}
    assert set(sizes.values()) == {V.CAL["settings_per_family"]}
    assert pts == V.screening_points()                             # seeded
    for fam, ps in pts.items():
        for name, u in ps:
            _, cfg, _ = V.decode(fam, u)
            assert V.family_of(name) == fam
            if fam == "tests":
                assert cfg["sprt_attack_conversion"] < cfg["sprt_legit_conversion"] and cfg["sprt_legit_fast"] < cfg["sprt_attack_fast"] < 1
    kids = V.refinement_points("tests", [pts["tests"][0][0], V.FROZEN["tests"][0]])
    assert len(kids) == 2 * V.CAL["refinement_children"] and all(0 <= x <= 1 for _, u in kids for x in u)


def test_rule_prefers_least_leakage_within_the_service_level():
    leak = lambda v: {a: v for a in MATCHED_ATTACKERS}
    t = {"tests#01": {"cost": 0.6, "leak": leak(1)}, "tests#02": {"cost": 0.4, "leak": leak(5)}, "tests#03": {"cost": 0.1, "leak": leak(5)}}
    assert V.rank(t, "tests", 0.5) == ["tests#03", "tests#02"]
    assert V.rank(t, "tests", 0.05)[0] == "tests#03"


def test_new_options_leave_recorded_specs_and_runs_unchanged():
    want = None
    with gzip.open(ROOT / "results" / "review_studies_runs.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            if r["study"] == "X7" and r["spec"]["seed"] == 7000 and "quarantine" in json.dumps(r["spec"]["cfg_overrides"]):
                want = r
                break
    from otp_guard.evaluation.review_study import EXTERNAL, X7_ATTACKERS
    a0, rate = X7_ATTACKERS[want["index"][0]]
    assert want["index"][1] == EXTERNAL and rate is None
    sp = mc_attack(EXTERNAL, randomised(a0, 7000), 7000)
    assert spec_hash(sp) == want["spec_hash"]
    got = json.loads(json.dumps(run_sim(sp), default=str))
    for k in ("attack", "friction", "workload_digest"):
        assert got[k] == want[k]


def test_store_reads_are_unchanged_by_the_faster_paths():
    c = Clock(); s = MemoryStore(c)
    s.hincrby("a", "x", 2, ttl=10); s.hincrby("b", "y", 1)
    assert s.hgetall_many(["a", "missing", "b"]) == [{"x": 2}, {}, {"y": 1}]
    got = s.hgetall_many(["a"])[0]; got["x"] = 99
    assert s.hgetall("a") == {"x": 2}                              # a copy, as before
    c.advance(11)
    assert s.hgetall_many(["a", "b"]) == [{}, {"y": 1}]
    for m, sc in (("m2", 5), ("m1", 5), ("m0", 1), ("m9", 9)):
        s.zadd("z", sc, m)
    assert s.zrangebyscore("z", 1, 5) == ["m0", "m1", "m2"]
    assert s.zcount_many(["z", "none"], 2, 9) == [3, 0]
