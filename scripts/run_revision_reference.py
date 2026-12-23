#!/usr/bin/env python3
"""Reference runs added after protocol 4's studies had been seen, outside the protocol: (1) the four pumping attacks without any
destination policy on the 50 evaluation seeds, the reference row of the principal comparison; (2) the quarantine variants with
day and night thresholds under the same attacks at local noon, because the protocol's attack runs fall at local midnight and
so meet the night threshold only; (3) the campaign day of the harm study for the settings that the calibration added.

    python3 scripts/run_revision_reference.py [--procs 2]       # writes results/revision_reference_runs.jsonl.gz"""
import argparse
import gzip
import json
import pathlib
import sys
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from otp_guard.evaluation import revision_study as V                                  # noqa: E402
from otp_guard.evaluation.jobs import spec_hash                                       # noqa: E402
from otp_guard.evaluation.provenance import code_hash                                 # noqa: E402
from otp_guard.evaluation.runner import MATCHED_ATTACKERS, randomised                 # noqa: E402
from otp_guard.evaluation.sim import run_sim                                          # noqa: E402

KEEP = ("attack", "attacker_verifications", "attacker_blocks_requested", "spec", "workload_digest", "legit_workload_digest", "requests", "friction")


def noon(spec):
    return replace(spec, cfg_overrides={**spec.cfg_overrides, "block_quarantine_tz_s": V.MIDNIGHT + 12 * 3600})


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--procs", type=int, default=2)
    a = ap.parse_args()
    sel = json.loads((ROOT / "results" / "revision_selection.json").read_text())
    jobs = [(("none", "none", at, s), V.attack("none", at, s)) for s in V.seeds("evaluation") for at in MATCHED_ATTACKERS]
    for base, name in sel["variants"]["chosen"].items():
        if "night" not in base:
            continue
        for s in V.seeds("variants"):
            jobs += [(("noon", name, at, s), noon(V.attack(name, at, s))) for at in MATCHED_ATTACKERS]
            jobs.append((("noon", name, "reuses numbers", s), noon(V.attack(name, None, s, attacker=randomised(V.REUSER, s)))))
    frozen = [n for f in V.FAMILIES for n in V.FROZEN[f]]
    V.register([(n, u) for n, u in sel["points"].items()])
    for name in dict.fromkeys(sel["selected"][f]["main"] for f in V.FAMILIES):
        if name not in frozen:
            for s in V.seeds("harm")[:V.VP["harm"]["day_seeds"]]:
                jobs.append((("campaign", name, "campaign day, no attack", s),
                             V.benign(name, s, lspec=V.legit(200, bursts=V.shape_bursts("diurnal with campaigns")))))
    with ProcessPoolExecutor(a.procs) as ex:
        res = list(ex.map(run_sim, [j for _, j in jobs], chunksize=4))
    with gzip.open(ROOT / "results" / "revision_reference_runs.jsonl.gz", "wt") as f:
        for (idx, sp), r in zip(jobs, res):
            f.write(json.dumps({**{k: r[k] for k in KEEP if k in r}, "index": idx, "spec_hash": spec_hash(sp), "code_hash": code_hash()}, default=str) + "\n")
    print(len(jobs), "runs")


if __name__ == "__main__":
    main()
