#!/usr/bin/env python3
"""Exploratory supplement to the post-decision review studies, added after their runs.

Protocol 3 (config/review_protocol.json) carries the external baseline into X4, X5 and X7 in its
published form, the quarantine on a 1,000-number prefix. In X0's evaluation the same rule selected, on
our 10,000-number block, a setting (six sends per five minutes) that leaked less than the published form
and about as little as the selected counter, so this script runs that setting through the same X4, X5
and X7 cells, on the same seeds and specs except for the policy, so that each run pairs with the
protocol's no-policy run. It was written after the X0 evaluation was seen and is exploratory: nothing in
it was fixed before the runs. It lives outside src/ so that the code hash of the protocol's runs is
unchanged.

    python3 scripts/run_review_supplement.py [--procs 2] [--checkpoint FILE]

Writes results/review_supplement_runs.jsonl.gz; scripts/analyse_review_studies.py adds its summary to
results/review_studies.{json,md} when the file is present."""
import argparse
import json
import pathlib
import sys
import time
from dataclasses import replace

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from otp_guard.evaluation import review_study as X                                    # noqa: E402
from otp_guard.evaluation.jobs import JobRunner                                       # noqa: E402
from otp_guard.evaluation.runner import PUMPING_ATTACKERS, randomised                 # noqa: E402
from otp_guard.evaluation.sim import LegitSpec                                        # noqa: E402

BLOCK_QUARANTINE = "quarantine 6/5 min, 8-digit prefix"      # X0's selection on the 10,000-number block


def specs():
    q = BLOCK_QUARANTINE
    out = []
    for shape in ("flat", "diurnal", "diurnal with campaigns"):                   # X4, a day
        for s in X.LONG:
            out.append(("S_X4", ("day", shape, q, s), X.legit_only(q, s, 24 * 60, X.legit(200, bursts=X.shape_bursts(shape)))))
    base = LegitSpec().rate_per_min
    for m in X.X4_RATE_MULTIPLES:                                                 # X4, attack at rate
        for s in X.SEEDS:
            a = replace(randomised(PUMPING_ATTACKERS["concentrated_pumper_no_verify"], s), shared_blocks=True)
            out.append(("S_X4", ("attack", m, q, s), X.dense_attack(q, a, s, X.legit(200, rate_per_min=base * m), 60)))
    for aname, a0 in X.x5_attackers().items():                                    # X5, a day
        for s in X.LONG:
            out.append(("S_X5", (aname, q, s), X.dense_attack(q, randomised(a0, s), s, X.legit(200), 24 * 60)))
    for aname, (a0, rate) in X.X7_ATTACKERS.items():                              # X7
        for s in X.SEEDS:
            a = randomised(a0, s)
            if rate is not None:
                a = replace(a, rate_per_min=rate)
            out.append(("S_X7", (aname, q, s), X.mc_attack(q, a, s)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--procs", type=int, default=None)
    ap.add_argument("--checkpoint", default=None)
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    jobs = specs()
    runner = JobRunner(a.procs, a.checkpoint, None)
    t0 = time.time()
    print(f"supplement: {len(jobs)} runs", flush=True)
    res = runner.run([j[2] for j in jobs])
    runner.write_runs(pathlib.Path(a.out) / "review_supplement_runs.jsonl.gz", jobs, res)
    print(json.dumps({"runs": len(jobs), "wall_s": round(time.time() - t0), "code_hash": runner.meta().get("code_hash")}), flush=True)


if __name__ == "__main__":
    main()
