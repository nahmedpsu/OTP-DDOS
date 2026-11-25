#!/usr/bin/env python3
"""The post-decision review studies (config/review_protocol.json), in two stages.

Stage 1 tunes the external baseline (X0) with the matched comparison's rule on its tuning seeds and
selects one setting per prefix length. Stage 2 evaluates the selection on the matched comparison's
evaluation seeds and runs X1-X9 on seeds never used before.

    python3 scripts/run_review_studies.py [--procs 2] [--checkpoint FILE] [--quick]

Writes results/review_studies_runs.jsonl.gz (every run, with its study and index), results/review_selection.json
and results/review_studies_specs.json; scripts/analyse_review_studies.py turns the runs into
results/review_studies.json and results/review_studies.md. Deterministic."""
import argparse
import hashlib
import json
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from otp_guard.evaluation import review_study as X                                    # noqa: E402
from otp_guard.evaluation.jobs import JobRunner, spec_hash, spec_key                  # noqa: E402
from otp_guard.evaluation.provenance import environment                               # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--procs", type=int, default=None)
    ap.add_argument("--checkpoint", default=None)
    ap.add_argument("--reuse", default=None)
    ap.add_argument("--quick", action="store_true", help="one seed and short runs, for a smoke test")
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    out = pathlib.Path(a.out); out.mkdir(exist_ok=True)
    runner = JobRunner(a.procs, a.checkpoint, a.reuse)
    t0 = time.time()

    # ---- stage 1: tune the external baseline
    q = a.quick
    sp, ix = X.study_x0_tuning(seeds=[100] if q else None, legit_minutes=60 if q else None)
    jobs = [("X0_tuning", i, s) for s, i in zip(sp, ix)]
    print(f"stage 1: {len(jobs)} runs", flush=True)
    res = runner.run([j[2] for j in jobs])
    tuning = {}
    for (_, idx, _), r in zip(jobs, res):
        tuning.setdefault((idx[0], idx[1]), []).append(r)
    target = json.loads((ROOT / "results" / "evaluation.json").read_text())["matched"]["selection"]["200"]["service_target_completion_pct"]
    sel = X.select_x0(tuning, target)
    X.set_external(sel["9"]["chosen"])
    print("selected:", {d: v["chosen"] for d, v in sel.items()}, flush=True)

    # ---- stage 2: everything else
    seeds = X.SEEDS[:1] if q else X.SEEDS
    long_seeds = X.LONG[:1] if q else X.LONG
    jobs2 = []

    def add(study, specs, index):
        jobs2.extend((study, i, s) for s, i in zip(specs, index))
    add("X0_eval", *X.study_x0_eval([v["chosen"] for v in sel.values()], seeds=[0] if q else None, legit_minutes=60 if q else None))
    add("X1", *X.study_x1(seeds, 60 if q else 360))
    add("X2", *X.study_x2(seeds, 60 if q else 360, 20 if q else 60))
    add("X3", *X.study_x3(seeds, 60 if q else 360))
    add("X4", *X.study_x4(long_seeds, seeds))
    add("X5", *X.study_x5(long_seeds, 120 if q else 24 * 60))
    add("X6", *X.study_x6(long_seeds, 60 if q else 360))
    add("X7", *X.study_x7(seeds))
    add("X8", *X.study_x8(seeds, 60 if q else 360))
    add("X9", *X.study_x9(X.VALID[:1] if q else X.VALID, 120 if q else 24 * 60))
    print(f"stage 2: {len(jobs2)} runs", flush=True)
    res2 = runner.run([j[2] for j in jobs2])
    wall = time.time() - t0

    res2 = [X.summarise_send_log(dict(r)) if j[0] == "X9" else r for j, r in zip(jobs2, res2)]
    all_jobs, all_res = jobs + jobs2, res + res2
    runner.write_runs(out / "review_studies_runs.jsonl.gz", all_jobs, all_res)
    specs = {}
    for study, idx, spec in all_jobs:
        k = spec_hash(spec)
        if k not in specs:
            specs[k] = {"study": study, "spec": json.loads(spec_key(spec)), "seeds": []}
        specs[k]["seeds"].append(spec.seed)
    (out / "review_studies_specs.json").write_text(json.dumps(specs, indent=0, sort_keys=True))
    meta = {"runs": len(all_jobs), "wall_s": wall, "quick": q,
            "protocol_sha256": hashlib.sha256(X.PROTOCOL_PATH.read_bytes()).hexdigest(),
            "provenance": dict(runner.meta(), environment=environment())}
    (out / "review_selection.json").write_text(json.dumps({"meta": meta, "external_baseline_selection": sel,
                                                            "external": X._SELECTED[X.EXTERNAL]}, indent=1, default=str))
    print(f"done: {len(all_jobs)} runs in {wall:.0f}s", flush=True)


if __name__ == "__main__":
    main()
