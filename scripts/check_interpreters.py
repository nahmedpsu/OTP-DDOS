#!/usr/bin/env python3
"""The revision studies ran their day-long simulations under PyPy and the others under CPython. This check replays a stratified
sample of recorded runs under the other interpreter and compares every recorded field except the wall time.

    python3 scripts/check_interpreters.py --pypy pypy3 [--long 10] [--short 20]      # writes results/revision_interpreter_check.md"""
import argparse
import base64
import gzip
import json
import pathlib
import pickle
import random
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from otp_guard.evaluation import revision_study as V                                  # noqa: E402
from otp_guard.evaluation.jobs import spec_hash                                       # noqa: E402


def rebuild(sel):
    """Every spec of the recorded studies, by (spec hash, seed)."""
    V.register([(n, tuple(u)) for n, u in sel["points"].items()])
    fams = V.FAMILIES
    screen = [n for f in fams for n in V.FROZEN[f]] + [n for f in fams for n in sel["points"] if n.startswith(f + "#")]
    refined = [n for f in fams for n in sel["refined"][f]["points"]]
    frozen = [n for f in fams for n in V.FROZEN[f]]
    main_ = [sel["selected"][f]["main"] for f in fams]
    built = [V.study_screen(["none"] + screen), V.study_screen(["none"] + refined), V.study_confirm(["none"] + [n for f in fams for n in sel["finalists"][f]]),
             V.study_principal(frozen + [n for n in main_ if n not in frozen]), V.study_unseen([n for n in dict.fromkeys(main_) if n not in frozen]),
             V.study_variants_tuning(), V.study_variants_eval(sel["variants"]["chosen"].values()), V.study_harm(), V.study_day_long()]
    return {(spec_hash(s), s.seed): s for specs, _ in built for s in specs}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pypy", default="pypy3"); ap.add_argument("--long", type=int, default=10); ap.add_argument("--short", type=int, default=20)
    a = ap.parse_args()
    res = ROOT / "results"
    sel = json.loads((res / "revision_selection.json").read_text())
    specs = rebuild(sel)
    rows = []
    with gzip.open(res / "revision_studies_runs.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            rows.append(r)
    missing = sum((r["spec_hash"], r["spec"]["seed"]) not in specs for r in rows)
    rng = random.Random(20261223)
    is_long = lambda r: r["spec"]["minutes"] > 360                                    # noqa: E731
    out, total, bad = [], 0, 0
    for word, pick, exe, k in (("PyPy, replayed under CPython", [r for r in rows if is_long(r)], sys.executable, a.long),
                               ("CPython, replayed under PyPy", [r for r in rows if not is_long(r)], a.pypy, a.short)):
        studies = sorted({r["study"] for r in pick})
        sample = []
        while len(sample) < min(k, len(pick)):
            st = studies[len(sample) % len(studies)]
            c = rng.choice([r for r in pick if r["study"] == st])
            if c not in sample:
                sample.append(c)
        w = subprocess.Popen([exe, str(ROOT / "scripts" / "sim_worker.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        same = 0
        for r in sample:
            w.stdin.write(base64.b64encode(pickle.dumps(specs[(r["spec_hash"], r["spec"]["seed"])], protocol=4)).decode() + "\n"); w.stdin.flush()
            new = json.loads(w.stdout.readline())
            old = {x: y for x, y in r.items() if x not in ("study", "index", "spec_hash", "code_hash", "wall_s")}
            new.pop("wall_s", None)
            eq = json.dumps(old, sort_keys=True) == json.dumps(new, sort_keys=True)
            same += eq; total += 1; bad += not eq
            print(word, r["study"], r["index"], "identical" if eq else "DIFFERENT", flush=True)
        w.stdin.close(); w.wait()
        out.append(f"| {word} | {len(sample)} | {same} |")
    text = ("# Interpreter check of the revision studies\n\n`python3 scripts/check_interpreters.py --pypy pypy3`: a stratified sample of recorded runs, replayed under the other "
            "interpreter; every recorded field except the wall time is compared.\n\n| Recorded under | Runs replayed | Identical |\n|---|---:|---:|\n" + "\n".join(out)
            + f"\n\nRecorded runs whose specification could not be rebuilt from the protocol and the selection: {missing} of {len(rows)}.\n")
    (res / "revision_interpreter_check.md").write_text(text)
    print(text)
    sys.exit(1 if bad or missing else 0)


if __name__ == "__main__":
    main()
