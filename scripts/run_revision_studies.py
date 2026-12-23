#!/usr/bin/env python3
"""The revision studies (config/revision_protocol.json), in the protocol's order: screening, refinement and confirmation
of the calibration (V1), the principal comparison on 50 seeds (V2), the published quarantine's options (V3), the
distribution of harm (V4) and further seeds of the day-long attack (V5).

    python3 scripts/run_revision_studies.py [--procs 2] [--pypy pypy3] [--checkpoint FILE] [--quick]

Runs longer than six simulated hours go to PyPy workers when --pypy names an interpreter; the others to this one.
An interrupted invocation resumes from the checkpoint (same code hash only). Writes
results/revision_studies_runs.jsonl.gz and results/revision_selection.json; scripts/analyse_revision_studies.py turns
them into results/revision_studies.{json,md}. Deterministic."""
import argparse
import base64
import gzip
import hashlib
import json
import pathlib
import pickle
import queue
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from otp_guard.evaluation import revision_study as V                                  # noqa: E402
from otp_guard.evaluation.jobs import spec_hash, spec_key                             # noqa: E402
from otp_guard.evaluation.provenance import code_hash, environment                    # noqa: E402

LONG = 6 * 60


class Pool:
    def __init__(self, procs, pypy, checkpoint):
        self.procs, self.pypy, self.path = procs, pypy, pathlib.Path(checkpoint) if checkpoint else None
        self.code, self.done, self.lock = code_hash(), {}, threading.Lock()
        self.counts = {"run": 0, "resumed": 0}
        if self.path and self.path.exists():
            for line in open(self.path):
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row["code_hash"] == self.code:
                    self.done[(row["spec_hash"], row["seed"])] = row["result"]
        self.counts["resumed"] = len(self.done)
        self.workers = [{} for _ in range(procs)]

    def _worker(self, slot, kind):
        w = self.workers[slot]
        if kind not in w:
            exe = self.pypy if kind == "long" else sys.executable
            w[kind] = subprocess.Popen([exe, str(ROOT / "scripts" / "sim_worker.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        return w[kind]

    def run(self, jobs, label):
        todo, seen = [], set()
        for _, _, sp in jobs:
            key = (spec_hash(sp), sp.seed)
            if key not in self.done and key not in seen:
                seen.add(key); todo.append((key, sp))
        todo.sort(key=lambda x: -(x[1].minutes + x[1].warmup_minutes))
        q = queue.Queue()
        for t in todo:
            q.put(t)
        t0, errors, n = time.time(), [], [0]
        ck = open(self.path, "a") if self.path else None

        def loop(slot):
            while not errors:
                try:
                    key, sp = q.get_nowait()
                except queue.Empty:
                    return
                kind = "long" if self.pypy and sp.minutes > LONG else "short"
                w = self._worker(slot, kind)
                try:
                    w.stdin.write(base64.b64encode(pickle.dumps(sp, protocol=4)).decode() + "\n"); w.stdin.flush()
                    line = w.stdout.readline()
                    r = json.loads(line)
                except Exception as e:                                    # noqa: BLE001 - reported and stops the run
                    errors.append((kind, sp, repr(e)))
                    return
                with self.lock:
                    self.done[key] = r
                    self.counts["run"] += 1; n[0] += 1
                    if ck:
                        ck.write(json.dumps({"spec_hash": key[0], "seed": key[1], "code_hash": self.code, "result": r}) + "\n"); ck.flush()
                    if n[0] % 100 == 0:
                        print(f"  {label}: {n[0]}/{len(todo)} in {time.time() - t0:.0f}s", flush=True)
        ts = [threading.Thread(target=loop, args=(i,)) for i in range(self.procs)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        if ck:
            ck.close()
        if errors:
            raise SystemExit(f"a worker failed: {errors[0]}")
        print(f"{label}: {len(jobs)} runs ({len(todo)} new) in {time.time() - t0:.0f}s", flush=True)
        return [self.done[(spec_hash(sp), sp.seed)] for _, _, sp in jobs]

    def close(self):
        for w in self.workers:
            for p in w.values():
                p.stdin.close(); p.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--procs", type=int, default=2)
    ap.add_argument("--pypy", default=None)
    ap.add_argument("--checkpoint", default=None)
    ap.add_argument("--quick", action="store_true", help="few settings, one seed, short runs: a smoke test")
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    out = pathlib.Path(a.out); out.mkdir(exist_ok=True)
    if a.quick:
        V.DAY = 90
        V.VP["principal"].update(attack_seeds=1, benign_seeds=1); V.VP["harm"].update(hour_seeds=1, day_seeds=1)
        for k in ("tuning", "evaluation", "harm", "day_long", "variants"):
            V.SD[k] = [V.SD[k][0], V.SD[k][0] + 1]
        V.CAL.update(screening_seeds={"attack": 1, "benign": 1}, confirmation_seeds={"attack": 1, "benign": 1})
        for n in [n for n in V.VARIANTS if not n.endswith(", 4/5 min")]:
            V.VARIANTS.pop(n)
    pool, jobs_all, t0 = Pool(a.procs, a.pypy, a.checkpoint), [], time.time()

    def study(name, built):
        jobs = [(name, i, s) for s, i in zip(*built)]
        res = pool.run(jobs, name)
        jobs_all.extend(zip(jobs, res))
        return {tuple(j[1]): r for j, r in zip(jobs, res)}

    # ---- V1 calibration
    pts = V.screening_points()
    screen = [n for fam in V.FAMILIES for n in V.FROZEN[fam] + [p[0] for p in (pts[fam][:2] if a.quick else pts[fam])]]
    tuned = study("V1_screening", V.study_screen(["none"] + screen))
    table = V.tuning_table(tuned)
    levels, sel = V.CAL["service_levels_points"], {"refined": {}, "finalists": {}, "selected": {}}
    refined = []
    for fam in V.FAMILIES:
        best = V.rank(table, fam, levels["main"])[:V.CAL["refinement_parents"]]
        r = V.refinement_points(fam, best[:1] if a.quick else best)
        V.register(r); refined += [n for n, _ in r]
        sel["refined"][fam] = {"parents": best, "points": {n: list(u) for n, u in r}}
    tuned.update(study("V1_refinement", V.study_screen(["none"] + refined)))
    table = V.tuning_table(tuned)
    sel["screening_table"] = table
    finalists = []
    for fam in V.FAMILIES:
        f = V.rank(table, fam, levels["main"])[:V.CAL["confirmation_finalists"]["main"]]
        f += [n for n in V.rank(table, fam, levels["strict"])[:V.CAL["confirmation_finalists"]["strict"]] if n not in f]
        sel["finalists"][fam] = f; finalists += f
    confirmed = study("V1_confirmation", V.study_confirm(["none"] + finalists))
    both = {k: r for k, r in tuned.items() if k[1] in finalists + ["none"]}
    both.update(confirmed)
    final = V.tuning_table(both)
    sel["confirmed_table"] = final
    for fam in V.FAMILIES:
        sel["selected"][fam] = {lv: V.rank(final, fam, pts_)[0] for lv, pts_ in levels.items()}
    sel["descriptions"] = {n: V.describe(n) for n in table}
    sel["points"] = {n: list(u) for n, u in V.POINTS.items()}
    print("selected:", {f: {lv: (n, V.describe(n)) for lv, n in s.items()} for f, s in sel["selected"].items()}, flush=True)

    # ---- V2 principal comparison, unseen attackers
    main_ = [sel["selected"][f]["main"] for f in V.FAMILIES]
    frozen = [n for f in V.FAMILIES for n in V.FROZEN[f]]
    names = frozen + [n for n in main_ if n not in frozen]
    study("V2_principal", V.study_principal(names))
    study("V2_unseen", V.study_unseen([n for n in dict.fromkeys(main_) if n not in frozen]))

    # ---- V3 options of the published quarantine
    vt = V.tuning_table(study("V3_variants_tuning", V.study_variants_tuning()))
    chosen = {}
    for base in V._V["variants"]:
        mine = [n for n in vt if n.rsplit(",", 1)[0] == base]
        ok = [n for n in mine if vt[n]["cost"] <= levels["main"]]
        chosen[base] = min(ok, key=lambda n: (vt[n]["sum"], vt[n]["cost"])) if ok else min(mine, key=lambda n: vt[n]["cost"])
    sel["variants"] = {"table": vt, "chosen": chosen}
    print("variants:", chosen, flush=True)
    study("V3_variants", V.study_variants_eval(chosen.values()))

    # ---- V4, V5
    study("V4_harm", V.study_harm())
    study("V5_day_long", V.study_day_long())
    pool.close()

    with gzip.open(out / "revision_studies_runs.jsonl.gz", "wt") as f:
        for (name, idx, spec), r in jobs_all:
            r = dict(r, study=name, index=idx, spec_hash=spec_hash(spec), code_hash=pool.code)
            f.write(json.dumps(r) + "\n")
    specs = {}
    for (name, idx, spec), _ in jobs_all:
        specs.setdefault(spec_hash(spec), {"study": name, "spec": json.loads(spec_key(spec)), "seeds": []})["seeds"].append(spec.seed)
    (out / "revision_studies_specs.json").write_text(json.dumps(specs, indent=0, sort_keys=True))
    meta = {"runs": len(jobs_all), "wall_s": time.time() - t0, "quick": a.quick, "code_hash": pool.code, **pool.counts, "pypy": a.pypy,
            "protocol_sha256": hashlib.sha256(V.PROTOCOL_PATH.read_bytes()).hexdigest(), "environment": environment()}
    (out / "revision_selection.json").write_text(json.dumps({"meta": meta, **sel}, indent=1))
    print(f"done: {len(jobs_all)} runs in {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
