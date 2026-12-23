#!/usr/bin/env python3
"""One simulation at a time for scripts/run_revision_studies.py: reads a pickled SimSpec per line (base64) on standard
input and writes the result as one JSON line. The simulator needs neither numpy nor scipy, so the worker also runs on
PyPy, which is faster on the day-long runs; results/revision_interpreter_check.md compares the two interpreters."""
import base64
import json
import pathlib
import pickle
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from otp_guard.evaluation.sim import run_sim                        # noqa: E402

for line in sys.stdin:
    spec = pickle.loads(base64.b64decode(line))
    sys.stdout.write(json.dumps(run_sim(spec), default=str) + "\n")
    sys.stdout.flush()
