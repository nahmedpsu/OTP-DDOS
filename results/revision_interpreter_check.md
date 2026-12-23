# Interpreter check of the revision studies

`python3 scripts/check_interpreters.py --pypy pypy3`: a stratified sample of recorded runs, replayed under the other interpreter; every recorded field except the wall time is compared.

| Recorded under | Runs replayed | Identical |
|---|---:|---:|
| PyPy, replayed under CPython | 10 | 10 |
| CPython, replayed under PyPy | 20 | 20 |

Recorded runs whose specification could not be rebuilt from the protocol and the selection: 0 of 4938.
