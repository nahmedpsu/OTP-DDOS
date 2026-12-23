#!/usr/bin/env python3
"""Controlled laboratory measurements of the implementation on a real Redis (release 2.11.0): what each destination
policy adds to a request, throughput and latency against concurrency, whether limits hold when several processes use
them at once, what a killed process leaves behind, what an observer learns from response times, and what keyed
pseudonyms in place of phone numbers cost.

    python3 scripts/lab_measurements.py [--parts overhead,throughput,concurrency,crash,timing,pseudonyms] [--quick]

Every vendor is a fake; the numbers are the pipeline's own work and its Redis round trips on this machine. Writes
results/lab_measurements.json and results/lab_measurements.md. Needs redis-server, uvicorn and httpx."""
import argparse
import collections
import hashlib
import hmac
import itertools
import json
import multiprocessing as mp
import os
import pathlib
import random
import re
import signal
import socket
import statistics as st
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "scripts"))

import load_test as LT                                                               # noqa: E402
from otp_guard.config import ALL_FEATURES, Config                                    # noqa: E402
from otp_guard.pipeline import Pipeline, Request                                     # noqa: E402
from otp_guard.services import Services                                              # noqa: E402
from otp_guard.store import RedisStore, SystemClock                                  # noqa: E402

PORT = LT.REDIS_PORT
pct = LT.pct
_NO = {"block_tests": ()}
_CTR = dict(block_count_limit=(4, 600), block_count_action="graded")
POLICIES = {
    "none": (ALL_FEATURES, _NO),
    "sequential tests": (ALL_FEATURES, {}),
    "counter": (ALL_FEATURES | {"block_count_limit"}, dict(_NO, **_CTR)),
    "counter and tests": (ALL_FEATURES | {"block_count_limit"}, _CTR),
    "quarantine": (ALL_FEATURES | {"block_count_limit"}, dict(_NO, block_count_mode="quarantine", block_count_action="refuse",
                                                                block_count_limit=(2, 300), block_quarantine_digits=9)),
}


class PseudonymStore(RedisStore):
    """Redis keys carry a keyed hash (HMAC-SHA256, 16 hex digits) in place of every phone number, address and fingerprint:
    every part of a key with seven or more characters is replaced, so names, short counters and dialling prefixes stay readable.
    Set members and stored documents are not changed (the audit record and the pattern window hold the number itself)."""

    def __init__(self, client, clock, secret=b"rotated-weekly"):
        cache = {}

        def h(key):
            k = cache.get(key)
            if k is None:
                k = ":".join(p if (len(p) < 7 or p.isalpha() or p.startswith("App/")) else hmac.new(secret, p.encode(), hashlib.sha256).hexdigest()[:16]
                             for p in key.split(":"))
                if len(cache) < 200_000:
                    cache[key] = k
            return k
        super().__init__(_KeyMap(client, h), clock)


class _KeyMap:
    """A Redis client whose first argument (the key) is mapped; pipelines and scripts map theirs too."""

    def __init__(self, target, h):
        self._t, self._h = target, h

    def __getattr__(self, name):
        f = getattr(self._t, name)
        if name in ("pipeline",):
            return lambda *a, **k: _KeyMap(f(*a, **k), self._h)
        if name in ("register_script",):
            def reg(src):
                s = f(src)
                return lambda keys=(), args=(), client=None: s(keys=[self._h(k) for k in keys], args=args)
            return reg
        if not callable(f) or name in ("execute", "multi", "reset", "ping", "flushall", "info", "connection_pool", "scan_iter"):
            return f

        def call(*a, **k):
            if name == "eval" or name == "evalsha":
                n = a[1]
                a = a[:2] + tuple(self._h(x) for x in a[2:2 + n]) + a[2 + n:]
            elif a and isinstance(a[0], str):
                a = (self._h(a[0]),) + a[1:]
            return f(*a, **k)
        return call

    def __enter__(self):
        self._t.__enter__(); return self

    def __exit__(self, *a):
        return self._t.__exit__(*a)


class RecordingSender:
    """Hands a message to the 'vendor': a list in Redis, so that what was handed over survives the process."""
    instant_receipts = False

    def __init__(self, client):
        self.r = client

    def enqueue(self, channel, mobile, text, log_id, delay, provider=None):
        self.r.rpush("lab:handed_over", log_id)


def client(db=0):
    import redis
    return redis.Redis(port=PORT, db=db)


def build(policy="none", store_cls=RedisStore, offset_s=0.0, record=False, **cfg_over):
    cfg = Config()
    cfg.response_floor_ms = 0
    sl = cfg.source_limits["App/RegisterOTP"]
    for k in list(sl):
        if k.startswith("per_"):
            sl[k] = 10 ** 9
    sl["per_country"] = {}
    cfg.asn_limit_default = 10 ** 9; cfg.ip_limit = (10 ** 9, 60); cfg.subnet_limit = (10 ** 9, 60)
    cfg.global_sms_per_hour = cfg.global_spend_units_per_hour = 10 ** 9
    f, over = POLICIES[policy]
    cfg.features = f
    for k, v in {**over, **cfg_over}.items():
        setattr(cfg, k, v)
    svc = Services(); svc.recaptcha.scores["good"] = 0.9; svc.prefixes.add("96650"); svc.prefixes.add("96655")
    clock = SystemClock()
    if offset_s:
        base = clock

        class Later:
            def now(self):
                return base.now() + offset_s
        clock = Later()
    c = client()
    svc.sender.instant_receipts = False
    if record:
        svc.sender = RecordingSender(c)
    return Pipeline(cfg, svc, clock, store=store_cls(c, clock))


_n = itertools.count()


def request(p, mobile, i, mature=True):
    fp = f"lab-{os.getpid()}-{next(_n)}"
    tok = p.sessions.issue("web", fp, 1800)
    if mature:
        p.sessions.set_first_seen(fp, time.time() - 7200)
    return Request(mobile=mobile, session_token=tok, nonce=f"{os.getpid()}-{next(_n)}", ip=f"198.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}",
                   post={"g-recaptcha-response": "good"}, origin="https://example.com/x")


# ---------------------------------------------------------------- 1. overhead of each policy
def overhead(n, stores=(RedisStore,), policies=tuple(POLICIES), repeats=3):
    """The life of a send (request, receipt, code entry) for each policy, in interleaved rounds."""
    out = collections.defaultdict(lambda: collections.defaultdict(list))
    for rep in range(repeats):
        order = [(pol, s) for pol in policies for s in stores]
        random.Random(rep).shuffle(order)
        for pol, s in order:
            c = client(); c.flushall()
            p = build(pol, s)
            rng = random.Random(rep)
            blocks = [f"{a}{b:03d}" for a in ("96650", "96655") for b in range(1000)]     # one message per block, so no policy acts
            rng.shuffle(blocks)
            for i in range(60):                                            # warm up connections and scripts
                p.process(request(p, f"{blocks.pop()}{rng.randrange(10 ** 4):04d}", i))
            c.config_resetstat(); p.store.round_trips = 0
            sent = 0
            for i in range(n):
                req = request(p, f"{blocks[i]}{rng.randrange(10 ** 4):04d}", i)
                t0 = time.perf_counter(); r = p.process(req); t1 = time.perf_counter()
                key = (pol, s.__name__)
                if r.log_id is None:
                    out[key]["not sent"].append((t1 - t0) * 1000); continue
                sent += 1
                p.feedback.on_delivery(r.log_id, True); t2 = time.perf_counter()
                e = p.store.get(p.feedback._key(r.log_id))
                if i % 3:
                    p.feedback.verify(req.session_id, r.log_id, e["code"])
                t3 = time.perf_counter()
                out[key]["request"].append((t1 - t0) * 1000); out[key]["receipt"].append((t2 - t1) * 1000)
                if i % 3:
                    out[key]["code entry"].append((t3 - t2) * 1000)
            out[key]["round trips"].append(p.store.round_trips / n)
            out[key]["commands"].append(sum(v["calls"] for v in c.info("commandstats").values()) / n)
            out[key]["memory_mb"].append(c.info("memory")["used_memory"] / 1e6)
    rows = []
    for (pol, s), d in out.items():
        rows.append({"policy": pol, "store": s, "n": len(d["request"]), "not_sent": len(d["not sent"]),
                     **{k.replace(" ", "_") + "_ms": {"p50": pct(d[k], 50), "p95": pct(d[k], 95), "p99": pct(d[k], 99)} for k in ("request", "receipt", "code entry")},
                     "round_trips": st.mean(d["round trips"]), "commands": st.mean(d["commands"]), "memory_mb": st.mean(d["memory_mb"])})
    return sorted(rows, key=lambda r: (r["store"], list(POLICIES).index(r["policy"])))


# ---------------------------------------------------------------- 2. throughput and latency over HTTP
def throughput(n, workers=(1, 2, 4), conc=(1, 4, 16, 64)):
    rows = []
    for w in workers:
        LT.start_api = lambda floor, *a, w=w, **k: start_app(floor, "otp_guard.api:app_from_env", w, 0, 0.5, 0.0)
        for c in conc:
            r = LT.phase2(n, c, 0, client(), mix="default")
            allv = [v for v in r["latency_by_outcome_ms"].values()]
            sent = r["latency_by_outcome_ms"].get("sent", {})
            errs = sum(k.get("server_error", 0) for k in r["by_kind"].values())
            rows.append({"workers": w, "concurrency": c, "requests": n, "throughput_rps": r["throughput_rps"], "sent_p50": sent.get("p50"),
                         "sent_p95": sent.get("p95"), "sent_p99": sent.get("p99"), "errors": errs, "outcomes": len(allv)})
            print("  throughput", rows[-1], flush=True)
    return rows


# ---------------------------------------------------------------- 3. limits under concurrent processes
def _contend(args):
    kind, block, tries, start_at, seed = args
    p = build("counter" if kind.startswith("counter") else ("quarantine" if kind == "quarantine" else "none"),
              **({"global_sms_per_hour": 200, "global_spend_units_per_hour": 10 ** 9} if kind == "hourly budget" else {}))
    rng = random.Random(seed)
    reqs = []
    for i in range(tries):
        b = f"96655{rng.randrange(10 ** 3):03d}" if kind == "hourly budget" else block
        reqs.append(request(p, f"{b}{rng.randrange(10 ** (12 - len(b))):0{12 - len(b)}d}", seed * 1000 + i))
    while time.time() < start_at:
        pass
    sent = 0
    if kind.endswith("read, then write (control)"):
        c = client()
        for r in reqs:                                                      # the baseline's rule: read the count, act, then add
            key = f"lab:naive:{r.mobile[:8]}"
            if int(c.get(key) or 0) < 4:
                p.sms_history.next_id()
                c.incr(key); sent += 1
        return sent
    for r in reqs:
        x = p.process(r)
        sent += x.log_id is not None and x.channel == "sms"
    return sent


def concurrency(rounds, procs=8, tries=6):
    """Each round, `procs` processes start together on one fresh block (or on one hourly budget of 200 messages)."""
    out = {}
    for kind, limit in (("counter", 4), ("counter, read, then write (control)", 4), ("quarantine", 2), ("hourly budget", 200)):
        per_round, k, tr = [], rounds if kind != "hourly budget" else max(3, rounds // 10), tries if kind != "hourly budget" else 60
        with mp.Pool(procs) as pool:
            for j in range(k):
                c = client(); c.flushall()
                now = time.time()
                if kind == "quarantine" and now % 300 > 290:
                    time.sleep(12)
                block = f"96650{j % 1000:03d}" if kind != "quarantine" else f"96650{j % 1000:03d}7"
                start = time.time() + 0.35 + 0.02 * tr
                per_round.append(sum(pool.map(_contend, [(kind, block, tr, start, 1 + j * procs + q) for q in range(procs)], chunksize=1)))
        out[kind] = {"limit": limit, "rounds": k, "processes": procs, "attempts_per_round": procs * tr, "max_sent": max(per_round),
                     "mean_sent": st.mean(per_round), "rounds_over_limit": sum(x > limit for x in per_round)}
        print("  concurrency", kind, out[kind], flush=True)
    return out


# ---------------------------------------------------------------- 4. processes killed at random moments
def _victim(seed):
    p = build("counter and tests", record=True)
    rng = random.Random(seed)
    i = 0
    while True:
        i += 1
        r = p.process(request(p, f"96650{rng.randrange(10 ** 7):07d}", rng.randrange(10 ** 7)))
        if r.log_id is None:
            continue
        p.store.r.rpush("lab:returned", r.log_id)
        p.feedback.on_delivery(r.log_id, True)
        if i % 3:
            e = p.store.get(p.feedback._key(r.log_id))
            p.feedback.verify("lab", r.log_id, e["code"])


def crash(kills):
    """Kill a process that serves requests, `kills` times at random moments; then let a worker recover and audit the store."""
    c = client(); c.flushall()
    rng = random.Random(20261223)
    for k in range(kills):
        q = mp.Process(target=_victim, args=(k,)); q.start()
        time.sleep(0.35 + rng.uniform(0.0, 0.25))
        os.kill(q.pid, signal.SIGKILL); q.join()
    before = len(c.zrange("otp:intents", 0, -1))
    later = build("counter and tests", offset_s=400.0)                        # after the grace period, the timeout and the recovery age
    replayed = later.feedback.recover()
    later.feedback.run_due_timeouts(); later.feedback.run_due_timeouts()
    hour = [k.decode() for k in c.keys("global:sms:count:*")]
    reserved = sum(int(c.get(k)) for k in hour)
    ids = [int(k.decode().split(":")[1]) for k in c.keys("smslog:*") if k != b"smslog:seq"]
    handed = [int(x) for x in c.lrange("lab:handed_over", 0, -1)]
    handed_set = set(handed)
    audit_sms = no_entry = not_handed = twice = missing = missing_not_handed = 0
    for i in ids:
        rec = later.sms_history.get(i)
        if rec["channel"] != "sms":
            continue
        audit_sms += 1
        e = later.store.get(later.feedback._key(i))
        if e is None:
            no_entry += 1; continue
        not_handed += i not in handed_set
        got = later.rep.get("num:" + rec["phone_number"])
        n = got.verified + got.failed + got.undelivered
        twice += n > 1
        missing += n == 0
        missing_not_handed += n == 0 and i not in handed_set
    out = {"kills": kills, "sends_handed_to_vendor": len(handed), "duplicate_hand_overs": len(handed) - len(set(handed)),
           "audit_records": audit_sms, "budget_units_reserved": reserved, "budget_units_without_audit_record": reserved - audit_sms,
           "audit_records_without_code_entry": no_entry, "code_entries_never_handed_over": not_handed,
           "transitions_interrupted": before, "effect_batches_replayed": replayed, "outcomes_applied_twice": twice,
           "outcomes_missing_after_recovery": missing, "of_these_never_handed_over": missing_not_handed, "hand_overs_without_record": len(handed_set - set(ids))}
    print("  crash", out, flush=True)
    return out


# ---------------------------------------------------------------- 5. response times as a side channel
def start_app(floor_ms, app, workers, latency_ms, sigma, timeout_prob):
    LT.LIMITS_PATH.write_text(json.dumps({"App/RegisterOTP": {f"per_{p}_{plat}": 10 ** 9 for p in ("minute", "hour")
                                                              for plat in ("web", "ios", "android", "legacy_app")}}))
    env = dict(os.environ, PORT=str(LT.API_PORT), REDIS_URL=f"redis://127.0.0.1:{PORT}/1", RESPONSE_FLOOR_MS=str(floor_ms), LOAD_TEST_DEBUG_HEADER="1",
               PYTHONPATH=f"{ROOT / 'src'}:{ROOT / 'scripts'}", PREFIX_TABLE_PATH=str(ROOT / "config" / "prefixes.json"), SOURCE_LIMITS_PATH=str(LT.LIMITS_PATH),
               ATTESTATION_GRACE_UNTIL="2030-01-01T00:00:00Z", SESSION_HMAC_KEY="load-test-key", ASN_LIMIT_DEFAULT="1000000000",
               IP_LIMIT_PER_MINUTE="1000000000", FAKE_RECAPTCHA_SCORES="good:0.9,mid:0.6", FAKE_VENDOR_LATENCY_MS=str(latency_ms) if latency_ms else "",
               FAKE_VENDOR_LATENCY_SIGMA=str(sigma), FAKE_VENDOR_TIMEOUT_PROB=str(timeout_prob), FAKE_VENDOR_TIMEOUT_MS="2000", LAB_FLOOR_MS=str(floor_ms))
    # the listening socket is made here with TCP_NODELAY, which the accepted sockets inherit: with several worker processes
    # uvicorn leaves Nagle's algorithm on, and with delayed acknowledgements every reply then takes about 40 ms longer
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.bind(("127.0.0.1", LT.API_PORT)); sock.listen(1024)
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--factory", "--fd", str(sock.fileno()), "--workers", str(workers), "--log-level", "warning"],
                         env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, pass_fds=(sock.fileno(),))
    sock.close()
    import httpx
    for _ in range(150):
        try:
            httpx.get(f"http://127.0.0.1:{LT.API_PORT}/healthz", timeout=1); return p
        except Exception:                                                    # noqa: BLE001
            time.sleep(0.1)
    raise RuntimeError("api did not start")


def timing_run(n, floor_ms, mode, conc=32, workers=4):
    """Half the requests lead to a send (HLR look-up, SMS), half are refused at Step 1; the vendors have heavy-tailed latency.
    The observer fits one threshold on the first half of the run and applies it to the second."""
    import httpx
    client(1).flushdb()
    api = start_app(floor_ms, "otp_guard.api:app_from_env" if mode == "padded reply" else "lab_early_reply:app", workers, 50.0, 1.2, 0.01)
    base = f"http://127.0.0.1:{LT.API_PORT}"
    try:
        setup = httpx.Client(base_url=base, timeout=60)
        toks = [setup.post("/session", json={"platform": "web", "fingerprint": f"t{random.random()}", "recaptcha_token": "good"}).json()["session_token"]
                for _ in range(n)]
        local = threading.local()

        def one(i):
            if not hasattr(local, "c"):
                local.c = httpx.Client(base_url=base, timeout=60)
            rng = random.Random(i)
            send = rng.random() < 0.5
            h = {"X-Forwarded-For": f"198.{(i >> 8) & 255}.{i & 255}.7", "Origin": "https://example.com", "Host": "example.com"}
            if send:
                h["Authorization"] = "Bearer " + toks[i]
            t0 = time.perf_counter()
            local.c.post("/otp/request", json={"mobile": f"96655{rng.randrange(10 ** 7):07d}", "nonce": f"t{i}", "recaptcha_token": "good"}, headers=h)
            return send, (time.perf_counter() - t0) * 1000
        t0 = time.perf_counter()
        with ThreadPoolExecutor(conc) as ex:
            res = list(ex.map(one, range(n)))
        wall = time.perf_counter() - t0
    finally:
        api.terminate(); api.wait(timeout=15)
    half = n // 2
    a1, b1 = [v for s, v in res[:half] if s], [v for s, v in res[:half] if not s]
    a2, b2 = [v for s, v in res[half:] if s], [v for s, v in res[half:] if not s]
    thr, below = LT.fit_threshold(a1, b1)
    a, b = a1 + a2, b1 + b2
    out = {"mode": mode, "floor_ms": floor_ms, "requests": n, "concurrency": conc, "workers": workers,
           "send_p50": pct(a, 50), "send_p95": pct(a, 95), "refusal_p50": pct(b, 50), "refusal_p95": pct(b, 95),
           "sends_more_than_50ms_late": sum(v > floor_ms + 50 for v in a) / len(a),
           "observer_accuracy_held_out": LT.apply_threshold(a2, b2, thr, below), "throughput_rps": n / wall}
    print("  timing", out, flush=True)
    return out


def timing(n, runs):
    rows = []
    for mode, floors in (("padded reply", (400, 1000, 2500)), ("early reply (prototype)", (400,))):
        for fl in floors:
            rs = [timing_run(n, fl, mode) for _ in range(runs)]
            rows.append({k: (st.mean(r[k] for r in rs) if isinstance(rs[0][k], float) else rs[0][k]) for k in rs[0]}
                        | {"runs": runs, "observer_accuracy_range": [min(r["observer_accuracy_held_out"] for r in rs), max(r["observer_accuracy_held_out"] for r in rs)]})
    return rows


# ---------------------------------------------------------------- 6. pseudonymous keys
def _number_in(text):
    return re.search(r"(?<![0-9a-zA-Z])966\d{5,9}(?![0-9a-zA-Z])", text) is not None


def _content(c, k):
    t = c.type(k).decode()
    v = {"string": lambda: c.get(k), "zset": lambda: c.zrange(k, 0, -1), "set": lambda: c.smembers(k), "hash": lambda: c.hgetall(k)}.get(t, lambda: "")()
    return str(v)


def pseudonyms(n):
    """The same requests with plain and with keyed-hash keys: are the decisions the same, and what does it cost?"""
    decisions = {}
    for s in (RedisStore, PseudonymStore):
        client().flushall()
        p = build("counter and tests", s)
        rng, row = random.Random(5), []
        for i in range(n):
            b = f"96650{rng.randrange(12):03d}"
            r = p.process(request(p, f"{b}{rng.randrange(10 ** 4):04d}", i, mature=rng.random() < 0.5))
            row.append((r.rejected_at, r.tier, r.channel))
            if r.log_id is not None:
                p.feedback.on_delivery(r.log_id, True)
                if rng.random() < 0.5:
                    p.feedback.verify("lab", r.log_id, p.store.get(p.feedback._key(r.log_id))["code"])
        decisions[s.__name__] = row
        if s is PseudonymStore:
            keys = [k.decode() for k in client().keys("*")]
            clear = sum(_number_in(k) for k in keys)
            c = client()
            inside = collections.Counter(k.split(":")[0] for k in keys if _number_in(_content(c, k)))
    a, b = decisions.values()
    return {"requests": n, "different_decisions": sum(x != y for x, y in zip(a, b)), "distinct_outcomes": len(set(a)),
            "keys_with_a_number_in_clear": clear, "keys": len(keys), "contents_with_a_number_in_clear": dict(inside),
            "overhead": overhead(max(200, n // 3), (RedisStore, PseudonymStore), ("counter and tests",))}


def report(R):
    m = R.get("machine", {})
    o = ["# Laboratory measurements (release 2.11.0)", "",
         f"`python3 scripts/lab_measurements.py`; one machine with {m.get('cpus')} virtual processors, Python {m.get('python')}, Redis {m.get('redis')}, simulated vendors. "
         "Clients, server processes and Redis share the processors, so the numbers show relative cost and correctness, not the capacity of a deployment.", ""]
    ms = lambda d: " / ".join(f"{d[k]:.2f}" for k in ("p50", "p95", "p99"))                                    # noqa: E731
    if "overhead" in R:
        o += ["## Processing time by destination policy", "", "One request at a time; vendor calls take no time. p50 / p95 / p99 in milliseconds.", "",
              "| Policy | Requests | Request | Delivery receipt | Code entry | Round trips per message | Redis commands per message | Store memory, MB |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
        o += [f"| {r['policy']} | {r['n']} | {ms(r['request_ms'])} | {ms(r['receipt_ms'])} | {ms(r['code_entry_ms'])} | {r['round_trips']:.1f} | {r['commands']:.0f} | {r['memory_mb']:.1f} |" for r in R["overhead"]] + [""]
    if "throughput" in R:
        o += ["## Throughput and latency over HTTP", "", "Reply floor and vendor latency switched off; default traffic mix of scripts/load_test.py.", "",
              "| Worker processes | Concurrent clients | Requests/s | Sent, p50 / p95 / p99 (ms) | Server errors |", "|---:|---:|---:|---:|---:|"]
        o += [f"| {r['workers']} | {r['concurrency']} | {r['throughput_rps']:.0f} | {r['sent_p50']:.0f} / {r['sent_p95']:.0f} / {r['sent_p99']:.0f} | {r['errors']} |" for r in R["throughput"]] + [""]
    if "concurrency" in R:
        o += ["## Limits under concurrent processes", "", "| Limit | Value | Rounds | Processes | Requests per round | Mean sent | Largest sent | Rounds over the limit |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
        o += [f"| {k} | {r['limit']} | {r['rounds']} | {r['processes']} | {r['attempts_per_round']} | {r['mean_sent']:.2f} | {r['max_sent']} | {r['rounds_over_limit']} |" for k, r in R["concurrency"].items()] + [""]
    if "crash" in R:
        o += ["## Processes killed at random moments", ""] + [f"- {k.replace('_', ' ')}: {v}" for k, v in R["crash"].items()] + [""]
    if "timing" in R:
        o += ["## Response times as a side channel", "", "Half of the requests lead to a message and half are refused at once; vendor calls take a lognormal time (median 50 ms, sigma 1.2) and 1 % of them time out after 2 s. "
              "An observer fits one threshold on the first half of a run and applies it to the second; 0.5 is chance.", "",
              "| Reply | Floor, ms | Runs x requests | Message sent, p50 / p95 (ms) | Refused, p50 / p95 (ms) | Later than floor + 50 ms, % | Observer's balanced accuracy (range over runs) | Requests/s |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
        o += [f"| {r['mode']} | {r['floor_ms']} | {r['runs']} x {r['requests']} | {r['send_p50']:.0f} / {r['send_p95']:.0f} | {r['refusal_p50']:.0f} / {r['refusal_p95']:.0f} | {100 * r['sends_more_than_50ms_late']:.1f} | "
              f"{r['observer_accuracy_held_out']:.3f} ({r['observer_accuracy_range'][0]:.3f} to {r['observer_accuracy_range'][1]:.3f}) | {r['throughput_rps']:.0f} |" for r in R["timing"]] + [""]
    if "pseudonyms" in R:
        p = R["pseudonyms"]
        o += ["## Keyed hashes in place of identifiers", "", f"The same {p['requests']} requests with plain and with hashed keys: {p['different_decisions']} different decisions; "
              f"{p['keys_with_a_number_in_clear']} of {p['keys']} keys hold a number in clear. Stored contents that still hold one: "
              + ", ".join(f"{k} ({v})" for k, v in sorted(p["contents_with_a_number_in_clear"].items())) + ".", "",
              "| Keys | Request, p50 / p95 / p99 (ms) | Round trips | Memory, MB |", "|---|---:|---:|---:|"]
        o += [f"| {'hashed' if r['store'].startswith('Pseudonym') else 'plain'} | {ms(r['request_ms'])} | {r['round_trips']:.1f} | {r['memory_mb']:.1f} |" for r in p["overhead"]] + [""]
    return "\n".join(o) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parts", default="overhead,throughput,concurrency,crash,timing,pseudonyms")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    out = pathlib.Path(a.out); out.mkdir(exist_ok=True)
    path = out / "lab_measurements.json"
    R = json.loads(path.read_text()) if path.exists() else {}
    q = a.quick
    rp, _ = LT.start_redis()
    try:
        for part in a.parts.split(","):
            t0 = time.time()
            R[part] = {"overhead": lambda: overhead(150 if q else 1500),
                       "throughput": lambda: throughput(200 if q else 2000, (1, 2) if q else (1, 2, 4), (1, 16) if q else (1, 4, 16, 64)),
                       "concurrency": lambda: concurrency(5 if q else 200),
                       "crash": lambda: crash(6 if q else 300),
                       "timing": lambda: timing(200 if q else 1200, 1 if q else 3),
                       "pseudonyms": lambda: pseudonyms(200 if q else 2000)}[part]()
            print(f"{part}: {time.time() - t0:.0f}s", flush=True)
            R["machine"] = {"cpus": os.cpu_count(), "python": sys.version.split()[0], "redis": client().info("server")["redis_version"], "quick": q}
            path.write_text(json.dumps(R, indent=1) + "\n")
            (out / "lab_measurements.md").write_text(report(R))
    finally:
        rp.terminate(); rp.wait(timeout=5)
    print("wrote", path)


if __name__ == "__main__":
    main()
