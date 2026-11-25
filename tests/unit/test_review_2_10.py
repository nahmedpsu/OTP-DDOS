"""Tests for the 2.10.0 additions made for the post-decision review of the manuscript: the external
baseline (a fixed-window prefix quarantine after Zaliskyi and Odarchenko, 2026), a device farm with
valid app attestation, the operational-fault options of the simulator (lost, late and out-of-order
vendor callbacks) and the per-send log used for the face-validation statistics. Every option is off by
default, and the defaults leave earlier runs and their spec hashes unchanged."""
from dataclasses import replace

from otp_guard.evaluation.jobs import spec_key
from otp_guard.evaluation.runner import MATCHED, PUMPING_ATTACKERS, ATTACKERS, randomised
from otp_guard.evaluation.sim import LegitSpec, SimSpec, run_sim


def _quarantine(h, limit=2, window=300, digits=9, quarantine=86400):
    _, feats, _ = MATCHED["counter refuse 20/day"]
    h.cfg.features = set(feats)
    h.cfg.block_tests = ()
    h.cfg.block_count_mode, h.cfg.block_count_action = "quarantine", "refuse"
    h.cfg.block_count_limit, h.cfg.block_quarantine_digits, h.cfg.block_quarantine_s = (limit, window), digits, quarantine
    h.lift_source_caps(); h.cfg.asn_limit_default = 10 ** 9; h.cfg.ip_limit = (10 ** 9, 60)
    return h


def _send(h, i, prefix="966501234"):
    req = h.web_request(session=h.session(age_hours=3)[0], ip=f"198.71.{i // 250}.{i % 250 + 1}", mobile=f"{prefix}{i % 1000:03d}")
    return h.send(req)


def _sent(r):
    return r.rejected_at is None and r.channel == "sms"


def test_quarantine_refuses_the_crossing_send_and_the_prefix_for_its_term(h):
    _quarantine(h)
    t0 = (int(h.clock.now() // 300) + 1) * 300                    # start of a fixed window
    h.clock.t = t0 + 1
    assert _sent(_send(h, 1)) and _sent(_send(h, 2))
    r = _send(h, 3)                                               # the third send in the window crosses the threshold
    assert not _sent(r)
    h.clock.t = t0 + 301                                          # next window: the prefix is still in quarantine
    assert not _sent(_send(h, 4))
    assert _sent(_send(h, 5, prefix="966501235"))                 # another prefix is untouched
    h.clock.t = t0 + 1 + 86400 + 600                              # after the quarantine
    assert _sent(_send(h, 6))


def test_quarantine_windows_are_fixed_not_rolling(h):
    _quarantine(h, limit=2)
    t0 = (int(h.clock.now() // 300) + 1) * 300
    h.clock.t = t0 + 290
    assert _sent(_send(h, 1)) and _sent(_send(h, 2))
    h.clock.t = t0 + 310                                          # a new fixed window: two more sends pass
    assert _sent(_send(h, 3)) and _sent(_send(h, 4))


def _spec(**kw):
    a = randomised(PUMPING_ATTACKERS["concentrated_pumper_no_verify"], 7)
    _, feats, cfg = MATCHED["sequential T1000 c1"]
    return SimSpec(attacker=a, legit=LegitSpec(blocks=200, conversion=0.65), minutes=10, warmup_minutes=10, features=feats,
                   cfg_overrides=dict(cfg), caps_lifted=True, seed=7, **kw)


def test_new_options_are_dropped_from_the_spec_key_at_their_defaults():
    key = spec_key(_spec())
    for f in ("receipt_loss", "receipt_lag_mean_s", "event_jitter_s", "dump_requests", "attested"):
        assert f not in key
    assert "receipt_loss" in spec_key(_spec(receipt_loss=0.1))


def test_faults_leave_the_offered_workload_unchanged():
    base = run_sim(_spec())
    faulty = run_sim(_spec(receipt_loss=0.3, receipt_lag_mean_s=60.0, event_jitter_s=30.0))
    assert faulty["workload_digest"] == base["workload_digest"]
    assert "receipt_loss" in faulty["spec"] and "receipt_loss" not in base["spec"]


def test_send_log_has_one_row_per_sms_and_marks_verifications():
    r = run_sim(_spec(dump_requests=True))
    rows = r["send_log"]
    assert rows and all(len(x) == 6 for x in rows)
    att = [x for x in rows if x[1]]
    assert not any(x[5] for x in att)                             # this carrier never enters a code
    assert any(x[5] for x in rows if not x[1])                    # real users do


def test_attested_device_farm_needs_no_captcha_and_is_seen_as_an_app():
    a = replace(randomised(ATTACKERS["residential_captcha_farm"], 3), attested=True)
    _, feats, cfg = MATCHED["sequential T1000 c1"]
    spec = SimSpec(attacker=a, minutes=5, warmup_minutes=5, features=feats, cfg_overrides=dict(cfg), caps_lifted=True, seed=3)
    r = run_sim(spec)
    assert r["spec"]["attacker"]["attested"] is True
    assert r["attack"]["leaked_total"] > 0


def test_users_funnel_follows_the_phone_not_the_lost_callback():
    from otp_guard.evaluation.review_study import legit_only, legit
    for kw in ({"receipt_loss": 0.3}, {"receipt_lag_mean_s": 120.0}, {"event_jitter_s": 30.0}):
        r = run_sim(legit_only("sequential T1000 c1", 11, 30, legit(200), **kw))     # the cohort checks run inside
        fr = r["friction"]
        assert fr["completed"] <= fr["delivered"]
