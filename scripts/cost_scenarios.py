#!/usr/bin/env python3
"""Illustrative cost scenarios for the destination policies: what the simulated leakage, lost completions, challenges and
messages on other channels would cost under ranges of prices. Every price is a scenario, not an estimate for a service.

    python3 scripts/cost_scenarios.py          # writes results/cost_scenarios.{json,md} from the recorded runs"""
import collections
import gzip
import json
import pathlib
import statistics as st
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from otp_guard.evaluation import revision_study as V                                  # noqa: E402
from otp_guard.evaluation.sim import unbits                                           # noqa: E402

RES = ROOT / "results"
POL = {"tests": V.DEFAULT_SETTING, "counter": V.COUNTER, "quarantine, prefix": V.Q9, "quarantine, block": V.Q8}
DAYLONG = {"tests": "sequential T1000 c1", "counter": "counter graded 4/10 min", "quarantine, prefix": None, "quarantine, block": None}
SMS = (0.05, 0.1422, 0.1949, 0.30)                    # USD per message: a low price, the price of the earlier studies, the list price read on 2026-12-23, a high price
VALUE = (1.0, 5.0, 20.0)                              # USD per registration lost
CHALLENGE = 0.001                                     # USD per assessment beyond the free tier (list price)
ALT = 0.0084                                          # USD per WhatsApp message: vendor fee 0.005 + authentication fee from 0.0034 (list prices)
FIXED = (10.0, 100.0)                                 # USD per day to operate the policy: a scenario


def main():
    RV = json.loads((RES / "revision_studies.json").read_text())
    RS = json.loads((RES / "review_studies.json").read_text())
    P, K, A, O = (collections.defaultdict(dict) for _ in range(4))
    with gzip.open(RES / "revision_studies_runs.jsonl.gz", "rt") as f:
        for line in f:
            r = json.loads(line)
            if r["study"] == "V2_principal" and r["index"][0] == "benign":
                P[r["index"][1]][r["index"][3]] = r
            if r["study"] == "V4_harm" and r["index"][2] == "campaign day, no attack":
                K[r["index"][1]][r["index"][3]] = r
            if r["study"] == "V4_harm" and r["index"][0] == "day" and r["index"][2] in ("one-hour attack", "no attack"):
                (A if r["index"][2] == "one-hour attack" else O)[r["index"][1]][r["index"][3]] = r
    none = P["none"]
    out = {"prices": {"sms": SMS, "value_of_a_registration": VALUE, "challenge": CHALLENGE, "alternative_channel": ALT, "fixed_per_day": FIXED}, "policies": {}}
    leak0 = RV["day_long"]["policies"]["none"]["pooled"]["mean"]
    users = st.mean(r["requests"]["n"] for r in none.values())
    def extra(runs, base):
        """Completions lost, challenges and messages on other channels added by a policy, per day."""
        done = lambda r: unbits(r["requests"]["completed"])                            # noqa: E731
        other = lambda r: sum(v for k, v in r["friction"]["by_channel"].items() if k != "sms")                    # noqa: E731
        return (st.mean(len(done(base[s])) - len(done(r)) for s, r in runs.items()), st.mean(r["friction"]["challenged"] - base[s]["friction"]["challenged"] for s, r in runs.items()),
                st.mean(other(r) - other(base[s]) for s, r in runs.items()))

    for name, pol in POL.items():
        lost, ch, alt = extra(P[pol], none)
        clost, cch, calt = extra(K[pol], K["none"])
        att, same = extra(A[pol], A["none"]), extra(O[pol], O["none"])     # the same five days with and without an attack on shared blocks
        dl = RV["day_long"]["policies"]
        key = {"tests": "sequential T1000 c1", "counter": "counter graded 4/10 min"}.get(name)
        if name == "quarantine, block":
            leak = RS["S"]["X5"]["concentrated, verifies 60 % after 30 s"]["leak_per_day"][0]
        else:
            k = key or next(x for x in dl if "quarantine" in x or "external" in x)
            leak = dl[k]["pooled"]["mean"]
        row = {"leak_attack_day": leak, "avoided_messages": leak0 - leak, "lost_completions_ordinary_day": lost, "extra_challenges": ch, "extra_other_channel": alt,
               "lost_completions_campaign_day": clost, "extra_challenges_campaign_day": cch, "extra_other_channel_campaign_day": calt, "savings": {str(p): p * (leak0 - leak) for p in SMS}, "break_even": {}}
        for p in SMS:
            for v in VALUE:
                for fx in FIXED:
                    daily = v * max(lost, 0) + CHALLENGE * max(ch, 0) + ALT * max(alt, 0) + fx
                    row["break_even"][f"{p}|{v}|{fx}"] = 100 * daily / (p * (leak0 - leak))
        # Equation (1) charges the cost of an ordinary day on every day. With the additional cost D of an attack day, the share is daily / (p dL - D).
        row["attack_day"] = {"lost_completions": att[0], "extra_challenges": att[1], "extra_other_channel": att[2],
                             "same_days_without_attack": {"lost_completions": same[0], "extra_challenges": same[1], "extra_other_channel": same[2]},
                             "additional_cost": {str(v): v * (att[0] - same[0]) + CHALLENGE * (att[1] - same[1]) + ALT * (att[2] - same[2]) for v in VALUE}, "break_even": {}}
        for k in row["break_even"]:
            p, v, fx = map(float, k.split("|"))
            gain, d = p * (leak0 - leak), row["attack_day"]["additional_cost"][str(v)]
            row["attack_day"]["break_even"][k] = row["break_even"][k] * gain / (gain - d) if gain > d else None
        row["campaign_day_cost"] = {str(v): v * clost + CHALLENGE * max(cch, 0) + ALT * max(calt, 0) for v in VALUE}
        out["policies"][name] = row
    out["users_per_day"], out["leak_without_policy"] = users, leak0
    out["users_per_campaign_day"] = st.mean(r["requests"]["n"] for r in K["none"].values())
    (RES / "cost_scenarios.json").write_text(json.dumps(out, indent=1) + "\n")
    o = ["# Illustrative cost scenarios", "", "From the recorded runs of the principal comparison (attack-free days, ten seeds), the day-long human-like attack (ten seeds) and the campaign days (five seeds). "
         "Prices are scenarios, not estimates for any service.", "",
         f"Users per day: {users:,.0f}. Messages leaked on an attack day without a policy: {leak0:,.0f}, which cost " + ", ".join(f"${p * leak0:,.0f} at ${p}" for p in SMS) + ".", "",
         "| Policy | Leaked, attack day | Completions lost, ordinary day | Completions lost, campaign day | Extra challenges, ordinary / campaign day | Extra messages on other channels, ordinary / campaign day | "
         + " | ".join(f"Avoided SMS cost at ${p}" for p in SMS) + " |", "|---|" + "---:|" * (5 + len(SMS))]
    for n, r in out["policies"].items():
        o.append(f"| {n} | {r['leak_attack_day']:,.0f} | {r['lost_completions_ordinary_day']:.1f} | {r['lost_completions_campaign_day']:,.0f} | {r['extra_challenges']:.0f} / {r['extra_challenges_campaign_day']:,.0f} | {r['extra_other_channel']:.0f} / {r['extra_other_channel_campaign_day']:,.0f} | "
                 + " | ".join(f"{r['savings'][str(p)]:,.0f}" for p in SMS) + " |")
    o += ["", "Share of days with such an attack (%) above which the policy costs less than it saves, by SMS price, value of a registration and fixed cost per day:", "",
          "| Policy | " + " | ".join(k.replace("|", ", ") for k in next(iter(out["policies"].values()))["break_even"]) + " |", "|---|" + "---:|" * (len(SMS) * len(VALUE) * len(FIXED))]
    for n, r in out["policies"].items():
        o.append(f"| {n} | " + " | ".join(f"{x:.2f}" for x in r["break_even"].values()) + " |")
    o += ["", "## Cost of a policy on a day with an attack", "",
          "The table above charges the cost of an ordinary day on every day. The five days of the harm study were simulated without an attack and with a one-hour attack of the human-like pumper "
          "on three blocks that users share; both rows are relative to no policy on the same day. The last columns give the share of days again with the additional cost of an attack day subtracted from the avoided SMS cost; "
          "\"never\" means that the additional cost exceeds it. The attack lasts one hour; a longer attack on shared blocks was not simulated.", "",
          "| Policy | Completions lost, same days without attack | Completions lost, attack day | Extra challenges, without / with attack | " + " | ".join(f"Additional cost at ${v:g} a registration" for v in VALUE)
          + " | Share at 0.05, 20, 100 | Share at 0.1949, 5, 100 | Share at 0.3, 1, 10 |", "|---|" + "---:|" * (6 + len(VALUE))]
    for n, r in out["policies"].items():
        a = r["attack_day"]; s = a["same_days_without_attack"]
        o.append(f"| {n} | {s['lost_completions']:.1f} | {a['lost_completions']:.1f} | {s['extra_challenges']:.0f} / {a['extra_challenges']:.0f} | " + " | ".join(f"{x:,.0f}" for x in a["additional_cost"].values()) + " | "
                 + " | ".join("never" if a["break_even"][k] is None else f"{a['break_even'][k]:.2f}" for k in ("0.05|20.0|100.0", "0.1949|5.0|100.0", "0.3|1.0|10.0")) + " |")
    (RES / "cost_scenarios.md").write_text("\n".join(o) + "\n")
    print("\n".join(o))


if __name__ == "__main__":
    main()
