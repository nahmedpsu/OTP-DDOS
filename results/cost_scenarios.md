# Illustrative cost scenarios

From the recorded runs of the principal comparison (attack-free days, ten seeds), the day-long human-like attack (ten seeds) and the campaign days (five seeds). Prices are scenarios, not estimates for any service.

Users per day: 28,827. Messages leaked on an attack day without a policy: 47,429, which cost $2,371 at $0.05, $6,744 at $0.1422, $9,244 at $0.1949, $14,229 at $0.3.

| Policy | Leaked, attack day | Completions lost, ordinary day | Completions lost, campaign day | Extra challenges, ordinary / campaign day | Extra messages on other channels, ordinary / campaign day | Avoided SMS cost at $0.05 | Avoided SMS cost at $0.1422 | Avoided SMS cost at $0.1949 | Avoided SMS cost at $0.3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| tests | 19,449 | 2.6 | 3 | 25 / 56 | 0 / 1 | 1,399 | 3,979 | 5,453 | 8,394 |
| counter | 2,489 | 14.4 | 425 | 244 / 4,386 | 0 / 491 | 2,247 | 6,390 | 8,759 | 13,482 |
| quarantine, prefix | 100 | 71.2 | 1,068 | -2 / -20 | 0 / 0 | 2,366 | 6,730 | 9,224 | 14,199 |
| quarantine, block | 19 | 0.0 | 5,512 | 0 / -126 | 0 / 0 | 2,370 | 6,742 | 9,240 | 14,223 |

Share of days with such an attack (%) above which the policy costs less than it saves, by SMS price, value of a registration and fixed cost per day:

| Policy | 0.05, 1.0, 10.0 | 0.05, 1.0, 100.0 | 0.05, 5.0, 10.0 | 0.05, 5.0, 100.0 | 0.05, 20.0, 10.0 | 0.05, 20.0, 100.0 | 0.1422, 1.0, 10.0 | 0.1422, 1.0, 100.0 | 0.1422, 5.0, 10.0 | 0.1422, 5.0, 100.0 | 0.1422, 20.0, 10.0 | 0.1422, 20.0, 100.0 | 0.1949, 1.0, 10.0 | 0.1949, 1.0, 100.0 | 0.1949, 5.0, 10.0 | 0.1949, 5.0, 100.0 | 0.1949, 20.0, 10.0 | 0.1949, 20.0, 100.0 | 0.3, 1.0, 10.0 | 0.3, 1.0, 100.0 | 0.3, 5.0, 10.0 | 0.3, 5.0, 100.0 | 0.3, 20.0, 10.0 | 0.3, 20.0, 100.0 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| tests | 0.90 | 7.34 | 1.65 | 8.08 | 4.43 | 10.87 | 0.32 | 2.58 | 0.58 | 2.84 | 1.56 | 3.82 | 0.23 | 1.88 | 0.42 | 2.07 | 1.14 | 2.79 | 0.15 | 1.22 | 0.27 | 1.35 | 0.74 | 1.81 |
| counter | 1.10 | 5.10 | 3.66 | 7.67 | 13.27 | 17.28 | 0.39 | 1.79 | 1.29 | 2.70 | 4.67 | 6.08 | 0.28 | 1.31 | 0.94 | 1.97 | 3.41 | 4.43 | 0.18 | 0.85 | 0.61 | 1.28 | 2.21 | 2.88 |
| quarantine, prefix | 3.43 | 7.23 | 15.47 | 19.27 | 60.60 | 64.40 | 1.21 | 2.54 | 5.44 | 6.78 | 21.31 | 22.64 | 0.88 | 1.86 | 3.97 | 4.94 | 15.55 | 16.52 | 0.57 | 1.21 | 2.58 | 3.21 | 10.10 | 10.73 |
| quarantine, block | 0.42 | 4.22 | 0.42 | 4.22 | 0.42 | 4.22 | 0.15 | 1.48 | 0.15 | 1.48 | 0.15 | 1.48 | 0.11 | 1.08 | 0.11 | 1.08 | 0.11 | 1.08 | 0.07 | 0.70 | 0.07 | 0.70 | 0.07 | 0.70 |

## Cost of a policy on a day with an attack

The table above charges the cost of an ordinary day on every day. The five days of the harm study were simulated without an attack and with a one-hour attack of the human-like pumper on three blocks that users share; both rows are relative to no policy on the same day. The last columns give the share of days again with the additional cost of an attack day subtracted from the avoided SMS cost; "never" means that the additional cost exceeds it. The attack lasts one hour; a longer attack on shared blocks was not simulated.

| Policy | Completions lost, same days without attack | Completions lost, attack day | Extra challenges, without / with attack | Additional cost at $1 a registration | Additional cost at $5 a registration | Additional cost at $20 a registration | Share at 0.05, 20, 100 | Share at 0.1949, 5, 100 | Share at 0.3, 1, 10 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| tests | 2.6 | 2.8 | 24 / 31 | 0 | 1 | 4 | 10.90 | 2.07 | 0.15 |
| counter | 19.6 | 20.8 | 254 / 268 | 1 | 6 | 24 | 17.47 | 1.97 | 0.18 |
| quarantine, prefix | 60.8 | 354.2 | -1 / -10 | 293 | 1,467 | 5,868 | never | 5.88 | 0.58 |
| quarantine, block | 0.0 | 293.2 | 0 / -8 | 293 | 1,466 | 5,864 | never | 1.29 | 0.07 |
