# Laboratory measurements (release 2.11.0)

`python3 scripts/lab_measurements.py`; one machine with 2 virtual processors, Python 3.13.18, Redis 7.0.15, simulated vendors. Clients, server processes and Redis share the processors, so the numbers show relative cost and correctness, not the capacity of a deployment.

## Processing time by destination policy

One request at a time; vendor calls take no time. p50 / p95 / p99 in milliseconds.

| Policy | Requests | Request | Delivery receipt | Code entry | Round trips per message | Redis commands per message | Store memory, MB |
|---|---:|---:|---:|---:|---:|---:|---:|
| none | 4500 | 10.58 / 17.22 / 21.24 | 1.71 / 3.84 / 6.04 | 2.44 / 6.01 / 8.03 | 87.3 | 394 | 8.7 |
| sequential tests | 4500 | 9.05 / 15.34 / 19.83 | 1.58 / 2.96 / 4.98 | 2.19 / 4.96 / 7.20 | 87.3 | 394 | 8.7 |
| counter | 4500 | 10.04 / 17.59 / 22.35 | 1.64 / 3.85 / 6.39 | 2.32 / 5.84 / 8.32 | 89.3 | 399 | 9.3 |
| counter and tests | 4500 | 9.89 / 17.18 / 20.82 | 1.61 / 3.52 / 6.07 | 2.25 / 6.06 / 7.60 | 89.3 | 399 | 9.3 |
| quarantine | 4500 | 10.45 / 17.51 / 21.64 | 1.67 / 3.72 / 5.88 | 2.39 / 5.76 / 7.60 | 90.3 | 399 | 9.3 |

## Throughput and latency over HTTP

Reply floor and vendor latency switched off; default traffic mix of scripts/load_test.py.

| Worker processes | Concurrent clients | Requests/s | Sent, p50 / p95 / p99 (ms) | Server errors |
|---:|---:|---:|---:|---:|
| 1 | 1 | 73 | 19 / 28 / 34 | 0 |
| 1 | 4 | 75 | 87 / 111 / 123 | 0 |
| 1 | 16 | 72 | 368 / 435 / 462 | 0 |
| 1 | 64 | 76 | 1196 / 1456 / 1527 | 0 |
| 2 | 1 | 77 | 18 / 25 / 30 | 0 |
| 2 | 4 | 130 | 45 / 77 / 93 | 0 |
| 2 | 16 | 171 | 134 / 287 / 317 | 0 |
| 2 | 64 | 201 | 484 / 621 / 707 | 0 |
| 4 | 1 | 79 | 16 / 28 / 35 | 0 |
| 4 | 4 | 171 | 34 / 56 / 69 | 0 |
| 4 | 16 | 205 | 121 / 160 / 185 | 0 |
| 4 | 64 | 192 | 509 / 652 / 734 | 0 |

## Limits under concurrent processes

| Limit | Value | Rounds | Processes | Requests per round | Mean sent | Largest sent | Rounds over the limit |
|---|---:|---:|---:|---:|---:|---:|---:|
| counter | 4 | 200 | 8 | 48 | 4.00 | 4 | 0 |
| counter, read, then write (control) | 4 | 200 | 8 | 48 | 5.50 | 9 | 169 |
| quarantine | 2 | 200 | 8 | 48 | 2.00 | 2 | 0 |
| hourly budget | 200 | 20 | 8 | 480 | 200.00 | 200 | 0 |

## Processes killed at random moments

- kills: 300
- sends handed to vendor: 3966
- duplicate hand overs: 0
- audit records: 3992
- budget units reserved: 3997
- budget units without audit record: 5
- audit records without code entry: 23
- code entries never handed over: 3
- transitions interrupted: 15
- effect batches replayed: 12
- outcomes applied twice: 0
- outcomes missing after recovery: 1
- of these never handed over: 1
- hand overs without record: 0

## Response times as a side channel

Half of the requests lead to a message and half are refused at once; vendor calls take a lognormal time (median 50 ms, sigma 1.2) and 1 % of them time out after 2 s. An observer fits one threshold on the first half of a run and applies it to the second; 0.5 is chance.

| Reply | Floor, ms | Runs x requests | Message sent, p50 / p95 (ms) | Refused, p50 / p95 (ms) | Later than floor + 50 ms, % | Observer's balanced accuracy (range over runs) | Requests/s |
|---|---:|---:|---:|---:|---:|---:|---:|
| padded reply | 400 | 3 x 1200 | 404 / 1099 | 403 / 406 | 22.7 | 0.623 (0.611 to 0.638) | 62 |
| padded reply | 1000 | 3 x 1200 | 1004 / 1071 | 1004 / 1006 | 5.6 | 0.537 (0.520 to 0.561) | 30 |
| padded reply | 2500 | 3 x 1200 | 2504 / 2508 | 2504 / 2507 | 0.8 | 0.522 (0.502 to 0.552) | 13 |
| early reply (prototype) | 400 | 3 x 1200 | 403 / 406 | 403 / 405 | 0.1 | 0.499 (0.474 to 0.516) | 77 |

## Keyed hashes in place of identifiers

The same 2000 requests with plain and with hashed keys: 0 different decisions; 0 of 14670 keys hold a number in clear. Stored contents that still hold one: numpfx (120), numseq (4008), rep (1), smslog (48).

| Keys | Request, p50 / p95 / p99 (ms) | Round trips | Memory, MB |
|---|---:|---:|---:|
| hashed | 16.39 / 26.32 / 32.26 | 89.3 | 5.0 |
| plain | 13.65 / 22.99 / 27.73 | 89.3 | 4.9 |

