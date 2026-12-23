# Revision studies (release 2.11.0)

Under `config/revision_protocol.json`; runs in `revision_studies_runs.jsonl.gz`, selection in `revision_selection.json`. Leakage in messages per 20-minute attack unless stated, costs in points of completion; brackets are 95 % bootstrap intervals over seeds and describe variation under the generator.

## V1 Equivalent calibration

| Setting | Description | Benign cost | NV | IV | HL | CB | Sum | All tuning seeds: cost, sum |
|---|---|---:|---:|---:|---:|---:|---:|---|
| counter#10 | 1 sends per 20 min, graded | 6.77 | 3 | 3 | 3 | 7 | 17 |  |
| counter#05 | 1 sends per 10 min, refuse | 31.85 | 6 | 6 | 6 | 6 | 24 |  |
| counter#14 | 2 sends per 30 min, refuse | 32.48 | 6 | 6 | 6 | 6 | 25 |  |
| counter+02 | 1 sends per 10 min, graded | 4.18 | 6 | 6 | 6 | 12 | 31 |  |
| counter+05 | 1 sends per 10 min, graded | 4.18 | 6 | 6 | 6 | 12 | 31 |  |
| counter#18 | 3 sends per 20 min, graded | 0.89 | 10 | 10 | 10 | 20 | 50 |  |
| counter#20 | 3 sends per 30 min, graded | 1.75 | 10 | 10 | 10 | 20 | 50 |  |
| counter+03 | 3 sends per 20 min, graded | 0.89 | 10 | 10 | 10 | 20 | 50 |  |
| counter#15 | 2 sends per 10 min, graded | 0.99 | 12 | 13 | 12 | 24 | 62 |  |
| counter+01 **(selected, main)** | 4 sends per 20 min, graded | 0.28 | 13 | 14 | 13 | 27 | 67 | 0.33, 63 |
| counter#04 | 3 sends per 10 min, refuse | 3.26 | 18 | 18 | 18 | 18 | 72 |  |
| counter#11 | 5 sends per 20 min, graded | 0.09 | 17 | 17 | 17 | 33 | 84 | 0.11, 78 |
| counter graded 4/10 min **(selected, strict)** | counter graded 4/10 min | 0.05 | 24 | 25 | 24 | 48 | 122 | 0.06, 121 |
| counter#13 | 2 sends per 5 min, graded | 0.33 | 24 | 25 | 24 | 48 | 122 |  |
| counter+08 | 2 sends per 5 min, graded | 0.33 | 24 | 25 | 24 | 48 | 122 |  |
| counter+09 | 2 sends per 5 min, graded | 0.33 | 24 | 25 | 24 | 48 | 122 |  |
| counter#09 | 9 sends per 1 h, graded | 0.23 | 27 | 28 | 27 | 54 | 136 |  |
| counter#16 | 3 sends per 5 min, refuse | 0.73 | 36 | 36 | 36 | 36 | 144 |  |
| counter+04 | 3 sends per 5 min, refuse | 0.73 | 36 | 36 | 36 | 36 | 144 |  |
| counter+07 | 6 sends per 10 min, graded | 0.00 | 36 | 37 | 36 | 72 | 182 |  |
| counter#22 | 13 sends per 1 h, graded | 0.00 | 39 | 40 | 39 | 78 | 196 |  |
| counter#01 | 15 sends per 3 h, graded | 1.00 | 44 | 45 | 44 | 89 | 221 |  |
| counter#19 | 24 sends per 30 min, graded | 0.00 | 76 | 81 | 81 | 159 | 397 |  |
| counter#08 | 8 sends per 5 min, graded | 0.00 | 94 | 96 | 96 | 188 | 473 |  |
| counter#06 | 40 sends per 1 h, graded | 0.00 | 120 | 122 | 121 | 235 | 598 |  |
| counter#21 | 56 sends per 1 h, refuse | 0.00 | 168 | 168 | 168 | 168 | 671 |  |
| counter#07 | 69 sends per 3 h, graded | 0.00 | 205 | 207 | 206 | 353 | 972 |  |
| counter#17 | 89 sends per day, refuse | 23.95 | 255 | 255 | 255 | 255 | 1020 |  |
| counter graded 160/day | counter graded 160/day | 0.01 | 304 | 399 | 399 | 401 | 1503 |  |
| counter#12 | 194 sends per 3 h, graded | 0.00 | 304 | 467 | 467 | 401 | 1639 |  |
| counter+06 | 233 sends per 3 h, refuse | 0.00 | 304 | 542 | 542 | 401 | 1789 |  |
| counter#02 | 1852 sends per day, graded | 0.00 | 304 | 632 | 637 | 401 | 1973 |  |
| counter#03 | 864 sends per day, refuse | 0.00 | 304 | 632 | 637 | 401 | 1973 |  |
| quarantine#01 | 3 sends per 30 min on 10,000 numbers, held 24 h | 60.84 | 9 | 9 | 9 | 9 | 35 |  |
| quarantine#17 | 3 sends per 30 min on 10,000 numbers, held 6 h | 52.15 | 9 | 9 | 9 | 9 | 35 |  |
| quarantine#07 | 4 sends per 10 min on 10,000 numbers, held 1 h | 1.61 | 12 | 12 | 12 | 12 | 48 |  |
| quarantine+07 **(selected, main)** | 5 sends per 5 min on 10,000 numbers, held 24 h | 0.00 | 16 | 16 | 16 | 16 | 65 | 0.21, 62 |
| quarantine+08 | 5 sends per 5 min on 10,000 numbers, held 24 h | 0.00 | 16 | 16 | 16 | 16 | 65 | 0.21, 62 |
| quarantine#19 | 6 sends per 1 h on 10,000 numbers, held 6 h | 44.71 | 18 | 18 | 18 | 18 | 71 |  |
| quarantine 6/5 min, 8-digit prefix **(selected, strict)** | quarantine 6/5 min, 8-digit prefix | 0.00 | 19 | 19 | 19 | 19 | 77 | 0.00, 74 |
| quarantine#20 | 6 sends per 5 min on 10,000 numbers, held 24 h | 0.00 | 19 | 19 | 19 | 19 | 77 |  |
| quarantine#12 | 8 sends per 10 min on 10,000 numbers, held 24 h | 0.00 | 24 | 24 | 24 | 24 | 96 |  |
| quarantine+09 | 8 sends per 5 min on 10,000 numbers, held 24 h | 0.00 | 30 | 30 | 30 | 30 | 120 |  |
| quarantine#04 | 9 sends per 5 min on 10,000 numbers, held 1 h | 0.00 | 33 | 33 | 33 | 33 | 132 |  |
| quarantine+06 | 10 sends per 5 min on 10,000 numbers, held 6 h | 0.00 | 36 | 36 | 36 | 36 | 144 |  |
| quarantine+04 | 11 sends per 5 min on 10,000 numbers, held 24 h | 0.00 | 39 | 39 | 39 | 39 | 156 |  |
| quarantine+05 | 11 sends per 5 min on 10,000 numbers, held 24 h | 0.00 | 39 | 39 | 39 | 39 | 156 |  |
| quarantine#08 | 1 sends per 5 min on 1,000 numbers, held 1 h | 2.47 | 39 | 39 | 39 | 39 | 157 |  |
| quarantine#13 | 15 sends per 10 min on 10,000 numbers, held 24 h | 0.00 | 45 | 45 | 45 | 45 | 180 |  |
| quarantine#10 | 24 sends per 10 min on 10,000 numbers, held 6 h | 0.00 | 88 | 88 | 88 | 88 | 352 |  |
| quarantine 2/5 min, 9-digit prefix | quarantine 2/5 min, 9-digit prefix | 0.39 | 96 | 96 | 96 | 96 | 384 |  |
| quarantine+02 | 38 sends per 1 h on 10,000 numbers, held 6 h | 0.00 | 114 | 114 | 114 | 114 | 455 |  |
| quarantine#14 | 41 sends per 1 h on 10,000 numbers, held 1 h | 0.00 | 123 | 123 | 123 | 123 | 491 |  |
| quarantine#22 | 50 sends per 1 h on 10,000 numbers, held 6 h | 0.00 | 150 | 150 | 150 | 150 | 599 |  |
| quarantine#02 | 5 sends per 30 min on 1,000 numbers, held 24 h | 0.00 | 175 | 175 | 175 | 175 | 700 |  |
| quarantine#21 | 7 sends per 1 h on 1,000 numbers, held 6 h | 0.00 | 201 | 201 | 201 | 201 | 804 |  |
| quarantine#06 | 4 sends per 5 min on 1,000 numbers, held 1 h | 0.00 | 210 | 207 | 207 | 207 | 830 |  |
| quarantine+03 | 4 sends per 5 min on 1,000 numbers, held 1 h | 0.00 | 210 | 207 | 207 | 207 | 830 |  |
| quarantine#15 | 7 sends per 30 min on 1,000 numbers, held 6 h | 0.00 | 249 | 253 | 253 | 253 | 1007 |  |
| quarantine#16 | 13 sends per 1 h on 1,000 numbers, held 24 h | 0.00 | 302 | 337 | 337 | 335 | 1312 |  |
| quarantine#18 | 10 sends per 10 min on 1,000 numbers, held 24 h | 0.00 | 298 | 408 | 408 | 375 | 1489 |  |
| quarantine#11 | 12 sends per 30 min on 1,000 numbers, held 1 h | 0.00 | 303 | 459 | 459 | 390 | 1612 |  |
| quarantine#03 | 27 sends per 1 h on 1,000 numbers, held 1 h | 0.00 | 304 | 579 | 581 | 401 | 1865 |  |
| quarantine+01 | 20 sends per 10 min on 1,000 numbers, held 6 h | 0.00 | 304 | 627 | 632 | 401 | 1963 |  |
| quarantine#05 | 18 sends per 5 min on 1,000 numbers, held 6 h | 0.00 | 304 | 632 | 637 | 401 | 1973 |  |
| quarantine#09 | 33 sends per 10 min on 1,000 numbers, held 6 h | 0.00 | 304 | 632 | 637 | 401 | 1973 |  |
| sequential T300 c0 **(selected, main)** | sequential T300 c0 | 0.28 | 95 | 15 | 147 | 99 | 356 | 0.35, 404 |
| tests+04 | T 64.8, c 0.68, p_l 0.85, p_a 0.126, fast below 7.1 s, q_l 0.228, q_a 0.608, verdict held 1 h | 0.35 | 95 | 18 | 147 | 98 | 359 | 0.38, 406 |
| tests+05 | T 183.7, c 0.92, p_l 0.911, p_a 0.183, fast below 5 s, q_l 0.203, q_a 0.592, verdict held 1 h | 0.50 | 95 | 19 | 165 | 98 | 378 | 0.50, 418 |
| tests#11 | T 105.6, c 0.64, p_l 0.827, p_a 0.156, fast below 11.4 s, q_l 0.314, q_a 0.612, verdict held 1 h | 0.21 | 95 | 23 | 171 | 98 | 388 |  |
| tests#20 | T 1941.1, c 0.01, p_l 0.878, p_a 0.182, fast below 5.3 s, q_l 0.207, q_a 0.903, verdict held 6 h | 2.54 | 95 | 20 | 171 | 103 | 390 |  |
| tests+08 | T 37.5, c 0.05, p_l 0.719, p_a 0.111, fast below 23.2 s, q_l 0.632, q_a 0.789, verdict held 1 h | 0.38 | 95 | 55 | 147 | 99 | 397 |  |
| tests+09 | T 58.5, c 0.42, p_l 0.72, p_a 0.022, fast below 32.3 s, q_l 0.796, q_a 0.932, verdict held 6 h | 0.52 | 95 | 86 | 124 | 103 | 409 |  |
| tests#17 | T 373.9, c 1.26, p_l 0.928, p_a 0.214, fast below 9.2 s, q_l 0.264, q_a 0.576, verdict held 6 h | 2.93 | 95 | 28 | 201 | 98 | 423 |  |
| tests#03 | T 34.3, c 0.42, p_l 0.709, p_a 0.027, fast below 21.5 s, q_l 0.593, q_a 0.778, verdict held 1 h | 0.12 | 95 | 46 | 187 | 98 | 426 |  |
| tests#09 | T 209.2, c 1.44, p_l 0.909, p_a 0.082, fast below 17.9 s, q_l 0.494, q_a 0.898, verdict held 1 h | 0.14 | 95 | 30 | 230 | 98 | 454 |  |
| tests+07 | T 83.8, c 0.2, p_l 0.697, p_a 0.065, fast below 29.5 s, q_l 0.755, q_a 0.88, verdict held 1 h | 0.11 | 95 | 93 | 187 | 103 | 478 |  |
| tests#16 | T 127.4, c 0.87, p_l 0.752, p_a 0.071, fast below 24.8 s, q_l 0.667, q_a 0.976, verdict held 6 h | 0.14 | 95 | 45 | 245 | 104 | 490 |  |
| tests#06 | T 1434.2, c 1.94, p_l 0.932, p_a 0.311, fast below 2.8 s, q_l 0.154, q_a 0.853, verdict held 6 h | 3.62 | 95 | 19 | 278 | 99 | 492 |  |
| tests+06 **(selected, strict)** | T 79.7, c 0.99, p_l 0.776, p_a 0.204, fast below 19.8 s, q_l 0.545, q_a 0.716, verdict held 1 h | 0.07 | 95 | 55 | 245 | 103 | 499 | 0.06, 516 |
| tests+02 | T 876.8, c 0.24, p_l 0.889, p_a 0.147, fast below 26.5 s, q_l 0.702, q_a 0.826, verdict held 24 h | 4.61 | 95 | 131 | 171 | 103 | 501 |  |
| tests#22 | T 547.7, c 0.24, p_l 0.683, p_a 0.133, fast below 4.1 s, q_l 0.192, q_a 0.638, verdict held 24 h | 0.14 | 98 | 20 | 270 | 124 | 512 |  |
| tests#05 | T 184.7, c 1.72, p_l 0.873, p_a 0.118, fast below 35.5 s, q_l 0.835, q_a 0.943, verdict held 1 h | 0.06 | 95 | 135 | 213 | 98 | 542 | 0.06, 587 |
| tests+01 | T 1271.7, c 1.58, p_l 0.876, p_a 0.249, fast below 2.6 s, q_l 0.143, q_a 0.467, verdict held 1 h | 0.12 | 95 | 23 | 323 | 103 | 545 |  |
| tests#21 | T 51.7, c 0.47, p_l 0.641, p_a 0.292, fast below 3.4 s, q_l 0.177, q_a 0.487, verdict held 24 h | 0.19 | 98 | 16 | 318 | 113 | 546 |  |
| tests#07 | T 8265.1, c 0.93, p_l 0.845, p_a 0.375, fast below 6.8 s, q_l 0.224, q_a 0.981, verdict held 6 h | 0.44 | 98 | 25 | 356 | 124 | 603 |  |
| tests#10 | T 2344.4, c 1.59, p_l 0.791, p_a 0.387, fast below 32.3 s, q_l 0.796, q_a 0.937, verdict held 6 h | 0.15 | 99 | 151 | 243 | 138 | 631 |  |
| tests#19 | T 421, c 1.74, p_l 0.821, p_a 0.326, fast below 9.8 s, q_l 0.276, q_a 0.503, verdict held 1 h | 0.08 | 97 | 38 | 461 | 105 | 701 |  |
| tests#18 | T 77.2, c 0.17, p_l 0.634, p_a 0.199, fast below 54.3 s, q_l 0.947, q_a 0.982, verdict held 1 h | 0.02 | 98 | 335 | 245 | 113 | 791 |  |
| sequential T1000 c1 | sequential T1000 c1 | 0.01 | 97 | 19 | 571 | 105 | 792 |  |
| tests#12 | T 40.8, c 1.01, p_l 0.587, p_a 0.17, fast below 7.9 s, q_l 0.24, q_a 0.727, verdict held 24 h | 0.10 | 98 | 16 | 587 | 114 | 815 |  |
| tests#01 | T 861.7, c 1.46, p_l 0.616, p_a 0.04, fast below 43.9 s, q_l 0.903, q_a 0.98, verdict held 24 h | 0.00 | 104 | 254 | 372 | 139 | 868 |  |
| tests#15 | T 1160.2, c 0.77, p_l 0.723, p_a 0.261, fast below 2.4 s, q_l 0.132, q_a 0.426, verdict held 24 h | 0.02 | 103 | 23 | 606 | 139 | 872 |  |
| tests#08 | T 6551.4, c 1.32, p_l 0.783, p_a 0.36, fast below 13.6 s, q_l 0.373, q_a 0.952, verdict held 24 h | 0.08 | 105 | 35 | 612 | 139 | 891 |  |
| tests#14 | T 5799, c 1.09, p_l 0.662, p_a 0.243, fast below 2.3 s, q_l 0.126, q_a 0.775, verdict held 6 h | 0.00 | 105 | 19 | 637 | 146 | 907 |  |
| tests#04 | T 3729.2, c 1.83, p_l 0.743, p_a 0.1, fast below 16.6 s, q_l 0.457, q_a 0.725, verdict held 24 h | 0.00 | 102 | 59 | 637 | 127 | 924 |  |
| tests+03 | T 1991.3, c 1.42, p_l 0.558, p_a 0.049, fast below 17.7 s, q_l 0.488, q_a 0.975, verdict held 1 h | 0.00 | 114 | 39 | 637 | 146 | 935 |  |
| tests#02 | T 276.3, c 0.34, p_l 0.557, p_a 0.339, fast below 4.4 s, q_l 0.196, q_a 0.628, verdict held 1 h | 0.00 | 138 | 19 | 637 | 171 | 964 |  |
| tests#13 | T 2901.5, c 0.56, p_l 0.584, p_a 0.264, fast below 50.5 s, q_l 0.933, q_a 0.971, verdict held 24 h | 0.00 | 127 | 491 | 637 | 168 | 1422 |  |

Least summed leakage by benign-cost level:

| Level | tests | counter | quarantine |
|---:|---:|---:|---:|
| 0.02 | 791 (tests#18) | 182 (counter+07) | 65 (quarantine+07) |
| 0.05 | 791 (tests#18) | 122 (counter graded 4/10 min) | 65 (quarantine+07) |
| 0.1 | 499 (tests+06) | 84 (counter#11) | 65 (quarantine+07) |
| 0.2 | 426 (tests#03) | 84 (counter#11) | 65 (quarantine+07) |
| 0.3 | 356 (sequential T300 c0) | 67 (counter+01) | 65 (quarantine+07) |
| 0.5 | 356 (sequential T300 c0) | 67 (counter+01) | 65 (quarantine+07) |
| 0.75 | 356 (sequential T300 c0) | 67 (counter+01) | 65 (quarantine+07) |
| 1.0 | 356 (sequential T300 c0) | 50 (counter#18) | 65 (quarantine+07) |
| 1.5 | 356 (sequential T300 c0) | 50 (counter#18) | 65 (quarantine+07) |
| 2.0 | 356 (sequential T300 c0) | 50 (counter#18) | 48 (quarantine#07) |

Leave one attacker out (rule applied without it):

| Family | Left out | Chosen | Leaks to it | The setting chosen with all four leaks |
|---|---|---|---:|---:|
| tests | NV | sequential T300 c0 | 95 | 95 |
| tests | IV | T 64.8, c 0.68, p_l 0.85, p_a 0.126, fast below 7.1 s, q_l 0.228, q_a 0.608, verdict held 1 h | 18 | 15 |
| tests | HL | sequential T300 c0 | 147 | 147 |
| tests | CB | sequential T300 c0 | 99 | 99 |
| counter | NV | 4 sends per 20 min, graded | 13 | 13 |
| counter | IV | 4 sends per 20 min, graded | 14 | 14 |
| counter | HL | 4 sends per 20 min, graded | 13 | 13 |
| counter | CB | 4 sends per 20 min, graded | 27 | 27 |
| quarantine | NV | 5 sends per 5 min on 10,000 numbers, held 24 h | 16 | 16 |
| quarantine | IV | 5 sends per 5 min on 10,000 numbers, held 24 h | 16 | 16 |
| quarantine | HL | 5 sends per 5 min on 10,000 numbers, held 24 h | 16 | 16 |
| quarantine | CB | 5 sends per 5 min on 10,000 numbers, held 24 h | 16 | 16 |

## V2 Principal comparison (50 attack seeds, 10 benign days)

| Setting | NV | IV | HL | CB | Sum | Benign cost | Completed % | Challenged % | Refused % | Events/day |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| sequential T1000 c1: sequential T1000 c1 | 104 [92, 115] | 18 [17, 19] | 431 [396, 470] | 114 [103, 124] | 667 [615, 716] | 0.01 [0.01, 0.01] | 64.31 [64.12, 64.56] | 1.63 [1.57, 1.69] | 1.27 [1.23, 1.31] | 5.8 [4.3, 7.5] |
| sequential T300 c0: sequential T300 c0 | 102 [90, 114] | 15 [14, 15] | 131 [122, 140] | 108 [97, 118] | 356 [326, 384] | 0.35 [0.33, 0.37] | 63.98 [63.77, 64.23] | 6.39 [6.24, 6.53] | 1.80 [1.75, 1.85] | 323.4 [311.9, 334.6] |
| counter graded 4/10 min: counter graded 4/10 min | 24 [24, 24] | 25 [24, 25] | 24 [24, 25] | 49 [48, 49] | 122 [121, 123] | 0.05 [0.04, 0.06] | 64.27 [64.08, 64.52] | 2.39 [2.34, 2.44] | 1.33 [1.30, 1.37] | 0.0 [0.0, 0.0] |
| counter graded 160/day: counter graded 160/day | 328 [319, 336] | 435 [410, 456] | 433 [409, 455] | 419 [397, 439] | 1,615 [1,537, 1,686] | 0.02 [0.02, 0.03] | 64.30 [64.11, 64.55] | 1.85 [1.77, 1.93] | 1.29 [1.25, 1.33] | 0.0 [0.0, 0.0] |
| quarantine 2/5 min, 9-digit prefix: quarantine 2/5 min, 9-digit prefix | 94 [90, 99] | 94 [90, 99] | 94 [90, 99] | 94 [90, 99] | 377 [359, 397] | 0.25 [0.20, 0.29] | 64.08 [63.87, 64.31] | 1.53 [1.49, 1.58] | 1.63 [1.57, 1.69] | 0.0 [0.0, 0.0] |
| quarantine 6/5 min, 8-digit prefix: quarantine 6/5 min, 8-digit prefix | 19 [19, 21] | 19 [19, 21] | 19 [19, 21] | 19 [19, 21] | 78 [74, 83] | 0.00 [0.00, 0.00] | 64.32 [64.13, 64.57] | 1.54 [1.49, 1.59] | 1.26 [1.22, 1.30] | 0.0 [0.0, 0.0] |
| counter+01: 4 sends per 20 min, graded | 13 [12, 13] | 13 [12, 13] | 13 [12, 13] | 25 [25, 26] | 63 [62, 65] | 0.36 [0.33, 0.39] | 63.96 [63.77, 64.19] | 6.88 [6.80, 6.96] | 1.81 [1.76, 1.86] | 0.0 [0.0, 0.0] |
| quarantine+07: 5 sends per 5 min on 10,000 numbers, held 24 h | 16 [15, 16] | 16 [15, 16] | 16 [15, 16] | 16 [15, 16] | 62 [60, 65] | 0.06 [0.00, 0.14] | 64.27 [64.04, 64.54] | 1.54 [1.49, 1.59] | 1.34 [1.24, 1.47] | 0.0 [0.0, 0.0] |

Paired differences against the frozen counter (positive: leaks more):

| Setting | NV | IV | HL | CB | Sum |
|---|---:|---:|---:|---:|---:|
| sequential T1000 c1 | +80 [+68, +90] | -6 [-7, -6] | +407 [+372, +446] | +65 [+55, +75] | +545 [+493, +594] |
| sequential T300 c0 | +78 [+66, +89] | -10 [-11, -9] | +107 [+98, +115] | +60 [+49, +70] | +234 [+204, +261] |
| counter graded 4/10 min | +0 [+0, +0] | +0 [+0, +0] | +0 [+0, +0] | +0 [+0, +0] | +0 [+0, +0] |
| counter graded 160/day | +304 [+295, +312] | +410 [+386, +432] | +409 [+385, +430] | +371 [+349, +391] | +1,494 [+1,416, +1,563] |
| quarantine 2/5 min, 9-digit prefix | +70 [+65, +75] | +70 [+65, +75] | +70 [+65, +75] | +46 [+41, +51] | +255 [+237, +276] |
| quarantine 6/5 min, 8-digit prefix | -5 [-6, -4] | -5 [-6, -4] | -5 [-6, -4] | -29 [-30, -28] | -44 [-48, -39] |
| counter+01 | -12 [-12, -11] | -12 [-12, -11] | -12 [-12, -11] | -23 [-24, -22] | -58 [-60, -57] |
| quarantine+07 | -9 [-9, -8] | -9 [-10, -8] | -9 [-10, -8] | -33 [-34, -32] | -60 [-62, -57] |

Convergence: mean half-width of the 95 % interval of the summed leakage, % of its mean; and the chance that n seeds give the ranking of all 50

| n | quarantine+07 | counter+01 | quarantine 6/5 min, 8-digit prefix | counter graded 4/10 min | sequential T300 c0 | quarantine 2/5 min, 9-digit prefix | sequential T1000 c1 | counter graded 160/day | same ranking | same best |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3 | 8.8 | 8.5 | 14.9 | 2.5 | 30.1 | 18.2 | 27.5 | 14.9 | 0.308 | 0.781 |
| 5 | 6.4 | 7.4 | 12.7 | 2.3 | 24.8 | 15.6 | 22.4 | 13.1 | 0.364 | 0.736 |
| 10 | 6.4 | 5.6 | 11.0 | 2.0 | 17.9 | 11.2 | 16.3 | 9.9 | 0.390 | 0.674 |
| 15 | 5.7 | 4.9 | 9.7 | 1.7 | 14.8 | 9.3 | 13.7 | 8.5 | 0.492 | 0.738 |
| 20 | 5.2 | 4.2 | 8.5 | 1.5 | 12.9 | 8.1 | 11.9 | 7.4 | 0.546 | 0.750 |
| 30 | 4.8 | 3.5 | 7.2 | 1.2 | 10.5 | 6.6 | 9.7 | 6.0 | 0.708 | 0.846 |
| 40 | 4.3 | 3.0 | 6.3 | 1.1 | 9.1 | 5.7 | 8.4 | 5.2 | 0.927 | 0.970 |
| 50 | 3.9 | 2.7 | 5.6 | 1.0 | 8.1 | 5.1 | 7.5 | 4.7 | 1.000 | 1.000 |

Neighbours in the ranking, difference in summed leakage (50 seeds) and the chance that n seeds give their order:

- quarantine+07 < counter+01: +1 [-2, +4]; n=3 0.659, n=5 0.697, n=10 0.657, n=15 0.726, n=20 0.744, n=30 0.840, n=40 0.965, n=50 1.000
- counter+01 < quarantine 6/5 min, 8-digit prefix: +15 [+10, +20]; n=3 0.979, n=5 0.997, n=10 1.000, n=15 1.000, n=20 1.000, n=30 1.000, n=40 1.000, n=50 1.000
- quarantine 6/5 min, 8-digit prefix < counter graded 4/10 min: +44 [+39, +48]; n=3 1.000, n=5 1.000, n=10 1.000, n=15 1.000, n=20 1.000, n=30 1.000, n=40 1.000, n=50 1.000
- counter graded 4/10 min < sequential T300 c0: +234 [+204, +261]; n=3 1.000, n=5 1.000, n=10 1.000, n=15 1.000, n=20 1.000, n=30 1.000, n=40 1.000, n=50 1.000
- sequential T300 c0 < quarantine 2/5 min, 9-digit prefix: +21 [-22, +67]; n=3 0.579, n=5 0.602, n=10 0.672, n=15 0.720, n=20 0.766, n=30 0.860, n=40 0.962, n=50 1.000
- quarantine 2/5 min, 9-digit prefix < sequential T1000 c1: +290 [+218, +354]; n=3 0.983, n=5 0.999, n=10 1.000, n=15 1.000, n=20 1.000, n=30 1.000, n=40 1.000, n=50 1.000
- sequential T1000 c1 < counter graded 160/day: +948 [+901, +991]; n=3 1.000, n=5 1.000, n=10 1.000, n=15 1.000, n=20 1.000, n=30 1.000, n=40 1.000, n=50 1.000

Selection stability (chance that n of the finalists' tuning seeds choose the same setting):

- tests: 4 finalists within the level; 1 seeds 0.90, 2 seeds 0.98, 3 seeds 1.00, 5 seeds 1.00, 7 seeds 1.00, 10 seeds 1.00
- counter: 3 finalists within the level; 1 seeds 1.00, 2 seeds 1.00, 3 seeds 1.00, 5 seeds 1.00, 7 seeds 1.00, 10 seeds 1.00
- quarantine: 3 finalists within the level; 1 seeds 1.00, 2 seeds 1.00, 3 seeds 1.00, 5 seeds 1.00, 7 seeds 1.00, 10 seeds 1.00

## V2 Unseen attackers, calibrated settings

| Attacker | counter+01 | quarantine+07 |
|---|---:|---:|
| verifies 30 % after 30 s | 13 [12, 14] | 16 [15, 17] |
| verifies 90 % after 30 s | 13 [12, 14] | 16 [15, 17] |
| verifies 30 % within 1 s | 13 [12, 14] | 16 [15, 17] |
| verifies 90 % after 10 s | 13 [12, 14] | 16 [15, 17] |
| never verifies, 10 blocks | 42 [40, 43] | 74 [64, 85] |
| never verifies, 5 a minute | 13 [12, 13] | 25 [22, 29] |
| never verifies, 120 a minute | 13 [12, 14] | 15 [15, 15] |
| buys challenges, verifies 60 % after 30 s | 26 [25, 29] | 16 [15, 17] |

## V3 The published quarantine's options

Tuning: as run (fixed window, one threshold, sends), 2/5 min: cost 0.40, sum 322; as run (fixed window, one threshold, sends), 3/5 min: cost 0.00, sum 570; as run (fixed window, one threshold, sends), 4/5 min: cost 0.00, sum 811; day and night thresholds, 2/5 min: cost 0.95, sum 144; day and night thresholds, 3/5 min: cost 0.01, sum 322; day and night thresholds, 4/5 min: cost 0.01, sum 322; distinct recipients, 2/5 min: cost 0.40, sum 322; distinct recipients, 3/5 min: cost 0.00, sum 570; distinct recipients, 4/5 min: cost 0.00, sum 811; rolling window, 2/5 min: cost 0.71, sum 242; rolling window, 3/5 min: cost 0.05, sum 370; rolling window, 4/5 min: cost 0.00, sum 518; rolling window, day and night thresholds, 2/5 min: cost 2.12, sum 120; rolling window, day and night thresholds, 3/5 min: cost 0.07, sum 242; rolling window, day and night thresholds, 4/5 min: cost 0.02, sum 242

| Option | NV | IV | HL | CB | Reuses numbers | Cost, flat | Cost, diurnal | Cost, campaigns | Refused %, campaigns |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| none | -- | -- | -- | -- | 125 [108, 142] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 0.00 [0.00, 0.00] | 1.4 [1.4, 1.4] |
| as run (fixed window, one threshold, sends), 2/5 min | 89 [81, 100] | 89 [81, 100] | 89 [81, 100] | 89 [81, 100] | 6 [6, 7] | 0.24 [0.18, 0.30] | 0.28 [0.17, 0.41] | 2.49 [2.31, 2.67] | 5.2 [4.9, 5.4] |
| rolling window, 3/5 min | 106 [94, 119] | 106 [94, 119] | 106 [94, 119] | 106 [94, 119] | 9 [9, 9] | 0.02 [0.00, 0.05] | 0.00 [0.00, 0.00] | 0.48 [0.45, 0.51] | 2.1 [2.0, 2.2] |
| distinct recipients, 2/5 min | 89 [81, 100] | 89 [81, 100] | 89 [81, 100] | 89 [81, 100] | 6 [6, 7] | 0.23 [0.18, 0.27] | 0.28 [0.16, 0.41] | 2.43 [2.24, 2.61] | 5.1 [4.8, 5.3] |
| day and night thresholds, 3/5 min | 89 [81, 100] | 89 [81, 100] | 89 [81, 100] | 89 [81, 100] | 6 [6, 7] | 0.16 [0.14, 0.19] | 0.01 [0.00, 0.01] | 0.17 [0.12, 0.20] | 1.6 [1.6, 1.7] |
| rolling window, day and night thresholds, 4/5 min | 63 [61, 67] | 63 [61, 67] | 63 [61, 67] | 63 [61, 67] | 6 [6, 6] | 0.31 [0.26, 0.38] | 0.01 [0.00, 0.02] | 0.04 [0.02, 0.05] | 1.4 [1.4, 1.5] |

day and night thresholds, 3/5 min, attacked at local noon instead of midnight (runs outside the protocol): NV 152 [138, 166], IV 152 [138, 166], HL 152 [138, 166], CB 152 [138, 166], reuses numbers 9 [9, 10]

rolling window, day and night thresholds, 4/5 min, attacked at local noon instead of midnight (runs outside the protocol): NV 150 [131, 169], IV 150 [131, 169], HL 150 [131, 169], CB 150 [131, 169], reuses numbers 12 [12, 12]

No destination policy on the 50 evaluation seeds (runs outside the protocol): NV 328 [319, 336], IV 677 [590, 755], HL 683 [594, 763], CB 419 [397, 439]; sum 2,107 [1,911, 2,285].

Campaign day for the settings that the calibration added (runs outside the protocol): counter+01: cost 2.83 [2.78, 2.90], refused 5.8 [5.7, 5.8] %, challenged 16.8 [16.6, 17.0] %; quarantine+07: cost 28.34 [26.92, 29.77], refused 45.2 [43.0, 47.5] %, challenged 0.9 [0.8, 0.9] %.

## V4 Who bears the harm

### hour: four pumpers

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 1,377 [1,188, 1,556] | 0.00 [0.00, 0.00] | 0.0 | 0.00 | 0.0 / 0.0 / 0.0 | 0 | 0 | attacked / first-time / WhatsApp 0.0 [0.0, 0.0] | attacked / first-time / no WhatsApp 25.2 [19.4, 30.5] |
| sequential T1000 c1 | 245 [220, 273] | -0.09 [-0.15, -0.04] | -1.4 | -0.08 | 0.4 / 0.1 / 0.0 | 50 | 100 | attacked / first-time / no WhatsApp 15.3 [9.4, 21.2] | attacked / first-time / no WhatsApp 40.5 [32.2, 48.9] |
| sequential T300 c0 | 100 [89, 111] | 0.08 [-0.00, 0.17] | 0.2 | 0.08 | 1.2 / 0.2 / 0.1 | 60 | 100 | attacked / first-time / no WhatsApp 20.9 [15.6, 26.3] | attacked / first-time / no WhatsApp 46.1 [38.1, 53.8] |
| counter graded 4/10 min | 101 [99, 103] | -0.11 [-0.17, -0.05] | -4.1 | -0.04 | 0.4 / 0.0 / 0.0 | 50 | 100 | attacked / returning / WhatsApp 0.0 [0.0, 0.0] | attacked / first-time / no WhatsApp 20.9 [16.1, 26.1] |
| counter 4/10 min + sequential | 47 [45, 48] | -0.09 [-0.16, -0.03] | -4.5 | -0.02 | 0.5 / 0.1 / 0.0 | 50 | 100 | other / first-time / WhatsApp 0.0 [-0.0, 0.1] | attacked / first-time / no WhatsApp 21.6 [16.3, 27.1] |
| quarantine 2/5 min, 9-digit prefix | 96 [87, 106] | 0.70 [0.63, 0.76] | 49.8 | -0.06 | 1.6 / 1.4 / 0.9 | 100 | 100 | attacked / returning / no WhatsApp 64.0 [46.7, 82.6] | attacked / returning / no WhatsApp 64.0 [46.7, 82.6] |
| quarantine 6/5 min, 8-digit prefix | 18 [17, 19] | 0.70 [0.63, 0.78] | 52.4 | -0.10 | 1.5 / 1.4 / 0.9 | 100 | 100 | attacked / returning / no WhatsApp 72.0 [55.6, 90.0] | attacked / returning / no WhatsApp 72.0 [55.6, 90.0] |

| Policy | attacked / first-time / WhatsApp | attacked / first-time / no WhatsApp | attacked / returning / WhatsApp | attacked / returning / no WhatsApp | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none | 54.5 (+0.0; +10.6) | 39.4 (+0.0; +25.2) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (+0.0; +0.1) | 64.2 (+0.0; +0.2) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T1000 c1 | 63.7 (-9.2; +1.4) | 24.1 (+15.3; +40.5) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (-0.1; +0.0) | 64.3 (-0.1; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T300 c0 | 63.5 (-9.0; +1.6) | 18.5 (+20.9; +46.1) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.3 (+0.1; +0.0) | 64.1 (+0.1; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter graded 4/10 min | 59.8 (-5.3; +5.4) | 43.8 (-4.3; +20.9) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (-0.0; +0.0) | 64.4 (-0.2; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter 4/10 min + sequential | 60.6 (-6.1; +4.5) | 43.1 (-3.7; +21.6) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.3 (-0.1; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| quarantine 2/5 min, 9-digit prefix | 3.1 (+51.4; +62.1) | 2.4 (+37.1; +62.3) | 3.8 (+63.5; +63.5) | 12.0 (+64.0; +64.0) | 64.5 (-0.1; +0.0) | 64.4 (-0.2; +0.0) | 64.0 (+0.0; +0.0) | 65.8 (+0.1; +0.0) |
| quarantine 6/5 min, 8-digit prefix | 1.1 (+53.4; +64.0) | 0.0 (+39.4; +64.7) | 0.0 (+67.3; +67.3) | 4.0 (+72.0; +72.0) | 64.6 (-0.1; +0.0) | 64.4 (-0.2; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

### hour: no attack

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 0 [0, 0] | 0.00 [0.00, 0.00] | -- | -- | 0.0 / 0.0 / 0.0 | 0 | 0 | other / first-time / WhatsApp 0.0 [0.0, 0.0] | -- |
| sequential T1000 c1 | 0 [0, 0] | 0.02 [0.01, 0.04] | -- | -- | 0.1 / 0.0 / 0.0 | 22 | 100 | other / first-time / no WhatsApp 0.0 [0.0, 0.1] | -- |
| sequential T300 c0 | 0 [0, 0] | 0.18 [0.13, 0.23] | -- | -- | 0.8 / 0.1 / 0.0 | 60 | 100 | other / first-time / no WhatsApp 0.2 [0.1, 0.4] | -- |
| counter graded 4/10 min | 0 [0, 0] | 0.05 [0.03, 0.08] | -- | -- | 0.2 / 0.0 / 0.0 | 25 | 100 | other / first-time / WhatsApp 0.1 [0.0, 0.1] | -- |
| counter 4/10 min + sequential | 0 [0, 0] | 0.08 [0.05, 0.11] | -- | -- | 0.3 / 0.0 / 0.0 | 25 | 100 | other / first-time / WhatsApp 0.1 [0.1, 0.2] | -- |
| quarantine 2/5 min, 9-digit prefix | 0 [0, 0] | 0.03 [0.01, 0.06] | -- | -- | 0.1 / 0.1 / 0.0 | 33 | 100 | other / returning / no WhatsApp 0.1 [0.0, 0.2] | -- |
| quarantine 6/5 min, 8-digit prefix | 0 [0, 0] | 0.00 [0.00, 0.00] | -- | -- | 0.0 / 0.0 / 0.0 | 0 | 0 | other / first-time / WhatsApp 0.0 [0.0, 0.0] | -- |

| Policy | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|
| none | 64.6 (+0.0) | 64.4 (+0.0) | 64.1 (+0.0) | 66.0 (+0.0) |
| sequential T1000 c1 | 64.5 (+0.0) | 64.3 (+0.0) | 64.1 (+0.0) | 66.0 (+0.0) |
| sequential T300 c0 | 64.4 (+0.2) | 64.1 (+0.2) | 64.1 (+0.0) | 66.0 (+0.0) |
| counter graded 4/10 min | 64.5 (+0.1) | 64.4 (+0.0) | 64.1 (+0.0) | 66.0 (+0.0) |
| counter 4/10 min + sequential | 64.5 (+0.1) | 64.3 (+0.1) | 64.1 (+0.0) | 66.0 (+0.0) |
| quarantine 2/5 min, 9-digit prefix | 64.5 (+0.0) | 64.4 (+0.0) | 64.1 (+0.0) | 66.0 (+0.1) |
| quarantine 6/5 min, 8-digit prefix | 64.6 (+0.0) | 64.4 (+0.0) | 64.1 (+0.0) | 66.0 (+0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

### day: one-hour attack

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 1,122 [850, 1,449] | 0.00 [0.00, 0.00] | 0.0 | 0.00 | 0.0 / 0.0 / 0.0 | 0 | 0 | attacked / first-time / WhatsApp 0.0 [0.0, 0.0] | -- |
| sequential T1000 c1 | 921 [748, 1,107] | 0.01 [0.00, 0.02] | 0.0 | 0.01 | 0.0 / 0.0 / 0.0 | 2 | 100 | attacked / first-time / no WhatsApp 0.2 [0.0, 0.6] | -- |
| sequential T300 c0 | 140 [116, 168] | 0.37 [0.34, 0.40] | 0.9 | 0.36 | 0.0 / 0.0 / 0.0 | 3 | 27 | attacked / first-time / no WhatsApp 3.0 [1.2, 5.0] | -- |
| counter graded 4/10 min | 78 [75, 82] | 0.07 [0.06, 0.09] | 0.4 | 0.07 | 0.0 / 0.0 / 0.0 | 2 | 55 | attacked / first-time / no WhatsApp 0.6 [0.0, 1.2] | -- |
| counter 4/10 min + sequential | 78 [75, 82] | 0.08 [0.06, 0.11] | 0.4 | 0.08 | 0.0 / 0.0 / 0.0 | 2 | 53 | attacked / first-time / no WhatsApp 0.6 [0.0, 1.2] | -- |
| quarantine 2/5 min, 9-digit prefix | 113 [104, 123] | 1.23 [1.16, 1.29] | 64.9 | 0.22 | 1.7 / 1.5 / 1.5 | 73 | 98 | attacked / returning / no WhatsApp 67.4 [63.8, 70.5] | -- |
| quarantine 6/5 min, 8-digit prefix | 20 [18, 22] | 1.02 [0.99, 1.05] | 65.2 | 0.00 | 1.5 / 1.5 / 1.5 | 73 | 100 | attacked / returning / no WhatsApp 67.4 [63.8, 70.5] | -- |

| Policy | attacked / first-time / WhatsApp | attacked / first-time / no WhatsApp | attacked / returning / WhatsApp | attacked / returning / no WhatsApp | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none | 63.8 (+0.0) | 67.0 (+0.0) | 66.8 (+0.0) | 68.1 (+0.0) | 64.5 (+0.0) | 63.9 (+0.0) | 64.0 (+0.0) | 64.0 (+0.0) |
| sequential T1000 c1 | 63.8 (+0.0) | 66.8 (+0.2) | 66.8 (+0.0) | 68.1 (+0.0) | 64.5 (+0.0) | 63.9 (+0.0) | 64.0 (+0.0) | 64.0 (+0.0) |
| sequential T300 c0 | 63.5 (+0.3) | 64.0 (+3.0) | 66.8 (+0.0) | 68.1 (+0.0) | 64.1 (+0.4) | 63.4 (+0.5) | 64.0 (+0.0) | 64.0 (+0.0) |
| counter graded 4/10 min | 63.4 (+0.4) | 66.4 (+0.6) | 66.8 (+0.0) | 68.1 (+0.0) | 64.4 (+0.1) | 63.9 (+0.1) | 64.0 (+0.0) | 64.0 (+0.0) |
| counter 4/10 min + sequential | 63.4 (+0.4) | 66.4 (+0.6) | 66.8 (+0.0) | 68.1 (+0.0) | 64.4 (+0.1) | 63.8 (+0.1) | 64.0 (+0.0) | 64.0 (+0.0) |
| quarantine 2/5 min, 9-digit prefix | 0.2 (+63.7) | 0.8 (+66.2) | 0.3 (+66.5) | 0.7 (+67.4) | 64.3 (+0.2) | 63.7 (+0.2) | 63.8 (+0.2) | 63.6 (+0.4) |
| quarantine 6/5 min, 8-digit prefix | 0.0 (+63.8) | 0.0 (+67.0) | 0.0 (+66.8) | 0.7 (+67.4) | 64.5 (+0.0) | 63.9 (+0.0) | 64.0 (+0.0) | 64.0 (+0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

### day: no attack

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 0 [0, 0] | 0.00 [0.00, 0.00] | -- | -- | 0.0 / 0.0 / 0.0 | 0 | 0 | other / first-time / WhatsApp 0.0 [0.0, 0.0] | -- |
| sequential T1000 c1 | 0 [0, 0] | 0.01 [0.00, 0.02] | -- | -- | 0.0 / 0.0 / 0.0 | 2 | 100 | other / first-time / no WhatsApp 0.0 [0.0, 0.0] | -- |
| sequential T300 c0 | 0 [0, 0] | 0.36 [0.33, 0.38] | -- | -- | 0.0 / 0.0 / 0.0 | 3 | 27 | other / first-time / no WhatsApp 0.5 [0.4, 0.6] | -- |
| counter graded 4/10 min | 0 [0, 0] | 0.07 [0.05, 0.09] | -- | -- | 0.0 / 0.0 / 0.0 | 2 | 55 | other / first-time / no WhatsApp 0.1 [0.1, 0.1] | -- |
| counter 4/10 min + sequential | 0 [0, 0] | 0.08 [0.06, 0.11] | -- | -- | 0.0 / 0.0 / 0.0 | 2 | 53 | other / first-time / no WhatsApp 0.1 [0.1, 0.1] | -- |
| quarantine 2/5 min, 9-digit prefix | 0 [0, 0] | 0.21 [0.15, 0.27] | -- | -- | 0.2 / 0.0 / 0.0 | 14 | 100 | other / returning / no WhatsApp 0.4 [0.3, 0.6] | -- |
| quarantine 6/5 min, 8-digit prefix | 0 [0, 0] | 0.00 [0.00, 0.00] | -- | -- | 0.0 / 0.0 / 0.0 | 0 | 0 | other / first-time / WhatsApp 0.0 [0.0, 0.0] | -- |

| Policy | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|
| none | 64.4 (+0.0) | 64.0 (+0.0) | 64.1 (+0.0) | 64.0 (+0.0) |
| sequential T1000 c1 | 64.4 (+0.0) | 64.0 (+0.0) | 64.1 (+0.0) | 64.0 (+0.0) |
| sequential T300 c0 | 64.0 (+0.4) | 63.5 (+0.5) | 64.1 (+0.0) | 64.0 (+0.0) |
| counter graded 4/10 min | 64.3 (+0.1) | 63.9 (+0.1) | 64.1 (+0.0) | 64.0 (+0.0) |
| counter 4/10 min + sequential | 64.3 (+0.1) | 63.9 (+0.1) | 64.1 (+0.0) | 64.0 (+0.0) |
| quarantine 2/5 min, 9-digit prefix | 64.2 (+0.2) | 63.8 (+0.2) | 63.9 (+0.2) | 63.6 (+0.4) |
| quarantine 6/5 min, 8-digit prefix | 64.4 (+0.0) | 64.0 (+0.0) | 64.1 (+0.0) | 64.0 (+0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

### day: campaign day, no attack

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 0 [0, 0] | 0.00 [0.00, 0.00] | -- | -- | 0.0 / 0.0 / 0.0 | 0 | 0 | other / first-time / WhatsApp 0.0 [0.0, 0.0] | -- |
| sequential T1000 c1 | 0 [0, 0] | 0.01 [0.00, 0.01] | -- | -- | 0.0 / 0.0 / 0.0 | 1 | 100 | other / first-time / no WhatsApp 0.0 [0.0, 0.0] | -- |
| sequential T300 c0 | 0 [0, 0] | 0.92 [0.85, 0.99] | -- | -- | 0.0 / 0.0 / 0.0 | 7 | 21 | other / first-time / no WhatsApp 2.0 [1.7, 2.2] | -- |
| counter graded 4/10 min | 0 [0, 0] | 1.08 [1.02, 1.14] | -- | -- | 0.0 / 0.0 / 0.0 | 3 | 13 | other / first-time / no WhatsApp 2.3 [2.1, 2.4] | -- |
| counter 4/10 min + sequential | 0 [0, 0] | 1.08 [1.02, 1.14] | -- | -- | 0.0 / 0.0 / 0.0 | 3 | 13 | other / first-time / no WhatsApp 2.3 [2.1, 2.4] | -- |
| quarantine 2/5 min, 9-digit prefix | 0 [0, 0] | 2.70 [2.53, 2.92] | -- | -- | 3.4 / 0.0 / 0.0 | 19 | 22 | other / returning / WhatsApp 3.1 [2.9, 3.3] | -- |
| quarantine 6/5 min, 8-digit prefix | 0 [0, 0] | 13.94 [12.90, 14.93] | -- | -- | 42.0 / 23.0 / 3.0 | 58 | 19 | other / returning / no WhatsApp 14.2 [12.8, 15.6] | -- |

| Policy | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|
| none | 64.0 (+0.0) | 64.1 (+0.0) | 63.3 (+0.0) | 63.4 (+0.0) |
| sequential T1000 c1 | 64.0 (+0.0) | 64.0 (+0.0) | 63.3 (+0.0) | 63.4 (+0.0) |
| sequential T300 c0 | 63.2 (+0.8) | 62.1 (+2.0) | 63.3 (+0.0) | 63.4 (+0.0) |
| counter graded 4/10 min | 63.1 (+0.9) | 61.8 (+2.3) | 63.3 (+0.0) | 63.4 (+0.0) |
| counter 4/10 min + sequential | 63.1 (+1.0) | 61.8 (+2.3) | 63.3 (+0.0) | 63.4 (+0.0) |
| quarantine 2/5 min, 9-digit prefix | 61.4 (+2.6) | 61.5 (+2.6) | 60.2 (+3.1) | 60.6 (+2.8) |
| quarantine 6/5 min, 8-digit prefix | 50.1 (+13.9) | 50.0 (+14.1) | 49.5 (+13.8) | 49.2 (+14.2) |

Completion % (points lost against no policy; points lost against the attack-free run).

### hour: concentrated_pumper_no_verify

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 498 [467, 531] | 0.00 [0.00, 0.00] | 0.0 | 0.00 | 0.0 / 0.0 / 0.0 | 0 | 0 | attacked / first-time / WhatsApp 0.0 [0.0, 0.0] | attacked / first-time / no WhatsApp 44.0 [33.6, 52.8] |
| sequential T1000 c1 | 113 [94, 132] | -0.07 [-0.14, -0.01] | -4.6 | -0.00 | 0.4 / 0.0 / 0.0 | 33 | 100 | attacked / first-time / no WhatsApp 15.5 [9.2, 22.2] | attacked / first-time / no WhatsApp 59.5 [49.6, 68.8] |
| sequential T300 c0 | 109 [89, 129] | 0.08 [-0.01, 0.17] | -4.6 | 0.15 | 1.0 / 0.2 / 0.0 | 60 | 100 | attacked / first-time / no WhatsApp 15.5 [9.2, 22.2] | attacked / first-time / no WhatsApp 59.5 [49.6, 68.8] |
| counter graded 4/10 min | 80 [79, 82] | -0.19 [-0.27, -0.12] | -13.9 | 0.03 | 0.2 / 0.0 / 0.0 | 25 | 100 | other / first-time / WhatsApp 0.0 [0.0, 0.1] | attacked / first-time / no WhatsApp 7.8 [3.1, 13.2] |
| counter 4/10 min + sequential | 30 [28, 32] | -0.17 [-0.26, -0.10] | -14.5 | 0.05 | 0.4 / 0.0 / 0.0 | 25 | 100 | other / first-time / WhatsApp 0.1 [0.0, 0.1] | attacked / first-time / no WhatsApp 8.6 [2.4, 16.4] |
| quarantine 2/5 min, 9-digit prefix | 96 [87, 106] | 0.66 [0.60, 0.71] | 42.5 | 0.01 | 1.6 / 1.3 / 0.7 | 100 | 100 | attacked / first-time / WhatsApp 46.7 [42.4, 51.8] | attacked / first-time / no WhatsApp 62.9 [52.6, 72.3] |
| quarantine 6/5 min, 8-digit prefix | 18 [17, 19] | 0.66 [0.60, 0.73] | 44.9 | -0.03 | 1.4 / 1.3 / 0.7 | 100 | 100 | attacked / first-time / WhatsApp 48.7 [43.7, 54.1] | attacked / first-time / no WhatsApp 64.7 [54.9, 73.6] |

| Policy | attacked / first-time / WhatsApp | attacked / first-time / no WhatsApp | attacked / returning / WhatsApp | attacked / returning / no WhatsApp | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none | 49.8 (+0.0; +15.3) | 20.7 (+0.0; +44.0) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (+0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T1000 c1 | 64.8 (-14.9; +0.4) | 5.2 (+15.5; +59.5) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (-0.0; +0.0) | 64.3 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T300 c0 | 64.8 (-14.9; +0.4) | 5.2 (+15.5; +59.5) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.3 (+0.2; +0.0) | 64.1 (+0.2; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter graded 4/10 min | 57.9 (-8.0; +7.3) | 56.9 (-36.2; +7.8) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (+0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter 4/10 min + sequential | 59.4 (-9.6; +5.7) | 56.0 (-35.3; +8.6) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.4 (+0.1; +0.0) | 64.3 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| quarantine 2/5 min, 9-digit prefix | 3.1 (+46.7; +62.1) | 1.7 (+19.0; +62.9) | 3.8 (+63.5; +63.5) | 12.0 (+64.0; +64.0) | 64.5 (-0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.0 (+0.0; +0.0) | 65.8 (+0.1; +0.0) |
| quarantine 6/5 min, 8-digit prefix | 1.1 (+48.7; +64.0) | 0.0 (+20.7; +64.7) | 0.0 (+67.3; +67.3) | 4.0 (+72.0; +72.0) | 64.6 (-0.0; +0.0) | 64.4 (-0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

### hour: concentrated_pumper_verifies_instantly

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 2,011 [1,638, 2,382] | 0.00 [0.00, 0.00] | 0.0 | 0.00 | 0.0 / 0.0 / 0.0 | 0 | 0 | attacked / first-time / WhatsApp 0.0 [0.0, 0.0] | attacked / first-time / no WhatsApp 10.3 [5.5, 15.9] |
| sequential T1000 c1 | 31 [28, 33] | -0.28 [-0.40, -0.15] | -0.4 | -0.28 | 0.5 / 0.0 / 0.0 | 50 | 100 | attacked / first-time / no WhatsApp 3.4 [-4.7, 11.0] | attacked / first-time / no WhatsApp 13.8 [8.5, 19.4] |
| sequential T300 c0 | 20 [19, 22] | -0.13 [-0.25, -0.00] | -0.7 | -0.12 | 1.1 / 0.2 / 0.1 | 60 | 100 | attacked / first-time / no WhatsApp 0.9 [-6.4, 7.9] | attacked / first-time / no WhatsApp 11.2 [5.1, 17.8] |
| counter graded 4/10 min | 83 [81, 85] | -0.24 [-0.35, -0.13] | 0.0 | -0.25 | 0.5 / 0.0 / 0.0 | 50 | 100 | attacked / first-time / WhatsApp 1.1 [-2.6, 5.0] | attacked / first-time / no WhatsApp 7.8 [2.7, 13.3] |
| counter 4/10 min + sequential | 28 [26, 30] | -0.23 [-0.36, -0.11] | -0.9 | -0.22 | 0.6 / 0.1 / 0.0 | 50 | 100 | other / returning / WhatsApp 0.0 [0.0, 0.0] | attacked / first-time / no WhatsApp 7.8 [2.8, 13.0] |
| quarantine 2/5 min, 9-digit prefix | 96 [87, 106] | 0.59 [0.48, 0.71] | 55.9 | -0.27 | 1.6 / 1.4 / 1.1 | 100 | 100 | attacked / first-time / WhatsApp 55.6 [49.6, 62.0] | attacked / first-time / WhatsApp 62.1 [56.0, 69.4] |
| quarantine 6/5 min, 8-digit prefix | 18 [17, 19] | 0.60 [0.47, 0.73] | 58.6 | -0.30 | 1.5 / 1.4 / 1.1 | 100 | 100 | attacked / first-time / WhatsApp 57.5 [51.4, 64.1] | attacked / first-time / no WhatsApp 64.7 [54.9, 73.6] |

| Policy | attacked / first-time / WhatsApp | attacked / first-time / no WhatsApp | attacked / returning / WhatsApp | attacked / returning / no WhatsApp | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none | 58.6 (+0.0; +6.5) | 54.3 (+0.0; +10.3) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.3 (+0.0; +0.3) | 63.7 (+0.0; +0.7) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T1000 c1 | 60.9 (-2.3; +4.2) | 50.9 (+3.4; +13.8) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (-0.2; +0.0) | 64.3 (-0.6; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T300 c0 | 60.2 (-1.5; +5.0) | 53.4 (+0.9; +11.2) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.3 (-0.0; +0.0) | 64.1 (-0.4; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter graded 4/10 min | 57.5 (+1.1; +7.7) | 56.9 (-2.6; +7.8) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (-0.2; +0.0) | 64.4 (-0.6; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter 4/10 min + sequential | 59.0 (-0.4; +6.1) | 56.9 (-2.6; +7.8) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.4 (-0.1; +0.0) | 64.3 (-0.6; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| quarantine 2/5 min, 9-digit prefix | 3.1 (+55.6; +62.1) | 2.6 (+51.7; +62.1) | 3.8 (+63.5; +63.5) | 12.0 (+64.0; +64.0) | 64.5 (-0.2; +0.0) | 64.4 (-0.6; +0.0) | 64.0 (+0.0; +0.0) | 65.8 (+0.1; +0.0) |
| quarantine 6/5 min, 8-digit prefix | 1.1 (+57.5; +64.0) | 0.0 (+54.3; +64.7) | 0.0 (+67.3; +67.3) | 4.0 (+72.0; +72.0) | 64.6 (-0.3; +0.0) | 64.4 (-0.7; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

### hour: concentrated_pumper_verifies_humanlike

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 2,035 [1,655, 2,413] | 0.00 [0.00, 0.00] | 0.0 | 0.00 | 0.0 / 0.0 / 0.0 | 0 | 0 | attacked / first-time / WhatsApp 0.0 [0.0, 0.0] | attacked / first-time / no WhatsApp 0.9 [0.0, 2.7] |
| sequential T1000 c1 | 715 [597, 839] | 0.13 [0.08, 0.19] | 7.3 | 0.02 | 0.5 / 0.2 / 0.1 | 50 | 100 | attacked / first-time / no WhatsApp 28.4 [15.3, 41.8] | attacked / first-time / no WhatsApp 29.3 [15.4, 43.8] |
| sequential T300 c0 | 156 [143, 168] | 0.39 [0.31, 0.47] | 13.7 | 0.18 | 1.6 / 0.4 / 0.1 | 60 | 100 | attacked / first-time / no WhatsApp 53.4 [43.2, 63.1] | attacked / first-time / no WhatsApp 54.3 [43.5, 65.1] |
| counter graded 4/10 min | 82 [80, 84] | 0.12 [0.09, 0.15] | 4.4 | 0.05 | 0.5 / 0.0 / 0.0 | 25 | 100 | attacked / first-time / WhatsApp 5.4 [2.7, 8.9] | attacked / first-time / WhatsApp 6.1 [3.2, 9.9] |
| counter 4/10 min + sequential | 78 [74, 82] | 0.14 [0.11, 0.18] | 4.4 | 0.08 | 0.6 / 0.0 / 0.0 | 25 | 100 | attacked / first-time / WhatsApp 5.4 [2.7, 8.9] | attacked / first-time / WhatsApp 6.1 [3.2, 9.9] |
| quarantine 2/5 min, 9-digit prefix | 96 [87, 106] | 0.97 [0.89, 1.06] | 61.5 | 0.03 | 1.6 / 1.5 / 1.2 | 100 | 100 | attacked / first-time / WhatsApp 61.3 [55.0, 68.7] | attacked / first-time / WhatsApp 62.1 [56.0, 69.4] |
| quarantine 6/5 min, 8-digit prefix | 18 [17, 19] | 0.98 [0.89, 1.08] | 64.3 | 0.00 | 1.5 / 1.4 / 1.2 | 100 | 100 | attacked / first-time / no WhatsApp 63.8 [54.4, 71.9] | attacked / first-time / no WhatsApp 64.7 [54.9, 73.6] |

| Policy | attacked / first-time / WhatsApp | attacked / first-time / no WhatsApp | attacked / returning / WhatsApp | attacked / returning / no WhatsApp | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none | 64.4 (+0.0; +0.8) | 63.8 (+0.0; +0.9) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.6 (+0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T1000 c1 | 64.4 (+0.0; +0.8) | 35.3 (+28.4; +29.3) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (+0.0; +0.0) | 64.3 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T300 c0 | 64.4 (+0.0; +0.8) | 10.3 (+53.4; +54.3) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.3 (+0.2; +0.0) | 64.1 (+0.2; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter graded 4/10 min | 59.0 (+5.4; +6.1) | 58.6 (+5.2; +6.0) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (+0.1; +0.0) | 64.4 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter 4/10 min + sequential | 59.0 (+5.4; +6.1) | 58.6 (+5.2; +6.0) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.4 (+0.1; +0.0) | 64.3 (+0.1; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| quarantine 2/5 min, 9-digit prefix | 3.1 (+61.3; +62.1) | 3.4 (+60.3; +61.2) | 3.8 (+63.5; +63.5) | 12.0 (+64.0; +64.0) | 64.5 (+0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.0 (+0.0; +0.0) | 65.8 (+0.1; +0.0) |
| quarantine 6/5 min, 8-digit prefix | 1.1 (+63.2; +64.0) | 0.0 (+63.8; +64.7) | 0.0 (+67.3; +67.3) | 4.0 (+72.0; +72.0) | 64.6 (+0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

### hour: concentrated_pumper_solves_challenges

| Policy | Leaked | All users | Attacked blocks | Other blocks | Blocks losing >=10 / 25 / 50 points, % | Worst block | Losses in worst 5 % of blocks, % | Worst group vs none | Worst group vs attack-free |
|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| none | 963 [903, 1,016] | 0.00 [0.00, 0.00] | 0.0 | 0.00 | 0.0 / 0.0 / 0.0 | 0 | 0 | attacked / first-time / WhatsApp 0.0 [0.0, 0.0] | attacked / first-time / no WhatsApp 45.7 [35.2, 55.0] |
| sequential T1000 c1 | 123 [106, 139] | -0.16 [-0.25, -0.08] | -7.7 | -0.04 | 0.3 / 0.0 / 0.0 | 33 | 100 | attacked / first-time / no WhatsApp 13.8 [7.3, 20.7] | attacked / first-time / no WhatsApp 59.5 [49.6, 68.8] |
| sequential T300 c0 | 115 [97, 133] | -0.01 [-0.12, 0.10] | -7.7 | 0.11 | 1.0 / 0.1 / 0.0 | 60 | 100 | attacked / first-time / no WhatsApp 13.8 [7.3, 20.7] | attacked / first-time / no WhatsApp 59.5 [49.6, 68.8] |
| counter graded 4/10 min | 157 [155, 160] | -0.12 [-0.21, -0.04] | -7.0 | -0.01 | 0.4 / 0.1 / 0.0 | 50 | 100 | attacked / first-time / no WhatsApp 16.4 [8.8, 24.2] | attacked / first-time / no WhatsApp 62.1 [53.0, 70.7] |
| counter 4/10 min + sequential | 50 [49, 52] | -0.10 [-0.19, -0.01] | -6.8 | 0.01 | 0.5 / 0.1 / 0.0 | 50 | 100 | attacked / first-time / no WhatsApp 18.1 [11.9, 24.8] | attacked / first-time / no WhatsApp 63.8 [54.2, 72.5] |
| quarantine 2/5 min, 9-digit prefix | 96 [87, 106] | 0.57 [0.51, 0.63] | 39.4 | -0.03 | 1.6 / 1.3 / 0.5 | 100 | 100 | attacked / first-time / WhatsApp 42.1 [37.2, 47.7] | attacked / first-time / no WhatsApp 62.9 [52.6, 72.3] |
| quarantine 6/5 min, 8-digit prefix | 18 [17, 19] | 0.57 [0.50, 0.64] | 41.9 | -0.07 | 1.4 / 1.3 / 0.6 | 100 | 100 | attacked / first-time / WhatsApp 44.1 [38.3, 50.4] | attacked / first-time / no WhatsApp 64.7 [54.9, 73.6] |

| Policy | attacked / first-time / WhatsApp | attacked / first-time / no WhatsApp | attacked / returning / WhatsApp | attacked / returning / no WhatsApp | other / first-time / WhatsApp | other / first-time / no WhatsApp | other / returning / WhatsApp | other / returning / no WhatsApp |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none | 45.2 (+0.0; +19.9) | 19.0 (+0.0; +45.7) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (+0.0; +0.1) | 64.3 (+0.0; +0.1) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T1000 c1 | 64.8 (-19.5; +0.4) | 5.2 (+13.8; +59.5) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (-0.1; +0.0) | 64.3 (-0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| sequential T300 c0 | 64.8 (-19.5; +0.4) | 5.2 (+13.8; +59.5) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.3 (+0.1; +0.0) | 64.1 (+0.2; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter graded 4/10 min | 64.8 (-19.5; +0.4) | 2.6 (+16.4; +62.1) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.5 (+0.0; +0.0) | 64.4 (-0.1; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| counter 4/10 min + sequential | 65.1 (-19.9; +0.0) | 0.9 (+18.1; +63.8) | 67.3 (+0.0; +0.0) | 76.0 (+0.0; +0.0) | 64.4 (+0.0; +0.0) | 64.3 (-0.0; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |
| quarantine 2/5 min, 9-digit prefix | 3.1 (+42.1; +62.1) | 1.7 (+17.2; +62.9) | 3.8 (+63.5; +63.5) | 12.0 (+64.0; +64.0) | 64.5 (-0.0; +0.0) | 64.4 (-0.1; +0.0) | 64.0 (+0.0; +0.0) | 65.8 (+0.1; +0.0) |
| quarantine 6/5 min, 8-digit prefix | 1.1 (+44.1; +64.0) | 0.0 (+19.0; +64.7) | 0.0 (+67.3; +67.3) | 4.0 (+72.0; +72.0) | 64.6 (-0.1; +0.0) | 64.4 (-0.1; +0.0) | 64.1 (+0.0; +0.0) | 65.9 (+0.0; +0.0) |

Completion % (points lost against no policy; points lost against the attack-free run).

## V5 The day-long attack of the human-like carrier

| Policy | Protocol 3 (5 seeds) | New (5 seeds) | Pooled (10) |
|---|---:|---:|---:|
| none | 43,909 [25,643, 59,021] | 50,949 [39,508, 62,744] | 47,429 [36,855, 57,571] |
| sequential T1000 c1 | 19,277 [15,767, 22,753] | 19,620 [16,840, 21,327] | 19,449 [17,291, 21,481] |
| counter graded 4/10 min | 2,432 [2,106, 2,695] | 2,546 [2,364, 2,742] | 2,489 [2,304, 2,666] |
| counter 4/10 min + sequential | 2,394 [2,083, 2,666] | 2,505 [2,296, 2,725] | 2,450 [2,261, 2,636] |
| external baseline | 109 [79, 154] | 91 [84, 102] | 100 [84, 124] |

Offered: 48,266 [37,380, 58,781] requests a day.

