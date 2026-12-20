# Workload transfer test

Apple M4 / macOS-26.7.1-arm64-arm-64bit. Four paired seeds; 144 warmup and 576 measured steps each. Separate full-hash and lightweight replays passed across all policies. Only lightweight runs are timed below.

Medians across seeds, microseconds per step. Loop and CPU cover the entire sampling loop including command production and recording. Percentiles cover driver.step only. Wins count lower loop means vs auto. Pool % is the share of steps assigned four threads.

| Scene | N | Policy | Loop | CPU | p95 | p99 | Pool % | Switches | Wins vs auto |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| burst | 576 | J1 | 192.75 | 192.76 | 563.19 | 1142.71 | 0.0% | 0 | 0 |
| burst | 576 | JN | 191.24 | 612.11 | 430.34 | 640.67 | 100.0% | 0 | 0 |
| burst | 576 | auto | 182.12 | 276.69 | 543.03 | 1139.03 | 12.5% | 22 | - |
| burst | 576 | fast | 166.72 | 307.94 | 432.46 | 630.50 | 17.7% | 23 | 3 |
| burst | 1024 | J1 | 345.21 | 345.09 | 1079.66 | 2185.27 | 0.0% | 0 | 0 |
| burst | 1024 | JN | 322.85 | 1043.31 | 763.06 | 1171.19 | 100.0% | 0 | 2 |
| burst | 1024 | auto | 318.21 | 469.47 | 748.67 | 2185.71 | 12.5% | 22 | - |
| burst | 1024 | fast | 287.23 | 527.33 | 736.88 | 1120.24 | 17.7% | 23 | 4 |
| scatter | 576 | J1 | 134.82 | 134.78 | 147.66 | 336.05 | 0.0% | 0 | 3 |
| scatter | 576 | JN | 157.49 | 490.91 | 219.14 | 254.72 | 100.0% | 0 | 0 |
| scatter | 576 | auto | 138.86 | 138.86 | 156.05 | 340.68 | 0.0% | 0 | - |
| scatter | 576 | fast | 135.46 | 183.27 | 200.74 | 263.89 | 12.8% | 35 | 2 |
| scatter | 1024 | J1 | 245.23 | 245.24 | 253.19 | 597.72 | 0.0% | 0 | 2 |
| scatter | 1024 | JN | 249.73 | 793.97 | 332.88 | 411.21 | 100.0% | 0 | 1 |
| scatter | 1024 | auto | 248.26 | 248.12 | 266.40 | 594.77 | 0.0% | 0 | - |
| scatter | 1024 | fast | 230.36 | 307.90 | 255.24 | 407.10 | 12.8% | 35 | 4 |
| traffic | 576 | J1 | 315.40 | 315.34 | 350.16 | 369.70 | 0.0% | 0 | 1 |
| traffic | 576 | JN | 215.68 | 699.55 | 244.70 | 271.05 | 100.0% | 0 | 4 |
| traffic | 576 | auto | 315.47 | 315.47 | 347.46 | 376.66 | 0.0% | 0 | - |
| traffic | 576 | fast | 316.88 | 316.77 | 352.92 | 374.59 | 0.0% | 0 | 1 |
| traffic | 1024 | J1 | 547.97 | 547.96 | 602.78 | 630.95 | 0.0% | 0 | 0 |
| traffic | 1024 | JN | 347.73 | 1146.65 | 395.47 | 442.82 | 100.0% | 0 | 4 |
| traffic | 1024 | auto | 349.10 | 1151.56 | 395.22 | 453.72 | 100.0% | 0 | - |
| traffic | 1024 | fast | 357.81 | 1172.17 | 445.47 | 565.18 | 100.0% | 0 | 1 |
