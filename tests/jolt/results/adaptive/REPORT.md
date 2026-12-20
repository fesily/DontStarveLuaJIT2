# Adaptive same-frame scheduling

Apple M4, macOS-26.7.1-arm64-arm-64bit. Five rotated runs per case, 60 warmup + 600 sampled steps. One separate full-hash replay per configuration. All output and policy checks passed.

Times in us. Median of round means and percentiles. Wins count paired mean decreases vs fixed 1 and fixed 4. Mean includes all transitions. Budget is not worker utilization.

| Scene | N | Notify % | Config | Mean | p50 | p95 | p99 | Four-thread steps | Switches | Wins vs 1 / 4 |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---|
| small | 256 | 100 | J1 | 21.22 | 21.04 | 21.42 | 28.59 | 0 | 0 | - |
| small | 256 | 100 | JN | 39.71 | 38.83 | 46.01 | 59.82 | 600 | 0 | - |
| small | 256 | 100 | auto | 21.26 | 21.12 | 21.50 | 27.97 | 0 | 0 | 3 / 5 |
| sparse | 1024 | 100 | J1 | 23.56 | 23.29 | 25.10 | 31.84 | 0 | 0 | - |
| sparse | 1024 | 100 | JN | 40.55 | 40.98 | 45.97 | 57.30 | 600 | 0 | - |
| sparse | 1024 | 100 | auto | 24.04 | 23.50 | 26.29 | 32.75 | 0 | 0 | 2 / 5 |
| ground | 4096 | 100 | J1 | 931.62 | 930.73 | 966.25 | 992.30 | 0 | 0 | - |
| ground | 4096 | 100 | JN | 861.62 | 846.56 | 937.56 | 1178.00 | 600 | 0 | - |
| ground | 4096 | 100 | auto | 857.63 | 846.79 | 912.65 | 1088.02 | 600 | 0 | 5 / 3 |
| crowd | 1024 | 100 | J1 | 1199.46 | 1193.62 | 1247.27 | 1288.91 | 0 | 0 | - |
| crowd | 1024 | 100 | JN | 803.67 | 789.35 | 922.19 | 1015.43 | 600 | 0 | - |
| crowd | 1024 | 100 | auto | 810.05 | 790.94 | 937.08 | 1036.61 | 600 | 0 | 5 / 3 |
| wave | 512 | 100 | J1 | 312.83 | 117.85 | 619.55 | 729.43 | 0 | 0 | - |
| wave | 512 | 100 | JN | 257.01 | 140.52 | 468.04 | 648.21 | 600 | 0 | - |
| wave | 512 | 100 | auto | 243.69 | 110.00 | 457.31 | 650.50 | 244 | 4 | 5 / 5 |
| wave | 1024 | 100 | J1 | 628.26 | 222.44 | 1292.92 | 1484.32 | 0 | 0 | - |
| wave | 1024 | 100 | JN | 479.45 | 243.29 | 861.81 | 980.29 | 600 | 0 | - |
| wave | 1024 | 100 | auto | 469.36 | 223.42 | 878.97 | 1011.96 | 244 | 4 | 5 / 4 |
| wave | 1024 | 0 | J1 | 596.92 | 217.42 | 1209.40 | 1410.76 | 0 | 0 | - |
| wave | 1024 | 0 | JN | 423.69 | 219.85 | 765.85 | 890.45 | 600 | 0 | - |
| wave | 1024 | 0 | auto | 424.11 | 210.17 | 779.45 | 942.81 | 244 | 4 | 5 / 3 |

## Wave phases

Median of per-round means. Transition windows include relocation and the first step at the new budget (3 steps entering dense, 5 leaving).

| N | Notify % | Config | Spaced | Dense | Transition |
|---:|---:|---|---:|---:|---:|
| 512 | 100 | J1 | 111.61 | 602.24 | 482.17 |
| 512 | 100 | JN | 134.26 | 436.67 | 311.76 |
| 512 | 100 | auto | 108.89 | 435.16 | 432.33 |
| 1024 | 100 | J1 | 217.77 | 1221.19 | 941.57 |
| 1024 | 100 | JN | 241.40 | 815.41 | 581.50 |
| 1024 | 100 | auto | 219.45 | 821.44 | 815.72 |
| 1024 | 0 | J1 | 210.77 | 1153.75 | 902.80 |
| 1024 | 0 | JN | 217.79 | 725.36 | 523.52 |
| 1024 | 0 | auto | 206.99 | 727.31 | 756.76 |
