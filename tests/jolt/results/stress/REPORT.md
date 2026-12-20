# DST stress-world reconstruction

Mac.apk hosted Android 2.3.1, stock replacement with diagnostics. Cold one-step imports, not continuous replay or performance measurements. Each snapshot matched between 1 and 4 threads including full output hashes.

## 1504

Origin [0.0, 0.0], warmup 180 ticks, 300 ticks / 600 physics steps. Mean active 1105.4; mean cached manifolds 4030.5. Sum of Jolt reports vs DST awake points over snapshot steps: -5.08%.

| Step | Objects | Static meshes omitted | Dynamic | Moving XZ | Awake in | DST active | Jolt active | DST cached pts | DST awake pts | Jolt pts |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 1564 | 48 | 1163 | 712 | 1120 | 1120 | 1120 | 2905 | 2861 | 2719 |
| 60 | 1565 | 48 | 1164 | 751 | 1116 | 1116 | 1117 | 2877 | 2826 | 2685 |
| 120 | 1566 | 48 | 1165 | 693 | 1115 | 1115 | 1115 | 2886 | 2836 | 2695 |
| 180 | 1566 | 48 | 1165 | 692 | 1116 | 1116 | 1116 | 2827 | 2778 | 2641 |
| 240 | 1566 | 48 | 1165 | 725 | 1116 | 1116 | 1116 | 2810 | 2760 | 2622 |
| 300 | 1566 | 48 | 1165 | 695 | 1114 | 1114 | 1114 | 2797 | 2744 | 2611 |
| 360 | 1566 | 48 | 1165 | 693 | 1102 | 1102 | 1102 | 2793 | 2729 | 2585 |
| 420 | 1566 | 48 | 1165 | 710 | 1091 | 1091 | 1091 | 2767 | 2693 | 2543 |
| 480 | 1566 | 48 | 1165 | 733 | 1104 | 1104 | 1104 | 2767 | 2705 | 2578 |
| 540 | 1565 | 48 | 1164 | 710 | 1096 | 1096 | 1096 | 2757 | 2688 | 2538 |

Original window means (all substeps, not interpolated from snapshots):

| Steps | Objects | Active | Manifolds | Cached pts | Awake pts | Mesh pts |
|---|---:|---:|---:|---:|---:|---:|
| 0-59 | 1564.1 | 1116.9 | 4101.2 | 2866.3 | 2818.7 | 0.0 |
| 60-119 | 1565.5 | 1114.2 | 4094.8 | 2871.4 | 2818.0 | 0.0 |
| 120-179 | 1566.0 | 1112.3 | 4069.5 | 2838.0 | 2784.5 | 0.0 |
| 180-239 | 1566.0 | 1115.2 | 4044.0 | 2816.6 | 2766.3 | 0.0 |
| 240-299 | 1566.0 | 1112.3 | 4040.4 | 2806.0 | 2752.2 | 0.0 |
| 300-359 | 1566.0 | 1099.3 | 4022.9 | 2800.2 | 2732.7 | 0.0 |
| 360-419 | 1566.0 | 1095.9 | 4008.4 | 2774.8 | 2705.1 | 0.0 |
| 420-479 | 1566.0 | 1094.2 | 3981.0 | 2757.7 | 2686.0 | 0.0 |
| 480-539 | 1565.9 | 1098.0 | 3973.9 | 2764.1 | 2695.9 | 0.0 |
| 540-599 | 1565.0 | 1095.6 | 3968.8 | 2754.1 | 2684.6 | 0.0 |

## 1060

Origin [-16.0, -16.0], warmup 60 ticks, 150 ticks / 300 physics steps. Mean active 580.8; mean cached manifolds 2313.5. Sum of Jolt reports vs DST awake points over snapshot steps: -5.29%.

| Step | Objects | Static meshes omitted | Dynamic | Moving XZ | Awake in | DST active | Jolt active | DST cached pts | DST awake pts | Jolt pts |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 1352 | 43 | 954 | 515 | 942 | 942 | 942 | 1319 | 1307 | 1244 |
| 60 | 1432 | 43 | 1034 | 318 | 921 | 921 | 921 | 1302 | 1180 | 1115 |
| 120 | 1405 | 43 | 1007 | 257 | 883 | 883 | 883 | 1299 | 1159 | 1090 |
| 180 | 1254 | 45 | 854 | 69 | 309 | 309 | 309 | 1296 | 450 | 424 |
| 240 | 1236 | 45 | 836 | 31 | 150 | 150 | 150 | 1297 | 177 | 174 |

Original window means (all substeps, not interpolated from snapshots):

| Steps | Objects | Active | Manifolds | Cached pts | Awake pts | Mesh pts |
|---|---:|---:|---:|---:|---:|---:|
| 0-59 | 1403.9 | 874.6 | 2212.1 | 1306.6 | 1166.2 | 0.0 |
| 60-119 | 1434.8 | 934.3 | 2447.3 | 1301.1 | 1188.0 | 0.0 |
| 120-179 | 1340.8 | 774.3 | 2364.6 | 1300.0 | 1082.3 | 0.0 |
| 180-239 | 1239.3 | 190.2 | 2273.8 | 1297.8 | 238.0 | 0.0 |
| 240-299 | 1236.0 | 130.7 | 2269.7 | 1297.0 | 151.7 | 0.0 |

Moving XZ counts dynamic bodies above 0.01 units/s. DST active and contacts are sampled after collision detection, Jolt active after Update. Awake points exclude dormant-only pairs and mesh contacts. Jolt points count new/persisted listener reports, not cached points. These measures expose differences; equality is not a correctness requirement.
