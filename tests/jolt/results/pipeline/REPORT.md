# Jolt: same-frame pipeline

Apple M4 / macOS-26.7.1-arm64-arm-64bit. Seed 1234. 5 rounds, 120 warmup + 600 samples per process. Times in microseconds.

Validation passed: counts, handles (no skips), per-step full hashes across thread budgets, and per-step lightweight checksums across measured runs. Hash and consume are separate processes. Scaling verifies full hashes once per budget. No DST, Lua or Bullet code runs.

Round medians of p50 and p95. Deltas use ratios of these medians. Wins count paired p50 decreases. A plus denotes parallel extraction. All other rows extract serially.

| Scene | Bodies | Threads | Active | Points/step | p50 | p95 | vs 1 p50 | vs 1 p95 | Wins |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| heavy | 2048 | 1 | 2048 | 7781.8 | 3168.12 | 3945.25 | +0.0% | +0.0% | - |
| heavy | 2048 | 4 | 2048 | 7781.8 | 1211.79 | 1528.08 | -61.8% | -61.3% | 5/5 |
| heavy | 2048 | 4+ | 2048 | 7781.8 | 1215.31 | 1537.37 | -61.6% | -61.0% | 5/5 |
| small | 256 | 1 | 256 | 0.0 | 23.12 | 24.00 | +0.0% | +0.0% | - |
| small | 256 | 4 | 256 | 0.0 | 38.46 | 46.18 | +66.3% | +92.4% | 0/5 |
| capsule | 1024 | 1 | 1024 | 1024.0 | 234.04 | 243.30 | +0.0% | +0.0% | - |
| capsule | 1024 | 4 | 1024 | 1024.0 | 232.33 | 250.39 | -0.7% | +2.9% | 4/5 |
| ground | 1024 | 1 | 1024 | 1024.0 | 233.75 | 243.71 | +0.0% | +0.0% | - |
| ground | 1024 | 4 | 1024 | 1024.0 | 233.67 | 247.47 | -0.0% | +1.5% | 2/5 |
| ground | 1024 | 4+ | 1024 | 1024.0 | 240.56 | 258.84 | +2.9% | +6.2% | 0/5 |
| crowd | 1024 | 1 | 1024 | 3008.0 | 1266.31 | 1309.09 | +0.0% | +0.0% | - |
| crowd | 1024 | 4 | 1024 | 3008.0 | 777.44 | 931.36 | -38.6% | -28.9% | 5/5 |
| crowd | 1024 | 4+ | 1024 | 3008.0 | 793.10 | 965.85 | -37.4% | -26.2% | 5/5 |
| mask | 1024 | 1 | 1024 | 1024.0 | 354.38 | 369.04 | +0.0% | +0.0% | - |
| mask | 1024 | 4 | 1024 | 1024.0 | 266.19 | 282.90 | -24.9% | -23.3% | 5/5 |
| sparse | 1024 | 1 | 64 | 64.0 | 25.17 | 25.71 | +0.0% | +0.0% | - |
| sparse | 1024 | 4 | 64 | 64.0 | 40.69 | 45.92 | +61.7% | +78.6% | 0/5 |
| churn | 1024 | 1 | 1024 | 1024.0 | 355.56 | 370.80 | +0.0% | +0.0% | - |
| churn | 1024 | 4 | 1024 | 1024.0 | 266.50 | 282.34 | -25.0% | -23.9% | 5/5 |

## Four-thread breakdown

Serial extraction. Stage columns are medians of round means; empty stages are zero. Update includes listener work but not gather. Adjacent rows are independent runs, not additive estimates.

| Scene | Mode | Subscription % | Points | p50 | Update | Gather | Extract | Merge | Motion | Contact |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| heavy | physics | 100 | 0.00 | 928.38 | 953.89 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| heavy | collect | 100 | 7781.77 | 945.83 | 964.17 | 7.80 | 0.00 | 0.00 | 0.00 | 0.00 |
| heavy | extract | 100 | 7781.77 | 951.60 | 961.13 | 7.78 | 9.50 | 0.00 | 0.00 | 0.00 |
| heavy | merge | 100 | 7781.77 | 1193.02 | 968.77 | 7.11 | 9.54 | 257.20 | 0.00 | 0.00 |
| heavy | consume | 100 | 7781.77 | 1211.79 | 965.05 | 7.14 | 9.51 | 256.83 | 2.75 | 12.79 |
| heavy | hash | 100 | 7781.77 | 1948.15 | 966.74 | 7.16 | 9.54 | 257.73 | 71.00 | 715.11 |
| ground | physics | 100 | 0.00 | 205.96 | 207.42 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| ground | collect | 100 | 1024.00 | 204.25 | 205.78 | 1.18 | 0.00 | 0.00 | 0.00 | 0.00 |
| ground | extract | 100 | 1024.00 | 208.73 | 204.85 | 1.17 | 4.92 | 0.00 | 0.00 | 0.00 |
| ground | merge | 100 | 1024.00 | 230.33 | 203.69 | 1.18 | 4.94 | 27.73 | 0.00 | 0.00 |
| ground | consume | 100 | 1024.00 | 233.67 | 199.22 | 1.16 | 4.95 | 27.60 | 1.43 | 1.79 |
| ground | hash | 100 | 1024.00 | 361.85 | 199.23 | 1.17 | 4.93 | 27.68 | 36.97 | 94.71 |
| ground | consume | 0 | 0.00 | 211.17 | 205.15 | 0.03 | 4.93 | 2.64 | 1.35 | 0.02 |
| ground | consume | 1 | 12.00 | 211.25 | 204.42 | 0.07 | 4.88 | 2.75 | 1.35 | 0.04 |
| ground | consume | 10 | 106.00 | 213.58 | 204.02 | 0.17 | 4.91 | 5.05 | 1.41 | 0.23 |
| crowd | physics | 100 | 0.00 | 680.04 | 699.27 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 |
| crowd | collect | 100 | 3008.00 | 682.35 | 692.12 | 3.28 | 0.00 | 0.00 | 0.00 | 0.00 |
| crowd | extract | 100 | 3008.00 | 687.31 | 693.91 | 3.28 | 5.98 | 0.00 | 0.00 | 0.00 |
| crowd | merge | 100 | 3008.00 | 772.48 | 698.63 | 3.29 | 6.02 | 83.83 | 0.00 | 0.00 |
| crowd | consume | 100 | 3008.00 | 777.44 | 693.99 | 3.29 | 6.04 | 83.54 | 1.35 | 5.04 |
| crowd | hash | 100 | 3008.00 | 1084.92 | 698.11 | 3.28 | 6.01 | 83.84 | 35.32 | 275.77 |

## Paired diagnostics

Median of paired differences (candidate minus reference), in microseconds. Commit is the sum of the two per-round mean commit costs.

| Scene | Candidate vs reference | p50 delta | Extract delta | Commit delta |
|---|---|---:|---:|---:|
| heavy | FNV vs lightweight | +734.94 | +0.01 | +770.89 |
| heavy | parallel vs serial extraction | +2.75 | +4.39 | -0.03 |
| ground | FNV vs lightweight | +128.29 | +0.00 | +128.45 |
| ground | parallel vs serial extraction | +6.90 | +4.34 | +0.03 |
| crowd | FNV vs lightweight | +307.35 | -0.08 | +304.59 |
| crowd | parallel vs serial extraction | +15.73 | +2.60 | +0.00 |
