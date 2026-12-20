# Jolt same-frame prototype experiment report

## Does scheduling transfer to unseen loads?

[Workload matrix](workloads/REPORT.md) | [Protocol](../README.md#workload-transfer-experiment)
| [Earlier adaptive baseline](adaptive/REPORT.md)

The new `fast` policy is experimental, not a replacement for `auto`. These
comparisons use the same binary, paired inputs and the original score thresholds.

- **Short bursts:** step p99 fell on all four seeds at both sizes. At 1024,
  the median went from 2186 to 1120 us; mean loop wall time fell 9.7% while
  process CPU per step rose 12.3%. Fast used four threads for only 17.7%
  of steps, versus 100% for fixed JN.
- **Translation without extra contacts:** the same command counts caused
  35 median switches instead of zero. At 576, p99 improved but p95 increased
  from 156 to 201 us and CPU rose 32%. Large command batches can be expensive
  even without crowding; they do not reliably identify dense contact.
- **Sustained motion:** at 576 both adaptive policies stayed serial. Fixed
  four-thread scheduling reduced loop time from 315 to 216 us versus `auto`,
  but consumed 700 rather than 315 CPU us. At 1024 both adaptive policies
  stayed parallel throughout sampling. Their differing p99 cannot be
  attributed to different sampled thread budgets.

Prioritize time-ordered workload replay and CPU contention over another round
of threshold fitting. The current inputs miss sustained solver work at moderate
contact counts. Test motion and recent compute cost as separate predictors,
with fresh traces and an explicit CPU budget. The present study does not
isolate the two changes in `fast` or estimate their frequency in a live game.

> **2026-12-18: revised experiment.** [Pipeline results](pipeline/REPORT.md) |
> [Thread scaling](scaling/REPORT.md) | [Protocol](../README.md#revised-experiment).
> The original measurements below include bytewise FNV in both commit stages.
> The original scheduling attribution is not established by the measured intervals.

## Revised findings

On this Apple M4 the lightweight consumer reduced the heavy four-thread contact
stage from 715.11 to 12.79 us compared with the matched FNV run. This measures
the cost of a synthetic consumer, not a speedup of game callbacks. The remaining
merge stage (256.83 us) includes packing transforms and normalizing, sorting and
copying contacts. Sorting alone was not timed.

Keep extraction serial for these workloads. Parallel extraction increased its
own paired cost by 2.60 to 4.39 us. Four threads helped the 2048-box workload
(-61.8% p50) and dense 1024-capsule grid (-38.6%), but not the spaced grid
with the same number of active bodies. With only 64 active capsules, four
threads added 20.21 us at p95. A body-count-only dispatch rule would miss this.

The exploratory spaced-grid sweep favored one thread through 512 bodies.
At 1024 the four-thread median barely improved and p95 rose. At 2048 four
threads won only two of three rounds; at 4096 and 8192 they won all three.
Neither six nor eight threads improved p50 over one on this grid. These are
fixed-budget runs, not a measured adaptive scheduler or an Android threshold.

## Original hash-inclusive run

- Platform: `macOS-26.7.1-arm64-arm-64bit` (arm64)
- Seed: `1234`, threads budget (including caller): `4`
- Warmup: `120` steps, sample: `600` steps, rounds: `5`
- Each configuration round ran in a separate process; configurations were interleaved by round.
- p50/p95 are computed over per-step total wall time (input freeze through last consumption).

## Per-round results

### `small`

| config | round | p50 us | p95 us | commit ratio | extract mean us | update mean us | merge mean us | commit_motion mean us | commit_contact mean us |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| J1 | 0 | 41.58 | 49.34 | 29.5% | 1.24 | 27.15 | 0.86 | 12.30 | 0.02 |
| J1 | 1 | 29.54 | 30.67 | 29.2% | 0.88 | 19.46 | 0.60 | 8.69 | 0.01 |
| J1 | 2 | 30.08 | 30.64 | 28.7% | 0.87 | 19.99 | 0.60 | 8.70 | 0.01 |
| J1 | 3 | 29.54 | 29.96 | 29.2% | 0.88 | 19.45 | 0.60 | 8.68 | 0.01 |
| J1 | 4 | 29.50 | 32.05 | 29.3% | 0.90 | 19.43 | 0.61 | 8.75 | 0.02 |
| JN | 0 | 46.54 | 58.23 | 21.0% | 1.31 | 35.89 | 0.68 | 10.11 | 0.02 |
| JN | 1 | 53.46 | 58.21 | 22.1% | 1.53 | 39.07 | 0.80 | 11.77 | 0.02 |
| JN | 2 | 53.75 | 59.92 | 22.0% | 1.52 | 39.40 | 0.80 | 11.81 | 0.02 |
| JN | 3 | 53.54 | 58.22 | 22.0% | 1.52 | 39.28 | 0.80 | 11.78 | 0.02 |
| JN | 4 | 53.46 | 57.00 | 22.3% | 1.52 | 38.68 | 0.81 | 11.81 | 0.02 |
| JN+ | 0 | 54.79 | 62.04 | 20.7% | 2.99 | 39.95 | 0.82 | 11.46 | 0.02 |
| JN+ | 1 | 54.21 | 64.44 | 20.8% | 3.26 | 38.27 | 0.80 | 11.13 | 0.02 |
| JN+ | 2 | 54.75 | 60.04 | 20.5% | 3.23 | 39.65 | 0.84 | 11.34 | 0.02 |
| JN+ | 3 | 54.92 | 57.92 | 20.7% | 2.96 | 39.60 | 0.82 | 11.36 | 0.02 |
| JN+ | 4 | 55.56 | 81.38 | 19.0% | 3.20 | 44.03 | 0.85 | 11.32 | 0.02 |

| config | p50 median (range) us | p95 median (range) us | commit ratio median | tasks/step | observed extract threads | observed contact threads | motions | contacts | growths | buffer peak |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| J1 | 29.54 (29.50-41.58) | 30.67 (29.96-49.34) | 29.2% | 1-1 | 1 | 0 | 153600 | 0 | 0 | 0 |
| JN | 53.46 (46.54-53.75) | 58.22 (57.00-59.92) | 22.0% | 1-1 | 1 | 0 | 153600 | 0 | 0 | 0 |
| JN+ | 54.79 (54.21-55.56) | 62.04 (57.92-81.38) | 20.7% | 2-2 | 2 | 0 | 153600 | 0 | 0 | 0 |

### `heavy`

| config | round | p50 us | p95 us | commit ratio | extract mean us | update mean us | merge mean us | commit_motion mean us | commit_contact mean us |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| J1 | 0 | 3853.90 | 4673.90 | 20.2% | 8.28 | 2860.53 | 244.89 | 71.38 | 716.98 |
| J1 | 1 | 3880.12 | 4691.10 | 20.1% | 8.35 | 2886.63 | 246.31 | 70.49 | 722.19 |
| J1 | 2 | 3910.94 | 4798.15 | 20.2% | 8.65 | 2969.95 | 255.81 | 72.72 | 746.40 |
| J1 | 3 | 4028.92 | 4692.01 | 20.2% | 8.75 | 3003.11 | 257.34 | 73.50 | 753.75 |
| J1 | 4 | 3946.06 | 5078.11 | 20.0% | 8.78 | 2996.87 | 254.56 | 72.02 | 743.12 |
| JN | 0 | 1959.50 | 2374.56 | 38.8% | 9.54 | 974.10 | 262.56 | 69.82 | 719.66 |
| JN | 1 | 1958.67 | 2385.65 | 38.5% | 9.77 | 985.39 | 263.79 | 69.97 | 718.01 |
| JN | 2 | 1958.02 | 2372.92 | 38.7% | 9.57 | 975.45 | 261.31 | 70.49 | 716.47 |
| JN | 3 | 1958.71 | 2372.61 | 38.6% | 9.56 | 978.48 | 261.86 | 69.59 | 716.04 |
| JN | 4 | 1975.71 | 2411.16 | 38.1% | 10.21 | 1014.40 | 266.90 | 70.43 | 724.26 |
| JN+ | 0 | 2043.17 | 2427.94 | 37.8% | 15.19 | 1030.96 | 270.73 | 70.88 | 727.96 |
| JN+ | 1 | 1964.69 | 2388.35 | 38.5% | 14.38 | 978.67 | 264.01 | 70.80 | 716.26 |
| JN+ | 2 | 1963.29 | 2380.52 | 38.5% | 13.96 | 977.88 | 264.25 | 69.72 | 716.24 |
| JN+ | 3 | 1963.67 | 2378.81 | 38.5% | 14.35 | 974.72 | 263.33 | 69.69 | 715.33 |
| JN+ | 4 | 1962.02 | 2831.34 | 37.7% | 14.75 | 1026.25 | 266.16 | 70.33 | 721.75 |

| config | p50 median (range) us | p95 median (range) us | commit ratio median | tasks/step | observed extract threads | observed contact threads | motions | contacts | growths | buffer peak |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| J1 | 3910.94 (3853.90-4028.92) | 4692.01 (4673.90-5078.11) | 20.2% | 1-1 | 1 | 1 | 1229400 | 4669063 | 35 | 8723 |
| JN | 1958.71 (1958.02-1975.71) | 2374.56 (2372.61-2411.16) | 38.6% | 1-1 | 1 | 4 | 1229400 | 4669063 | 34 | 8723 |
| JN+ | 1963.67 (1962.02-2043.17) | 2388.35 (2378.81-2831.34) | 38.5% | 17-17 | 4 | 4 | 1229400 | 4669063 | 34 | 8723 |

## Paired comparisons

### JN_vs_J1 (stable gain: `False`)

| scenario | median p50 base us | median p50 candidate us | median p50 delta | all round p50 decrease | median p95 delta | paired p50 deltas per round | paired p95 deltas per round |
| --- | ---: | ---: | ---: | --- | ---: | --- | --- |
| small | 29.54 | 53.46 | +81.0% | False | +89.8% | +11.9%, +81.0%, +78.7%, +81.2%, +81.2% | +18.0%, +89.8%, +95.6%, +94.3%, +77.8% |
| heavy | 3910.94 | 1958.71 | -49.9% | True | -49.4% | -49.2%, -49.5%, -49.9%, -51.4%, -49.9% | -49.2%, -49.1%, -50.5%, -49.4%, -52.5% |

### JN+_vs_JN (stable gain: `False`)

| scenario | median p50 base us | median p50 candidate us | median p50 delta | all round p50 decrease | median p95 delta | paired p50 deltas per round | paired p95 deltas per round |
| --- | ---: | ---: | ---: | --- | ---: | --- | --- |
| small | 53.46 | 54.79 | +2.5% | False | +6.6% | +17.7%, +1.4%, +1.9%, +2.6%, +3.9% | +6.6%, +10.7%, +0.2%, -0.5%, +42.8% |
| heavy | 1958.71 | 1963.67 | +0.3% | False | +0.6% | +4.3%, +0.3%, +0.3%, +0.3%, -0.7% | +2.2%, +0.1%, +0.3%, +0.3%, +17.4% |

### JN+_vs_J1 (stable gain: `False`)

| scenario | median p50 base us | median p50 candidate us | median p50 delta | all round p50 decrease | median p95 delta | paired p50 deltas per round | paired p95 deltas per round |
| --- | ---: | ---: | ---: | --- | ---: | --- | --- |
| small | 29.54 | 54.79 | +85.5% | False | +102.3% | +31.8%, +83.5%, +82.0%, +85.9%, +88.3% | +25.8%, +110.1%, +96.0%, +93.3%, +153.9% |
| heavy | 3910.94 | 1963.67 | -49.8% | True | -49.1% | -47.0%, -49.4%, -49.8%, -51.3%, -50.3% | -48.1%, -49.1%, -50.4%, -49.3%, -44.2% |

## Determinism across configurations

Per-step normalized motion/contact hashes are compared across configurations for the same round.

- `small`: all rounds identical
- `heavy`: all rounds identical

## Decision

- Stability rule: heavy: all 5 paired rounds decrease in p50; small: median p95 increase <= 5%
- JN vs J1 stable gain: `False` (heavy p50 -49.9%, small p95 +89.8%)
- JN+ vs JN stable gain: `False` (heavy p50 +0.3%, small p95 +6.6%)
- Verdict: No configuration meets the stable-gain criterion. JN cuts heavy p50 by 49.9% in all rounds but raises small p95 by 89.8% (budget 5%). JN+ adds no stable gain over JN (heavy p50 +0.3%, small p95 +6.6%): keep serial extraction. The small-world regression is dominated by Update scheduling, not merge/commit.

### Stage-cost attribution (candidate minus baseline, median of round means, us)

| comparison | scenario | input | update | extract | merge | commit_motion | commit_contact | total |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| JN_vs_J1 | small | +0.01 | +19.62 | +0.63 | +0.20 | +3.08 | +0.00 | +23.54 |
| JN_vs_J1 | heavy | +0.00 | -1991.47 | +0.92 | +8.00 | -2.05 | -25.11 | -2017.89 |
| JN+_vs_JN | small | -0.00 | +0.57 | +1.68 | +0.02 | -0.44 | -0.00 | +1.88 |
| JN+_vs_JN | heavy | -0.00 | +0.19 | +4.80 | +1.68 | +0.36 | -1.76 | +8.46 |

## Notes

- The prototype consumes Bullet-game-like motion and contact workloads on the caller thread; it does not measure DST `SetPosition`, Lua, or Bullet compatibility costs.
- `tasks` is the number of extraction tasks (one inline serial task or one per slot chunk for JN+).
- `commit ratio` is `(sum(commit_motion_us) + sum(commit_contact_us)) / sum(total_us)` over the same sample window.
- Capacity overflow is reported explicitly; default buffers grow and record growth counts.
