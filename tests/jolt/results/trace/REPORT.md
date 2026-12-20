# Continuous stress replay

One persistent world per run. Stability only: finite states, speed < 200, absolute dynamic coordinates < 1024, no dynamic origin below -2. No timing claims.

## 1504

After initialization: {'VEL': 164220, 'POS': 22196, 'DAMP': 5045, 'NEW': 395, 'DROP': 394}.

| Replay | Steps | Peak speed | Peak absolute coordinate |
|---|---:|---:|---:|
| Driven1 | 600 | 37.03 | 413.50 |
| Driven4 | 600 | 37.03 | 413.50 |

## 1060

After initialization: {'POS': 3002, 'VEL': 28368, 'DAMP': 706, 'NEW': 556, 'DROP': 674}.

| Replay | Steps | Peak speed | Peak absolute coordinate |
|---|---:|---:|---:|
| Driven1 | 300 | 22.76 | 186.94 |
| Driven4 | 300 | 22.76 | 186.94 |
| Ballistic | 300 | 23.35 | 186.94 |

### Small capsules (405)

Absolute differences for radius 0.2 capsules. Arrival = first observed origin at y <= 0.3, not confirmed impact. Driven uses recorded velocity changes. Ballistic omits them on watched objects. Neither receives position corrections. Only paired arrivals within the original lifetime contribute timing and endpoint errors. Rise is the largest upward excursion in the first four near-ground samples, not free bounce; velocity commands can still occur.

| Replay | Metric | Paired | Median | p95 | Max |
|---|---|---:|---:|---:|---:|
| Driven1 | peak height | 405 | 0 | 9.5e-07 | 9.6e-07 |
| Driven1 | arrival steps | 405 | 0 | 0 | 0 |
| Driven1 | horizontal endpoint | 405 | 0 | 0 | 0 |
| Driven1 | lowest height | 405 | 5.06e-07 | 0.14859 | 0.30299 |
| Driven1 | near-ground rise | 148 | 0.12546 | 0.16712 | 0.26518 |
| Driven4 | peak height | 405 | 0 | 9.5e-07 | 9.6e-07 |
| Driven4 | arrival steps | 405 | 0 | 0 | 0 |
| Driven4 | horizontal endpoint | 405 | 0 | 0 | 0 |
| Driven4 | lowest height | 405 | 5.06e-07 | 0.14859 | 0.30299 |
| Driven4 | near-ground rise | 148 | 0.12546 | 0.16712 | 0.26518 |
| Ballistic | peak height | 405 | 3.7039 | 4.0596 | 4.0715 |
| Ballistic | arrival steps | 405 | 59 | 61 | 62 |
| Ballistic | horizontal endpoint | 405 | 5.1998 | 12.706 | 13.946 |
| Ballistic | lowest height | 405 | 0.14031 | 0.26366 | 0.42355 |
| Ballistic | near-ground rise | 148 | 0.095244 | 0.32893 | 0.35261 |
