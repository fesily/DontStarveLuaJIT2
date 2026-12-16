# StarveJIT benchmark tools

These tools are integrated into the `tests/performance` framework and share
the harness `DedicatedExecutor` session layer, result schema, and unit tests.
See the "StarveJIT direct-bridge / ccall benchmarks" section of
`tests/performance/README.md` for prerequisites, arms, scenes, options, and
measurement notes.

Quick commands:

```sh
python tests/performance/starvejit/zone_profile.py --arms off,direct,ccall,full
python tests/performance/starvejit/feature_ab.py --arms off,full --rounds 2 --window 15
python tests/performance/starvejit/smoke_direct.py --ccall 1 --direct 1
python tests/performance/starvejit/jit_check.py
```

`--vm PATH` selects an alternate VM through `GAME_LUA_MODULE_NAME`; it does not
modify `Mod/deps/liblua51DS.so`. Results are written as
`zone_results.json`/`.csv` and `feature_results.json`/`.csv` with the shared
`schema_version`/`metadata`/`runs`/`summary` layout.
