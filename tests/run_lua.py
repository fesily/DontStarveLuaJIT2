"""CTest and command-line entry point for the Lua test executors."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from harness.executor import run_dedicated_case
from harness.lua_executor import GameLuaExecutor, StandaloneLuaExecutor, report_result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    backend = parser.add_mutually_exclusive_group(required=True)
    backend.add_argument("--standalone", type=Path, metavar="INTERPRETER")
    backend.add_argument("--game", choices=("luajit", "puc51"))
    parser.add_argument("--option", action="append", default=[], help="Standalone interpreter option")
    parser.add_argument("--script-arg", action="append", default=[], help="Standalone script argument")
    parser.add_argument("--game-dir", type=Path)
    parser.add_argument("--injector", type=Path, help="Injector built alongside the plugins to test")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("script", type=Path)
    args = parser.parse_args()

    try:
        if args.game:
            if args.option or args.script_arg:
                parser.error("--option and --script-arg require --standalone")
            executor = GameLuaExecutor(args.game, args.injector, args.game_dir)
            return run_dedicated_case(lambda: report_result(executor.run(args.script, timeout=args.timeout)))
        if args.game_dir or args.injector:
            parser.error("--game-dir and --injector require --game")
        executor = StandaloneLuaExecutor(args.standalone, tuple(args.option))
        return report_result(executor.run(args.script, timeout=args.timeout, script_args=tuple(args.script_arg)))
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[harness] FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
