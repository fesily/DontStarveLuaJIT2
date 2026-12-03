"""CTest skip/exit-code mapping shared by harness tests.

An unavailable game environment is reported as exit code 77 to CTest,
or as 1 when a require-game flag is set. Direct invocations default to 0.
"""

from __future__ import annotations

import os

REQUIRE_GAME_ENV = ("DS_REQUIRE_GAME", "LG_REQUIRE_GAME", "LC_REQUIRE_GAME")

SKIP_EXIT = 2
CTEST_SKIP_EXIT = 77


def skip_code(reason: str) -> int:
    print(f"[harness] SKIP: {reason}")
    return SKIP_EXIT


def map_exit(code: int) -> int:
    if code != SKIP_EXIT:
        return code
    if any(os.environ.get(name) == "1" for name in REQUIRE_GAME_ENV):
        return 1
    if os.environ.get("DS_CTEST_REPORT_SKIP") == "1":
        return CTEST_SKIP_EXIT
    print(
        "[harness] skip mapped to exit 0 "
        "(set DS_REQUIRE_GAME=1, LG_REQUIRE_GAME=1 or LC_REQUIRE_GAME=1 to require game)"
    )
    return 0
