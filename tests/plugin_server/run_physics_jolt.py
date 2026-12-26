#!/usr/bin/env python3
"""Real DST dedicated-server E2E for the Linux Jolt physics plugin.

Needs an installed prefix with libInjector.so, plugins/ and deps/; the Jolt
backend, shared Jolt and sdk_physics_jolt provider are co-located in
plugins/plugin_physics_jolt/, e.g.:

  cmake --install builds/ninja-multi-vcpkg --config RelWithDebInfo \
      --prefix /tmp/dst-jolt-linux-install
  python tests/plugin_server/run_physics_jolt.py \
      --install-prefix /tmp/dst-jolt-linux-install --scenario all
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
REPO = TESTS_DIR.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness.executor import dedicated_executor, run_dedicated_case  # noqa: E402

SCENARIOS = (
    "disabled",
    "enabled",
    "plugin_absent",
    "missing_backend",
    "missing_libjolt",
    "missing_provider",
)

STATUS_RE = re.compile(
    r"\[native-sdk\] \[physics_jolt\] status worlds=(\d+) active=(\d+) steps=(\d+) "
    r".*?bodies=(\d+) destroyed=(\d+) writes=(\d+).*?"
    r"contacts=(\d+) .*?refused=(\d+) failed=(\d+)"
)
SPDLOG_NATIVE_PREFIX_RE = re.compile(
    r"\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\]\s+"
    r"\[(?:trace|debug|info|warn|warning|error|critical)\]"
)
COUNTER_RE = re.compile(r"refused=(\d+) failed=(\d+)")
POS_RE = re.compile(r"TOKEN JOLT_POS y=([-0-9.]+) vy=([-0-9.]+) t=([-0-9.]+)")


def raw_native_sdk_lines(text: str) -> list[str]:
    """Select original stderr ``[native-sdk]`` lines only.

    The Injector writes each native message twice: once to stderr as
    ``[native-sdk] ...`` and then through spdlog as a timestamped/level line.
    Spdlog output can be prefixed by an unfinished stdout progress line (for
    example ``.....10..``), so match by marker and reject only timestamped
    spdlog mirrors.  This remains valid when ``log_level`` is unset and spdlog
    info output is absent.
    """
    lines: list[str] = []
    for line in text.splitlines():
        marker = line.find("[native-sdk]")
        if marker < 0:
            continue
        prefix = line[:marker]
        if SPDLOG_NATIVE_PREFIX_RE.search(prefix):
            continue
        lines.append(line)
    return lines


def raw_jolt_status_rows(text: str) -> list[tuple[int, ...]]:
    rows: list[tuple[int, ...]] = []
    for line in raw_native_sdk_lines(text):
        match = STATUS_RE.search(line)
        if match is not None:
            rows.append(tuple(int(x) for x in match.groups()))
    return rows

FORBIDDEN_ENABLED_MARKERS = (
    "dj_backend step failed",
    "dj_backend step rc=",
    "world refused",
    "world unsupported",
    "falling back to native Bullet",
    "skipping dynamic",
    "[physics_jolt] backend missing",
)


def wait_ready(server, timeout: float = 240.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        server.logs.poll_files()
        text = server.logs.joined()
        if "[jolt_probe] TOKEN LG_WORLD_READY" in text:
            return True
        if not server.alive():
            return False
        time.sleep(0.5)
    return False


def check_probe_settled(text: str) -> list[str]:
    errors: list[str] = []
    if "[jolt_probe] TOKEN JOLT_SPAWNED" not in text:
        errors.append("probe ball was not spawned")
    if "TOKEN JOLT_CONTACT" not in text:
        errors.append("collision callback token missing")
    samples = [
        (float(m.group(3)), float(m.group(1)), float(m.group(2)))
        for m in POS_RE.finditer(text)
    ]
    if len(samples) < 8:
        errors.append(f"too few position samples ({len(samples)})")
        return errors
    last_t = max(t for t, _, _ in samples)
    late = [s for s in samples if s[0] >= last_t - 2.0]
    if len(late) < 3:
        errors.append(f"too few late position samples ({len(late)})")
        return errors
    for t, y, vy in late:
        if not (4.5 < y < 5.2):
            errors.append(f"late sample at t={t:.2f} not settled: y={y:.4f}")
            break
        if abs(vy) > 0.1:
            errors.append(f"late sample at t={t:.2f} not stable: vy={vy:.4f}")
            break
    return errors


def check_common(text: str, scenario: str) -> list[str]:
    errors = check_probe_settled(text)
    native_text = "\n".join(raw_native_sdk_lines(text))
    if scenario == "enabled":
        for needle in (
            "loaded module: sdk.physics_jolt",
            "[physics_jolt] installed",
            "world registered",
            "[physics_jolt] world destroyed",
            "[physics_jolt] shutdown",
        ):
            if needle not in native_text:
                errors.append(f"missing lifecycle marker: {needle}")
        for marker in FORBIDDEN_ENABLED_MARKERS:
            if marker in native_text:
                errors.append(f"forbidden fallback/failure marker: {marker}")
        for match in COUNTER_RE.finditer(native_text):
            if int(match.group(1)) != 0 or int(match.group(2)) != 0:
                errors.append(
                    f"nonzero refusal/failure counter: refused={match.group(1)} failed={match.group(2)}"
                )
                break
        statuses = raw_jolt_status_rows(text)
        if len(statuses) < 5:
            errors.append(f"too few enabled status samples ({len(statuses)})")
        else:
            rows = statuses
            for row in rows:
                steps, refused, failed = row[2], row[7], row[8]
                if refused or failed:
                    errors.append(f"status line has nonzero counters: {row}")
                    break
            late_rows = rows[-3:]
            for row in late_rows:
                worlds, active, steps, bodies, _destroyed, writes, contacts, refused, failed = row
                if worlds < 1 or active < 1 or steps <= 0 or bodies <= 1 or writes <= 0 or contacts <= 0:
                    errors.append(f"late status not healthy: {row}")
                    break
                if refused or failed:
                    errors.append(f"late status has nonzero counters: {row}")
                    break
            if len(late_rows) == 3:
                if not (rows[-3][2] < rows[-2][2] < rows[-1][2]):
                    errors.append("late status steps are not increasing")
                if rows[-1][2] < rows[0][2] + 200:
                    errors.append(
                        f"insufficient late progress: first={rows[0][2]} last={rows[-1][2]}"
                    )
        if "[physics_jolt] first step" not in native_text:
            errors.append("first step marker missing")
    elif scenario in ("disabled", "plugin_absent"):
        if ("[physics_jolt] installed" in native_text
                or "world registered" in native_text
                or raw_jolt_status_rows(text)):
            errors.append(f"Jolt plugin active while {scenario}")
        if ("loaded module: sdk.physics_jolt" in native_text or
                "loaded module: physics.jolt" in native_text):
            errors.append(f"physics.jolt provider/plugin loaded while {scenario}")
    elif scenario in ("missing_backend", "missing_libjolt", "missing_provider"):
        if "[physics_jolt] installed" in native_text or "world registered" in native_text:
            errors.append(f"plugin installed despite {scenario}")
        if scenario == "missing_provider":
            if ("loaded module: physics.jolt" in native_text
                    or "loaded module: sdk.physics_jolt" in native_text):
                errors.append("physics module/provider loaded despite missing provider")
        else:
            if "backend missing" not in native_text:
                errors.append("missing backend refusal was not logged")
    return errors


def run_scenario(install: Path, scenario: str) -> int:
    if not (install / "libInjector.so").is_file():
        print(f"[jolt-e2e] FAIL: install prefix lacks libInjector.so: {install}", file=sys.stderr)
        return 1
    plugin_dir = install / "plugins" / "plugin_physics_jolt"
    backend = plugin_dir / "libdj_backend.so"
    libjolt = plugin_dir / "libJolt.so"
    provider = plugin_dir / "sdk_physics_jolt.so"
    hidden_paths: list[tuple[Path, Path]] = []

    def hide(path: Path, label: str) -> bool:
        if not path.exists():
            print(f"[jolt-e2e] FAIL {scenario}: missing {label}: {path}", file=sys.stderr)
            return False
        hidden = path.with_name(path.name + ".e2e-hidden")
        path.rename(hidden)
        hidden_paths.append((path, hidden))
        return True

    try:
        if scenario == "missing_backend":
            if not hide(backend, "libdj_backend"): return 1
        elif scenario == "missing_libjolt":
            if not hide(libjolt, "libJolt"): return 1
        elif scenario == "missing_provider":
            if not hide(provider, "sdk.physics_jolt provider"): return 1
        elif scenario == "plugin_absent":
            if not hide(plugin_dir, "plugin directory"): return 1
        with dedicated_executor("JoltProbe") as ex:
            ex.install_mod(REPO / "Mod", "workshop-3444078585")
            ex.install_mod(REPO / "tests" / "plugin_server" / "physics_jolt_probe", "jolt_probe")
            cluster_ini = ex.persist_root / "DoNotStarveTogether" / "JoltProbe" / "cluster.ini"
            cluster_ini.write_text(
                cluster_ini.read_text().replace("pause_when_empty = true", "pause_when_empty = false")
            )
            enabled = "false" if scenario == "disabled" else "true"
            ex.shard_log.parent.joinpath("modoverrides.lua").write_text(
                f'return {{ ["workshop-3444078585"]={{enabled=true, configuration_options={{EnablePhysicsJolt={enabled}}}}}, '
                '["jolt_probe"]={enabled=true} }\n'
            )
            env = {
                "DS_LUAJIT_INJECTOR": str(install / "libInjector.so"),
                "DS_LUAJIT_PLUGIN_DIR": str(install / "plugins"),
                "LD_PRELOAD": str(install / "bin64" / "linux" / "lib64" / "libInjector.so"),
            }
            with ex.server(
                force_mods="jolt_probe;workshop-3444078585",
                extra_env=env,
                shutdown_timeout=30,
            ) as server:
                if not wait_ready(server):
                    print(f"[jolt-e2e] FAIL {scenario}: world never became ready", file=sys.stderr)
                    return 1
                time.sleep(18)
            code = server.exit_code()
            server.logs.poll_files()
            text = server.logs.joined()
            errors = check_common(text, scenario)
            if code != 0:
                errors.append(f"server exit code {code} (expected 0)")
            if errors:
                for err in errors:
                    print(f"[jolt-e2e] FAIL {scenario}: {err}", file=sys.stderr)
                return 1
            print(f"[jolt-e2e] PASS {scenario}")
            return 0
    finally:
        for original, hidden in reversed(hidden_paths):
            if hidden.exists():
                hidden.rename(original)


def main_case(install: Path, scenario: str) -> int:
    scenarios = SCENARIOS if scenario == "all" else (scenario,)
    for name in scenarios:
        code = run_scenario(install, name)
        if code:
            return code
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--install-prefix",
        type=Path,
        default=Path(os.environ.get("DS_JOLT_INSTALL", "/tmp/dst-jolt-linux-install")),
    )
    parser.add_argument("--scenario", choices=("all",) + SCENARIOS, default="all")
    args = parser.parse_args()
    return run_dedicated_case(main_case, args.install_prefix.resolve(), args.scenario)


if __name__ == "__main__":
    raise SystemExit(main())
