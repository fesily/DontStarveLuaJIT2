#!/usr/bin/env python3
"""Real DST dedicated-server E2E for the Linux Jolt physics plugin.

Needs an installed prefix with libInjector.so, plugins/, sdk/ and deps/
(libdj_backend.so + libJolt.so), e.g.:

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

SCENARIOS = ("disabled", "enabled", "missing_backend")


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


def check_common(text: str, scenario: str) -> list[str]:
    errors: list[str] = []
    if "[jolt_probe] TOKEN JOLT_SPAWNED" not in text:
        errors.append("probe ball was not spawned")
    if "TOKEN JOLT_CONTACT" not in text:
        errors.append("collision callback token missing")
    ys = [float(m.group(1)) for m in re.finditer(r"TOKEN JOLT_POS y=([-0-9.]+)", text)]
    if not ys:
        errors.append("position token missing")
    elif not 4.0 < max(ys) < 5.2:
        errors.append(f"ball did not settle on catcher (max y={max(ys):.4f})")
    if scenario == "disabled":
        if "[physics_jolt]" in text or "loaded module: sdk.physics_jolt" in text:
            errors.append("Jolt plugin/provider loaded while option is disabled")
    elif scenario == "enabled":
        for needle in (
            "loaded module: sdk.physics_jolt",
            "[physics_jolt] installed",
            "world registered",
            "[physics_jolt] world destroyed",
            "[physics_jolt] shutdown",
        ):
            if needle not in text:
                errors.append(f"missing lifecycle marker: {needle}")
        if "world unsupported after takeover" in text or "world refused" in text:
            errors.append("real DST world was refused/fell back unexpectedly")
        statuses = re.findall(
            r"\[physics_jolt\] status worlds=1 active=1 steps=(\d+).*?"
            r"bodies=(\d+) destroyed=(\d+) writes=(\d+).*?contacts=(\d+)",
            text,
        )
        if not statuses:
            errors.append("no enabled status counters logged")
        else:
            max_steps = max(int(row[0]) for row in statuses)
            max_bodies = max(int(row[1]) for row in statuses)
            max_writes = max(int(row[3]) for row in statuses)
            max_contacts = max(int(row[4]) for row in statuses)
            if max_steps <= 0 or max_bodies <= 1 or max_writes <= 0 or max_contacts <= 0:
                errors.append(
                    "counter check failed: "
                    f"steps={max_steps} bodies={max_bodies} writes={max_writes} contacts={max_contacts}"
                )
    elif scenario == "missing_backend":
        if "backend missing" not in text:
            errors.append("missing backend refusal was not logged")
        if "[physics_jolt] installed" in text:
            errors.append("plugin installed despite missing backend")
    return errors


def run_scenario(install: Path, scenario: str) -> int:
    if not (install / "libInjector.so").is_file():
        print(f"[jolt-e2e] FAIL: install prefix lacks libInjector.so: {install}", file=sys.stderr)
        return 1
    backend = install / "deps" / "libdj_backend.so"
    hidden = install / "deps" / "libdj_backend.so.e2e-hidden"
    if scenario == "missing_backend":
        if not backend.is_file():
            print(f"[jolt-e2e] FAIL: missing {backend}", file=sys.stderr)
            return 1
        backend.rename(hidden)
    try:
        with dedicated_executor("JoltProbe") as ex:
            ex.install_mod(REPO / "Mod", "workshop-3444078585")
            ex.install_mod(REPO / "tests" / "plugin_server" / "physics_jolt_probe", "jolt_probe")
            cluster_ini = ex.persist_root / "DoNotStarveTogether" / "JoltProbe" / "cluster.ini"
            cluster_ini.write_text(
                cluster_ini.read_text().replace("pause_when_empty = true", "pause_when_empty = false")
            )
            enabled = "true" if scenario in ("enabled", "missing_backend") else "false"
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
                time.sleep(16)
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
        if hidden.exists():
            hidden.rename(backend)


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
