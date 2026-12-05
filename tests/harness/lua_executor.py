"""Run a Lua script in a standalone VM or in the DST dedicated server."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from harness.executor import dedicated_executor
from harness.game_dir import repo_root
from harness.logs import safe_print


@dataclass(frozen=True)
class LuaResult:
    """Bare VMs return captured output. DST streams its output via LogWatcher."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


@dataclass(frozen=True)
class StandaloneLuaExecutor:
    executable: Path
    options: tuple[str, ...] = ()

    def run(
        self, script: Path, *, timeout: float = 60, env: dict[str, str] | None = None,
        script_args: tuple[str, ...] = (),
    ) -> LuaResult:
        environment = os.environ.copy()
        environment["REPO_ROOT"] = str(repo_root())
        environment.update(env or {})
        result = subprocess.run(
            [str(self.executable.resolve()), *self.options, str(script.resolve()), *script_args],
            cwd=repo_root(), env=environment, timeout=timeout,
            capture_output=True, text=True, errors="replace",
        )
        return LuaResult(result.returncode, result.stdout, result.stderr)


def _lua_string(value: str) -> str:
    # Lua 5.1 decimal escapes preserve UTF-8 bytes and are also safe in argv.
    return '"' + "".join(
        chr(byte) if 32 <= byte < 127 and byte not in (34, 92) else f"\\{byte:03d}"
        for byte in value.encode("utf-8")
    ) + '"'


@dataclass(frozen=True)
class GameLuaExecutor:
    vm: str
    injector: Path | None = None
    game_dir: Path | None = None

    def run(
        self, script: Path, *, timeout: float = 60, env: dict[str, str] | None = None,
    ) -> LuaResult:
        with dedicated_executor("DsHarnessLua", game_dir=self.game_dir) as executor:
            if not script.is_file():
                raise FileNotFoundError(script)
            expected_vm = {"luajit": "luajit", "puc51": "game"}[self.vm]
            environment = {
                **(env or {}),
                "lua_vm_type": "jit" if self.vm == "luajit" else "game",
                "DisableForceLoadLuaJITMod": "1",
                "GameInjectorNoDefaultBeforeCode": "1",
                "REPO_ROOT": str(repo_root()),
            }
            if self.injector is not None:
                injector = self.injector.resolve()
                if not injector.is_file():
                    raise FileNotFoundError(injector)
                environment["DS_LUAJIT_INJECTOR"] = str(injector)
                environment["DS_LUAJIT_PLUGIN_DIR"] = str(injector.parent / "plugins")
            token = uuid4().hex
            path = _lua_string(script.resolve().as_posix())
            # Split the marker so a logged command or Lua source cannot satisfy it.
            code = (
                'if rawget(_G, "WORLDGEN_MAIN") then return end; '
                f'local marker = "DS_LUA_" .. "{token}"; local path = {path}; '
                'local ok, err = xpcall(function() RunHostLuaFile(path, "@" .. path) end, debug.traceback); '
                'if ok then print(marker .. " PASS") '
                'else print(marker .. " FAIL"); print(tostring(err)) end'
            )
            passed = f"DS_LUA_{token} PASS"
            failed = f"DS_LUA_{token} FAIL"
            with executor.server(extra_args=["-e", code], extra_env=environment) as proc:
                result = proc.logs.wait_any((passed, failed), timeout, stop=lambda: not proc.alive())
                exited = not proc.alive()

            # Shutdown drains stdout and the log files if the child exited
            # while the result line was still being collected.
            if result is None and not (exited and (proc.logs.contains(passed) or proc.logs.contains(failed))):
                safe_print(f"[harness] FAIL: Lua script did not report a result: {script}")
                return LuaResult(1)
            vm_marker = "ReplaceLuaModule OK vm=" + expected_vm
            if not any(line.rstrip().endswith(vm_marker) for line in proc.logs.joined().splitlines()):
                safe_print(f"[harness] FAIL: DST did not confirm the requested VM: {expected_vm}")
                return LuaResult(1)
            success = proc.logs.contains(passed) and not proc.logs.contains(failed) and proc.exit_code() == 0
            return LuaResult(0 if success else 1)


def report_result(result: LuaResult) -> int:
    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    return result.returncode


def run_local_spec(
    script: Path, *, script_args: tuple[str, ...] = (), env: dict[str, str] | None = None,
) -> int:
    """Keep local script entry points usable without CTest."""
    override = os.environ.get("LUA_BIN") or os.environ.get("LUAJIT")
    if override:
        candidates = [Path(shutil.which(override) or override)]
    else:
        root = repo_root()
        configs = dict.fromkeys(filter(None, (
            os.environ.get("FORK_SAVE_CONFIG"), os.environ.get("CTEST_CONFIGURATION_TYPE"),
            "Release", "Debug", "RelWithDebInfo", "MinSizeRel",
        )))
        suffix = ".exe" if sys.platform == "win32" else ""
        candidates = []
        for directory, name in (("luajit", "luajit"), ("lua51original", "lua")):
            for checkout in (root, *root.parents):
                for config in configs:
                    candidates.extend(sorted(checkout.glob(f"builds/*/3rd/{directory}/{config}/{name}{suffix}")))
            candidates.append(root / "build" / "3rd" / directory / (name + suffix))
        candidates.extend(
            Path(path) for name in ("luajit", "lua5.1", "lua") if (path := shutil.which(name))
        )
    try:
        executable = next(path for path in candidates if path.is_file())
        return report_result(StandaloneLuaExecutor(executable).run(script, script_args=script_args, env=env))
    except StopIteration:
        print("missing Lua runtime: set LUA_BIN to an interpreter", file=sys.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
    return 1
