"""StarveJIT run configuration: inject switches and verify runtime state."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

STARVEJIT_DIR = Path(__file__).resolve().parent
PERF_DIR = STARVEJIT_DIR.parent
TESTS_DIR = PERF_DIR.parent
for _path in (PERF_DIR, TESTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from session import wait_for  # noqa: E402

FOLDER = "workshop-3444078585"
ARM_ENV = {
    "off": ("0", "0"),
    "direct": ("0", "1"),
    "ccall": ("1", "0"),
    "full": ("1", "1"),
}
JIT_PROBE = "SJ_CFG_JIT"


def parse_probe_bool(text: str, marker: str) -> bool:
    for line in reversed(text.splitlines()):
        if marker not in line or "RemoteCommandInput" in line:
            continue
        parts = line.split(marker, 1)[1].strip().split()
        if parts:
            value = parts[0].lower()
            if value == "true":
                return True
            if value == "false":
                return False
    raise RuntimeError(f"missing boolean probe output for {marker}")


def registration_counts(logs) -> list[int]:
    logs.poll_files()
    return [
        int(m)
        for m in re.findall(
            r"direct bridge: registered (\d+) intrinsics", logs.joined()
        )
    ]


@dataclass(frozen=True)
class StarveJitConfig:
    """Desired env/config switches plus post-boot verification policy."""

    arm: str = "off"
    enabled_jit: bool = True
    vm: Path | None = None
    plugin_root: Path | None = None
    log_level: str = "info"
    config_options: Mapping[str, Any] = field(default_factory=dict)
    extra_env: Mapping[str, str] = field(default_factory=dict)
    verify_jit: bool = True
    verify_direct: bool = True
    verify_env: bool = True

    def __post_init__(self) -> None:
        if self.arm not in ARM_ENV:
            raise ValueError(
                f"unknown arm {self.arm!r}; expected one of {', '.join(ARM_ENV)}"
            )

    @property
    def ccall(self) -> str:
        return ARM_ENV[self.arm][0]

    @property
    def direct(self) -> str:
        return ARM_ENV[self.arm][1]

    def environment(self) -> dict[str, str]:
        env = {
            "DS_LUAJIT_CCALL": self.ccall,
            "DS_LUAJIT_DIRECT_BRIDGE": self.direct,
            "log_level": self.log_level,
        }
        if self.plugin_root is not None:
            env["DS_LUAJIT_PLUGIN_DIR"] = str(self.plugin_root)
        if self.vm is not None:
            env["GAME_LUA_MODULE_NAME"] = str(self.vm)
        env.update({str(key): str(value) for key, value in self.extra_env.items()})
        return env

    def mod_config_options(self) -> dict[str, Any]:
        options: dict[str, Any] = {"EnabledJIT": bool(self.enabled_jit)}
        options.update(self.config_options)
        return options

    def mod_options(self) -> dict[str, dict[str, Any]]:
        return {FOLDER: self.mod_config_options()}

    def verify(self, proc, timeout: float = 30.0) -> dict:
        result: dict[str, Any] = {
            "arm": self.arm,
            "ccall": self.ccall,
            "direct": self.direct,
            "enabled_jit": self.enabled_jit,
            "env": self.environment(),
            "mod_config_options": self.mod_config_options(),
        }
        if self.verify_env:
            result["env_verified"] = self._verify_env(proc)
        if self.vm is not None:
            self._verify_vm(proc)
            result["vm_confirmed"] = str(self.vm)
        if self.verify_jit:
            actual = self.probe_jit(proc, timeout)
            result["jit_enabled"] = actual
            if actual != self.enabled_jit:
                raise RuntimeError(
                    f"JIT state mismatch: expected {self.enabled_jit}, observed {actual}"
                )
        if self.verify_direct:
            counts = registration_counts(proc.logs)
            result["direct_bridge_registered"] = counts
            if self.direct == "1" and not any(count > 0 for count in counts):
                raise RuntimeError(f"direct bridge was not registered: {counts}")
            if self.direct == "0" and any(count > 0 for count in counts):
                raise RuntimeError(f"direct bridge unexpectedly registered: {counts}")
        return result

    def _verify_env(self, proc) -> bool | None:
        if not sys.platform.startswith("linux"):
            return None
        pid = getattr(getattr(proc, "proc", None), "pid", None)
        if pid is None:
            return None
        try:
            raw = Path(f"/proc/{pid}/environ").read_bytes()
        except OSError:
            return None
        actual: dict[str, str] = {}
        for item in raw.split(b"\0"):
            if b"=" not in item:
                continue
            key, value = item.split(b"=", 1)
            actual[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
        for key, expected in self.environment().items():
            observed = actual.get(key)
            if observed != expected:
                raise RuntimeError(
                    f"environment switch {key} mismatch: "
                    f"expected {expected!r}, observed {observed!r}"
                )
        return True

    def _verify_vm(self, proc) -> None:
        expected = str(self.vm)
        if not any(
            expected in line and (
                "Attached Lua module" in line or "Loaded Lua module" in line)
            for line in proc.lines
        ):
            raise RuntimeError(
                f"requested VM was not confirmed in the server log: {expected}"
            )

    def probe_jit(self, proc, timeout: float = 30.0) -> bool:
        code = (
            'local ok, enabled = pcall(function() '
            'local j = rawget(_G, "jit"); '
            'if not j or not j.status then return false end; '
            'return j.status() == true end); '
            f'print("{JIT_PROBE}", tostring(ok and enabled or false))'
        )
        proc.send_lua(code)
        wait_for(proc, JIT_PROBE + "\t", timeout, "JIT probe timeout")
        return parse_probe_bool(proc.logs.joined(), JIT_PROBE)
