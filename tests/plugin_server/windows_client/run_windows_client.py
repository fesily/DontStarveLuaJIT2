#!/usr/bin/env python3
"""Private Windows DST client fixture (prepare by default, explicit launch mode).

The fixture only operates on an explicit temp work root and a private game copy.
`prepare` stages fixtures/config and never starts a process. `launch` starts the
private client binary against an already-running, authorized Steam client and a
target server identified by explicit direct-connect IP/port; it never starts or
restarts Steam, requires an external release file after PLAYER_ACTIVE, verifies
the owned process identity continuously, and only closes the process it spawned.
"""

from __future__ import annotations

import argparse
import ctypes
import ipaddress
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
TESTS_DIR = HERE.parents[1]
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from harness.mods import write_test_params  # noqa: E402

GAME_VERSION = "768999"
STEAM_APPID = "322330"
CLIENT_EXE_NAME = "dontstarve_steam_x64.exe"
WORKSHOP_FOLDER = "workshop-3444078585"
FORCE_MODS = "plugin_lc_probe;stress_test_bot;workshop-3444078585"
MAX_TIMEOUT_SECONDS = 1800.0
TOKEN_PREFIX = "[lc_probe] TOKEN "
FATAL_PATTERNS = (
    "Access violation",
    "EXCEPTION_ACCESS_VIOLATION",
    "Fatal Error",
    "pure virtual",
)
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

USERID_LISTENER = r"""
-- [windows-private-client] local-only log evidence: real ThePlayer.userid.
local function __wpc_emit_userid(tag)
    local player = rawget(_G, "ThePlayer")
    if player == nil or player.userid == nil then
        return
    end
    print("[lc_probe] TOKEN LC_LOCAL_USERID " .. tostring(player.userid))
end
AddPlayerPostInit(function(player)
    if player ~= nil and player.userid ~= nil then
        print("[lc_probe] TOKEN LC_LOCAL_USERID " .. tostring(player.userid))
    end
end)
AddSimPostInit(function()
    local TheWorld = rawget(_G, "TheWorld")
    if TheWorld and TheWorld.ListenForEvent then
        TheWorld:ListenForEvent("playeractivated", function()
            __wpc_emit_userid("playeractivated")
        end)
    end
end)
"""


class FixtureError(RuntimeError):
    """Any preflight, isolation, process-identity or runtime failure."""


def _local_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _abs(path: Path | str) -> Path:
    return Path(os.path.abspath(os.path.normpath(os.fspath(path))))


def _norm(path: Path | str) -> str:
    return os.path.normcase(str(_abs(path)))


def _is_under(child: Path | str, parent: Path | str) -> bool:
    c, p = _norm(child), _norm(parent)
    if c == p:
        return True
    return c.startswith(p.rstrip("\\/") + os.sep)


def _is_reparse(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    return stat.S_ISLNK(st.st_mode) or bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def _forbidden_roots() -> list[Path]:
    home = Path.home()
    roots = [
        Path(r"C:\Program Files (x86)\Steam\steamapps\common\Don't Starve Together"),
        Path(r"C:\Program Files\Steam\steamapps\common\Don't Starve Together"),
        Path(r"C:\Program Files (x86)\Steam\steamapps\workshop/content/322330"),
        Path(r"C:\Program Files\Steam\steamapps\workshop/content/322330"),
        home / "Documents" / "Klei",
        home / ".klei",
        home / "Library" / "Application Support" / "Klei",
        REPO_ROOT,
    ]
    klei_root = os.environ.get("KLEI_ROOT", "").strip()
    if klei_root:
        roots.append(Path(klei_root))
    for name in ("DST_GAME_DIR", "GAME_DIR"):
        value = os.environ.get(name, "").strip()
        if value and value.upper() != "OFF":
            roots.append(Path(value))
    return roots


def _assert_no_reparse_chain(path: Path, label: str) -> None:
    candidate = _abs(path)
    for part in (candidate, *candidate.parents):
        try:
            os.lstat(part)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise FixtureError(f"{label}: cannot inspect {part}: {exc}") from exc
        if _is_reparse(part):
            raise FixtureError(f"{label}: refuses reparse point/symlink: {part}")


def _assert_no_hardlink(path: Path, label: str) -> None:
    st = os.lstat(path)
    if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
        raise FixtureError(
            f"{label}: refuses hardlinked file (nlink={st.st_nlink}): {path}"
        )


def _assert_private_path(path: Path | str, label: str, *, temp_root: Path | None = None) -> Path:
    absolute = _abs(path)
    if not absolute.is_absolute():
        raise FixtureError(f"{label}: path must be absolute: {absolute}")
    root = _abs(temp_root or tempfile.gettempdir())
    if _norm(absolute) == _norm(root) or not _is_under(absolute, root):
        raise FixtureError(f"{label}: must live under private temp root {root}: {absolute}")
    _assert_no_reparse_chain(absolute, label)
    for forbidden in _forbidden_roots():
        forbidden_abs = _abs(forbidden)
        if _is_under(absolute, forbidden_abs):
            raise FixtureError(f"{label}: refuses real/package path {forbidden_abs}: {absolute}")
        if forbidden_abs.exists() and absolute.exists():
            try:
                if os.path.samefile(absolute, forbidden_abs):
                    raise FixtureError(
                        f"{label}: refuses alias of real/package path {forbidden_abs}: {absolute}"
                    )
            except OSError:
                pass
    return absolute


def validate_private_roots(work_root: Path, game: Path, *, temp_root: Path | None = None) -> tuple[Path, Path]:
    work = _assert_private_path(work_root, "--work-root", temp_root=temp_root)
    game_abs = _assert_private_path(game, "--game", temp_root=temp_root)
    if _is_under(work, game_abs):
        raise FixtureError(f"--work-root must not be inside --game: {work} under {game_abs}")
    return work, game_abs


def validate_connect(ip_text: str, port: int) -> tuple[str, int]:
    text = (ip_text or "").strip()
    if not text:
        raise FixtureError("--connect-ip is required")
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise FixtureError(f"--connect-ip is not a real IP address: {ip_text!r}") from exc
    if address.version != 4:
        raise FixtureError("--connect-ip must be an IPv4 address for DST c_connect")
    if address.is_unspecified or address.is_multicast or text == "255.255.255.255":
        raise FixtureError(f"--connect-ip must be an actual server IP, not {text!r}")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise FixtureError(f"--connect-port must be 1..65535, got {port!r}")
    return text, port


def validate_timeout(timeout: float) -> float:
    if not math.isfinite(timeout) or timeout <= 0:
        raise FixtureError(f"--timeout must be a positive finite number: {timeout!r}")
    if timeout > MAX_TIMEOUT_SECONDS:
        raise FixtureError(f"--timeout must not exceed {int(MAX_TIMEOUT_SECONDS)}s (30 minutes)")
    return timeout


def _assert_private_file(path: Path, label: str, *, game: Path, required: bool = True) -> Path:
    absolute = _abs(path)
    if not _is_under(absolute, game):
        raise FixtureError(f"{label}: must stay inside private game: {absolute}")
    _assert_no_reparse_chain(absolute, label)
    if not absolute.exists():
        if required:
            raise FixtureError(f"{label}: missing required private file: {absolute}")
        return absolute
    st = os.lstat(absolute)
    if not stat.S_ISREG(st.st_mode):
        raise FixtureError(f"{label}: expected regular file: {absolute}")
    if st.st_nlink != 1:
        raise FixtureError(f"{label}: refuses hardlinked private file (nlink={st.st_nlink}): {absolute}")
    return absolute


def _ensure_private_dir(path: Path, *, container: Path, label: str) -> Path:
    absolute = _abs(path)
    if not _is_under(absolute, container):
        raise FixtureError(f"{label}: must stay inside private tree {container}: {absolute}")
    _assert_no_reparse_chain(absolute, label)
    try:
        absolute.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FixtureError(f"{label}: cannot create directory {absolute}: {exc}") from exc
    _assert_no_reparse_chain(absolute, label)
    if not stat.S_ISDIR(os.lstat(absolute).st_mode):
        raise FixtureError(f"{label}: not a directory: {absolute}")
    return absolute


def _assert_tree_writable(path: Path, label: str) -> None:
    st = os.lstat(path)
    if _is_reparse(path):
        raise FixtureError(f"{label}: refuses reparse point: {path}")
    if stat.S_ISDIR(st.st_mode):
        for child in path.iterdir():
            _assert_tree_writable(child, label)
    elif stat.S_ISREG(st.st_mode):
        if st.st_nlink != 1:
            raise FixtureError(f"{label}: refuses hardlinked file (nlink={st.st_nlink}): {path}")
    else:
        raise FixtureError(f"{label}: unexpected filesystem object: {path}")


def _remove_tree_safe(path: Path, label: str) -> None:
    if not path.exists() and not _is_reparse(path):
        return
    _assert_tree_writable(path, label)
    if stat.S_ISDIR(os.lstat(path).st_mode):
        shutil.rmtree(path)
    else:
        path.unlink()


def _write_fresh_file(path: Path, data: bytes, *, label: str) -> Path:
    absolute = _abs(path)
    _assert_no_reparse_chain(absolute.parent, label)
    if os.path.lexists(absolute):
        if _is_reparse(absolute):
            raise FixtureError(f"{label}: refuses reparse target: {absolute}")
        if os.lstat(absolute).st_mode & stat.S_IFDIR:
            raise FixtureError(f"{label}: target is a directory: {absolute}")
        _assert_no_hardlink(absolute, label)
        absolute.unlink()
    absolute.parent.mkdir(parents=True, exist_ok=True)
    _assert_no_reparse_chain(absolute.parent, label)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(absolute, flags, 0o644)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    _assert_no_reparse_chain(absolute, label)
    _assert_no_hardlink(absolute, label)
    return absolute


def _write_text(path: Path, text: str, *, label: str) -> Path:
    return _write_fresh_file(path, text.encode("utf-8"), label=label)


def _copy_fixture_file(src: Path, dest: Path, *, label: str) -> Path:
    if not src.is_file():
        raise FixtureError(f"{label}: missing fixture source {src}")
    return _write_fresh_file(dest, src.read_bytes(), label=label)


def _fresh_dir(path: Path, *, container: Path, label: str) -> Path:
    absolute = _abs(path)
    if not _is_under(absolute, container):
        raise FixtureError(f"{label}: must stay inside {container}: {absolute}")
    if os.path.lexists(absolute):
        _remove_tree_safe(absolute, label)
    return _ensure_private_dir(absolute, container=container, label=label)


def validate_private_game(game: Path) -> dict[str, Path]:
    game = _abs(game)
    _assert_no_reparse_chain(game, "--game")
    if not game.is_dir():
        raise FixtureError(f"--game must be an existing private game copy: {game}")
    version_path = _assert_private_file(game / "version.txt", "version.txt", game=game)
    version = version_path.read_text(encoding="utf-8", errors="replace").strip()
    if version != GAME_VERSION:
        raise FixtureError(f"game version mismatch: expected {GAME_VERSION}, got {version!r}")
    bin64 = _ensure_private_dir(game / "bin64", container=game, label="bin64")
    exe = _assert_private_file(bin64 / CLIENT_EXE_NAME, "client exe", game=game)
    for name in ("Winmm.dll", "steam_api64.dll"):
        _assert_private_file(bin64 / name, name, game=game)
    mods = _ensure_private_dir(game / "mods", container=game, label="mods")
    workshop = _assert_private_file(
        mods / WORKSHOP_FOLDER / "Injector.dll", "private Injector.dll", game=game
    ).parent
    _assert_no_reparse_chain(workshop, "workshop mod")
    plugins = _abs(workshop / "plugins")
    _assert_no_reparse_chain(plugins, "private plugins")
    if not plugins.is_dir():
        raise FixtureError(f"private plugins directory missing: {plugins}")
    if os.path.lexists(mods / "service_probe"):
        raise FixtureError("service_probe must not be installed in the private game")
    return {
        "game": game,
        "bin64": bin64,
        "exe": exe,
        "mods": mods,
        "workshop": workshop,
        "injector": _abs(workshop / "Injector.dll"),
        "plugins": _abs(plugins),
    }


def prepare_steam_appid(game: Path) -> Path:
    bin64 = _ensure_private_dir(game / "bin64", container=game, label="bin64")
    appid = bin64 / "steam_appid.txt"
    _write_fresh_file(appid, (STEAM_APPID + "\n").encode("ascii"), label="steam_appid.txt")
    readback = appid.read_text(encoding="ascii")
    if readback.strip() != STEAM_APPID:
        raise FixtureError(f"steam_appid.txt readback mismatch: {readback!r}")
    _assert_no_hardlink(appid, "steam_appid.txt")
    return appid


def test_params(ip: str, port: int) -> dict[str, str]:
    return {
        "STRESS_LAN_OFFLINE": "1",
        "STRESS_CONNECT_IP": ip,
        "STRESS_CONNECT_PORT": str(port),
        "STRESS_SKIP_MOD_WARNING": "1",
        "STRESS_CHARACTER": "wilson",
    }


def stage_fixture_mods(game: Path, params: dict[str, str]) -> dict[str, Path]:
    mods = _ensure_private_dir(game / "mods", container=game, label="mods")
    if os.path.lexists(mods / "service_probe"):
        raise FixtureError("service_probe must not be installed in the private game")

    probe_src = REPO_ROOT / "tests" / "plugin_client" / "probe_mod"
    probe = _fresh_dir(mods / "plugin_lc_probe", container=game, label="plugin_lc_probe")
    _copy_fixture_file(probe_src / "modinfo.lua", probe / "modinfo.lua", label="plugin_lc_probe/modinfo.lua")
    main_text = (probe_src / "modmain.lua").read_text(encoding="utf-8")
    _write_text(probe / "modmain.lua", main_text + USERID_LISTENER, label="plugin_lc_probe/modmain.lua")
    write_test_params(probe, {})
    _assert_no_reparse_chain(probe / "test_params.lua", "plugin_lc_probe/test_params.lua")
    _assert_no_hardlink(probe / "test_params.lua", "plugin_lc_probe/test_params.lua")

    bot_src = REPO_ROOT / "tests" / "stress_test_mod"
    bot = _fresh_dir(mods / "stress_test_bot", container=game, label="stress_test_bot")
    for name in ("modinfo.lua", "modmain.lua"):
        _copy_fixture_file(bot_src / name, bot / name, label=f"stress_test_bot/{name}")
    write_test_params(bot, params)
    _assert_no_reparse_chain(bot / "test_params.lua", "stress_test_bot/test_params.lua")
    _assert_no_hardlink(bot / "test_params.lua", "stress_test_bot/test_params.lua")

    settings_lines = ["-- [windows-private-client] private fixture mods"]
    for folder in FORCE_MODS.split(";"):
        settings_lines.append(f'ForceEnableMod("{folder}")')
    _write_text(mods / "modsettings.lua", "\n".join(settings_lines) + "\n", label="modsettings.lua")

    unsafe = game / "data" / "unsafedata"
    _ensure_private_dir(game / "data", container=game, label="data")
    if os.path.lexists(unsafe):
        if _is_reparse(unsafe):
            raise FixtureError(f"refuses reparse unsafedata: {unsafe}")
        _remove_tree_safe(unsafe, "unsafedata")
    _ensure_private_dir(unsafe, container=game, label="unsafedata")

    bin64 = game / "bin64"
    for log_name in ("DontStarveInjector_client.log", "FunctionRelocation.log"):
        stale = bin64 / log_name
        if os.path.lexists(stale):
            if _is_reparse(stale):
                raise FixtureError(f"refuses reparse stale log: {stale}")
            _assert_no_hardlink(stale, "stale client log")
            stale.unlink()
    for stale in bin64.glob("*Injector*.log"):
        if os.path.lexists(stale):
            if _is_reparse(stale):
                raise FixtureError(f"refuses reparse stale log: {stale}")
            _assert_no_hardlink(stale, "stale client log")
            stale.unlink()
    return {"probe": probe, "bot": bot, "modsettings": mods / "modsettings.lua", "unsafedata": unsafe}


def build_client_command(game: Path, persist_root: Path) -> list[str]:
    exe = _abs(game / "bin64" / CLIENT_EXE_NAME)
    return [
        str(exe),
        "-persistent_storage_root", str(_abs(persist_root)),
        "-conf_dir", "DoNotStarveTogether",
        "-windowed", "-width", "1280", "-height", "720",
    ]


def build_client_env(paths: dict[str, Path], base_env: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    for key in list(env):
        upper = key.upper()
        if upper.startswith(("DS_LUAJIT_", "STRESS_", "LC_HOST_")) or key == "force_enable_mods":
            env.pop(key, None)
    env.update({
        "DS_LUAJIT_INJECTOR": str(paths["injector"]),
        "DS_LUAJIT_PLUGIN_DIR": str(paths["plugins"]),
        "DS_LUAJIT_LOG_LEVEL": "info",
        "force_enable_mods": FORCE_MODS,
    })
    return env


def prepare_workspace(
    work_root: Path, game: Path, ip_text: str, port: int, *, timeout: float,
    temp_root: Path | None = None,
) -> dict:
    ip, port = validate_connect(ip_text, port)
    timeout = validate_timeout(timeout)
    work, game = validate_private_roots(work_root, game, temp_root=temp_root)
    paths = validate_private_game(game)
    _ensure_private_dir(work, container=work, label="work root")
    attempt = Path(tempfile.mkdtemp(prefix=time.strftime("run-%Y%m%d_%H%M%S_"), dir=work))
    _assert_no_reparse_chain(attempt, "attempt root")
    logs = _ensure_private_dir(attempt / "logs", container=attempt, label="logs")
    persist = _ensure_private_dir(attempt / "persist", container=attempt, label="persist")
    params = test_params(ip, port)
    appid = prepare_steam_appid(game)
    staged = stage_fixture_mods(game, params)
    command = build_client_command(game, persist)
    env = build_client_env(paths)
    env_keys = {k: env[k] for k in (
        "DS_LUAJIT_INJECTOR", "DS_LUAJIT_PLUGIN_DIR",
        "DS_LUAJIT_LOG_LEVEL", "force_enable_mods",
    )}
    prepared = {
        "schema_version": 1,
        "prepared_at_local": _local_now(),
        "mode_requested": None,
        "game_version": GAME_VERSION,
        "work_root": str(work),
        "game": str(game),
        "attempt_root": str(attempt),
        "persistent_storage_root": str(persist),
        "conf_dir": "DoNotStarveTogether",
        "cwd": str(paths["bin64"]),
        "client_exe": str(paths["exe"]),
        "steam_appid_file": str(appid),
        "steam_appid": STEAM_APPID,
        "direct_connect": {"ip": ip, "port": port, "password": ""},
        "server_expectation": {
            "platform": "linux", "shards": ["Master"],
            "probe": "LiveClientPing", "password": "",
        },
        "test_params": params,
        "staged_fixture_mods": {
            "plugin_lc_probe": str(staged["probe"]),
            "stress_test_bot": str(staged["bot"]),
            "modsettings": str(staged["modsettings"]),
            "service_probe_installed": False,
        },
        "command": command,
        "env_overrides": env_keys,
        "logs": {"stdout": str(logs / "client_stdout.log"), "dir": str(logs)},
        "raw_dir": str(attempt / "raw"),
        "timeout_seconds": timeout,
        "userid_local_only": None,
        "player_active": False,
        "world_ready": False,
        "release_file": None,
        "release_seen": False,
        "process": None,
        "exit_code": None,
        "passed": False,
        "errors": [],
    }
    _write_text(attempt / "prepared.json", json.dumps(prepared, indent=2) + "\n", label="prepared.json")
    return {"prepared": prepared, "paths": paths, "logs": logs, "persist": persist, "attempt": attempt}


# --------------------------------------------------------------------- process identity

class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]


def _require_windows() -> None:
    if os.name != "nt":
        raise FixtureError("Windows process inspection is required")


def _kernel32():
    _require_windows()
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.GetProcessTimes.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
    ]
    k32.GetProcessTimes.restype = wintypes.BOOL
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.LocalFree.restype = ctypes.c_void_p
    return k32


def _process_image_path(pid: int) -> str | None:
    k32 = _kernel32()
    handle = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buf))
        if not k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return None
        return buf.value
    finally:
        k32.CloseHandle(handle)


def enumerate_processes() -> list[dict]:
    _require_windows()
    k32 = _kernel32()
    snapshot = k32.CreateToolhelp32Snapshot(0x2, 0)  # TH32CS_SNAPPROCESS
    invalid_handle = ctypes.c_void_p(-1).value
    if not snapshot or snapshot == invalid_handle:
        raise FixtureError(f"CreateToolhelp32Snapshot failed: {ctypes.get_last_error()}")
    rows = []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        ok = k32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            name = entry.szExeFile
            rows.append({"pid": pid, "name": name, "image_path": None if pid == 0 else _process_image_path(pid)})
            ok = k32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snapshot)
    return rows


def processes_named(name: str) -> list[dict]:
    target = name.casefold()
    return [p for p in enumerate_processes() if p["name"].casefold() == target]


def _process_creation_time(pid: int) -> int | None:
    k32 = _kernel32()
    handle = k32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return None
    try:
        creation, exit_time, kernel, user = (wintypes.FILETIME() for _ in range(4))
        if not k32.GetProcessTimes(
            handle, ctypes.byref(creation), ctypes.byref(exit_time),
            ctypes.byref(kernel), ctypes.byref(user),
        ):
            return None
        return (int(creation.dwHighDateTime) << 32) | int(creation.dwLowDateTime)
    finally:
        k32.CloseHandle(handle)


def _process_command_line(pid: int) -> str | None:
    k32 = _kernel32()
    ntdll = ctypes.WinDLL("ntdll")
    handle = k32.OpenProcess(0x1000, False, int(pid))
    if not handle:
        return None
    try:
        fn = ntdll.NtQueryInformationProcess
        fn.argtypes = [
            wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p,
            wintypes.ULONG, ctypes.POINTER(wintypes.ULONG),
        ]
        fn.restype = ctypes.c_long
        needed = wintypes.ULONG(0)
        size = 32768
        buf = ctypes.create_string_buffer(size)
        status = fn(handle, 60, buf, size, ctypes.byref(needed))
        code = status & 0xFFFFFFFF
        if code == 0xC0000004 and needed.value > size:  # STATUS_INFO_LENGTH_MISMATCH
            size = int(needed.value)
            buf = ctypes.create_string_buffer(size)
            status = fn(handle, 60, buf, size, ctypes.byref(needed))
            code = status & 0xFFFFFFFF
        if code != 0:
            raise FixtureError(f"NtQueryInformationProcess failed for pid {pid}: {code:#x}")
        us = _UNICODE_STRING.from_buffer(buf)
        if not us.Buffer or us.Length == 0:
            return ""
        return ctypes.wstring_at(us.Buffer, us.Length // 2)
    finally:
        k32.CloseHandle(handle)


def parse_windows_argv(command_line: str) -> list[str]:
    _require_windows()
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    k32 = _kernel32()
    argc = ctypes.c_int(0)
    shell32.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    argv = shell32.CommandLineToArgvW(command_line, ctypes.byref(argc))
    if not argv:
        raise FixtureError(f"CommandLineToArgvW failed: {ctypes.get_last_error()}")
    try:
        return [argv[i] for i in range(argc.value)]
    finally:
        k32.LocalFree(ctypes.cast(argv, ctypes.c_void_p))


def query_process(pid: int) -> dict:
    image = _process_image_path(pid)
    if image is None:
        raise FixtureError(f"process {pid} is not running or cannot be inspected")
    creation = _process_creation_time(pid)
    command_line = _process_command_line(pid)
    if creation is None or command_line is None:
        raise FixtureError(f"cannot read creation time/command line for pid {pid}")
    return {
        "pid": int(pid),
        "image_path": image,
        "creation_time": creation,
        "command_line": command_line,
        "argv": parse_windows_argv(command_line),
    }


def verify_process_record(
    expected_path: Path, expected_argv: list[str], actual: dict, *, expected_pid: int | None = None,
) -> None:
    if expected_pid is not None and int(actual.get("pid", -1)) != int(expected_pid):
        raise FixtureError(f"process PID mismatch: expected {expected_pid}, actual {actual.get('pid')}")
    if _norm(actual["image_path"]) != _norm(expected_path):
        raise FixtureError(
            f"process image mismatch: expected {expected_path}, actual {actual['image_path']}"
        )
    argv = actual.get("argv") or []
    if len(argv) != len(expected_argv):
        raise FixtureError(f"process argv mismatch: expected {expected_argv}, actual {argv}")
    if argv and _norm(argv[0]) != _norm(expected_argv[0]):
        raise FixtureError(f"process argv[0] mismatch: expected {expected_argv[0]}, actual {argv[0]}")
    if argv[1:] != expected_argv[1:]:
        raise FixtureError(f"process argv mismatch: expected {expected_argv[1:]}, actual {argv[1:]}")


def _assert_no_foreign_client(own_pid: int | None = None) -> None:
    found = processes_named(CLIENT_EXE_NAME)
    foreign = [p for p in found if p["pid"] != own_pid]
    if foreign:
        details = ", ".join(f"{p['pid']}:{p['image_path'] or p['name']}" for p in foreign)
        raise FixtureError(f"relaunch/existing client risk detected: {details}")


def _steam_processes() -> list[dict]:
    return [p for p in enumerate_processes() if p["name"].casefold() == "steam.exe"]


# --------------------------------------------------------------------- launch / observation

class _OwnedProcess:
    def __init__(self, proc: subprocess.Popen, expected_path: Path, expected_argv: list[str], log_path: Path):
        self.proc = proc
        self.expected_path = _abs(expected_path)
        self.expected_argv = list(expected_argv)
        self.log_path = log_path
        self.lines: list[str] = []
        self.tokens: dict[str, list[str]] = {}
        self.fatal = False
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._log_handle = None
        self.creation_time: int | None = None
        self.verified = False

    def start_reader(self) -> None:
        assert self.proc.stdout is not None
        self._log_handle = open(self.log_path, "xb")
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        assert self.proc.stdout is not None and self._log_handle is not None
        try:
            for raw in self.proc.stdout:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                with self._lock:
                    self.lines.append(line)
                    self._record_line(line)
                self._log_handle.write((line + "\n").encode("utf-8"))
                self._log_handle.flush()
        finally:
            try:
                self._log_handle.close()
            except OSError:
                pass

    def _record_line(self, line: str) -> None:
        if TOKEN_PREFIX in line:
            payload = line.split(TOKEN_PREFIX, 1)[1]
            parts = payload.split(None, 1)
            if parts:
                self.tokens.setdefault(parts[0], []).append(parts[1].strip() if len(parts) > 1 else "")
        if any(pattern.lower() in line.lower() for pattern in FATAL_PATTERNS):
            self.fatal = True

    def scan_log_file(self, path: Path) -> None:
        if not path.is_file() or _is_reparse(path):
            return
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        with self._lock:
            for line in text.splitlines():
                if line not in self.lines:
                    self.lines.append(line)
                self._record_line(line)

    def snapshot_lines(self) -> list[str]:
        with self._lock:
            return list(self.lines)

    def token_bodies(self, name: str) -> list[str]:
        with self._lock:
            return list(self.tokens.get(name, []))

    def has_token(self, name: str) -> bool:
        with self._lock:
            return name in self.tokens

    def alive(self) -> bool:
        return self.proc.poll() is None

    def verify_identity(self) -> dict:
        if not self.alive():
            raise FixtureError(f"owned client pid={self.proc.pid} exited unexpectedly (code={self.proc.returncode})")
        info = query_process(self.proc.pid)
        verify_process_record(
            self.expected_path, self.expected_argv, info, expected_pid=self.proc.pid,
        )
        if self.creation_time is None:
            self.creation_time = info["creation_time"]
        elif info["creation_time"] != self.creation_time:
            raise FixtureError(f"owned client pid={self.proc.pid} creation time changed")
        self.verified = True
        return info

    def close_own(self, timeout_timeout: float, *, deadline: float | None = None) -> tuple[int, bool]:
        """Close only this process. Returns (exit_code, forced)."""
        if self.proc.poll() is not None:
            self._join_reader()
            return int(self.proc.returncode), False
        forced = False
        _post_close_to_pid_windows(self.proc.pid)
        wait_for = timeout_timeout
        if deadline is not None:
            wait_for = max(0.0, min(wait_for, deadline - time.monotonic()))
        try:
            self.proc.wait(timeout=wait_for)
        except subprocess.TimeoutExpired:
            forced = True
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5.0)
        self._join_reader()
        return int(self.proc.returncode if self.proc.returncode is not None else -1), forced

    def _join_reader(self) -> None:
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        if self.proc.stdout is not None:
            try:
                self.proc.stdout.close()
            except OSError:
                pass


def _post_close_to_pid_windows(pid: int) -> int:
    try:
        _require_windows()
    except FixtureError:
        return 0
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    WM_CLOSE = 0x0010
    count = 0
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL

    def callback(hwnd, _lparam):
        nonlocal count
        owner = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid:
            user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            count += 1
        return True

    user32.EnumWindows(callback_type(callback), 0)
    return count


def release_file_ready(path: Path) -> bool:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    if _is_reparse(path):
        raise FixtureError(f"release file must not be a reparse point: {path}")
    if not path.is_file():
        raise FixtureError(f"release path is not a regular file: {path}")
    return True


def _collect_raw_logs(prepared: dict, logs_dir: Path) -> list[str]:
    attempt = Path(prepared["attempt_root"])
    raw_dir = Path(prepared["raw_dir"])
    _ensure_private_dir(raw_dir, container=attempt, label="raw")
    game = Path(prepared["game"])
    persist = Path(prepared["persistent_storage_root"])
    sources: list[Path] = [logs_dir / "client_stdout.log"]
    client_log = persist / "DoNotStarveTogether" / "client_log.txt"
    sources.append(client_log)
    unsafe = game / "data" / "unsafedata"
    if unsafe.is_dir() and not _is_reparse(unsafe):
        sources.extend(sorted(unsafe.glob("*.log")))
        sources.append(unsafe / "ds_luajit_injector.path")
    bin64 = game / "bin64"
    sources.extend(sorted(bin64.glob("*Injector*.log")))
    sources.append(bin64 / "FunctionRelocation.log")
    copied = []
    used = set()
    for src in sources:
        if not src.is_file() or _is_reparse(src):
            continue
        base = src.name
        if base in used:
            base = f"{len(used)}_{base}"
        used.add(base)
        dst = raw_dir / base
        try:
            _write_fresh_file(dst, src.read_bytes(), label=f"raw/{base}")
        except OSError:
            continue
        copied.append(str(dst))
    return copied


def _wait_loop(owned: _OwnedProcess, client_log: Path, prepared: dict, *, mode: str,
               release: Path | None, deadline: float, poll: float = 0.25) -> dict:
    result = {"player_active": False, "world_ready": False, "release_seen": False,
              "release_content": None, "exit_code": None, "forced": False}
    while True:
        now = time.monotonic()
        if now >= deadline:
            raise FixtureError(f"{mode} timeout waiting for {'release file' if result['player_active'] else 'PLAYER_ACTIVE'}")
        owned.scan_log_file(client_log)
        if owned.fatal:
            raise FixtureError("fatal error marker observed in client log")
        if owned.has_token("LG_CLIENT_MOD_LOADED"):
            result["mod_loaded"] = True
        if owned.has_token("LG_CLIENT_WORLD_READY"):
            result["world_ready"] = True
        if not result["player_active"] and owned.has_token("LG_CLIENT_PLAYER_ACTIVE"):
            result["player_active"] = True
            bodies = owned.token_bodies("LC_LOCAL_USERID")
            if bodies:
                prepared["userid_local_only"] = bodies[-1]
            prepared["player_active"] = True
            prepared["world_ready"] = bool(result["world_ready"])
            print("[wpc] LG_CLIENT_PLAYER_ACTIVE observed; waiting for external release file", flush=True)
        if result["player_active"]:
            if not owned.alive():
                raise FixtureError(
                    f"owned client exited before release (code={owned.proc.returncode})"
                )
            owned.verify_identity()
            _assert_no_foreign_client(own_pid=owned.proc.pid)
            if release is not None and release_file_ready(release):
                result["release_seen"] = True
                try:
                    result["release_content"] = release.read_text(encoding="utf-8", errors="replace")[:4096]
                except OSError:
                    result["release_content"] = None
                print("[wpc] release file observed; closing owned client", flush=True)
                break
        else:
            if not owned.alive():
                raise FixtureError(
                    f"owned client exited before PLAYER_ACTIVE (code={owned.proc.returncode})"
                )
            owned.verify_identity()
            _assert_no_foreign_client(own_pid=owned.proc.pid)
        time.sleep(poll)
    code, forced = owned.close_own(timeout_timeout=60.0, deadline=deadline)
    result["exit_code"] = code
    result["forced"] = forced
    if forced:
        raise FixtureError(f"owned client did not exit gracefully (forced, code={code})")
    if code != 0:
        raise FixtureError(f"owned client exit code {code} (expected 0)")
    _assert_no_foreign_client()
    return result


def launch_prepared(prepared_bundle: dict, *, release_path: Path, timeout: float, shutdown_timeout: float = 60.0) -> int:
    prepared = prepared_bundle["prepared"]
    paths = prepared_bundle["paths"]
    logs_dir = prepared_bundle["logs"]
    persist = prepared_bundle["persist"]
    game = Path(prepared["game"])
    exe = Path(prepared["client_exe"])
    bin64 = Path(prepared["cwd"])
    release = _abs(release_path)
    if os.path.lexists(release):
        raise FixtureError(f"refusing stale release file: {release}")
    if timeout > MAX_TIMEOUT_SECONDS:
        raise FixtureError(f"timeout must not exceed {int(MAX_TIMEOUT_SECONDS)}s")
    steam = _steam_processes()
    if not steam:
        raise FixtureError("authorized Steam client (steam.exe) is not running; refusing to start/restart it")
    prepared["steam_processes"] = [
        {"pid": p["pid"], "image_path": p["image_path"]} for p in steam
    ]
    _assert_no_foreign_client()
    command = list(prepared["command"])
    env = build_client_env(paths)
    log_path = logs_dir / "client_stdout.log"
    if os.path.lexists(log_path):
        raise FixtureError(f"stdout log path already exists (logs must be fresh): {log_path}")
    client_log = persist / "DoNotStarveTogether" / "client_log.txt"
    started_at = _local_now()
    print(f"[wpc] launching private client: {command[0]} (pid pending, cwd={bin64})", flush=True)
    proc = subprocess.Popen(
        command,
        cwd=str(bin64),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=False,
    )
    owned = _OwnedProcess(proc, exe, command, log_path)
    owned.start_reader()
    prepared["process"] = {"pid": proc.pid, "image_path": None, "command_line": None,
                           "creation_time": None, "exit_code": None}
    prepared["release_file"] = str(release)
    prepared["started_at_local"] = started_at
    errors: list[str] = []
    result = {"player_active": False, "release_seen": False, "exit_code": None, "forced": False}
    deadline = time.monotonic() + timeout
    try:
        try:
            info = owned.verify_identity()
            prepared["process"].update({
                "pid": proc.pid,
                "image_path": info["image_path"],
                "command_line": info["command_line"],
                "creation_time": info["creation_time"],
                "argv": info["argv"],
            })
            print(f"[wpc] verified owned pid={proc.pid} image={info['image_path']}", flush=True)
            result = _wait_loop(
                owned, client_log, prepared, mode="release",
                release=release, deadline=deadline,
            )
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            if owned.alive():
                code, forced = owned.close_own(timeout_timeout=shutdown_timeout, deadline=deadline)
                prepared["process"]["exit_code"] = code
                prepared["process"]["forced_shutdown"] = forced
            else:
                owned._join_reader()
                prepared["process"]["exit_code"] = proc.returncode
        else:
            prepared["process"]["exit_code"] = result["exit_code"]
            prepared["process"]["forced_shutdown"] = result["forced"]
    finally:
        owned._join_reader()
        prepared["exit_code"] = prepared["process"].get("exit_code")
        prepared["player_active"] = bool(result["player_active"])
        prepared["world_ready"] = bool(result["world_ready"])
        prepared["release_seen"] = bool(result["release_seen"])
        prepared["release_content"] = result.get("release_content")
        prepared["finished_at_local"] = _local_now()
        userid_bodies = owned.token_bodies("LC_LOCAL_USERID")
        if userid_bodies:
            prepared["userid_local_only"] = userid_bodies[-1]
        prepared["token_names"] = sorted(owned.tokens)
        prepared["passed"] = not errors and bool(result["release_seen"]) and prepared["exit_code"] == 0
        prepared["errors"] = errors
        prepared["raw_logs"] = _collect_raw_logs(prepared, logs_dir)
        _write_text(
            Path(prepared["attempt_root"]) / "evidence.json",
            json.dumps(prepared, indent=2) + "\n",
            label="evidence.json",
        )
    if errors:
        print(f"[wpc] FAIL: {errors[0]}", file=sys.stderr)
        return 1
    print(
        f"[wpc] PASS player_active=True exit_code={prepared['exit_code']} "
        f"userid_local_recorded={prepared['userid_local_only'] is not None} "
        f"evidence={Path(prepared['attempt_root']) / 'evidence.json'}",
        flush=True,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-root", required=True, type=Path,
                        help="Explicit private temp root for this fixture's attempt/persist/logs")
    parser.add_argument("--game", required=True, type=Path,
                        help="Explicit private DST game copy (bin64/mods/workshop-3444078585/data)")
    parser.add_argument("--connect-ip", required=True,
                        help="Actual target server IPv4 for direct connect (no broadcast/LAN search)")
    parser.add_argument("--connect-port", required=True, type=int,
                        help="Actual target server UDP port for direct connect")
    parser.add_argument("--mode", choices=("prepare", "launch"), default="prepare",
                        help="prepare (default, never launches) or explicit launch")
    parser.add_argument("--release-file", type=Path,
                        help="External release file path (required in launch mode)")
    parser.add_argument("--timeout", type=float, default=MAX_TIMEOUT_SECONDS,
                        help=f"Whole-run timeout in seconds (hard cap {int(MAX_TIMEOUT_SECONDS)})")
    return parser


def _record_launch_preflight_failure(prepared: dict, exc: Exception) -> None:
    prepared["finished_at_local"] = _local_now()
    prepared["passed"] = False
    prepared.setdefault("errors", []).append(f"{type(exc).__name__}: {exc}")
    attempt = Path(prepared["attempt_root"])
    if attempt.is_dir() and not _is_reparse(attempt):
        _write_text(
            attempt / "evidence.json",
            json.dumps(prepared, indent=2) + "\n",
            label="evidence.json",
        )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        validate_timeout(args.timeout)
        validate_connect(args.connect_ip, args.connect_port)
        if args.mode == "launch":
            if args.release_file is None:
                raise FixtureError("--release-file is required in --mode launch")
        bundle = prepare_workspace(
            args.work_root, args.game, args.connect_ip, args.connect_port, timeout=args.timeout,
        )
        prepared = bundle["prepared"]
        prepared["mode_requested"] = args.mode
        if args.release_file is not None:
            prepared["release_file"] = str(_abs(args.release_file))
        if args.mode == "prepare":
            _write_text(
                Path(prepared["attempt_root"]) / "prepared.json",
                json.dumps(prepared, indent=2) + "\n",
                label="prepared.json",
            )
            print(
                f"[wpc] PREPARED (no launch): attempt={prepared['attempt_root']} "
                f"connect={args.connect_ip}:{args.connect_port}",
                flush=True,
            )
            return 0
        assert args.release_file is not None
        try:
            return launch_prepared(bundle, release_path=args.release_file, timeout=args.timeout)
        except FixtureError as exc:
            _record_launch_preflight_failure(prepared, exc)
            raise
    except FixtureError as exc:
        print(f"[wpc] ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
