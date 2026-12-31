#!/usr/bin/env python3
"""Repository-delivered fail-closed launch preflight for plugin_server runners.

Validates one launch plan against explicitly initialized private game/state/
evidence roots, markers, the frozen schema-2 protected-host snapshot, private
UGC, allowlisted argv/env, fail-closed tree walks, and protected-inode
disjointness. The runners invoke this script synchronously immediately before
Popen; no external gate file is required.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

SELF = Path(__file__).resolve().parent
TESTS_DIR = SELF.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from isolation import (  # noqa: E402
    SERVER_EXE_REL,
    IsolationError,
    _raw_abs_no_symlinks,
    is_within,
    require_private_evidence,
    require_private_game,
    require_sandbox_roots,
    require_under,
    scan_tree_no_links,
    sha256_file,
)

DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PLAN_KEYS = {"scenario", "role", "private_roots", "exe", "cwd", "staged_dist",
             "argv", "env"}
GDB_ROLE = "server_gdb_diag"
GDB_BIN = "/usr/bin/gdb"
GDB_ENV_PATH = "/usr/bin:/bin"
GDB_ENV_KEYS = {
    "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
    "PATH", "LANG", "LC_ALL", "TERM", "DEBUGINFOD_URLS",
    "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
}
GDB_INIT_LINES = (
    "set pagination off",
    "set confirm off",
    "set startup-with-shell off",
    "set debuginfod enabled off",
    "set debug-file-directory /nonexistent",
    "set auto-load gdb-scripts off",
    "set auto-load local-gdbinit off",
    "set auto-load python-scripts off",
    "set auto-load scripts-directory /nonexistent",
    "set auto-load safe-path /nonexistent",
    "set auto-load libthread-db off",
    "set index-cache enabled off",
    "set history save off",
    "set follow-fork-mode parent",
    "set detach-on-fork on",
    "set breakpoint pending on",
    "set disable-randomization off",
)
GDB_TRACE_PRINTF_RE = re.compile(
    r'^printf "GDB_TRACE seq=%d event=[A-Za-z0-9_]+ thread=%d pc=%p\\n", '
    r'\$ev_seq, \$_thread, \$pc$'
)
GDB_SCENARIO_RE = re.compile(r"^gdb_abort_[A-Za-z0-9][A-Za-z0-9_-]*$")
GDB_PROC_FD_MAPPING_RE = re.compile(r"^/proc/self/fd/[0-9]{1,4}$")
GDB_SYSROOT_REL = ("work", "gdb_sysroot")
SERVER_ENV = {
    "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR",
    "GAME_DIR", "DST_GAME_DIR", "KLEI_ROOT", "DS_LUAJIT_INJECTOR",
    "DS_LUAJIT_INJECTOR_DIR", "DS_LUAJIT_PLUGIN_DIR", "LD_PRELOAD",
    "LD_LIBRARY_PATH", "PATH", "LANG", "LC_ALL", "TERM", "log_level",
}
OPTIONAL_SERVER_ENV = {"log_level"}
STATE_PATH_ENV = {
    "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR",
    "KLEI_ROOT",
}
FILE_ENV = {"DS_LUAJIT_INJECTOR", "LD_PRELOAD"}
CLUSTER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
SAFE_SHARD = "Master"
SAFE_CONF_DIR = "DoNotStarveTogether"
STEAM_DRIFT_SECTIONS = {
    "steam_home_top_level",
    "steam_install_logs_full",
    "steam_install_userdata_full",
    "steam_install_config_full",
    "steam_appworkshop_322330",
    "acf_parsed",
}


def _plan_walk_error(error: OSError) -> None:
    raise IsolationError(f"preflight walk error at {error.filename!r}: {error.strerror or error}") from error


def _add_protected_node(nodes: dict[tuple[int, int], dict], devino, *, path,
                        section: str, kind: str, role: str) -> None:
    if not (isinstance(devino, tuple) and len(devino) == 2
            and all(isinstance(v, int) for v in devino)):
        return
    node_path = path if isinstance(path, str) and path else None
    key = (node_path, section, kind, role)
    nodes.setdefault(devino, {})[key] = {
        "dev": devino[0],
        "ino": devino[1],
        "path": node_path,
        "section": section,
        "kind": kind if isinstance(kind, str) else "unknown",
        "role": role,
        "driftable_steam": section in STEAM_DRIFT_SECTIONS,
    }


def _add_meta_node(nodes, meta, *, section: str, path=None, role: str = "self",
                   handled: set[int] | None = None) -> None:
    if not isinstance(meta, dict):
        return
    if handled is not None:
        handled.add(id(meta))
    path_value = path if isinstance(path, str) and path else (
        meta.get("realpath") if isinstance(meta.get("realpath"), str)
        else meta.get("path") if isinstance(meta.get("path"), str) else None
    )
    dev, ino = meta.get("dev"), meta.get("ino")
    if isinstance(dev, int) and isinstance(ino, int):
        _add_protected_node(nodes, (dev, ino), path=path_value,
                            section=section, kind=meta.get("kind", "unknown"), role=role)
    tdev, tino = meta.get("target_dev"), meta.get("target_ino")
    if isinstance(tdev, int) and isinstance(tino, int):
        _add_protected_node(nodes, (tdev, tino),
                            path=meta.get("realpath") or meta.get("link_target"),
                            section=section,
                            kind=meta.get("target_kind", "unknown"), role="target")


def _collect_protected_node_index(data: dict) -> dict[tuple[int, int], list[dict]]:
    nodes: dict[tuple[int, int], dict] = {}
    handled: set[int] = set()
    for section_name, section in sorted(data.get("sections", {}).items()):
        if not isinstance(section, dict):
            continue
        root = section.get("root")
        root_real = None
        if isinstance(root, dict):
            root_real = root.get("realpath") or root.get("path")
            _add_meta_node(nodes, root, section=section_name,
                           path=root_real, role="root", handled=handled)
        entries = section.get("entries")
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                handled.add(id(entry))
                rel = entry.get("path")
                abs_path = None
                if isinstance(rel, str) and isinstance(root_real, str) and root_real:
                    abs_path = os.path.abspath(os.path.join(root_real, rel))
                else:
                    abs_path = (entry.get("realpath") or entry.get("link_target")
                                or rel)
                dev, ino = entry.get("dev"), entry.get("ino")
                if isinstance(dev, int) and isinstance(ino, int):
                    _add_protected_node(
                        nodes, (dev, ino), path=abs_path, section=section_name,
                        kind=entry.get("kind", "unknown"), role="self")
                tdev, tino = entry.get("target_dev"), entry.get("target_ino")
                if isinstance(tdev, int) and isinstance(tino, int):
                    _add_protected_node(
                        nodes, (tdev, tino),
                        path=entry.get("realpath") or entry.get("link_target"),
                        section=section_name,
                        kind=entry.get("target_kind", "unknown"), role="target")
        meta = section.get("meta")
        if isinstance(meta, dict):
            _add_meta_node(nodes, meta, section=section_name, handled=handled)
    for key, value in sorted(data.get("paths", {}).items()):
        if isinstance(value, dict):
            handled.add(id(value))
            path_value = value.get("path") or value.get("realpath")
            _add_meta_node(nodes, value, section=f"paths:{key}", path=path_value,
                           handled=handled)
            if isinstance(value.get("meta"), dict):
                _add_meta_node(nodes, value["meta"], section=f"paths:{key}",
                               path=path_value, handled=handled)
        elif isinstance(value, str):
            # A path string carries no inode metadata; keep it for root checks.
            pass

    # Fail closed for any inode-like metadata shape we did not classify above:
    # unknown snapshot nodes are static protected nodes, never stale Steam nodes.
    def fallback(value) -> None:
        if isinstance(value, dict):
            unexplained = id(value) not in handled
            dev, ino = value.get("dev"), value.get("ino")
            if unexplained and isinstance(dev, int) and isinstance(ino, int):
                _add_protected_node(
                    nodes, (dev, ino),
                    path=value.get("path") or value.get("realpath"),
                    section="unclassified", kind=value.get("kind", "unknown"),
                    role="unknown")
            tdev, tino = value.get("target_dev"), value.get("target_ino")
            if unexplained and isinstance(tdev, int) and isinstance(tino, int):
                _add_protected_node(
                    nodes, (tdev, tino),
                    path=value.get("realpath") or value.get("link_target"),
                    section="unclassified",
                    kind=value.get("target_kind", "unknown"), role="target")
            for nested in value.values():
                fallback(nested)
        elif isinstance(value, list):
            for nested in value:
                fallback(nested)

    fallback(data.get("sections", {}))
    for value in data.get("paths", {}).values():
        fallback(value)
    return {devino: list(entries.values()) for devino, entries in nodes.items()}


def load_protected_snapshot(
        path: Path | str) -> tuple[set[tuple[int, int]], list[str], dict,
                                   dict[tuple[int, int], list[dict]]]:
    snapshot_path = _raw_abs_no_symlinks(path, "protected snapshot")
    if not snapshot_path.is_file() or snapshot_path.is_symlink():
        raise IsolationError(f"protected snapshot missing or symlink: {snapshot_path}")
    st = snapshot_path.lstat()
    if st.st_nlink != 1:
        raise IsolationError(f"protected snapshot must be single-linked: {snapshot_path}")
    try:
        data = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise IsolationError(f"cannot parse protected snapshot {snapshot_path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != 2:
        raise IsolationError("protected snapshot must be schema 2")
    if data.get("completed") is not True or data.get("errors") != []:
        raise IsolationError("protected snapshot is incomplete or has recorded errors")
    for name, section in data.get("sections", {}).items():
        if isinstance(section, dict):
            if section.get("completed") is False or section.get("truncated") is True:
                raise IsolationError(f"protected snapshot section incomplete: {name}")
    protected_nodes = _collect_protected_node_index(data)
    inodes = set(protected_nodes)
    roots: set[str] = set()
    for value in data.get("paths", {}).values():
        if isinstance(value, dict):
            for key in ("path", "realpath"):
                if isinstance(value.get(key), str) and value[key]:
                    roots.add(os.path.realpath(value[key]))
        elif isinstance(value, str) and value:
            roots.add(os.path.realpath(value))
    if not inodes:
        raise IsolationError("protected snapshot has no inode metadata")
    if not roots:
        raise IsolationError("protected snapshot has no protected root paths")
    return inodes, sorted(roots), data, protected_nodes


def _protected_scope_roots(snapshot: dict) -> list[str]:
    roots: list[str] = []

    def add(raw) -> None:
        if not isinstance(raw, str) or not raw:
            return
        if not os.path.isabs(raw) or ".." in Path(raw).parts:
            raise IsolationError(f"protected scope root is not a safe absolute path: {raw!r}")
        if raw not in roots:
            roots.append(raw)

    for value in snapshot.get("paths", {}).values():
        if isinstance(value, str):
            add(value)
        elif isinstance(value, dict):
            add(value.get("path"))
            add(value.get("realpath"))
    for section in snapshot.get("sections", {}).values():
        if isinstance(section, dict) and isinstance(section.get("root"), dict):
            add(section["root"].get("realpath"))
            add(section["root"].get("path"))
    if not roots:
        raise IsolationError("protected scope has no roots")
    return roots


def _scan_current_protected_scope(snapshot: dict, target_inode: tuple[int, int]) -> dict:
    roots = _protected_scope_roots(snapshot)
    counts = {"entries": 0, "files": 0, "dirs": 0, "symlinks": 0, "target_refs": 0}
    referenced_by: str | None = None
    scanned_roots: list[str] = []
    scanned_dirs: set[str] = set()

    def record(st: os.stat_result, path: str, *, target: bool = False) -> None:
        nonlocal referenced_by
        if target:
            counts["target_refs"] += 1
        else:
            counts["entries"] += 1
            if stat.S_ISLNK(st.st_mode):
                counts["symlinks"] += 1
            elif stat.S_ISDIR(st.st_mode):
                counts["dirs"] += 1
            elif stat.S_ISREG(st.st_mode):
                counts["files"] += 1
        if (st.st_dev, st.st_ino) == target_inode and referenced_by is None:
            referenced_by = path

    def scan_dir(path: Path) -> None:
        canonical = os.path.realpath(path)
        if canonical in scanned_dirs:
            return
        scanned_dirs.add(canonical)
        try:
            root_st = os.lstat(path)
        except OSError as exc:
            raise IsolationError(f"protected scope lstat failed at {path}: {exc}") from exc
        record(root_st, str(path))
        if not stat.S_ISDIR(root_st.st_mode):
            return
        for dirpath, dirnames, filenames in os.walk(
                path, followlinks=False, onerror=_plan_walk_error):
            dirnames.sort()
            filenames.sort()
            for name in dirnames + filenames:
                child = Path(dirpath) / name
                try:
                    cst = os.lstat(child)
                except OSError as exc:
                    raise IsolationError(
                        f"protected scope lstat failed at {child}: {exc}") from exc
                record(cst, str(child))
                if stat.S_ISLNK(cst.st_mode):
                    try:
                        tst = os.stat(child)
                    except FileNotFoundError:
                        # Existing protected scope contains broken symlinks.
                        pass
                    except OSError as exc:
                        raise IsolationError(
                            f"protected scope symlink stat failed at {child}: {exc}") from exc
                    else:
                        record(tst, f"{child}->target", target=True)

    for raw_root in roots:
        root = Path(raw_root)
        scanned_roots.append(raw_root)
        try:
            root_st = os.lstat(root)
        except FileNotFoundError as exc:
            raise IsolationError(f"protected scope root missing: {root}") from exc
        except OSError as exc:
            raise IsolationError(f"protected scope root lstat failed: {root}: {exc}") from exc
        record(root_st, str(root))
        if stat.S_ISLNK(root_st.st_mode):
            try:
                target_st = os.stat(root)
            except OSError as exc:
                raise IsolationError(f"protected scope symlink root target failed: {root}: {exc}") from exc
            record(target_st, f"{root}->target", target=True)
            if stat.S_ISDIR(target_st.st_mode):
                scan_dir(Path(os.path.realpath(root)))
        elif stat.S_ISDIR(root_st.st_mode):
            scan_dir(root)
    return {
        "roots": scanned_roots,
        "entries": counts["entries"],
        "files": counts["files"],
        "dirs": counts["dirs"],
        "symlinks": counts["symlinks"],
        "target_refs": counts["target_refs"],
        "inode_referenced": referenced_by is not None,
        "referenced_by": referenced_by,
    }


def _check_original_path_replaced(node: dict, devino: tuple[int, int]) -> dict:
    path = node.get("path")
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        return {"path": path, "replaced": False,
                "error": "insufficient evidence: protected node lacks a safe original path"}
    try:
        checked = _raw_abs_no_symlinks(path, "protected node path")
    except IsolationError as exc:
        return {"path": path, "replaced": False, "error": str(exc)}
    try:
        st = checked.lstat()
    except FileNotFoundError:
        return {"path": path, "replaced": True, "state": "missing"}
    except OSError as exc:
        return {"path": path, "replaced": False,
                "error": f"original protected path lstat failed: {exc}"}
    same = (st.st_dev, st.st_ino) == devino
    return {
        "path": path,
        "replaced": not same,
        "state": "exists",
        "current_dev": st.st_dev,
        "current_ino": st.st_ino,
        "current_kind": (
            "symlink" if stat.S_ISLNK(st.st_mode) else
            "dir" if stat.S_ISDIR(st.st_mode) else
            "file" if stat.S_ISREG(st.st_mode) else "other"
        ),
    }


class ProtectedInodePolicy:
    """Allow only proven stale (replaced) driftable Steam nodes.

    Static protected nodes, real shared inodes, unreplaced original paths,
    incomplete evidence, protected-scope traversal failures, and any current
    protected-scope reference to the inode are rejected fail-closed.
    """

    def __init__(self, protected_nodes: dict[tuple[int, int], list[dict]],
                 snapshot: dict) -> None:
        self.nodes = protected_nodes
        self.snapshot = snapshot
        self.cache: dict[tuple[int, int], dict] = {}
        self.diagnostics: list[dict] = []

    def _resolve(self, devino: tuple[int, int]) -> dict:
        matched = self.nodes.get(devino, [])
        diagnostic: dict = {
            "inode": f"{devino[0]}:{devino[1]}",
            "dev": devino[0],
            "ino": devino[1],
            "decision": "rejected",
            "reason": "",
            "error": "",
            "matched_nodes": matched,
        }
        if not matched:
            diagnostic["reason"] = "no_protected_node_metadata"
            diagnostic["error"] = "shares inode with protected host (no node metadata)"
            return diagnostic
        static = [node for node in matched if not node.get("driftable_steam")]
        if static:
            diagnostic["reason"] = "static_protected_node_conflict"
            diagnostic["error"] = (
                "shares inode with static protected host node "
                + ", ".join(sorted({f"{n['section']}:{n['path']}" for n in static})))
            return diagnostic
        path_checks: list[dict] = []
        for node in matched:
            check = _check_original_path_replaced(node, devino)
            path_checks.append(check)
            if not check.get("replaced"):
                diagnostic["original_path_checks"] = path_checks
                diagnostic["reason"] = "original_path_not_replaced"
                diagnostic["error"] = (
                    "shares inode with driftable Steam node whose original path is not "
                    f"replaced or evidence is incomplete: {check}")
                return diagnostic
        diagnostic["original_path_checks"] = path_checks
        try:
            scan = _scan_current_protected_scope(self.snapshot, devino)
        except (IsolationError, OSError) as exc:
            diagnostic["reason"] = "protected_scope_scan_failed"
            diagnostic["error"] = f"shares inode with protected host; protected scope rescan failed: {exc}"
            return diagnostic
        diagnostic["protected_scope_scan"] = scan
        if scan.get("inode_referenced"):
            diagnostic["reason"] = "inode_still_referenced"
            diagnostic["error"] = (
                "shares inode with protected host; inode still referenced by current "
                f"protected scope at {scan.get('referenced_by')}")
            return diagnostic
        diagnostic["decision"] = "allowed_stale_steam_inode_reuse"
        diagnostic["reason"] = (
            "driftable Steam original paths replaced and current protected "
            "scope does not reference inode")
        return diagnostic

    def resolve(self, devino: tuple[int, int]) -> dict:
        diagnostic = self.cache.get(devino)
        if diagnostic is None:
            diagnostic = self._resolve(devino)
            self.cache[devino] = diagnostic
            self.diagnostics.append(diagnostic)
        return diagnostic

    def check(self, path: Path, st: os.stat_result, label: str) -> None:
        devino = (st.st_dev, st.st_ino)
        if devino not in self.nodes:
            return
        diagnostic = self.resolve(devino)
        if diagnostic["decision"] != "allowed_stale_steam_inode_reuse":
            raise IsolationError(
                f"{label}: {diagnostic['error']} at {path} (inode {devino[0]}:{devino[1]})")


def _count_files_tree(root: Path, policy: ProtectedInodePolicy, label: str,
                      allowed_roots: list[Path]) -> int:
    root_checked = _raw_abs_no_symlinks(root, label)
    if not root_checked.is_dir():
        raise IsolationError(f"{label}: missing real directory: {root_checked}")
    rst = root_checked.lstat()
    if stat.S_ISLNK(rst.st_mode):
        raise IsolationError(f"{label}: root is a symlink: {root_checked}")
    policy.check(root_checked, rst, label)
    files = 0
    for dirpath, dirnames, filenames in os.walk(
            root_checked, followlinks=False, onerror=_plan_walk_error):
        dirnames.sort()
        filenames.sort()
        for name in dirnames + filenames:
            child = Path(dirpath) / name
            try:
                cst = child.lstat()
            except OSError as exc:
                raise IsolationError(f"{label}: lstat failed at {child}: {exc}") from exc
            if stat.S_ISLNK(cst.st_mode):
                raise IsolationError(f"{label}: symlink forbidden inside tree: {child}")
            if not any(is_within(child, allowed) for allowed in allowed_roots):
                raise IsolationError(f"{label}: path outside private roots: {child}")
            policy.check(child, cst, label)
            if stat.S_ISREG(cst.st_mode):
                if cst.st_nlink != 1:
                    raise IsolationError(
                        f"{label}: hardlink forbidden (nlink={cst.st_nlink}): {child}")
                files += 1
            elif stat.S_ISDIR(cst.st_mode):
                pass
            else:
                raise IsolationError(f"{label}: special file forbidden: {child}")
    return files


def _check_value_not_protected(value: str, protected_roots: list[str], label: str,
                               errors: list[str]) -> None:
    for root in protected_roots:
        if root and root in value:
            errors.append(f"{label} references protected host path {root}: {value!r}")


def _check_private_dir(raw: str, label: str, roots: list[Path], errors: list[str]) -> Path | None:
    try:
        p = _raw_abs_no_symlinks(raw, label)
    except IsolationError as exc:
        errors.append(str(exc))
        return None
    if not p.is_absolute():
        errors.append(f"{label} must be absolute: {raw!r}")
        return None
    if not p.is_dir() or p.is_symlink():
        errors.append(f"{label} missing real directory: {p}")
        return None
    if not any(is_within(p, root) for root in roots):
        errors.append(f"{label} outside private roots: {p}")
        return None
    return p


def _read_gdb_regular_file(path: Path, *, outdir: Path, label: str,
                           errors: list[str]) -> str | None:
    try:
        checked = _raw_abs_no_symlinks(path, label)
    except IsolationError as exc:
        errors.append(str(exc))
        return None
    try:
        require_under(checked, outdir, label, must_exist="file")
    except IsolationError as exc:
        errors.append(str(exc))
        return None
    st = checked.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        errors.append(f"{label} must be a regular non-symlink file: {checked}")
        return None
    if st.st_nlink != 1:
        errors.append(f"{label} must be single-linked: {checked}")
        return None
    try:
        return checked.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        errors.append(f"{label} cannot be read as UTF-8: {checked}: {exc}")
        return None


def _audit_gdb_commands(text: str, plan_env: dict[str, str],
                        errors: list[str]) -> dict:
    """Closed-grammar audit of the setup-only GDB command file."""
    set_env: dict[str, str] = {}
    unset_env: set[str] = set()
    breaks = 0
    commands_blocks = 0
    in_commands = False
    trace_printfs = 0
    handles: dict[str, str] = {}
    has_seq_init = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if in_commands:
            if line == "end":
                in_commands = False
                continue
            if line in ("silent", "set $ev_seq = $ev_seq + 1", "continue"):
                if line == "continue":
                    pass
                continue
            if re.fullmatch(r"bt(?: \d{1,3})?", line):
                continue
            if GDB_TRACE_PRINTF_RE.match(line):
                trace_printfs += 1
                continue
            errors.append(f"gdb breakpoint command not allowlisted: {line!r}")
            continue
        if line.startswith("set environment "):
            rest = line[len("set environment "):]
            if "=" not in rest:
                errors.append(f"gdb command malformed set environment: {line!r}")
                continue
            key, value = rest.split("=", 1)
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                errors.append(f"gdb command invalid env key: {key!r}")
            elif key not in plan_env:
                errors.append(f"gdb command sets env key outside plan: {key!r}")
            elif value != plan_env[key]:
                errors.append(
                    f"gdb command env {key}={value!r} != gated plan {plan_env[key]!r}")
            elif key in set_env:
                errors.append(f"gdb command duplicate set environment: {key!r}")
            else:
                set_env[key] = value
            continue
        if line.startswith("unset environment "):
            key = line[len("unset environment "):]
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                errors.append(f"gdb command malformed unset environment: {line!r}")
            elif key not in (GDB_ENV_KEYS | {"LINES", "COLUMNS"}):
                errors.append(f"gdb command unsets non-allowlisted env key: {key!r}")
            elif key in plan_env:
                errors.append(f"gdb command unsets gated plan env key: {key!r}")
            elif key in unset_env:
                errors.append(f"gdb command duplicate unset environment: {key!r}")
            else:
                unset_env.add(key)
            continue
        if line == "set $ev_seq = 0":
            has_seq_init = True
            continue
        if re.fullmatch(r"break '[^'\r\n]+'", line):
            breaks += 1
            continue
        if line == "commands":
            if commands_blocks >= breaks:
                errors.append("gdb command 'commands' without a preceding breakpoint")
            commands_blocks += 1
            in_commands = True
            continue
        if line == "end":
            errors.append("gdb command 'end' outside commands block")
            continue
        handle_match = re.fullmatch(
            r"handle (SIGABRT|SIGSEGV|SIGBUS|SIGILL|SIGFPE) stop print nopass",
            line)
        if handle_match:
            sig = handle_match.group(1)
            if sig in handles:
                errors.append(f"gdb command duplicate handle: {sig}")
            handles[sig] = "fatal"
            continue
        handle_match = re.fullmatch(
            r"handle (SIGPIPE|SIGUSR1|SIGUSR2) nostop noprint pass", line)
        if handle_match:
            sig = handle_match.group(1)
            if sig in handles:
                errors.append(f"gdb command duplicate handle: {sig}")
            handles[sig] = "pass"
            continue
        errors.append(f"gdb setup command line not allowlisted: {line!r}")
    if in_commands:
        errors.append("gdb commands block not closed")
    expected_unsets = (GDB_ENV_KEYS | {"LINES", "COLUMNS"}) - set(plan_env)
    if set(set_env) != set(plan_env):
        errors.append(
            "gdb command env bijection failed: set="
            f"{sorted(set_env)} expected={sorted(plan_env)}")
    if unset_env != expected_unsets:
        errors.append(
            "gdb command env unset bijection failed: unset="
            f"{sorted(unset_env)} expected={sorted(expected_unsets)}")
    if not has_seq_init:
        errors.append("gdb setup lacks set $ev_seq = 0")
    if not breaks:
        errors.append("gdb setup file has no breakpoint definitions")
    if commands_blocks != breaks:
        errors.append(
            f"gdb setup breakpoint/commands count mismatch: breaks={breaks} "
            f"commands={commands_blocks}")
    if trace_printfs != breaks or trace_printfs == 0:
        errors.append(
            f"gdb setup GDB_TRACE printf count {trace_printfs} != breaks {breaks}")
    required_fatal = {"SIGABRT", "SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE"}
    required_pass = {"SIGPIPE", "SIGUSR1", "SIGUSR2"}
    if {k for k, v in handles.items() if v == "fatal"} != required_fatal:
        errors.append("gdb setup missing required fatal signal handlers")
    if {k for k, v in handles.items() if v == "pass"} != required_pass:
        errors.append("gdb setup missing required non-fatal signal handlers")
    return {
        "set_env_keys": sorted(set_env),
        "unset_env_keys": sorted(unset_env),
        "breakpoint_count": breaks,
        "commands_blocks": commands_blocks,
        "trace_printf_count": trace_printfs,
        "handled_signals": sorted(handles),
    }


def gdb_init_lines(sysroot: Path) -> tuple[str, ...]:
    return GDB_INIT_LINES + (f"set sysroot {sysroot}",)


def _validate_gdb_sysroot_mapping(mapping, *, sysroot: Path, staged: Path | None,
                                  errors: list[str]) -> dict:
    result: dict = {}
    if not isinstance(mapping, dict) or not mapping:
        errors.append("gdb sysroot_mapping must be a non-empty object")
        return result
    declared_names: set[str] = set()
    for guest in sorted(mapping):
        if not isinstance(guest, str) or not GDB_PROC_FD_MAPPING_RE.match(guest):
            errors.append(f"gdb sysroot_mapping key must match {GDB_PROC_FD_MAPPING_RE.pattern}: {guest!r}")
            continue
        entry = mapping[guest]
        if not isinstance(entry, dict) or set(entry) != {"staged_rel", "sha256"}:
            errors.append(f"gdb sysroot_mapping[{guest}] must contain exactly staged_rel/sha256")
            continue
        staged_rel = entry.get("staged_rel")
        digest = entry.get("sha256")
        if (not isinstance(staged_rel, str) or not staged_rel
                or staged_rel.startswith("/") or ".." in Path(staged_rel).parts):
            errors.append(f"gdb sysroot_mapping[{guest}] invalid staged_rel: {staged_rel!r}")
            continue
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append(f"gdb sysroot_mapping[{guest}] invalid sha256: {digest!r}")
            continue
        declared_names.add(guest.rsplit("/", 1)[1])
        if staged is None:
            errors.append(f"gdb sysroot_mapping[{guest}] has no validated staged_dist")
            continue
        try:
            src = require_under(staged / staged_rel, staged,
                                f"gdb sysroot mapping source {guest}", must_exist="file")
            src = _raw_abs_no_symlinks(src, f"gdb sysroot mapping source {guest}")
            sst = src.lstat()
            if not stat.S_ISREG(sst.st_mode) or stat.S_ISLNK(sst.st_mode) or sst.st_nlink != 1:
                errors.append(f"gdb sysroot mapping source must be regular single-link: {src}")
            elif sha256_file(src) != digest:
                errors.append(f"gdb sysroot mapping source hash mismatch: {src}")
        except (IsolationError, OSError) as exc:
            errors.append(f"gdb sysroot mapping source invalid for {guest}: {exc}")
        try:
            dest = _raw_abs_no_symlinks(sysroot / guest.lstrip("/"),
                                        f"gdb sysroot mapping target {guest}")
            require_under(dest, sysroot, f"gdb sysroot mapping target {guest}",
                          must_exist="file")
            dst = dest.lstat()
            if not stat.S_ISREG(dst.st_mode) or stat.S_ISLNK(dst.st_mode) or dst.st_nlink != 1:
                errors.append(f"gdb sysroot mapping target must be regular single-link: {dest}")
            elif sha256_file(dest) != digest:
                errors.append(f"gdb sysroot mapping target hash mismatch: {dest}")
        except (IsolationError, OSError) as exc:
            errors.append(f"gdb sysroot mapping target invalid for {guest}: {exc}")
        result[guest] = entry
    fd_dir = sysroot / "proc" / "self" / "fd"
    if not fd_dir.is_dir() or fd_dir.is_symlink():
        errors.append(f"gdb sysroot missing proc/self/fd directory: {fd_dir}")
    else:
        try:
            actual_names = sorted(p.name for p in fd_dir.iterdir())
        except OSError as exc:
            errors.append(f"gdb sysroot proc/self/fd unreadable: {exc}")
        else:
            if actual_names != sorted(declared_names):
                errors.append(
                    f"gdb sysroot proc/self/fd entries {actual_names} != declared {sorted(declared_names)}")
    return result


def _validate_gdb_plan(plan: dict, *, game: Path, evidence: Path, staged: Path | None,
                       allowed_roots: list[Path], inode_policy: ProtectedInodePolicy,
                       protected_roots: list[str], errors: list[str]) -> dict:
    gdb = plan.get("gdb")
    if not isinstance(gdb, dict):
        errors.append("server_gdb_diag plan requires gdb object")
        return {}
    required_keys = {"strategy", "binary", "cwd", "argv", "env", "home", "tmpdir",
                     "outdir", "init_file", "command_file", "sysroot",
                     "sysroot_mapping"}
    for key in sorted(required_keys - set(gdb)):
        errors.append(f"gdb plan missing key: {key}")
    for key in sorted(set(gdb) - required_keys):
        errors.append(f"gdb plan has unknown key: {key}")
    if any(not isinstance(gdb.get(k), str) for k in (
            "strategy", "binary", "cwd", "outdir", "home", "tmpdir",
            "init_file", "command_file", "sysroot")):
        errors.append(
            "gdb strategy/binary/cwd/outdir/home/tmpdir/init_file/command_file/sysroot must be strings")
        return {}
    if gdb.get("strategy") != "interactive_starti_stdin":
        errors.append(
            "gdb strategy must be interactive_starti_stdin (pre-exec starti approval)")
    if not GDB_SCENARIO_RE.match(str(plan.get("scenario", ""))):
        errors.append(
            "server_gdb_diag scenario must be dedicated gdb_abort_* key, got "
            f"{plan.get('scenario')!r}")
    binary = gdb["binary"]
    if binary != GDB_BIN:
        errors.append(f"gdb binary must be exactly {GDB_BIN}: {binary!r}")
    try:
        checked_bin = _raw_abs_no_symlinks(binary, "gdb binary")
        bst = checked_bin.lstat()
        if not stat.S_ISREG(bst.st_mode) or stat.S_ISLNK(bst.st_mode):
            errors.append(f"gdb binary is not a regular non-symlink ELF: {checked_bin}")
        elif bst.st_nlink != 1:
            errors.append(f"gdb binary must be single-linked: {checked_bin}")
        elif not (bst.st_mode & 0o111):
            errors.append(f"gdb binary is not executable: {checked_bin}")
        elif checked_bin.read_bytes()[:4] != b"\x7fELF":
            errors.append(f"gdb binary is not an ELF: {checked_bin}")
    except (IsolationError, OSError) as exc:
        errors.append(f"gdb binary invalid: {exc}")
        checked_bin = None
    outdir: Path | None = None
    outdir_raw = gdb["outdir"]
    gdb_abort_root = evidence / "logs" / "gdb_abort"
    try:
        outdir_candidate = _raw_abs_no_symlinks(outdir_raw, "gdb outdir")
        if outdir_candidate.parent != gdb_abort_root:
            errors.append(
                f"gdb outdir must be directly under {gdb_abort_root}: {outdir_candidate}")
        require_under(outdir_candidate, evidence, "gdb outdir", must_exist="dir")
        if staged is not None and (is_within(outdir_candidate, staged) or is_within(staged, outdir_candidate)):
            errors.append(f"gdb outdir overlaps staged distribution: {outdir_candidate}")
        outdir = outdir_candidate
    except IsolationError as exc:
        errors.append(str(exc))
    if outdir is None:
        return {}
    scenario = str(plan.get("scenario", ""))
    expected_sysroot = evidence / GDB_SYSROOT_REL[0] / GDB_SYSROOT_REL[1] / scenario
    sysroot: Path | None = None
    if gdb["sysroot"] != str(expected_sysroot):
        errors.append(f"gdb sysroot must be {expected_sysroot}: {gdb['sysroot']!r}")
    try:
        sysroot = _raw_abs_no_symlinks(gdb["sysroot"], "gdb sysroot")
        require_under(sysroot, evidence, "gdb sysroot", must_exist="dir")
        if is_within(sysroot, game):
            errors.append(f"gdb sysroot must not be inside private game: {sysroot}")
        if staged is not None and (is_within(sysroot, staged) or is_within(staged, sysroot)):
            errors.append(f"gdb sysroot overlaps staged distribution: {sysroot}")
        if is_within(sysroot, outdir) or is_within(outdir, sysroot):
            errors.append(f"gdb sysroot overlaps gdb outdir: {sysroot}")
        scan_tree_no_links(sysroot, "gdb sysroot")
    except (IsolationError, OSError) as exc:
        errors.append(f"gdb sysroot invalid: {exc}")
        sysroot = None
    expected_home = outdir / "gdb-home"
    expected_tmp = outdir / "gdb-tmp"
    if gdb["home"] != str(expected_home):
        errors.append(f"gdb home must be {expected_home}: {gdb['home']!r}")
    if gdb["tmpdir"] != str(expected_tmp):
        errors.append(f"gdb tmpdir must be {expected_tmp}: {gdb['tmpdir']!r}")
    for label, path in (
        ("gdb home", expected_home),
        ("gdb tmpdir", expected_tmp),
        ("gdb home config", expected_home / ".config"),
        ("gdb home cache", expected_home / ".cache"),
        ("gdb home data", expected_home / ".local" / "share"),
    ):
        try:
            checked = _raw_abs_no_symlinks(path, label)
            require_under(checked, outdir, label, must_exist="dir")
            if checked.is_symlink() or not checked.is_dir():
                errors.append(f"{label} must be a real directory: {checked}")
        except IsolationError as exc:
            errors.append(str(exc))
    expected_env = {
        "HOME": str(expected_home),
        "TMPDIR": str(expected_tmp),
        "XDG_CONFIG_HOME": str(expected_home / ".config"),
        "XDG_DATA_HOME": str(expected_home / ".local" / "share"),
        "XDG_CACHE_HOME": str(expected_home / ".cache"),
        "PATH": GDB_ENV_PATH,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "DEBUGINFOD_URLS": "",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    gdb_env = gdb.get("env")
    if not isinstance(gdb_env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in gdb_env.items()):
        errors.append("gdb env must be a string-to-string map")
    else:
        for key in sorted(set(gdb_env) - GDB_ENV_KEYS):
            errors.append(f"gdb env key not allowlisted: {key}")
        for key in sorted(GDB_ENV_KEYS - set(gdb_env)):
            errors.append(f"gdb env missing required key: {key}")
        for key in sorted(GDB_ENV_KEYS & set(gdb_env)):
            if gdb_env[key] != expected_env[key]:
                errors.append(
                    f"gdb env {key}={gdb_env[key]!r}, expected {expected_env[key]!r}")
    init_file = outdir / "gdb_init.txt"
    command_file = outdir / "gdb_commands.txt"
    if gdb["init_file"] != str(init_file):
        errors.append(f"gdb init_file must be {init_file}: {gdb['init_file']!r}")
    if gdb["command_file"] != str(command_file):
        errors.append(f"gdb command_file must be {command_file}: {gdb['command_file']!r}")
    init_text = _read_gdb_regular_file(init_file, outdir=outdir,
                                       label="gdb init file", errors=errors)
    command_text = _read_gdb_regular_file(command_file, outdir=outdir,
                                          label="gdb command file", errors=errors)
    if init_text is not None:
        expected_init = "\n".join(gdb_init_lines(expected_sysroot)) + "\n"
        if init_text != expected_init:
            errors.append("gdb init file content does not match exact pre-load hardening set")
    sysroot_mapping: dict = {}
    if sysroot is not None:
        sysroot_mapping = _validate_gdb_sysroot_mapping(
            gdb.get("sysroot_mapping"), sysroot=sysroot, staged=staged, errors=errors)
    sysroot_files = 0
    if sysroot is not None:
        try:
            sysroot_files = _count_files_tree(
                sysroot, inode_policy, "gdb sysroot", allowed_roots)
        except IsolationError as exc:
            errors.append(str(exc))
    else:
        errors.append("gdb sysroot_mapping cannot be validated without sysroot")
    plan_env = plan.get("env")
    command_audit: dict = {}
    if command_text is not None:
        if not isinstance(plan_env, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in plan_env.items()):
            errors.append("cannot audit gdb commands without string plan env")
        else:
            for key, value in plan_env.items():
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                    errors.append(f"server plan env key unsafe for gdb command file: {key!r}")
                if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
                    errors.append(
                        f"server plan env {key} contains whitespace/control chars: {value!r}")
            command_audit = _audit_gdb_commands(command_text, plan_env, errors)
    if gdb["cwd"] != plan.get("cwd"):
        errors.append(f"gdb cwd {gdb['cwd']!r} != plan cwd {plan.get('cwd')!r}")
    expected_argv = [
        GDB_BIN, "-q", "-nx", "-nh",
        "-ix", str(init_file), "-x", str(command_file),
        "--args", *plan.get("argv", []),
    ]
    if gdb.get("argv") != expected_argv:
        errors.append(
            "gdb argv must be exact -q -nx -nh -ix init -x setup "
            "--args <server argv> (interactive starti stdin control)")
    for key, value in sorted((gdb.get("env") or {}).items()) if isinstance(gdb.get("env"), dict) else []:
        if isinstance(value, str):
            _check_value_not_protected(value, protected_roots, f"gdb env {key}", errors)
    for value in gdb.get("argv", []) if isinstance(gdb.get("argv"), list) else []:
        if isinstance(value, str):
            _check_value_not_protected(value, protected_roots, "gdb argv", errors)
    for key in ("binary", "cwd", "outdir", "home", "tmpdir", "init_file",
                "command_file", "sysroot"):
        _check_value_not_protected(str(gdb.get(key)), protected_roots, f"gdb {key}", errors)
    try:
        files = _count_files_tree(outdir, inode_policy, "gdb output dir", allowed_roots)
    except IsolationError as exc:
        errors.append(str(exc))
        files = 0
    return {
        "binary": GDB_BIN,
        "binary_sha256": sha256_file(checked_bin) if checked_bin is not None and checked_bin.is_file() else None,
        "outdir": str(outdir),
        "init_file": str(init_file),
        "command_file": str(command_file),
        "init_sha256": sha256_file(init_file) if init_file.is_file() else None,
        "command_sha256": sha256_file(command_file) if command_file.is_file() else None,
        "command_audit": command_audit,
        "output_files": files,
        "sysroot": str(expected_sysroot),
        "sysroot_files": sysroot_files,
        "sysroot_mapping": sysroot_mapping,
    }


def verify_plan(plan_path: Path | str, protected_snapshot: Path | str) -> tuple[list[str], dict]:
    errors: list[str] = []
    info: dict = {}
    try:
        protected_inodes, protected_roots, snapshot, protected_nodes = load_protected_snapshot(
            protected_snapshot)
    except (IsolationError, OSError, ValueError) as exc:
        return [str(exc)], info
    inode_policy = ProtectedInodePolicy(protected_nodes, snapshot)
    try:
        plan_file = _raw_abs_no_symlinks(plan_path, "launch plan")
        if not plan_file.is_file() or plan_file.is_symlink():
            raise IsolationError(f"launch plan missing or symlink: {plan_file}")
        plan = json.loads(plan_file.read_text(encoding="utf-8"))
    except (IsolationError, OSError, ValueError) as exc:
        return [str(exc)], info
    if not isinstance(plan, dict):
        return ["launch plan is not a JSON object"], info
    role = plan.get("role")
    allowed_plan_keys = set(PLAN_KEYS)
    if role == GDB_ROLE:
        allowed_plan_keys.add("gdb")
    for key in sorted(allowed_plan_keys - set(plan)):
        errors.append(f"plan missing key: {key}")
    for key in sorted(set(plan) - allowed_plan_keys):
        errors.append(f"plan has unknown key: {key}")
    if errors:
        return errors, info
    if role not in ("server", GDB_ROLE):
        errors.append(
            "plan role must be server or server_gdb_diag "
            f"(host Steam/client roles forbidden): {role!r}")
        return errors, info
    private_roots = plan.get("private_roots")
    if not isinstance(private_roots, dict) or not isinstance(private_roots.get("game"), str) \
            or not isinstance(private_roots.get("evidence"), str):
        return ["plan lacks private_roots game/evidence paths"], info
    state_raw = private_roots.get("state")
    if state_raw is not None and not isinstance(state_raw, str):
        return ["plan private_roots.state must be a string"], info
    try:
        roots = require_sandbox_roots(
            private_roots["game"], private_roots["evidence"], state_raw)
    except (IsolationError, KeyError, OSError) as exc:
        return [str(exc)], info
    game: Path = roots["game"]
    evidence: Path = roots["evidence"]
    state: Path | None = roots["state"]
    markers = roots["markers"]
    evidence_marker = markers["evidence"]
    game_marker = markers["game"]
    dist_root = Path(evidence_marker["dist_root"])
    allowed_roots = [game, evidence] + ([state] if state is not None else [])
    info.update({"role": role, "scenario": plan.get("scenario"),
                 "game": str(game), "evidence": str(evidence),
                 "state": str(state) if state else None})

    exe_raw = plan.get("exe")
    cwd_raw = plan.get("cwd")
    staged_raw = plan.get("staged_dist")
    if not all(isinstance(value, str) for value in (exe_raw, cwd_raw, staged_raw)):
        return ["plan exe/cwd/staged_dist must be strings"], info
    exe_expected = game / SERVER_EXE_REL
    if exe_raw != str(exe_expected):
        errors.append(f"exe {exe_raw!r} != private server exe {exe_expected}")
    if cwd_raw != str(game / "bin64"):
        errors.append(f"cwd {cwd_raw!r} != private bin64 {game / 'bin64'}")
    try:
        exe = _raw_abs_no_symlinks(exe_raw, "exe")
        if not exe.is_file() or exe.is_symlink():
            errors.append(f"exe missing or symlink: {exe}")
        elif sha256_file(exe) != game_marker["exe_sha256"]["server"]:
            errors.append(f"exe hash mismatch: {exe}")
    except (IsolationError, KeyError) as exc:
        errors.append(str(exc))

    staged: Path | None = None
    try:
        staged = require_under(staged_raw, evidence, "staged_dist", must_exist="dir")
        scan_tree_no_links(staged, "staged_dist")
        lib = staged / "libInjector.so"
        preload = staged / "bin64" / "linux" / "lib64" / "libInjector.so"
        vm = staged / "deps" / "liblua51DS.so"
        for label, path, expected in (
            ("staged libInjector.so", lib, evidence_marker["dist_libInjector_sha256"]),
            ("staged preload stub", preload, evidence_marker["dist_preload_sha256"]),
        ):
            if not path.is_file() or path.is_symlink():
                errors.append(f"{label} missing or symlink: {path}")
            elif sha256_file(path) != expected:
                errors.append(f"{label} hash mismatch: {path}")
        if not vm.is_file() or vm.is_symlink():
            errors.append(f"staged VM library missing or symlink: {vm}")
    except IsolationError as exc:
        errors.append(str(exc))

    # Parse argv strictly.
    flags: dict[str, list[str]] = {}
    bare: list[str] = []
    original_argv = plan.get("argv")
    if not isinstance(original_argv, list) or not original_argv or \
            not all(isinstance(item, str) for item in original_argv):
        errors.append("argv must be a non-empty list of strings")
        argv: list[str] = []
    else:
        argv = original_argv
    if argv:
        if argv[0] != exe_raw:
            errors.append(f"argv[0] {argv[0]!r} != plan.exe {exe_raw!r}")
        index = 1
        while index < len(argv):
            token = argv[index]
            if token == "-offline":
                bare.append(token)
                index += 1
                continue
            if token in ("-persistent_storage_root", "-conf_dir", "-cluster", "-shard",
                         "-ugc_directory"):
                if index + 1 >= len(argv):
                    errors.append(f"missing value for argv flag {token}")
                    break
                flags.setdefault(token, []).append(argv[index + 1])
                index += 2
                continue
            errors.append(f"argv flag not allowlisted for private server: {token!r}")
            index += 1
    if len(bare) != 1 or "-offline" not in bare:
        errors.append(f"argv must contain exactly one -offline (got {bare!r})")
    required_flags = ("-persistent_storage_root", "-conf_dir", "-cluster", "-shard",
                      "-ugc_directory")
    for flag in required_flags:
        values = flags.get(flag, [])
        if len(values) != 1:
            errors.append(f"argv must contain exactly one {flag} (got {values!r})")
    for flag, values in flags.items():
        if len(values) != 1:
            errors.append(f"duplicate argv flag {flag}: {values!r}")

    persist_root: Path | None = None
    if len(flags.get("-conf_dir", [])) == 1:
        value = flags["-conf_dir"][0]
        if value != SAFE_CONF_DIR:
            errors.append(f"-conf_dir not allowlisted: {value!r}")
    cluster = None
    if len(flags.get("-cluster", [])) == 1:
        cluster = flags["-cluster"][0]
        if not CLUSTER_RE.match(cluster):
            errors.append(f"-cluster unsafe: {cluster!r}")
    if len(flags.get("-shard", [])) == 1 and flags["-shard"][0] != SAFE_SHARD:
        errors.append(f"-shard not {SAFE_SHARD}: {flags['-shard'][0]!r}")

    def forbidden_state_path(path: Path, label: str) -> None:
        if is_within(path, game):
            errors.append(f"{label} must not be inside private game: {path}")
        if staged is not None and (is_within(path, staged) or is_within(staged, path)):
            errors.append(f"{label} overlaps staged distribution: {path} vs {staged}")
        if is_within(path, dist_root) or is_within(dist_root, path):
            errors.append(f"{label} overlaps canonical distribution: {path} vs {dist_root}")

    if len(flags.get("-persistent_storage_root", [])) == 1:
        raw = flags["-persistent_storage_root"][0]
        persist_root = _check_private_dir(raw, "-persistent_storage_root", allowed_roots, errors)
        if persist_root is not None:
            forbidden_state_path(persist_root, "-persistent_storage_root")
            if cluster is not None:
                composed = os.path.abspath(str(persist_root / SAFE_CONF_DIR / cluster / SAFE_SHARD))
                try:
                    composed_checked = _raw_abs_no_symlinks(composed, "composed persist path")
                    if not is_within(composed_checked, persist_root) or composed_checked == persist_root:
                        errors.append(f"composed persist path escapes persist root: {composed_checked}")
                    if not composed_checked.is_dir():
                        errors.append(f"composed persist path missing: {composed_checked}")
                except IsolationError as exc:
                    errors.append(str(exc))
    ugc_root: Path | None = None
    if len(flags.get("-ugc_directory", [])) == 1:
        raw = flags["-ugc_directory"][0]
        ugc_root = _check_private_dir(raw, "-ugc_directory", allowed_roots, errors)
        if ugc_root is not None:
            forbidden_state_path(ugc_root, "-ugc_directory")
            try:
                content = _raw_abs_no_symlinks(ugc_root / "content" / "322330",
                                               "-ugc_directory content")
                if not is_within(content, ugc_root) or content == ugc_root:
                    errors.append(f"-ugc_directory content escapes ugc root: {content}")
                if not content.is_dir():
                    errors.append(f"-ugc_directory private content dir missing: {content}")
            except IsolationError as exc:
                errors.append(str(exc))

    env = plan.get("env")
    if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        errors.append("env must be a string-to-string map")
        env = {}
    for key in sorted(set(env) - SERVER_ENV):
        errors.append(f"env key not allowlisted for private server: {key}")
    for key in sorted((SERVER_ENV - OPTIONAL_SERVER_ENV) - set(env)):
        errors.append(f"env missing required key: {key}")
    for key, expected in (("PATH", DEFAULT_PATH), ("LANG", "C.UTF-8"),
                          ("LC_ALL", "C.UTF-8"), ("TERM", "dumb")):
        if key in env and env[key] != expected:
            errors.append(f"env {key} not allowlisted: {env[key]!r}")
    if "log_level" in env and env["log_level"] not in (
            "trace", "debug", "info", "warn", "warning", "error", "critical"):
        errors.append(f"env log_level not allowlisted: {env['log_level']!r}")
    if env.get("GAME_DIR") != str(game):
        errors.append(f"GAME_DIR not private game dir: {env.get('GAME_DIR')!r}")
    if env.get("DST_GAME_DIR") != str(game):
        errors.append(f"DST_GAME_DIR not private game dir: {env.get('DST_GAME_DIR')!r}")
    if staged is not None:
        for key, expected in (
            ("DS_LUAJIT_INJECTOR", str(staged / "libInjector.so")),
            ("DS_LUAJIT_INJECTOR_DIR", str(staged)),
            ("DS_LUAJIT_PLUGIN_DIR", str(staged / "plugins")),
            ("LD_PRELOAD", str(staged / "bin64" / "linux" / "lib64" / "libInjector.so")),
        ):
            if env.get(key) != expected:
                errors.append(f"env {key}={env.get(key)!r}, expected {expected!r}")
        ld_raw = env.get("LD_LIBRARY_PATH", "")
        ld_parts = ld_raw.split(os.pathsep)
        if "" in ld_parts or len(ld_parts) != len(set(ld_parts)):
            errors.append(f"env LD_LIBRARY_PATH has empty/duplicate components: {ld_raw!r}")
        expected_ld = {str(staged / "deps"), str(staged)}
        if set(ld_parts) != expected_ld:
            errors.append(f"env LD_LIBRARY_PATH components {ld_parts} != {sorted(expected_ld)}")
    env_dirs: dict[str, Path] = {}
    for key in sorted(STATE_PATH_ENV):
        value = env.get(key)
        if not value:
            if key in env:
                errors.append(f"env {key} empty")
            continue
        path = _check_private_dir(value, f"env {key}", allowed_roots, errors)
        if path is not None:
            forbidden_state_path(path, f"env {key}")
            if any(is_within(path, root) for root in (game,)):
                errors.append(f"env {key} must not live inside game dir: {path}")
            env_dirs[key] = path
    for key in sorted(FILE_ENV):
        value = env.get(key)
        if not value:
            if key in env:
                errors.append(f"env {key} empty")
            continue
        try:
            p = _raw_abs_no_symlinks(value, f"env {key}")
            if not p.is_absolute() or not p.is_file() or p.is_symlink():
                errors.append(f"env {key} missing real file: {value!r}")
        except IsolationError as exc:
            errors.append(str(exc))

    for key, value in env.items():
        _check_value_not_protected(value, protected_roots, f"env {key}", errors)
    for arg in argv:
        _check_value_not_protected(arg, protected_roots, "argv", errors)

    # Fail-closed tree walks: game (with staged mods), staged dist, env dirs,
    # persist root and private UGC root.
    walk_targets: list[tuple[str, Path]] = [("private_game", game)]
    if staged is not None:
        walk_targets.append(("staged_dist", staged))
    for key, path in env_dirs.items():
        walk_targets.append((f"env_{key}", path))
    if persist_root is not None:
        walk_targets.append(("persistent_storage_root", persist_root))
    if ugc_root is not None:
        walk_targets.append(("ugc_directory", ugc_root))
    seen: set[Path] = set()
    total_files = 0
    for label, path in walk_targets:
        if path in seen:
            continue
        seen.add(path)
        try:
            files = _count_files_tree(path, inode_policy, label, allowed_roots)
            total_files += files
            if label == "private_game":
                info["game_files"] = files
            if label == "staged_dist":
                info["dist_files"] = files
        except IsolationError as exc:
            errors.append(str(exc))

    unsafed = game / "data" / "unsafedata"
    try:
        unsafed_checked = _raw_abs_no_symlinks(unsafed, "game data/unsafedata")
        if unsafed_checked != unsafed or not unsafed_checked.is_dir() or unsafed_checked.is_symlink():
            errors.append(f"private data/unsafedata missing or symlink: {unsafed}")
        elif list(unsafed_checked.iterdir()):
            errors.append(f"private data/unsafedata must be empty before launch: {unsafed}")
    except (IsolationError, OSError) as exc:
        errors.append(str(exc))

    for stale in (game / "bin64" / "libInjector.so",
                  game / "bin64" / "lib64" / "libInjector.so"):
        if os.path.lexists(stale):
            errors.append(f"private game contains stale injector shell/module: {stale}")
    if role == GDB_ROLE:
        try:
            gdb_info = _validate_gdb_plan(
                plan, game=game, evidence=evidence, staged=staged,
                allowed_roots=allowed_roots, inode_policy=inode_policy,
                protected_roots=protected_roots, errors=errors)
            if gdb_info:
                info["gdb"] = gdb_info
        except (IsolationError, OSError, ValueError, TypeError) as exc:
            errors.append(f"gdb plan validation failed: {exc}")
    info["walked_files"] = total_files
    info["protected_inodes"] = len(protected_inodes)
    info["snapshot_schema"] = snapshot.get("schema")
    info["inode_collision_diagnostics"] = inode_policy.diagnostics
    return errors, info


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--launch-plan", type=Path, required=True)
    ap.add_argument("--protected-snapshot", type=Path, required=True)
    args = ap.parse_args(argv)
    try:
        errors, info = verify_plan(args.launch_plan, args.protected_snapshot)
    except Exception as exc:
        errors, info = [f"unexpected preflight exception: {exc}"], {}
    for diagnostic in info.get("inode_collision_diagnostics", []):
        print("[preflight] inode-diagnostic " + json.dumps(
            diagnostic, sort_keys=True, separators=(",", ":")))
    if errors:
        print(f"[preflight] FAIL plan={args.launch_plan} errors={len(errors)}")
        for error in errors:
            print(f"  - {error}")
        return 1
    print(
        "[preflight] PASS plan={} role={} scenario={} game_files={} dist_files={} walked={} "
        "protected_inodes={} snapshot_schema={}".format(
            args.launch_plan, info.get("role"), info.get("scenario"),
            info.get("game_files"), info.get("dist_files"), info.get("walked_files"),
            info.get("protected_inodes"), info.get("snapshot_schema"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
