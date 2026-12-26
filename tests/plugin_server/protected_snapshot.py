#!/usr/bin/env python3
"""Portable schema-2 protected-host snapshot generator and comparator.

This is the repository-delivered counterpart to the external pre-launch
snapshot evidence.  It has no developer-machine path constants: every root is
supplied on the command line.  Generation is fail-closed (any traversal,
lstat, readlink, hashing or git failure aborts without replacing the output);
comparison never hides Steam background drift: every changed Steam section is
reported, while non-Steam protected sections, git sections, appmanifest and
appworkshop item metadata require zero diffs.

Examples:
  protected_snapshot.py create --output snap.json \
      --real-game-dir "$GAME" --workshop-content-dir "$WORKSHOP" \
      --klei-dir "$KLEI" --steam-home "$STEAM_HOME" \
      --steam-install-dir "$STEAM_INSTALL" \
      --git-root current_worktree="$WORKTREE" \
      --sandbox old_sandbox_v3="$OLD_SANDBOX"

  protected_snapshot.py compare base.json new.json --report diff.json
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

SCHEMA = 2
GAME_DATABUNDLE_KEY_FILES = {"scripts.zip", "hashes.txt", "shaders.zip", "klump.zip"}
GAME_DATA_KEY_FILES = {"scripts_readme.txt", "unsafedata_readme.txt"}
WORKSHOP_KEY_EXTS = {".lua", ".json", ".manifest", ".xml", ".txt"}
STEAM_CONFIG_KEY_EXTS = {".vdf", ".json", ".cfg", ".ini", ".txt", ".xml", ".manifest"}
STEAM_DRIFT_SECTIONS = {
    "steam_home_top_level",
    "steam_install_logs_full",
    "steam_install_userdata_full",
    "steam_install_config_full",
    "steam_appworkshop_322330",
    "acf_parsed",
}
STRICT_ZERO_SECTIONS = (
    "real_game_full",
    "workshop_content_full",
    "workshop_3444078585_link",
    "workshop_3444078585_target_full",
    "klei_full",
    "steam_appmanifest_322330",
    "symlinks_full",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git(repo: Path, *args: str) -> dict:
    result = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), *args],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git --no-optional-locks -C {repo} {' '.join(args)} failed "
            f"rc={result.returncode}: {result.stderr.strip()}"
        )
    return {"rc": result.returncode, "stdout": result.stdout, "stderr": result.stderr}


def meta(path: Path, *, include_hash: bool = False) -> dict:
    try:
        st = path.lstat()
    except OSError as exc:
        raise RuntimeError(f"lstat error at {path}: {exc}") from exc
    entry = {
        "dev": st.st_dev,
        "ino": st.st_ino,
        "mode": stat.S_IMODE(st.st_mode),
        "nlink": st.st_nlink,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
    }
    if stat.S_ISLNK(st.st_mode):
        try:
            target = os.readlink(path)
        except OSError as exc:
            raise RuntimeError(f"readlink error at {path}: {exc}") from exc
        entry.update({
            "kind": "symlink",
            "link_target": target,
            "realpath": os.path.realpath(path),
        })
        if path.exists():
            try:
                target_stat = path.stat()
            except OSError as exc:
                raise RuntimeError(f"stat error at symlink target {path}: {exc}") from exc
            entry["target_exists"] = True
            entry["target_kind"] = (
                "file" if stat.S_ISREG(target_stat.st_mode)
                else "dir" if stat.S_ISDIR(target_stat.st_mode)
                else "other"
            )
            entry["target_dev"] = target_stat.st_dev
            entry["target_ino"] = target_stat.st_ino
            entry["target_mode"] = stat.S_IMODE(target_stat.st_mode)
            entry["target_nlink"] = target_stat.st_nlink
            entry["target_size"] = target_stat.st_size
            if stat.S_ISREG(target_stat.st_mode):
                entry["target_sha256"] = sha256_file(path)
        else:
            entry["target_exists"] = False
    elif stat.S_ISDIR(st.st_mode):
        entry["kind"] = "dir"
        entry["realpath"] = os.path.realpath(path)
    elif stat.S_ISREG(st.st_mode):
        entry["kind"] = "file"
        entry["realpath"] = os.path.realpath(path)
        if include_hash:
            entry["sha256"] = sha256_file(path)
    else:
        entry["kind"] = "other"
        entry["realpath"] = os.path.realpath(path)
    return entry


def walk_error(error: OSError) -> None:
    raise RuntimeError(
        f"walk error at {error.filename!r}: {error.strerror or error}"
    ) from error


def walk_tree(root: Path, *, hash_all: bool = False, hash_matcher=None,
              required: bool = True) -> dict:
    if not root.exists() and not root.is_symlink():
        if required:
            raise RuntimeError(f"required protected root missing: {root}")
        return {"exists": False, "root": None, "count": 0, "truncated": False,
                "completed": True, "entries": []}
    root_st = root.lstat()
    if stat.S_ISLNK(root_st.st_mode):
        raise RuntimeError(f"walk_tree root must not be a symlink: {root}")
    entries: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(
            root, followlinks=False, onerror=walk_error):
        base = Path(dirpath)
        dirnames.sort()
        filenames.sort()
        for name in dirnames + filenames:
            path = base / name
            try:
                rel = str(path.relative_to(root))
            except ValueError as exc:
                raise RuntimeError(f"entry escaped root {root}: {path}") from exc
            entry = {"path": rel}
            include_hash = bool(
                hash_all or (hash_matcher is not None and hash_matcher(rel))
            )
            if include_hash:
                try:
                    st = path.lstat()
                except OSError as exc:
                    raise RuntimeError(f"lstat error at {path}: {exc}") from exc
                include_hash = stat.S_ISREG(st.st_mode)
            entry.update(meta(path, include_hash=include_hash))
            entries.append(entry)
    paths = [entry["path"] for entry in entries]
    if len(paths) != len(set(paths)):
        raise RuntimeError(f"duplicate walk entries under {root}")
    return {
        "exists": True,
        "root": meta(root, include_hash=False),
        "count": len(entries),
        "truncated": False,
        "completed": True,
        "entries": entries,
    }


def top_level_walk(root: Path) -> dict:
    st = root.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"top_level_walk root must be a real directory: {root}")
    entries = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        item = {"path": entry.name}
        item.update(meta(entry, include_hash=False))
        entries.append(item)
    return {
        "exists": True,
        "root": meta(root, include_hash=False),
        "count": len(entries),
        "truncated": False,
        "completed": True,
        "entries": entries,
    }


def game_hash_matcher(rel: str) -> bool:
    parts = rel.split("/")
    if len(parts) == 1:
        return True
    if parts[0] in ("bin", "bin64", "mods"):
        return True
    if parts[0] == "data":
        if len(parts) >= 2 and parts[1] == "unsafedata":
            return True
        if len(parts) == 3 and parts[1] == "databundles" and parts[2] in GAME_DATABUNDLE_KEY_FILES:
            return True
        if len(parts) == 2 and parts[1] in GAME_DATA_KEY_FILES:
            return True
    return False


def workshop_hash_matcher(rel: str) -> bool:
    return Path(rel).suffix.lower() in WORKSHOP_KEY_EXTS


def steam_config_hash_matcher(rel: str) -> bool:
    if "/" not in rel:
        return True
    return Path(rel).suffix.lower() in STEAM_CONFIG_KEY_EXTS


def covered_by(path: Path, roots: dict[str, Path]) -> str | None:
    real = os.path.realpath(path)
    for name, root in roots.items():
        root_real = os.path.realpath(root)
        if real == root_real or real.startswith(root_real + os.sep):
            return name
    return None


def collect_symlinks(section_entries: dict[str, tuple[Path, dict]]) -> list[dict]:
    symlinks: list[dict] = []
    for section, (root, data) in section_entries.items():
        for entry in data.get("entries", []):
            if entry.get("kind") != "symlink":
                continue
            source = root / entry["path"]
            symlinks.append({
                "section": section,
                "source": str(source),
                "link_target": entry["link_target"],
                "realpath": entry["realpath"],
                "target_exists": entry.get("target_exists", False),
                "target_kind": entry.get("target_kind"),
                "target_dev": entry.get("target_dev"),
                "target_ino": entry.get("target_ino"),
                "target_size": entry.get("target_size"),
                "target_hashes": entry.get("target_sha256"),
            })
    return symlinks


def parse_vdf(text: str) -> dict:
    """Parse Valve KeyValues text into nested dicts (strings/braces only)."""
    tokens: list[str] = []
    pattern = r'"((?:\\.|[^"])*)"|([{}])'
    import re
    for match in re.finditer(pattern, text):
        if match.group(1) is not None:
            tokens.append(match.group(1).replace(r'\"', '"').replace(r"\\", "\\"))
        else:
            tokens.append(match.group(2))
    pos = 0

    def parse_object(until_brace: bool) -> dict:
        nonlocal pos
        result: dict = {}
        while pos < len(tokens):
            token = tokens[pos]
            if token == "}":
                if not until_brace:
                    raise RuntimeError("unexpected closing brace in VDF")
                pos += 1
                return result
            if token == "{":
                raise RuntimeError("unexpected opening brace in VDF")
            key = token
            pos += 1
            if pos >= len(tokens):
                raise RuntimeError("VDF key without value")
            value = tokens[pos]
            pos += 1
            if value == "{":
                result[key] = parse_object(True)
            elif value == "}":
                raise RuntimeError("unexpected closing brace after VDF key")
            else:
                result[key] = value
        if until_brace:
            raise RuntimeError("unterminated VDF object")
        return result

    return parse_object(False)


def parse_acf_summary(path: Path) -> dict:
    if not path.is_file():
        return {"exists": False, "path": str(path), "parsed": None}
    parsed = parse_vdf(path.read_text(encoding="utf-8", errors="replace"))
    app = parsed.get("AppWorkshop", parsed)
    if not isinstance(app, dict):
        raise RuntimeError(f"unexpected VDF root in {path}")
    summary = {
        "exists": True,
        "path": str(path),
        "sha256": sha256_file(path),
        "keys": sorted(str(k) for k in app.keys()),
        "TimeLastAppRan": app.get("TimeLastAppRan"),
        "TimeLastUpdated": app.get("TimeLastUpdated"),
        "WorkshopItemsInstalled": app.get("WorkshopItemsInstalled"),
        "WorkshopItemDetails": app.get("WorkshopItemDetails"),
    }
    return summary


def _parse_labeled(items: list[str], flag: str) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"{flag} expects LABEL=PATH, got {item!r}")
        label, raw = item.split("=", 1)
        if not label or label in result:
            raise ValueError(f"invalid or duplicate {flag} label: {label!r}")
        result[label] = Path(raw)
    return result


def build_snapshot(args: argparse.Namespace) -> dict:
    real_game = Path(args.real_game_dir)
    workshop_content = Path(args.workshop_content_dir)
    klei = Path(args.klei_dir)
    workshop_item_rel = args.workshop_item_rel
    workshop_item = workshop_content / workshop_item_rel
    git_roots = _parse_labeled(args.git_root or [], "--git-root")
    sandboxes = _parse_labeled(args.sandbox or [], "--sandbox")
    file_sections = _parse_labeled(args.file_section or [], "--file-section")
    extra_trees = _parse_labeled(args.tree or [], "--tree")

    checks: list[tuple[str, Path]] = [
        ("real_game", real_game),
        ("workshop_content_322330", workshop_content),
        ("workshop_3444078585", workshop_item),
        ("klei_root", klei),
    ]
    for label, path in git_roots.items():
        checks.append((label, path))
    for label, path in sandboxes.items():
        checks.append((label, path))
    for label, path in file_sections.items():
        checks.append((label, path))
    for label, path in extra_trees.items():
        checks.append((label, path))
    steam_home = Path(args.steam_home) if args.steam_home else None
    steam_install = Path(args.steam_install_dir) if args.steam_install_dir else None
    appworkshop = (
        Path(args.appworkshop_acf) if args.appworkshop_acf
        else (steam_install / "steamapps" / "workshop" / "appworkshop_322330.acf"
              if steam_install else None)
    )
    appmanifest = (
        Path(args.appmanifest_acf) if args.appmanifest_acf
        else (steam_install / "steamapps" / "appmanifest_322330.acf"
              if steam_install else None)
    )
    steam_logs = steam_install / "logs" if steam_install else None
    steam_userdata = steam_install / "userdata" if steam_install else None
    steam_config = steam_install / "config" if steam_install else None
    if steam_home is not None:
        checks.append(("steam_home", steam_home))
    for label, path in (
        ("steam_install_logs", steam_logs),
        ("steam_install_userdata", steam_userdata),
        ("steam_install_config", steam_config),
        ("steam_appworkshop_322330", appworkshop),
        ("steam_appmanifest_322330", appmanifest),
    ):
        if path is not None:
            checks.append((label, path))
    for label, path in checks:
        if not path.exists() and not path.is_symlink():
            raise RuntimeError(f"protected path missing ({label}): {path}")

    sections: dict[str, dict] = {}
    sections["real_game_full"] = walk_tree(real_game, hash_matcher=game_hash_matcher)
    sections["workshop_content_full"] = walk_tree(
        workshop_content, hash_matcher=workshop_hash_matcher)
    sections["klei_full"] = walk_tree(klei, hash_all=True)
    if steam_home is not None:
        sections["steam_home_top_level"] = top_level_walk(steam_home)
    if steam_logs is not None:
        sections["steam_install_logs_full"] = walk_tree(steam_logs, hash_all=True)
    if steam_userdata is not None:
        sections["steam_install_userdata_full"] = walk_tree(steam_userdata, hash_all=True)
    if steam_config is not None:
        sections["steam_install_config_full"] = walk_tree(
            steam_config, hash_matcher=steam_config_hash_matcher)
    for label, path, section_name in (
        ("steam_appworkshop_322330", appworkshop, "steam_appworkshop_322330"),
        ("steam_appmanifest_322330", appmanifest, "steam_appmanifest_322330"),
    ):
        if path is not None:
            sections[section_name] = {
                "exists": path.exists(),
                "meta": meta(path, include_hash=True) if path.exists() else None,
            }
    if appworkshop is not None or appmanifest is not None:
        sections["acf_parsed"] = {
            "steam_appworkshop_322330": parse_acf_summary(appworkshop)
            if appworkshop is not None else None,
            "steam_appmanifest_322330": parse_acf_summary(appmanifest)
            if appmanifest is not None else None,
        }
    for label, path in sandboxes.items():
        sections[f"{label}_full"] = walk_tree(path, hash_all=True)
    for label, path in extra_trees.items():
        sections[f"{label}_full"] = walk_tree(path, hash_all=True)
    for label, path in file_sections.items():
        sections[label] = {
            "exists": path.exists() or path.is_symlink(),
            "meta": meta(path, include_hash=True) if path.exists() else None,
        }

    # Explicit symlink root records and full external target coverage.
    sections["workshop_3444078585_link"] = {
        "exists": workshop_item.exists() or workshop_item.is_symlink(),
        "meta": meta(workshop_item, include_hash=False)
        if (workshop_item.exists() or workshop_item.is_symlink()) else None,
    }
    target_real = Path(os.path.realpath(workshop_item))
    if not target_real.is_dir():
        raise RuntimeError(f"workshop item link target is not a directory: {target_real}")
    sections["workshop_3444078585_target_full"] = walk_tree(target_real, hash_all=True)

    covered_roots = {
        "real_game_full": real_game,
        "workshop_content_full": workshop_content,
        "klei_full": klei,
        "workshop_3444078585_target_full": target_real,
    }
    for label, path in sandboxes.items():
        covered_roots[f"{label}_full"] = path
    for label, path in extra_trees.items():
        covered_roots[f"{label}_full"] = path
    section_entries: dict[str, tuple[Path, dict]] = {
        "real_game_full": (real_game, sections["real_game_full"]),
        "workshop_content_full": (workshop_content, sections["workshop_content_full"]),
        "klei_full": (klei, sections["klei_full"]),
        "workshop_3444078585_target_full": (
            target_real, sections["workshop_3444078585_target_full"]),
    }
    for label, path in sandboxes.items():
        section_entries[f"{label}_full"] = (path, sections[f"{label}_full"])
    for label, path in extra_trees.items():
        section_entries[f"{label}_full"] = (path, sections[f"{label}_full"])
    processed_targets: set[str] = set()
    queue = [Path(link["realpath"])
             for link in collect_symlinks(section_entries)
             if link["target_exists"]]
    while queue:
        target = queue.pop(0)
        real = os.path.realpath(target)
        if real in processed_targets:
            continue
        processed_targets.add(real)
        if covered_by(Path(real), covered_roots) is not None:
            continue
        target_path = Path(real)
        if target_path.is_dir():
            section_name = f"symlink_target_full::{real}"
            walked = walk_tree(target_path, hash_all=True)
            sections[section_name] = walked
            section_entries[section_name] = (target_path, walked)
            for link in collect_symlinks({section_name: (target_path, walked)}):
                if link["target_exists"]:
                    queue.append(Path(link["realpath"]))
        elif target_path.is_file():
            sections[f"symlink_target_file::{real}"] = {
                "exists": True,
                "meta": meta(target_path, include_hash=True),
            }
    symlinks = collect_symlinks(section_entries)
    for link in symlinks:
        link["broken"] = not link["target_exists"]
        link["covered_by_section"] = (
            covered_by(Path(link["realpath"]), covered_roots)
            if link["target_exists"] else None
        )
    sections["symlinks_full"] = {
        "count": len(symlinks),
        "broken_count": sum(1 for link in symlinks if link["broken"]),
        "completed": True,
        "entries": symlinks,
    }

    for label, path in git_roots.items():
        sections[f"git_{label}"] = {
            "path": str(path),
            "realpath": os.path.realpath(path),
            "head": git(path, "rev-parse", "HEAD"),
            "status": git(path, "status", "--short"),
            "submodules": git(path, "submodule", "status"),
        }

    paths: dict = {}
    for label, path in checks:
        paths[label] = {
            "path": str(path),
            "realpath": os.path.realpath(path),
            "exists": path.exists() or path.is_symlink(),
            "meta": meta(path, include_hash=False),
        }

    hash_policy = {
        "real_game_full": (
            "all entries metadata; sha256 for root files, bin/**, bin64/**, "
            "mods/**, data/unsafedata/**, data/databundles/{scripts.zip,hashes.txt,"
            "shaders.zip,klump.zip}, data/{scripts_readme.txt,unsafedata_readme.txt}"
        ),
        "workshop_content_full": (
            "all entries metadata; sha256 for regular files with extension "
            ".lua/.json/.manifest/.xml/.txt; symlink targets fully covered"
        ),
        "workshop_3444078585_target_full": "all entries metadata and all regular files sha256",
        "klei_full": "all entries metadata and all regular files sha256",
        "symlink_targets": "external symlink target trees walked fully and hashed",
    }
    if steam_home is not None:
        hash_policy["steam_home_top_level"] = (
            "all top-level entries/link targets, metadata only"
        )
    if steam_logs is not None:
        hash_policy["steam_install_logs_full"] = (
            "all entries metadata and all regular files sha256"
        )
        hash_policy["steam_install_userdata_full"] = (
            "all entries metadata and all regular files sha256"
        )
        hash_policy["steam_install_config_full"] = (
            "all entries metadata; sha256 for top-level files and "
            ".vdf/.json/.cfg/.ini/.txt/.xml/.manifest"
        )
    if appworkshop is not None:
        hash_policy["steam_appworkshop_322330"] = "single file metadata + sha256"
    if appmanifest is not None:
        hash_policy["steam_appmanifest_322330"] = "single file metadata + sha256"
    for label in sandboxes:
        hash_policy[f"{label}_full"] = "all entries metadata and all regular files sha256"
    for label in extra_trees:
        hash_policy[f"{label}_full"] = "all entries metadata and all regular files sha256"

    return {
        "schema": SCHEMA,
        "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "completed": True,
        "errors": [],
        "hash_policy": hash_policy,
        "paths": paths,
        "sections": sections,
    }


def _check_snapshot_document(doc: dict, label: str) -> None:
    if doc.get("schema") != SCHEMA:
        raise ValueError(f"{label}: snapshot schema is not {SCHEMA}")
    if doc.get("completed") is not True:
        raise ValueError(f"{label}: snapshot is incomplete")
    if doc.get("errors"):
        raise ValueError(f"{label}: snapshot reports errors: {doc.get('errors')}")
    sections = doc.get("sections")
    if not isinstance(sections, dict):
        raise ValueError(f"{label}: snapshot lacks sections")
    for name, section in sections.items():
        if not isinstance(section, dict):
            continue
        if section.get("completed") is False:
            raise ValueError(f"{label}: section {name} incomplete")
        if section.get("truncated") is True:
            raise ValueError(f"{label}: section {name} truncated")


def _entry_map(section: dict) -> dict[str, dict]:
    result = {}
    for entry in section.get("entries", []):
        if "path" in entry:
            key = entry["path"]
        elif "source" in entry:
            key = entry["source"]
        else:
            key = json.dumps(entry, sort_keys=True)
        result[key] = entry
    return result


def _diff_entry_section(base: dict, new: dict) -> list[dict]:
    b_entries = _entry_map(base)
    n_entries = _entry_map(new)
    changes = []
    for key in sorted(set(b_entries) | set(n_entries)):
        if key not in b_entries:
            changes.append({"path": key, "change": "added", "new": n_entries[key]})
        elif key not in n_entries:
            changes.append({"path": key, "change": "removed", "base": b_entries[key]})
        else:
            b = b_entries[key]
            n = n_entries[key]
            if b != n:
                fields = {}
                for field in sorted(set(b) | set(n)):
                    if b.get(field) != n.get(field):
                        fields[field] = {"base": b.get(field), "new": n.get(field)}
                changes.append({"path": key, "change": "modified", "fields": fields})
    return changes


def _diff_section(base: dict, new: dict) -> list[dict]:
    if isinstance(base, dict) and isinstance(new, dict):
        if "entries" in base and "entries" in new:
            return _diff_entry_section(base, new)
        if base == new:
            return []
        keys = sorted(set(base) | set(new))
        fields = {k: {"base": base.get(k), "new": new.get(k)}
                  for k in keys if base.get(k) != new.get(k)}
        return [{"path": "object", "change": "modified", "fields": fields}]
    if base != new:
        return [{"path": "scalar", "base": base, "new": new}]
    return []


def _acf_checks(base_doc: dict, new_doc: dict) -> tuple[list[str], list[dict]]:
    failures: list[str] = []
    changes: list[dict] = []
    base_acf = base_doc.get("sections", {}).get("acf_parsed")
    new_acf = new_doc.get("sections", {}).get("acf_parsed")
    if base_acf is None and new_acf is None:
        return failures, changes
    if not isinstance(base_acf, dict) or not isinstance(new_acf, dict):
        changes.append({"kind": "acf_parsed_unavailable",
                        "base": base_acf is not None, "new": new_acf is not None})
        return failures, changes
    for key in ("steam_appworkshop_322330", "steam_appmanifest_322330"):
        old = base_acf.get(key)
        new = new_acf.get(key)
        if old == new:
            continue
        changes.append({"kind": "acf_summary_changed", "key": key,
                        "base": old, "new": new})
        if not isinstance(old, dict) or not isinstance(new, dict):
            failures.append(f"acf_parsed {key} shape changed")
            continue
        if old.get("TimeLastAppRan") != new.get("TimeLastAppRan"):
            failures.append(
                f"acf_parsed {key} TimeLastAppRan changed: "
                f"{old.get('TimeLastAppRan')} -> {new.get('TimeLastAppRan')}"
            )
        for field in ("WorkshopItemsInstalled", "WorkshopItemDetails"):
            if old.get(field) != new.get(field):
                failures.append(f"acf_parsed {key} {field} changed")
    return failures, changes


def compare_documents(base: dict, new: dict,
                      require_steam_clean: bool = False) -> dict:
    _check_snapshot_document(base, "base")
    _check_snapshot_document(new, "new")
    base_sections = base.get("sections", {})
    new_sections = new.get("sections", {})
    failures: list[str] = []
    report_sections: dict[str, list[dict]] = {}
    steam_drift: dict[str, list[dict]] = {}

    all_names = sorted(set(base_sections) | set(new_sections))
    for name in all_names:
        if name not in base_sections or name not in new_sections:
            if name == "acf_parsed":
                report_sections[name] = [{"path": name, "change": "optional_metadata_missing"}]
                continue
            change = [{"path": name,
                       "change": "section_added" if name not in base_sections else "section_removed"}]
            report_sections[name] = change
            if name in STEAM_DRIFT_SECTIONS:
                steam_drift[name] = change
                if require_steam_clean:
                    failures.append(f"steam section presence changed: {name}")
            else:
                failures.append(f"protected section presence changed: {name}")
            continue
        changes = _diff_section(base_sections[name], new_sections[name])
        if not changes:
            continue
        report_sections[name] = changes
        if name in STEAM_DRIFT_SECTIONS:
            steam_drift[name] = changes
            if require_steam_clean:
                failures.append(f"steam section changed: {name}")
        else:
            failures.append(f"protected section changed: {name}")

    acf_failures, acf_changes = _acf_checks(base, new)
    failures.extend(acf_failures)
    if acf_changes:
        report_sections["acf_checks"] = acf_changes
    git_changed = [name for name in all_names
                   if name.startswith("git_") and name in report_sections]
    for name in git_changed:
        if name not in STEAM_DRIFT_SECTIONS and not any(name in f for f in failures):
            failures.append(f"git section changed: {name}")

    paths_changes = {}
    base_paths = base.get("paths", {})
    new_paths = new.get("paths", {})
    for key in sorted(set(base_paths) | set(new_paths)):
        if base_paths.get(key) != new_paths.get(key):
            paths_changes[key] = {"base": base_paths.get(key), "new": new_paths.get(key)}
    for key in paths_changes:
        if key.startswith("steam") and require_steam_clean:
            failures.append(f"steam path changed: {key}")
        if not key.startswith("steam") and key not in STEAM_DRIFT_SECTIONS:
            # Non-Steam metadata changes are already normally fatal via sections;
            # report them explicitly here as well for auditability.
            if key in base_paths and key in new_paths:
                pass

    return {
        "base_captured_at_utc": base.get("captured_at_utc"),
        "new_captured_at_utc": new.get("captured_at_utc"),
        "strict_zero_ok": not failures,
        "failures": failures,
        "changed_sections": report_sections,
        "steam_drift": steam_drift,
        "steam_drift_detected": bool(steam_drift),
        "paths_changed": paths_changes,
        "acf_checks": acf_changes,
    }


def cmd_create(args: argparse.Namespace) -> int:
    output = Path(args.output)
    temp = output.with_name(output.name + f".tmp.{os.getpid()}")
    try:
        doc = build_snapshot(args)
        payload = json.dumps(doc, indent=1, sort_keys=True) + "\n"
        try:
            temp.write_text(payload, encoding="utf-8")
            os.replace(temp, output)
        finally:
            if os.path.lexists(temp):
                temp.unlink()
    except (RuntimeError, OSError, ValueError) as exc:
        if os.path.lexists(temp):
            try:
                temp.unlink()
            except OSError:
                pass
        print(f"[protected-snapshot] create failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "output": str(output),
        "schema": SCHEMA,
        "captured_at_utc": doc["captured_at_utc"],
        "sections": {k: v.get("count") for k, v in doc["sections"].items()
                     if isinstance(v, dict) and "count" in v},
    }, sort_keys=True))
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    try:
        base = json.loads(Path(args.base).read_text(encoding="utf-8"))
        new = json.loads(Path(args.new).read_text(encoding="utf-8"))
        report = compare_documents(
            base, new, require_steam_clean=args.require_steam_clean)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[protected-snapshot] compare failed: {exc}", file=sys.stderr)
        return 2
    if args.report:
        Path(args.report).write_text(
            json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    summary = {
        "strict_zero_ok": report["strict_zero_ok"],
        "failures": report["failures"],
        "changed_sections": sorted(report["changed_sections"]),
        "steam_drift_sections": sorted(report["steam_drift"]),
        "steam_drift_detected": report["steam_drift_detected"],
        "paths_changed": sorted(report["paths_changed"]),
    }
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0 if report["strict_zero_ok"] else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="generate a fail-closed schema-2 snapshot")
    create.add_argument("--output", required=True)
    create.add_argument("--real-game-dir", required=True)
    create.add_argument("--workshop-content-dir", required=True)
    create.add_argument("--klei-dir", required=True)
    create.add_argument("--workshop-item-rel", default="3444078585")
    create.add_argument("--steam-home")
    create.add_argument("--steam-install-dir")
    create.add_argument("--appworkshop-acf")
    create.add_argument("--appmanifest-acf")
    create.add_argument("--git-root", action="append", default=[], metavar="LABEL=PATH")
    create.add_argument("--sandbox", action="append", default=[], metavar="LABEL=PATH")
    create.add_argument("--tree", action="append", default=[], metavar="LABEL=PATH")
    create.add_argument("--file-section", action="append", default=[], metavar="LABEL=PATH")
    create.set_defaults(func=cmd_create)
    compare = sub.add_parser("compare", help="compare two schema-2 snapshots")
    compare.add_argument("base")
    compare.add_argument("new")
    compare.add_argument("--report")
    compare.add_argument("--require-steam-clean", action="store_true")
    compare.set_defaults(func=cmd_compare)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
