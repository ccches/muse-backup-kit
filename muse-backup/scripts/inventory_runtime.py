#!/usr/bin/env python3
"""Read-only inventory of Meta Muse state beyond plain markdown files.

Supports both dual-layer (/home/hatch + /home/hatch/workspace/) and flat layouts.
Captures structured metadata (never raw secrets) for:
1. Spaces apps (ts-spaces/, spaces/, muse-spaces/ at Layer 1 or workspace/ Layer 2) + primary DB detection
2. Custom connectors (custom-connectors/ at Layer 1 or workspace/ Layer 2)
3. Scheduled jobs & cron definitions (cron.d/, routines/, automations/ at both layers + optional crontab)
4. Running local servers / listening ports (opt-in read-only POSIX probe, off by default)
5. Avatar / profile visual assets (aligned with discover_muse.py's avatars zone) & out-of-band checklist

All extracted free-text previews (Space purpose, cron.d previews, crontab entries) and names are
scanned through the shared secret_scanner.py engine BEFORE truncation so no secret can ever
bypass the main scanner into STATE_INVENTORY.json or RESTORE_NOTE.md.

Zero external dependencies (Python 3.8+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from discover_muse import (  # noqa: E402
    AUTOMATION_DIRS,
    AVATAR_DIRS,
    CONNECTOR_TOP_DIRS,
    DB_FILE_GLOBS,
    EXCLUDED_DIRS,
    JUNK_FILE_GLOBS,
    LAYER2_DIR_NAMES,
    SPACES_DIRS,
    _matches_any,
    detect_layout,
    find_workspace,
    is_credential_file,
)
from secret_scanner import (  # noqa: E402
    SecretAllowlist,
    scan_and_redact_text,
    scan_path_secrets,
)

AVATAR_GLOBS = (
    "avatar.*",
    "profile-pic.*",
    "profile_pic.*",
    "portrait.*",
    "icon.*",
)
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".ico"}

# Primary database files vs SQLite WAL/SHM/journal sidecars
PRIMARY_DB_GLOBS = ("app.db", "*.db", "*.sqlite", "*.sqlite3")
DB_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")

# Extra Space build/output directories to skip when inventorying Space code & DBs
SPACE_BUILD_EXCLUDED_DIRS = {
    "out",
    ".output",
    ".vercel",
    ".netlify",
    "coverage",
    ".storybook",
    "storybook-static",
    "target",
}

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)


def _is_space_build_dir(dirname: str) -> bool:
    low = dirname.lower()
    if dirname in EXCLUDED_DIRS or low in SPACE_BUILD_EXCLUDED_DIRS:
        return True
    if low.startswith(("dist-", "build-", ".build")):
        return True
    return False


def _is_primary_db(fname: str, rel: str) -> bool:
    low = fname.lower()
    if any(low.endswith(suf) for suf in DB_SIDECAR_SUFFIXES):
        return False
    return _matches_any(fname, rel, PRIMARY_DB_GLOBS)


def _is_db_sidecar(fname: str) -> bool:
    low = fname.lower()
    return any(low.endswith(suf) for suf in DB_SIDECAR_SUFFIXES) and any(
        base_ext in low for base_ext in (".db-", ".sqlite-", ".sqlite3-")
    )


def _sanitize_snippet(
    text: str,
    rel_path: str,
    secret_mode: str,
    allowlist: Optional[SecretAllowlist],
    trust_source_exemptions: bool,
    findings_out: List[Dict[str, object]],
    exempted_out: List[Dict[str, object]],
    line_offset: int = 0,
    max_len: int = 160,
    source_field: str = "preview",
) -> str:
    """Scan full text via main secret_scanner BEFORE truncating; always redact active hits in output."""
    redacted, active, exempted = scan_and_redact_text(
        text,
        rel_path=rel_path,
        secret_mode=secret_mode,
        allowlist=allowlist,
        trust_source_exemptions=trust_source_exemptions,
        line_offset=line_offset,
        always_redact_output=True,
    )
    for f in active:
        findings_out.append({"category": "state_inventory", "inventory_field": source_field, **f})
    for ex in exempted:
        exempted_out.append({"category": "state_inventory", "inventory_field": source_field, **ex})
    clean = " ".join(redacted.splitlines()).strip()
    if max_len and len(clean) > max_len:
        clean = clean[: max_len - 3] + "..."
    return clean


def _safe_inventory_path(
    rel_path: str,
    secret_mode: str,
    allowlist: Optional[SecretAllowlist],
    findings_out: List[Dict[str, object]],
    exempted_out: List[Dict[str, object]],
) -> str:
    masked, active, exempted = scan_path_secrets(
        rel_path, secret_mode=secret_mode, allowlist=allowlist
    )
    for f in active:
        findings_out.append({"category": "state_inventory", "inventory_field": "path", **f})
    for ex in exempted:
        exempted_out.append({"category": "state_inventory", "inventory_field": "path", **ex})
    return masked


def _layer_roots(root: Path) -> List[Tuple[str, Path]]:
    """Return Layer 1 (prefix='') and any Layer 2 workspace/ subdir (prefix='workspace/')."""
    roots: List[Tuple[str, Path]] = [("", root)]
    for sub_name in sorted(LAYER2_DIR_NAMES):
        sub = root / sub_name
        if sub.is_dir() and not sub.is_symlink():
            roots.append((f"{sub_name}/", sub))
    return roots


def _extract_space_purpose(
    space_dir: Path,
    rel_space_root: str,
    secret_mode: str,
    allowlist: Optional[SecretAllowlist],
    trust_source_exemptions: bool,
    findings_out: List[Dict[str, object]],
    exempted_out: List[Dict[str, object]],
) -> Optional[str]:
    """Best-effort extract a one-line Space description from package.json or README.md.

    Uses the shared secret_scanner.py engine BEFORE truncation so Space descriptions
    cannot leak secrets into STATE_INVENTORY.json or RESTORE_NOTE.md.
    """
    pkg = space_dir / "package.json"
    if pkg.is_file() and not pkg.is_symlink():
        try:
            raw_pkg = pkg.read_text(encoding="utf-8", errors="replace")
            data = json.loads(raw_pkg)
            desc = str(data.get("description") or "").strip()
            if desc:
                desc_line = 1
                for idx, ln in enumerate(raw_pkg.splitlines(), start=1):
                    if '"description"' in ln:
                        desc_line = idx
                        break
                return _sanitize_snippet(
                    desc,
                    rel_path=f"{rel_space_root}/package.json",
                    secret_mode=secret_mode,
                    allowlist=allowlist,
                    trust_source_exemptions=trust_source_exemptions,
                    findings_out=findings_out,
                    exempted_out=exempted_out,
                    line_offset=desc_line - 1,
                    max_len=160,
                    source_field="space_purpose",
                )
        except Exception:
            pass

    for readme_name in ("README.md", "readme.md", "SPACE.md"):
        rp = space_dir / readme_name
        if rp.is_file() and not rp.is_symlink():
            try:
                raw_text = rp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            raw_lines = raw_text.splitlines()
            target_idx: Optional[int] = None
            for idx, line in enumerate(raw_lines):
                if line.strip().lstrip("#").strip():
                    target_idx = idx
                    break
            if target_idx is None:
                continue

            readme_rel = f"{rel_space_root}/{readme_name}"
            # Scan a generous prefix (covers multi-line PEM blocks starting on first line too)
            scan_chunk = raw_text[:262144]
            redacted_full, active_all, exempted_all = scan_and_redact_text(
                scan_chunk,
                rel_path=readme_rel,
                secret_mode=secret_mode,
                allowlist=allowlist,
                trust_source_exemptions=trust_source_exemptions,
                line_offset=0,
                always_redact_output=True,
            )
            target_line_no = target_idx + 1
            for f in active_all:
                if f.get("line") == target_line_no:
                    findings_out.append(
                        {"category": "state_inventory", "inventory_field": "space_purpose", **f}
                    )
            for ex in exempted_all:
                if ex.get("line") == target_line_no:
                    exempted_out.append(
                        {"category": "state_inventory", "inventory_field": "space_purpose", **ex}
                    )

            redacted_lines = redacted_full.splitlines()
            # Multi-line PEM block replacement shrinks line count; guard index carefully
            chosen = (
                redacted_lines[target_idx]
                if target_idx < len(redacted_lines)
                else (redacted_lines[0] if redacted_lines else "")
            )
            clean = chosen.strip().lstrip("#").strip()
            if len(clean) > 160:
                clean = clean[:157] + "..."
            return clean or None
    return None


def inventory_spaces(
    workspace: Path,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
    findings_out: Optional[List[Dict[str, object]]] = None,
    exempted_out: Optional[List[Dict[str, object]]] = None,
) -> List[Dict[str, object]]:
    f_out = findings_out if findings_out is not None else []
    ex_out = exempted_out if exempted_out is not None else []
    spaces_found: List[Dict[str, object]] = []
    seen_roots = set()

    for prefix, base in _layer_roots(workspace):
        for folder_name in sorted(SPACES_DIRS):
            root = base / folder_name
            if not root.is_dir() or root.is_symlink():
                continue
            for entry in sorted(root.iterdir()):
                if (
                    not entry.is_dir()
                    or entry.is_symlink()
                    or entry.name.startswith(".")
                    or _is_space_build_dir(entry.name)
                ):
                    continue
                rel_space_root = f"{prefix}{folder_name}/{entry.name}"
                if rel_space_root in seen_roots:
                    continue
                seen_roots.add(rel_space_root)

                code_files = 0
                code_bytes = 0
                primary_dbs: Dict[str, Dict[str, object]] = {}
                sidecar_map: Dict[str, List[str]] = {}
                entrypoints: List[str] = []
                has_package_json = False

                for cur, dirs, files in os.walk(entry, topdown=True, followlinks=False):
                    dirs[:] = [
                        d
                        for d in dirs
                        if not _is_space_build_dir(d)
                        and not d.startswith(".")
                        and not (Path(cur) / d).is_symlink()
                    ]
                    for fname in sorted(files):
                        fpath = Path(cur) / fname
                        if fpath.is_symlink():
                            continue
                        rel = fpath.relative_to(entry).as_posix()
                        try:
                            sz = fpath.stat().st_size
                        except OSError:
                            continue

                        if _is_db_sidecar(fname):
                            # Associate WAL/SHM/journal sidecar with its base DB file
                            base_rel = rel
                            for suf in DB_SIDECAR_SUFFIXES:
                                if base_rel.lower().endswith(suf):
                                    base_rel = base_rel[: -len(suf)]
                                    break
                            sidecar_map.setdefault(base_rel, []).append(fname)
                        elif _is_primary_db(fname, rel):
                            full_db_rel = _safe_inventory_path(
                                f"{rel_space_root}/{rel}", secret_mode, allowlist, f_out, ex_out
                            )
                            primary_dbs[rel] = {
                                "rel_path": full_db_rel,
                                "size": sz,
                                "has_wal_or_shm": False,
                                "sidecars": 0,
                            }
                        elif _matches_any(fname, rel, DB_FILE_GLOBS):
                            # Fallback for any other DB glob
                            full_db_rel = _safe_inventory_path(
                                f"{rel_space_root}/{rel}", secret_mode, allowlist, f_out, ex_out
                            )
                            primary_dbs[rel] = {
                                "rel_path": full_db_rel,
                                "size": sz,
                                "has_wal_or_shm": False,
                                "sidecars": 0,
                            }
                        else:
                            code_files += 1
                            code_bytes += sz
                            if fname == "package.json" and "/" not in rel:
                                has_package_json = True
                            if (
                                fname
                                in {
                                    "index.ts",
                                    "index.tsx",
                                    "server.ts",
                                    "server.js",
                                    "app.py",
                                    "main.py",
                                }
                                and rel.count("/") <= 1
                            ):
                                entrypoints.append(rel)

                db_files: List[Dict[str, object]] = []
                for rel_key, db_info in sorted(primary_dbs.items()):
                    sidecars = sidecar_map.get(rel_key, [])
                    db_info["has_wal_or_shm"] = bool(sidecars)
                    db_info["sidecars"] = len(sidecars)
                    db_files.append(db_info)

                safe_space_root = _safe_inventory_path(
                    rel_space_root, secret_mode, allowlist, f_out, ex_out
                )
                safe_name = safe_space_root.rsplit("/", 1)[-1]
                purpose = _extract_space_purpose(
                    entry,
                    rel_space_root=rel_space_root,
                    secret_mode=secret_mode,
                    allowlist=allowlist,
                    trust_source_exemptions=trust_source_exemptions,
                    findings_out=f_out,
                    exempted_out=ex_out,
                )

                spaces_found.append(
                    {
                        "name": safe_name,
                        "root_dir": safe_space_root,
                        "purpose": purpose,
                        "code_files": code_files,
                        "code_bytes": code_bytes,
                        "has_package_json": has_package_json,
                        "entrypoints": entrypoints,
                        "databases": db_files,
                        "stateful_db_warning": bool(db_files),
                    }
                )
    return spaces_found


def inventory_custom_connectors(
    workspace: Path,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
    findings_out: Optional[List[Dict[str, object]]] = None,
    exempted_out: Optional[List[Dict[str, object]]] = None,
) -> List[Dict[str, object]]:
    f_out = findings_out if findings_out is not None else []
    ex_out = exempted_out if exempted_out is not None else []
    connectors: List[Dict[str, object]] = []
    seen = set()

    for prefix, base in _layer_roots(workspace):
        for folder_name in sorted(CONNECTOR_TOP_DIRS):
            root = base / folder_name
            if not root.is_dir() or root.is_symlink():
                continue
            for entry in sorted(root.iterdir()):
                if entry.is_symlink() or entry.name in EXCLUDED_DIRS:
                    continue
                rel_entry = f"{prefix}{folder_name}/{entry.name}"
                if rel_entry in seen:
                    continue
                seen.add(rel_entry)

                safe_rel = _safe_inventory_path(rel_entry, secret_mode, allowlist, f_out, ex_out)
                safe_name = safe_rel.rsplit("/", 1)[-1]

                if entry.is_dir():
                    file_count = sum(
                        1
                        for cur, dirs, files in os.walk(entry, topdown=True, followlinks=False)
                        for f in files
                        if not (Path(cur) / f).is_symlink()
                        and not is_credential_file(f, (Path(cur) / f).relative_to(workspace).as_posix())
                    )
                    connectors.append(
                        {"name": safe_name, "rel_path": safe_rel, "kind": "dir", "files": file_count}
                    )
                elif entry.is_file() and not is_credential_file(entry.name, rel_entry):
                    connectors.append(
                        {"name": safe_name, "rel_path": safe_rel, "kind": "file", "files": 1}
                    )
    return connectors


def inventory_cron_and_routines(
    workspace: Path,
    probe_runtime: bool = True,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
    findings_out: Optional[List[Dict[str, object]]] = None,
    exempted_out: Optional[List[Dict[str, object]]] = None,
) -> Dict[str, object]:
    f_out = findings_out if findings_out is not None else []
    ex_out = exempted_out if exempted_out is not None else []
    workspace_jobs: List[Dict[str, object]] = []
    seen_rel = set()
    uuid_by_file: Dict[str, int] = {}

    # Inside cron/automation dirs, keep archive/backups subdirs (only skip VCS/caches/deps)
    cron_skip_dirs = {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".cache",
        ".pytest_cache",
    }

    for prefix, base in _layer_roots(workspace):
        # Discover canonical AUTOMATION_DIRS plus sibling archived cron dirs (e.g. cron-archive/, cron.d.bak/)
        candidate_folders = set(AUTOMATION_DIRS)
        try:
            for child in base.iterdir():
                if child.is_dir() and not child.is_symlink():
                    low_name = child.name.lower()
                    if "cron" in low_name or low_name in {"archived-routines", "archived_routines"}:
                        candidate_folders.add(child.name)
        except OSError:
            pass

        for folder_name in sorted(candidate_folders):
            root = base / folder_name
            if not root.is_dir() or root.is_symlink():
                continue
            for cur, dirs, files in os.walk(root, topdown=True, followlinks=False):
                dirs[:] = [d for d in sorted(dirs) if d not in cron_skip_dirs and not (Path(cur) / d).is_symlink()]
                for fname in sorted(files):
                    fpath = Path(cur) / fname
                    if fpath.is_symlink():
                        continue
                    rel = fpath.relative_to(workspace).as_posix()
                    if rel in seen_rel or is_credential_file(fname, rel):
                        continue
                    seen_rel.add(rel)

                    preview_lines: List[str] = []
                    file_uuid_count = 0
                    try:
                        raw = fpath.read_text(encoding="utf-8", errors="replace")
                        file_uuid_count = len(UUID_RE.findall(raw))

                        # Collect line indices of up to 6 non-empty, non-comment preview lines
                        preview_line_nos: List[int] = []
                        raw_lines = raw.splitlines()
                        for idx, line in enumerate(raw_lines, start=1):
                            stripped = line.strip()
                            if stripped and not stripped.startswith("#"):
                                preview_line_nos.append(idx)
                            if len(preview_line_nos) >= 6:
                                break

                        if preview_line_nos:
                            # Scan via main scanner BEFORE truncation
                            redacted_full, active_all, exempted_all = scan_and_redact_text(
                                raw[:262144],
                                rel_path=rel,
                                secret_mode=secret_mode,
                                allowlist=allowlist,
                                trust_source_exemptions=trust_source_exemptions,
                                line_offset=0,
                                always_redact_output=True,
                            )
                            preview_set = set(preview_line_nos)
                            for f in active_all:
                                if f.get("line") in preview_set:
                                    f_out.append(
                                        {
                                            "category": "state_inventory",
                                            "inventory_field": "cron_preview",
                                            **f,
                                        }
                                    )
                            for ex in exempted_all:
                                if ex.get("line") in preview_set:
                                    ex_out.append(
                                        {
                                            "category": "state_inventory",
                                            "inventory_field": "cron_preview",
                                            **ex,
                                        }
                                    )
                            redacted_lines = redacted_full.splitlines()
                            for ln_no in preview_line_nos:
                                if 1 <= ln_no <= len(redacted_lines):
                                    s = redacted_lines[ln_no - 1].strip()
                                    if len(s) > 160:
                                        s = s[:157] + "..."
                                    if s:
                                        preview_lines.append(s)
                    except OSError:
                        pass

                    safe_rel = _safe_inventory_path(rel, secret_mode, allowlist, f_out, ex_out)
                    if file_uuid_count > 0:
                        uuid_by_file[safe_rel] = file_uuid_count
                    workspace_jobs.append(
                        {
                            "rel_path": safe_rel,
                            "source": f"{prefix}{folder_name}",
                            "preview": preview_lines,
                            "uuid_refs": file_uuid_count,
                        }
                    )

    system_crontab: Dict[str, object] = {"status": "skipped", "entries": []}
    if probe_runtime and platform.system() != "Windows":
        crontab_bin = shutil.which("crontab")
        if not crontab_bin:
            system_crontab["status"] = "not_installed"
        else:
            try:
                proc = subprocess.run(
                    [crontab_bin, "-l"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if proc.returncode == 0:
                    entries: List[str] = []
                    for idx, line in enumerate(proc.stdout.splitlines(), start=1):
                        stripped = line.strip()
                        if stripped and not stripped.startswith("#"):
                            entries.append(
                                _sanitize_snippet(
                                    stripped,
                                    rel_path="system_crontab",
                                    secret_mode=secret_mode,
                                    allowlist=allowlist,
                                    trust_source_exemptions=trust_source_exemptions,
                                    findings_out=f_out,
                                    exempted_out=ex_out,
                                    line_offset=idx - 1,
                                    max_len=240,
                                    source_field="system_crontab",
                                )
                            )
                    system_crontab = {"status": "captured", "entries": entries}
                else:
                    stderr_l = (proc.stderr or "").lower()
                    status = "empty" if "no crontab" in stderr_l else "unavailable"
                    system_crontab = {"status": status, "entries": []}
            except Exception:
                system_crontab = {"status": "unavailable", "entries": []}

    return {
        "workspace_files": workspace_jobs,
        "system_crontab": system_crontab,
        "uuid_identifier_refs": {
            "count": sum(uuid_by_file.values()),
            "files": len(uuid_by_file),
            "by_file": uuid_by_file,
        },
    }


def inventory_servers(probe_runtime: bool = True) -> Dict[str, object]:
    """Best-effort read-only probe of locally listening TCP servers (ports & process names only)."""
    if not probe_runtime:
        return {"status": "skipped", "listening_ports": []}

    system = platform.system()
    ports: List[Dict[str, object]] = []

    if system == "Linux" and shutil.which("ss"):
        try:
            proc = subprocess.run(
                ["ss", "-tlnp"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local_addr = parts[3]
                    port_match = re.search(r":(\d+)$", local_addr)
                    if not port_match:
                        continue
                    proc_match = re.search(r'users:\(\("([^"]+)"', line)
                    ports.append(
                        {
                            "address": local_addr,
                            "port": int(port_match.group(1)),
                            "process": proc_match.group(1) if proc_match else "unknown",
                        }
                    )
                return {"status": "captured_via_ss", "listening_ports": ports}
        except Exception:
            pass

    if system in ("Linux", "Darwin") and shutil.which("lsof"):
        try:
            proc = subprocess.run(
                ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if proc.returncode == 0:
                seen = set()
                for line in proc.stdout.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 9:
                        continue
                    cmd_name = parts[0]
                    addr_field = parts[8]
                    port_match = re.search(r":(\d+)$", addr_field)
                    if not port_match:
                        continue
                    key = (cmd_name, int(port_match.group(1)))
                    if key in seen:
                        continue
                    seen.add(key)
                    ports.append({"address": addr_field, "port": key[1], "process": cmd_name})
                return {"status": "captured_via_lsof", "listening_ports": ports}
        except Exception:
            pass

    return {"status": "unavailable_or_sandboxed", "listening_ports": []}


def inventory_avatars(
    workspace: Path,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
    findings_out: Optional[List[Dict[str, object]]] = None,
    exempted_out: Optional[List[Dict[str, object]]] = None,
) -> List[Dict[str, object]]:
    """Inventory avatar assets across both layers, aligned with discover_muse.py's `avatars` zone.

    - Any non-credential, non-junk file recursively under `<layer>/avatars/` is counted (matching
      `avatars` opt-in zone 1-to-1 regardless of filename).
    - Outside `avatars/`, image files matching AVATAR_GLOBS or containing 'avatar' under root,
      assets/, images/, media/, profile/ are also detected.
    """
    f_out = findings_out if findings_out is not None else []
    ex_out = exempted_out if exempted_out is not None else []
    found: List[Dict[str, object]] = []
    seen = set()

    # 1. Dedicated avatars/ directories (recursive, aligned with discover_muse.py)
    for _, base in _layer_roots(workspace):
        for av_dir_name in sorted(AVATAR_DIRS):
            av_dir = base / av_dir_name
            if not av_dir.is_dir() or av_dir.is_symlink():
                continue
            for cur, dirs, files in os.walk(av_dir, topdown=True, followlinks=False):
                dirs[:] = [
                    d
                    for d in sorted(dirs)
                    if d not in EXCLUDED_DIRS and not (Path(cur) / d).is_symlink()
                ]
                for fname in sorted(files):
                    fpath = Path(cur) / fname
                    if fpath.is_symlink():
                        continue
                    rel = fpath.relative_to(workspace).as_posix()
                    if rel in seen:
                        continue
                    if is_credential_file(fname, rel) or _matches_any(fname, rel, JUNK_FILE_GLOBS):
                        continue
                    seen.add(rel)
                    try:
                        sz = fpath.stat().st_size
                    except OSError:
                        sz = 0
                    safe_rel = _safe_inventory_path(rel, secret_mode, allowlist, f_out, ex_out)
                    found.append({"rel_path": safe_rel, "size": sz})

    # 2. Loose avatar images in common asset/root directories
    loose_dirs: List[Path] = []
    for _, base in _layer_roots(workspace):
        loose_dirs.extend([base, base / "assets", base / "images", base / "media", base / "profile"])

    for d in loose_dirs:
        if not d.is_dir() or d.is_symlink():
            continue
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_file() or entry.is_symlink():
                continue
            if entry.suffix.lower() not in IMAGE_EXTS:
                continue
            rel = entry.relative_to(workspace).as_posix()
            if rel in seen:
                continue
            if is_credential_file(entry.name, rel):
                continue
            if _matches_any(entry.name, rel, AVATAR_GLOBS) or "avatar" in entry.name.lower():
                seen.add(rel)
                try:
                    sz = entry.stat().st_size
                except OSError:
                    sz = 0
                safe_rel = _safe_inventory_path(rel, secret_mode, allowlist, f_out, ex_out)
                found.append({"rel_path": safe_rel, "size": sz})

    return found


def build_state_inventory(
    workspace: Path,
    probe_runtime: bool = False,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
    findings_out: Optional[List[Dict[str, object]]] = None,
    exempted_out: Optional[List[Dict[str, object]]] = None,
) -> Dict[str, object]:
    workspace = workspace.resolve()
    f_out = findings_out if findings_out is not None else []
    ex_out = exempted_out if exempted_out is not None else []

    layout = detect_layout(workspace)
    spaces = inventory_spaces(
        workspace,
        secret_mode=secret_mode,
        allowlist=allowlist,
        trust_source_exemptions=trust_source_exemptions,
        findings_out=f_out,
        exempted_out=ex_out,
    )
    connectors = inventory_custom_connectors(
        workspace,
        secret_mode=secret_mode,
        allowlist=allowlist,
        findings_out=f_out,
        exempted_out=ex_out,
    )
    cron_info = inventory_cron_and_routines(
        workspace,
        probe_runtime=probe_runtime,
        secret_mode=secret_mode,
        allowlist=allowlist,
        trust_source_exemptions=trust_source_exemptions,
        findings_out=f_out,
        exempted_out=ex_out,
    )
    servers = inventory_servers(probe_runtime=probe_runtime)
    avatars = inventory_avatars(
        workspace,
        secret_mode=secret_mode,
        allowlist=allowlist,
        findings_out=f_out,
        exempted_out=ex_out,
    )

    space_dbs = [db["rel_path"] for sp in spaces for db in sp["databases"]]
    uuid_refs = cron_info.get("uuid_identifier_refs", {"count": 0, "files": 0})
    uuid_note = (
        f" Detected {uuid_refs['count']} UUID-like environment/job identifier(s) across "
        f"{uuid_refs['files']} file(s) — verify or remap IDs after migrating."
        if uuid_refs.get("count", 0) > 0
        else ""
    )

    checklist = [
        {
            "item": "Muse UI Avatar, Display Name & Voice Settings",
            "status": "local_files_found" if avatars else "ui_only_not_on_disk",
            "note": (
                f"Detected {len(avatars)} local avatar asset(s); also verify avatar/voice settings in Muse UI."
                if avatars
                else "No local avatar image found in workspace. Record or re-upload your Muse avatar/voice in Muse UI settings."
            ),
        },
        {
            "item": "Connected OAuth Integrations / Connectors",
            "status": "manual_reauth_required",
            "note": (
                f"Detected {len(connectors)} local custom connector(s) (backed up in core profile). "
                "OAuth grants (Google Drive, Gmail, Calendar, Notion, Instagram, etc.) live outside workspace files and must be re-connected after migration."
            ),
        },
        {
            "item": "Excluded Credential & API Key Files",
            "status": "excluded_by_design",
            "note": ".env, api-key*, *.pem, *.key, and *credentials* files are never copied. Restore secrets manually from your password manager.",
        },
        {
            "item": "Spaces Applications & Stateful Databases (app.db)",
            "status": "detected_opt_in" if spaces else "none_detected",
            "note": (
                f"Detected {len(spaces)} Space(s) with {len(space_dbs)} primary database file(s). "
                "Spaces are excluded from --profile core by default; use --include spaces_code (and --include spaces_data if you want app.db snapshots while apps are stopped)."
                if spaces
                else "No ts-spaces/ or spaces/ apps detected."
            ),
        },
        {
            "item": "Scheduled Cron / Loop Jobs & Background Servers",
            "status": "detected"
            if (
                cron_info["workspace_files"]
                or cron_info["system_crontab"]["entries"]
                or servers["listening_ports"]
            )
            else "none_detected",
            "note": (
                "Restoring cron.d/ files does not automatically register runtime loops or restart servers. "
                "Review STATE_INVENTORY.json before re-enabling schedules." + uuid_note
            ),
        },
    ]

    return {
        "captured_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "workspace": str(workspace),
        "layout": layout,
        "platform": platform.system(),
        "spaces": spaces,
        "custom_connectors": connectors,
        "cron_and_routines": cron_info,
        "running_servers": servers,
        "avatar_assets": avatars,
        "out_of_band_checklist": checklist,
        "security": {
            "redacted_preview_findings": len(f_out),
            "exempted_preview_findings": len(ex_out),
        },
    }


def print_human_inventory(inv: Dict[str, object]) -> None:
    layout_type = inv.get("layout", {}).get("type", "unknown")
    print(f"Runtime State Inventory : {inv['workspace']} ({inv['platform']}, layout={layout_type})")
    print(f"  Spaces detected       : {len(inv['spaces'])}")
    for sp in inv["spaces"]:
        db_note = f", DBs={len(sp['databases'])}" if sp["databases"] else ""
        print(f"    - {sp['root_dir']} ({sp['code_files']} code files{db_note})")
        for db in sp["databases"]:
            wal_note = f", +{db['sidecars']} WAL/SHM sidecar(s)" if db.get("sidecars") else ""
            print(f"        [DB] {db['rel_path']} ({db['size']} bytes{wal_note})")

    print(f"  Custom Connectors     : {len(inv['custom_connectors'])}")
    for conn in inv["custom_connectors"][:8]:
        print(f"    - {conn['rel_path']} ({conn['files']} file(s))")

    cron = inv["cron_and_routines"]
    uuid_refs = cron.get("uuid_identifier_refs", {"count": 0, "files": 0})
    uuid_str = (
        f", {uuid_refs['count']} UUID ref(s) in {uuid_refs['files']} file(s)"
        if uuid_refs.get("count", 0) > 0
        else ""
    )
    print(
        f"  Cron / Routines       : {len(cron['workspace_files'])} workspace file(s), "
        f"system crontab={cron['system_crontab']['status']} ({len(cron['system_crontab']['entries'])} entries){uuid_str}"
    )
    for job in cron["workspace_files"][:8]:
        print(f"    - {job['rel_path']}")

    srv = inv["running_servers"]
    print(f"  Listening Servers     : {len(srv['listening_ports'])} ({srv['status']})")
    for p in srv["listening_ports"][:8]:
        print(f"    - :{p['port']} ({p['process']})")

    print(f"  Local Avatar Assets   : {len(inv['avatar_assets'])}")
    for av in inv["avatar_assets"][:10]:
        print(f"    - {av['rel_path']}")
    if len(inv["avatar_assets"]) > 10:
        print(f"    ... (+{len(inv['avatar_assets']) - 10} more)")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Inventory Meta Muse Spaces, connectors, cron jobs, running servers, and out-of-band state."
    )
    parser.add_argument("--workspace", help="Explicit path to Muse root (or workspace/ subdir).")
    parser.add_argument(
        "--strict-root",
        action="store_true",
        help="Disable automatic promotion from <root>/workspace to <root>.",
    )
    parser.add_argument(
        "--probe-runtime",
        action="store_true",
        help="Opt in to read-only OS-level probes (crontab -l, ss/lsof). Off by default.",
    )
    parser.add_argument(
        "--skip-runtime-probes",
        action="store_true",
        help="Deprecated alias (OS-level probes are already off by default).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    try:
        workspace, _, _, _ = find_workspace(args.workspace, strict_root=args.strict_root)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    probe_runtime = bool(args.probe_runtime) and not bool(args.skip_runtime_probes)
    inv = build_state_inventory(workspace, probe_runtime=probe_runtime)
    if args.json:
        print(json.dumps(inv, indent=2, ensure_ascii=False))
    else:
        print_human_inventory(inv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
