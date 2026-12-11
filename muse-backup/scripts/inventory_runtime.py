#!/usr/bin/env python3
"""Read-only inventory of Meta Muse state beyond plain markdown files.

Supports both dual-layer (/home/hatch + /home/hatch/workspace/) and flat layouts.
Captures structured metadata (never raw secrets) for:
1. Spaces apps (ts-spaces/, spaces/, muse-spaces/ at Layer 1 or workspace/ Layer 2) + DB detection (app.db)
2. Custom connectors (custom-connectors/ at Layer 1 or workspace/ Layer 2)
3. Scheduled jobs & cron definitions (cron.d/, routines/, automations/ at both layers + system crontab)
4. Running local servers / listening ports (best-effort POSIX probe, gracefully degraded if restricted)
5. Avatar / profile visual assets & out-of-band UI/OAuth state checklist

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
    CONNECTOR_TOP_DIRS,
    DB_FILE_GLOBS,
    EXCLUDED_DIRS,
    LAYER2_DIR_NAMES,
    SPACES_DIRS,
    _matches_any,
    detect_layout,
    find_workspace,
    is_credential_file,
)

AVATAR_GLOBS = (
    "avatar.*",
    "profile-pic.*",
    "profile_pic.*",
    "portrait.*",
    "icon.*",
)
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".ico"}

INLINE_SECRET_SUB = re.compile(
    r"(\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{20,}\b|"
    r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|"
    r"\bAIza[0-9A-Za-z_-]{35}\b|"
    r"\bEAA[A-Za-z0-9]{30,}\b|"
    r"(?i:(?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+=]{16,}['\"]?))"
)


def _redact_preview(text: str) -> str:
    return INLINE_SECRET_SUB.sub("[REDACTED]", text)


def _layer_roots(root: Path) -> List[Tuple[str, Path]]:
    """Return Layer 1 (prefix='') and any Layer 2 workspace/ subdir (prefix='workspace/')."""
    roots: List[Tuple[str, Path]] = [("", root)]
    for sub_name in sorted(LAYER2_DIR_NAMES):
        sub = root / sub_name
        if sub.is_dir() and not sub.is_symlink():
            roots.append((f"{sub_name}/", sub))
    return roots


def _extract_space_purpose(space_dir: Path) -> Optional[str]:
    """Best-effort extract a one-line Space description from package.json or README.md."""
    pkg = space_dir / "package.json"
    if pkg.is_file() and not pkg.is_symlink():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
            desc = str(data.get("description") or "").strip()
            if desc:
                return _redact_preview(desc[:160])
        except Exception:
            pass

    for readme_name in ("README.md", "readme.md", "SPACE.md"):
        rp = space_dir / readme_name
        if rp.is_file() and not rp.is_symlink():
            try:
                for line in rp.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip().lstrip("#").strip()
                    if s:
                        return _redact_preview(s[:160])
            except OSError:
                pass
    return None


def inventory_spaces(workspace: Path) -> List[Dict[str, object]]:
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
                    or entry.name in EXCLUDED_DIRS
                ):
                    continue
                rel_space_root = f"{prefix}{folder_name}/{entry.name}"
                if rel_space_root in seen_roots:
                    continue
                seen_roots.add(rel_space_root)

                code_files = 0
                code_bytes = 0
                db_files: List[Dict[str, object]] = []
                entrypoints: List[str] = []
                has_package_json = False

                for cur, dirs, files in os.walk(entry, topdown=True, followlinks=False):
                    dirs[:] = [
                        d
                        for d in dirs
                        if d not in EXCLUDED_DIRS and not (Path(cur) / d).is_symlink()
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

                        if _matches_any(fname, rel, DB_FILE_GLOBS):
                            db_files.append(
                                {"rel_path": f"{rel_space_root}/{rel}", "size": sz}
                            )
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

                spaces_found.append(
                    {
                        "name": entry.name,
                        "root_dir": rel_space_root,
                        "purpose": _extract_space_purpose(entry),
                        "code_files": code_files,
                        "code_bytes": code_bytes,
                        "has_package_json": has_package_json,
                        "entrypoints": entrypoints,
                        "databases": db_files,
                        "stateful_db_warning": bool(db_files),
                    }
                )
    return spaces_found


def inventory_custom_connectors(workspace: Path) -> List[Dict[str, object]]:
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

                if entry.is_dir():
                    file_count = sum(
                        1
                        for cur, dirs, files in os.walk(entry, topdown=True, followlinks=False)
                        for f in files
                        if not (Path(cur) / f).is_symlink()
                        and not is_credential_file(f, (Path(cur) / f).relative_to(workspace).as_posix())
                    )
                    connectors.append(
                        {"name": entry.name, "rel_path": rel_entry, "kind": "dir", "files": file_count}
                    )
                elif entry.is_file() and not is_credential_file(entry.name, rel_entry):
                    connectors.append(
                        {"name": entry.name, "rel_path": rel_entry, "kind": "file", "files": 1}
                    )
    return connectors


def inventory_cron_and_routines(workspace: Path, probe_runtime: bool = True) -> Dict[str, object]:
    workspace_jobs: List[Dict[str, object]] = []
    seen_rel = set()

    for prefix, base in _layer_roots(workspace):
        for folder_name in sorted(AUTOMATION_DIRS):
            root = base / folder_name
            if not root.is_dir() or root.is_symlink():
                continue
            for cur, dirs, files in os.walk(root, topdown=True, followlinks=False):
                dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]
                for fname in sorted(files):
                    fpath = Path(cur) / fname
                    if fpath.is_symlink():
                        continue
                    rel = fpath.relative_to(workspace).as_posix()
                    if rel in seen_rel or is_credential_file(fname, rel):
                        continue
                    seen_rel.add(rel)

                    preview_lines: List[str] = []
                    try:
                        raw = fpath.read_text(encoding="utf-8", errors="replace")
                        for line in raw.splitlines():
                            stripped = line.strip()
                            if stripped and not stripped.startswith("#"):
                                preview_lines.append(_redact_preview(stripped[:160]))
                            if len(preview_lines) >= 6:
                                break
                    except OSError:
                        pass
                    workspace_jobs.append(
                        {
                            "rel_path": rel,
                            "source": f"{prefix}{folder_name}",
                            "preview": preview_lines,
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
                    entries = [
                        _redact_preview(line.strip())
                        for line in proc.stdout.splitlines()
                        if line.strip() and not line.strip().startswith("#")
                    ]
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


def inventory_avatars(workspace: Path) -> List[Dict[str, object]]:
    found: List[Dict[str, object]] = []
    search_dirs: List[Path] = []
    for _, base in _layer_roots(workspace):
        search_dirs.extend(
            [base, base / "avatars", base / "assets", base / "images", base / "media", base / "profile"]
        )

    seen = set()
    for d in search_dirs:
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
            if _matches_any(entry.name, rel, AVATAR_GLOBS) or "avatar" in entry.name.lower():
                seen.add(rel)
                try:
                    sz = entry.stat().st_size
                except OSError:
                    sz = 0
                found.append({"rel_path": rel, "size": sz})
    return found


def build_state_inventory(workspace: Path, probe_runtime: bool = False) -> Dict[str, object]:
    workspace = workspace.resolve()
    layout = detect_layout(workspace)
    spaces = inventory_spaces(workspace)
    connectors = inventory_custom_connectors(workspace)
    cron_info = inventory_cron_and_routines(workspace, probe_runtime=probe_runtime)
    servers = inventory_servers(probe_runtime=probe_runtime)
    avatars = inventory_avatars(workspace)

    space_dbs = [db["rel_path"] for sp in spaces for db in sp["databases"]]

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
                f"Detected {len(spaces)} Space(s) with {len(space_dbs)} database file(s). "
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
            "note": "Restoring cron.d/ files does not automatically register runtime loops or restart servers. Review STATE_INVENTORY.json before re-enabling schedules.",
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
    }


def print_human_inventory(inv: Dict[str, object]) -> None:
    layout_type = inv.get("layout", {}).get("type", "unknown")
    print(f"Runtime State Inventory : {inv['workspace']} ({inv['platform']}, layout={layout_type})")
    print(f"  Spaces detected       : {len(inv['spaces'])}")
    for sp in inv["spaces"]:
        db_note = f", DBs={len(sp['databases'])}" if sp["databases"] else ""
        print(f"    - {sp['root_dir']} ({sp['code_files']} code files{db_note})")
        for db in sp["databases"]:
            print(f"        [DB] {db['rel_path']} ({db['size']} bytes)")

    print(f"  Custom Connectors     : {len(inv['custom_connectors'])}")
    for conn in inv["custom_connectors"][:8]:
        print(f"    - {conn['rel_path']} ({conn['files']} file(s))")

    cron = inv["cron_and_routines"]
    print(
        f"  Cron / Routines       : {len(cron['workspace_files'])} workspace file(s), "
        f"system crontab={cron['system_crontab']['status']} ({len(cron['system_crontab']['entries'])} entries)"
    )
    for job in cron["workspace_files"][:8]:
        print(f"    - {job['rel_path']}")

    srv = inv["running_servers"]
    print(f"  Listening Servers     : {len(srv['listening_ports'])} ({srv['status']})")
    for p in srv["listening_ports"][:8]:
        print(f"    - :{p['port']} ({p['process']})")

    print(f"  Local Avatar Assets   : {len(inv['avatar_assets'])}")
    for av in inv["avatar_assets"]:
        print(f"    - {av['rel_path']}")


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
