#!/usr/bin/env python3
"""Create a secret-safe, SHA-256 verified snapshot of a Meta Muse workspace.

Safety-first defaults (v1.1):
- Scope defaults to --profile core (core_identity, memory, skills, automations, configs).
  Opt-in zones (derived_memory, spaces_code, spaces_data, workspace_files) are skipped unless
  explicitly added via --include or --profile.
- Execution defaults to DRY-RUN (approval gate): no files are written until --execute is passed.
- Captures out-of-filesystem runtime metadata into STATE_INVENTORY.json (Spaces, cron, servers,
  avatar assets, and manual post-restore checklist).
- Never modifies source workspace files; secret redaction applies only to backup copies.

Zero external dependencies (Python 3.8+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from discover_muse import (  # noqa: E402
    BACKUP_PROFILES,
    detect_layout,
    find_workspace,
    resolve_categories,
    scan_workspace,
)
from inventory_runtime import build_state_inventory  # noqa: E402

SCHEMA_VERSION = "1.3.0"

# Ordered secret detection rules: (rule_name, regex, group_index_to_redact_or_0_for_full_match)
SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], int]] = [
    (
        "PRIVATE_KEY_BLOCK",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        0,
    ),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), 0),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), 0),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), 0),
    ("OPENAI_OR_STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"), 0),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), 0),
    ("META_ACCESS_TOKEN", re.compile(r"\bEAA[A-Za-z0-9]{30,}\b"), 0),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|client[_-]?secret|bearer[_-]?token|secret[_-]?key|private[_-]?token|password|passwd)\b\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{16,})["']?"""
        ),
        1,
    ),
]

PLACEHOLDER_SUBSTRINGS = (
    "redacted",
    "your_",
    "your-",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "dummy",
    "fake_",
    "xxxx",
    "00000000",
)


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(tok in low for tok in PLACEHOLDER_SUBSTRINGS):
        return True
    if len(set(low)) <= 2:
        return True
    return False


def _is_likely_text(raw: bytes) -> bool:
    if b"\x00" in raw[:8192]:
        return False
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def scan_and_redact(raw: bytes, secret_mode: str) -> Tuple[bytes, List[Dict[str, object]]]:
    """Scan bytes for inline secrets. Returns (processed_bytes, findings)."""
    if not _is_likely_text(raw):
        return raw, []

    text = raw.decode("utf-8")
    findings: List[Dict[str, object]] = []

    for rule_name, pattern, group_idx in SECRET_PATTERNS:
        matches = list(pattern.finditer(text))
        if not matches:
            continue

        valid_matches = []
        for m in matches:
            secret_val = m.group(group_idx)
            if not secret_val or _is_placeholder(secret_val):
                continue
            line_no = text.count("\n", 0, m.start(group_idx)) + 1
            valid_matches.append((m.start(group_idx), m.end(group_idx), line_no))

        if not valid_matches:
            continue

        for _, _, line_no in valid_matches:
            findings.append(
                {
                    "rule": rule_name,
                    "line": line_no,
                    "action": "redacted" if secret_mode == "redact" else secret_mode,
                }
            )

        if secret_mode == "redact":
            for start, end, _ in reversed(valid_matches):
                replacement = f"[REDACTED:{rule_name}]"
                text = text[:start] + replacement + text[end:]

    if secret_mode == "redact" and findings:
        return text.encode("utf-8"), findings
    return raw, findings


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_restore_note(manifest: Dict[str, object], state_inventory: Dict[str, object]) -> str:
    created = manifest["created_at_utc"]
    ws = manifest["source_workspace"]
    stats = manifest["summary"]
    sec = manifest["security"]

    lines = [
        "# Muse Backup Snapshot",
        "",
        f"- **Created (UTC):** `{created}`",
        f"- **Source Root:** `{ws}` (`{manifest.get('layout', {}).get('type', 'unknown')}`)",
        f"- **Backup Profile:** `{manifest['profile']}` ({', '.join(manifest['selected_categories'])})",
        f"- **Files Backed Up:** {stats['total_files']} ({stats['total_bytes']} bytes)",
        f"- **Secret Mode:** `{sec['secret_mode']}`",
        f"- **Credential Files Excluded:** {sec['excluded_credential_files']}",
        f"- **Inline Secrets Flagged/Redacted:** {len(sec['findings'])}",
        "",
        "## Category Breakdown",
        "",
    ]
    for cat, count in stats["by_category"].items():
        lines.append(f"- `{cat}`: {count} files")

    skipped_zones = stats.get("skipped_opt_in_zones", {})
    if skipped_zones:
        lines.extend(["", "## Opt-In Zones Skipped by Profile", ""])
        for zone, info in skipped_zones.items():
            lines.append(f"- `{zone}`: {info['count']} files ({info['total_bytes']} bytes)")

    lines.extend(["", "## Out-of-Filesystem State Summary (`STATE_INVENTORY.json`)", ""])
    lines.append(f"- **Spaces Detected:** {len(state_inventory['spaces'])}")
    for sp in state_inventory["spaces"]:
        db_str = f", DBs: {', '.join(d['rel_path'] for d in sp['databases'])}" if sp["databases"] else ""
        lines.append(f"  - `{sp['root_dir']}` ({sp['code_files']} code files{db_str})")

    lines.append(f"- **Custom Connectors:** {len(state_inventory.get('custom_connectors', []))}")

    cron = state_inventory["cron_and_routines"]
    lines.append(
        f"- **Cron / Routines:** {len(cron['workspace_files'])} workspace file(s), "
        f"system crontab `{cron['system_crontab']['status']}` ({len(cron['system_crontab']['entries'])} entries)"
    )
    srv = state_inventory["running_servers"]
    lines.append(
        f"- **Listening Servers:** {len(srv['listening_ports'])} ({srv['status']})"
    )
    lines.append(f"- **Local Avatar Assets:** {len(state_inventory['avatar_assets'])}")

    lines.extend(
        [
            "",
            "## Quick Verify & Restore",
            "",
            "```bash",
            "# 1. Verify SHA-256 integrity & run empty-directory restore drill (mandatory check)",
            "python3 scripts/restore_muse.py --backup <this-backup-path> --verify-only",
            "python3 scripts/restore_muse.py --backup <this-backup-path> --drill",
            "",
            "# 2. Preview restore (dry-run by default; writes zero files)",
            "python3 scripts/restore_muse.py --backup <this-backup-path> --target <workspace>",
            "",
            "# 3. Execute restore (requires --execute; auto-creates .muse-pre-restore-* safety copy)",
            "python3 scripts/restore_muse.py --backup <this-backup-path> --target <workspace> --execute",
            "",
            "# Optional: restore only persona and curated memory",
            "python3 scripts/restore_muse.py --backup <this-backup-path> --target <workspace> --categories core_identity,memory --execute",
            "```",
            "",
            "After restoring files, review `STATE_INVENTORY.json` to reconnect OAuth connectors, "
            "restore excluded credentials, verify Muse avatar/voice settings, and re-enable cron/Space servers.",
            "",
        ]
    )
    return "\n".join(lines)


def load_config(config_path: Optional[str]) -> Dict[str, object]:
    if not config_path:
        return {}
    p = Path(config_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def write_dir_snapshot(
    dest_dir: Path,
    payloads: List[Tuple[str, bytes]],
    manifest_bytes: bytes,
    state_bytes: bytes,
    note_bytes: bytes,
    overwrite_dir: bool = False,
) -> Path:
    if dest_dir.exists():
        if not dest_dir.is_dir():
            raise FileExistsError(f"Target path exists and is not a directory: {dest_dir}")
        existing_entries = [p for p in dest_dir.iterdir() if p.name != ".git"]
        if existing_entries:
            if not overwrite_dir:
                raise FileExistsError(
                    f"Refusing to overwrite non-empty directory: {dest_dir}. "
                    "Use a fresh --dir-name, remove it manually, or pass --overwrite-dir "
                    "(only allowed on directories containing an existing muse-backup MANIFEST.json)."
                )
            if not (dest_dir / "MANIFEST.json").is_file():
                raise PermissionError(
                    f"Refusing --overwrite-dir on {dest_dir}: no existing MANIFEST.json found "
                    "(safety guard prevents deleting non-backup directories)."
                )
            for item in existing_entries:
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink()

    files_root = dest_dir / "files"
    files_root.mkdir(parents=True, exist_ok=True)

    (dest_dir / "MANIFEST.json").write_bytes(manifest_bytes)
    (dest_dir / "STATE_INVENTORY.json").write_bytes(state_bytes)
    (dest_dir / "RESTORE_NOTE.md").write_bytes(note_bytes)

    for rel_posix, data in payloads:
        out_path = files_root / Path(rel_posix)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)

    return dest_dir


def write_zip_snapshot(
    zip_path: Path,
    payloads: List[Tuple[str, bytes]],
    manifest_bytes: bytes,
    state_bytes: bytes,
    note_bytes: bytes,
) -> Path:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("MANIFEST.json", manifest_bytes)
        zf.writestr("STATE_INVENTORY.json", state_bytes)
        zf.writestr("RESTORE_NOTE.md", note_bytes)
        for rel_posix, data in payloads:
            zf.writestr(f"files/{rel_posix}", data)
    return zip_path


def write_targz_snapshot(
    tar_path: Path,
    payloads: List[Tuple[str, bytes]],
    manifest_bytes: bytes,
    state_bytes: bytes,
    note_bytes: bytes,
) -> Path:
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())

    def _add_bytes(tf: tarfile.TarFile, arcname: str, data: bytes) -> None:
        info = tarfile.TarInfo(name=arcname)
        info.size = len(data)
        info.mtime = now_ts
        info.mode = 0o644
        tf.addfile(info, io.BytesIO(data))

    with tarfile.open(tar_path, "w:gz") as tf:
        _add_bytes(tf, "MANIFEST.json", manifest_bytes)
        _add_bytes(tf, "STATE_INVENTORY.json", state_bytes)
        _add_bytes(tf, "RESTORE_NOTE.md", note_bytes)
        for rel_posix, data in payloads:
            _add_bytes(tf, f"files/{rel_posix}", data)
    return tar_path


def run_backup(
    workspace: Path,
    output_dir: Path,
    formats: Sequence[str],
    profile: str = "core",
    selected_categories: Optional[Sequence[str]] = None,
    secret_mode: str = "redact",
    max_file_mb: float = 25.0,
    extra_include_globs: Sequence[str] = (),
    extra_exclude_globs: Sequence[str] = (),
    dir_name: Optional[str] = None,
    execute: bool = False,
    probe_runtime: bool = False,
    overwrite_dir: bool = False,
    layout: Optional[Dict[str, object]] = None,
) -> Tuple[int, Dict[str, object]]:
    cats = list(selected_categories) if selected_categories is not None else resolve_categories(profile=profile)
    resolved_layout = layout or detect_layout(workspace)

    # Prevent recursively backing up output_dir if it sits inside workspace
    included, excluded = scan_workspace(
        workspace=workspace,
        max_file_mb=max_file_mb,
        include_categories=cats,
        extra_include_globs=extra_include_globs,
        extra_exclude_globs=extra_exclude_globs,
        exclude_paths=[output_dir],
    )

    state_inventory = build_state_inventory(workspace, probe_runtime=probe_runtime)

    payloads: List[Tuple[str, bytes]] = []
    manifest_files: List[Dict[str, object]] = []
    all_secret_findings: List[Dict[str, object]] = []
    category_counts: Dict[str, int] = {}

    for item in included:
        src_path = workspace / Path(item.rel_path)
        raw = src_path.read_bytes()
        processed, findings = scan_and_redact(raw, secret_mode=secret_mode)

        for f in findings:
            all_secret_findings.append({"rel_path": item.rel_path, **f})

        digest = sha256_bytes(processed)
        payloads.append((item.rel_path, processed))
        manifest_files.append(
            {
                "rel_path": item.rel_path,
                "category": item.category,
                "size": len(processed),
                "sha256": digest,
                "mtime": item.mtime,
                "redacted": bool(findings and secret_mode == "redact"),
            }
        )
        category_counts[item.category] = category_counts.get(item.category, 0) + 1

    if secret_mode == "strict" and all_secret_findings:
        return 2, {
            "status": "aborted_secrets_detected",
            "workspace": str(workspace),
            "profile": profile,
            "secret_findings": all_secret_findings,
        }

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    stamp = now_utc.strftime("%Y%m%d-%H%M%S")
    cred_excluded = [e for e in excluded if e.reason == "credential_file"]

    skipped_opt_in: Dict[str, Dict[str, object]] = {}
    for e in excluded:
        if e.reason.startswith("opt_in_zone_skipped:") and e.category:
            bucket = skipped_opt_in.setdefault(
                e.category, {"count": 0, "total_bytes": 0, "sample_files": []}
            )
            bucket["count"] += 1
            bucket["total_bytes"] += e.size
            if len(bucket["sample_files"]) < 5:
                bucket["sample_files"].append(e.rel_path)

    state_bytes = (json.dumps(state_inventory, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    manifest: Dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "created_at_utc": now_utc.isoformat(),
        "snapshot_id": f"muse-backup-{stamp}",
        "source_workspace": str(workspace),
        "layout": resolved_layout,
        "profile": profile,
        "selected_categories": cats,
        "state_inventory_sha256": sha256_bytes(state_bytes),
        "summary": {
            "total_files": len(manifest_files),
            "total_bytes": sum(int(f["size"]) for f in manifest_files),
            "by_category": category_counts,
            "excluded_files": len(excluded),
            "skipped_opt_in_zones": skipped_opt_in,
        },
        "security": {
            "secret_mode": secret_mode,
            "excluded_credential_files": len(cred_excluded),
            "credential_paths_redacted": True,
            "findings": all_secret_findings,
        },
        "files": manifest_files,
        "excluded": [
            {"rel_path": e.rel_path, "reason": e.reason, "size": e.size}
            for e in excluded
            if e.reason != "credential_file"
        ],
    }

    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    note_bytes = build_restore_note(manifest, state_inventory).encode("utf-8")

    artifacts: List[Dict[str, str]] = []
    if execute:
        output_dir.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            if fmt == "zip":
                p = write_zip_snapshot(
                    output_dir / f"muse-backup-{stamp}.zip",
                    payloads,
                    manifest_bytes,
                    state_bytes,
                    note_bytes,
                )
                artifacts.append({"format": "zip", "path": str(p)})
            elif fmt == "tar.gz":
                p = write_targz_snapshot(
                    output_dir / f"muse-backup-{stamp}.tar.gz",
                    payloads,
                    manifest_bytes,
                    state_bytes,
                    note_bytes,
                )
                artifacts.append({"format": "tar.gz", "path": str(p)})
            elif fmt == "dir":
                folder = dir_name or f"muse-backup-{stamp}"
                p = write_dir_snapshot(
                    output_dir / folder,
                    payloads,
                    manifest_bytes,
                    state_bytes,
                    note_bytes,
                    overwrite_dir=overwrite_dir,
                )
                artifacts.append({"format": "dir", "path": str(p)})
            else:
                raise ValueError(f"Unsupported format: {fmt}")

    result = {
        "status": "success" if execute else "dry_run",
        "executed": execute,
        "snapshot_id": manifest["snapshot_id"],
        "workspace": str(workspace),
        "layout": resolved_layout,
        "profile": profile,
        "selected_categories": cats,
        "artifacts": artifacts,
        "summary": manifest["summary"],
        "security": manifest["security"],
        "state_inventory_summary": {
            "spaces_count": len(state_inventory["spaces"]),
            "space_databases": [
                db["rel_path"]
                for sp in state_inventory["spaces"]
                for db in sp["databases"]
            ],
            "custom_connectors": len(state_inventory.get("custom_connectors", [])),
            "workspace_cron_files": len(state_inventory["cron_and_routines"]["workspace_files"]),
            "system_crontab_status": state_inventory["cron_and_routines"]["system_crontab"]["status"],
            "listening_servers": len(state_inventory["running_servers"]["listening_ports"]),
            "avatar_assets": len(state_inventory["avatar_assets"]),
        },
    }
    return 0, result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Create a secret-safe backup snapshot of a Meta Muse workspace. "
            "Runs in DRY-RUN preview mode by default; pass --execute to write files."
        )
    )
    parser.add_argument("--workspace", help="Path to Muse root or workspace/ subdir (auto-discovered if omitted).")
    parser.add_argument(
        "--strict-root",
        action="store_true",
        help="Disable automatic promotion from <root>/workspace to <root>.",
    )
    parser.add_argument("--output", help="Output directory for backup artifacts (default: ./muse-backups).")
    parser.add_argument(
        "--profile",
        choices=tuple(BACKUP_PROFILES.keys()),
        default=None,
        help="Scope preset: core (default), core+spaces, or full.",
    )
    parser.add_argument(
        "--include",
        help="Comma-separated opt-in zones to add (derived_memory,spaces_code,spaces_data,workspace_files).",
    )
    parser.add_argument("--categories", help="Explicit comma-separated category override.")
    parser.add_argument(
        "--format",
        default=None,
        help="Comma-separated output formats: zip, tar.gz, dir (default: zip).",
    )
    parser.add_argument("--dir-name", help="Custom folder name when using --format dir.")
    parser.add_argument(
        "--overwrite-dir",
        action="store_true",
        help="Allow replacing an existing muse-backup directory (requires existing MANIFEST.json; preserves .git/).",
    )
    parser.add_argument(
        "--secret-mode",
        choices=("redact", "warn", "strict"),
        default=None,
        help="How to handle inline secrets detected in text files (default: redact).",
    )
    parser.add_argument("--max-file-mb", type=float, default=None, help="Skip files larger than N MB.")
    parser.add_argument("--config", help="Path to optional backup-config JSON file.")
    parser.add_argument(
        "--execute",
        "--yes",
        dest="execute",
        action="store_true",
        help="Actually write backup artifacts (default without this flag is dry-run preview).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Explicit dry-run preview (overrides --execute; also the default behavior).",
    )
    parser.add_argument(
        "--probe-runtime",
        action="store_true",
        help="Opt in to read-only OS-level probes (crontab -l, ss/lsof) for STATE_INVENTORY.json. Off by default.",
    )
    parser.add_argument(
        "--skip-runtime-probes",
        action="store_true",
        help="Deprecated alias (OS-level probes are already off by default).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    try:
        cfg = load_config(args.config)
        ws_arg = args.workspace or (cfg.get("workspace") or None)
        workspace, _, _, layout = find_workspace(
            str(ws_arg) if ws_arg else None, strict_root=args.strict_root
        )

        profile = args.profile or str(cfg.get("profile") or "core")
        opt_in_list = (
            [z.strip() for z in args.include.split(",") if z.strip()]
            if args.include
            else [str(z) for z in cfg.get("include_opt_in", [])]
        )
        explicit_cats = (
            [c.strip() for c in args.categories.split(",") if c.strip()]
            if args.categories
            else ([str(c) for c in cfg["include_categories"]] if cfg.get("include_categories") else None)
        )
        selected_categories = resolve_categories(
            profile=profile,
            include_opt_in=opt_in_list,
            explicit_categories=explicit_cats,
        )
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    out_str = args.output or str(cfg.get("output_dir") or "./muse-backups")
    output_dir = Path(out_str).expanduser().resolve()

    if args.format:
        formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    elif cfg.get("formats"):
        formats = [str(f).strip().lower() for f in cfg["formats"]]
    else:
        formats = ["zip"]

    valid_formats = {"zip", "tar.gz", "dir"}
    invalid = [f for f in formats if f not in valid_formats]
    if invalid:
        print(f"ERROR: Unsupported format(s): {', '.join(invalid)}", file=sys.stderr)
        return 1

    secret_mode = args.secret_mode or str(cfg.get("secret_mode") or "redact")
    max_file_mb = args.max_file_mb if args.max_file_mb is not None else float(cfg.get("max_file_mb", 25.0))
    extra_includes = [str(x) for x in cfg.get("extra_include_globs", [])]
    extra_excludes = [str(x) for x in cfg.get("extra_exclude_globs", [])]

    execute = bool(args.execute) and not bool(args.dry_run)
    probe_runtime = bool(args.probe_runtime) and not bool(args.skip_runtime_probes)

    try:
        code, result = run_backup(
            workspace=workspace,
            output_dir=output_dir,
            formats=formats,
            profile=profile if not explicit_cats else "custom",
            selected_categories=selected_categories,
            secret_mode=secret_mode,
            max_file_mb=max_file_mb,
            extra_include_globs=extra_includes,
            extra_exclude_globs=extra_excludes,
            dir_name=args.dir_name,
            execute=execute,
            probe_runtime=probe_runtime,
            overwrite_dir=args.overwrite_dir,
            layout=layout,
        )
    except (FileExistsError, PermissionError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if code == 2:
            print("BACKUP ABORTED (strict mode): inline secrets detected in source files:")
            for f in result["secret_findings"]:
                print(f"  - {f['rel_path']}:{f['line']} [{f['rule']}]")
            print("Re-run with --secret-mode redact to mask secrets safely in the backup copy.")
        else:
            mode_label = "BACKUP COMPLETE" if execute else "DRY RUN (NO FILES WRITTEN)"
            print(f"[{mode_label}] {result['snapshot_id']}")
            lay = result.get("layout", {})
            print(f"Source Root      : {result['workspace']}  [layout={lay.get('type', 'unknown')}]")
            if lay.get("promoted_from"):
                print(f"Auto-Promoted    : from {lay['promoted_from']} -> parent root (captures Layer 1 + workspace/)")
            print(f"Profile          : {result['profile']} ({', '.join(result['selected_categories'])})")
            summary = result["summary"]
            print(f"Files Included   : {summary['total_files']} ({summary['total_bytes']} bytes)")
            print(f"Files Excluded   : {summary['excluded_files']}")
            if summary["by_category"]:
                cats = ", ".join(f"{k}={v}" for k, v in summary["by_category"].items())
                print(f"Categories       : {cats}")
            skipped = summary.get("skipped_opt_in_zones", {})
            if skipped:
                print("Skipped Opt-In Zones (pass --include <zone> to add):")
                for zone, info in skipped.items():
                    print(f"  - {zone}: {info['count']} files ({info['total_bytes']} bytes)")
            sec = result["security"]
            print(
                f"Security         : mode={sec['secret_mode']}, "
                f"credential_files_excluded={sec['excluded_credential_files']}, "
                f"inline_findings={len(sec['findings'])}"
            )
            for finding in sec["findings"]:
                print(
                    f"  * {finding['rel_path']}:{finding['line']} "
                    f"[{finding['rule']}] -> {finding['action']}"
                )
            st = result["state_inventory_summary"]
            print(
                f"Runtime State    : spaces={st['spaces_count']} "
                f"(dbs={len(st['space_databases'])}), "
                f"cron_files={st['workspace_cron_files']} (crontab={st['system_crontab_status']}), "
                f"servers={st['listening_servers']}, avatars={st['avatar_assets']}"
            )
            if execute:
                for art in result["artifacts"]:
                    print(f"Artifact ({art['format']}) : {art['path']}")
            else:
                print()
                print("DRY RUN ONLY — review the plan above and re-run with --execute to write the backup.")

    return code


if __name__ == "__main__":
    raise SystemExit(main())
