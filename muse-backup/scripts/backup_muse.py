#!/usr/bin/env python3
"""Create a secret-safe, SHA-256 verified, self-contained snapshot of a Meta Muse workspace.

Safety-first defaults (v1.8):
- Scope defaults to --profile core (core_identity, memory, goals, user_files, skills,
  connectors, automations, configs). Opt-in zones are skipped unless explicitly included.
- Execution defaults to DRY-RUN (approval gate): no files are written until --execute is passed.
- Refuses empty (0-file) backups by default (exit code 3 unless --allow-empty).
- Prevents same-second .zip / .tar.gz overwrite via automatic -01/-02 suffixes, and refuses to
  overwrite existing non-empty --format dir targets without --overwrite-dir + MANIFEST.json.
- Unified secret_scanner.py engine across payload files (text + binary), filenames, HANDOVER.md,
  AND STATE_INVENTORY.json previews/Space purposes with overlapping span-union masking.
- Auditable secret exemptions with mandatory line_sha256 (12-64 hex) for path_lines, strict
  inline scoped markers, and source exemptions disabled by default (--trust-source-exemptions).
- Bundles tools/restore_muse.py for offline self-contained restore, and validates --handover
  HANDOVER.md substantively (1 heading = at most 1 section; --require-handover aborts on invalid).

Zero external dependencies (Python 3.8+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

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
from inventory_runtime import UUID_RE, build_state_inventory  # noqa: E402
from restore_muse import compute_artifact_sha256, drill_restore  # noqa: E402
from secret_scanner import (  # noqa: E402
    BINARY_SECRET_PATTERNS,
    INLINE_EXEMPT_MARKER,
    NON_SECRET_LITERAL_WORDS,
    PLACEHOLDER_SUBSTRINGS,
    SECRET_PATTERNS,
    SecretAllowlist,
    is_likely_text,
    scan_and_redact,
    scan_and_redact_text,
    scan_binary_secrets,
    scan_path_secrets,
)

SCHEMA_VERSION = "1.13.0"
REPO_URL = "https://github.com/ccches/muse-backup-kit"

CRON_ARCHIVE_PATH_HINTS = (
    "cron",
    "schedule",
    "routine",
    "automation",
    "loop",
    "archive",
    "archived",
    "job",
)
CRON_CONTEXT_RE = re.compile(
    r"(?i)(?:\bcron\b|/loop\b|\bschedule[sd]?\b|\bjob[_-]?id\b|\bcron[_-]?id\b|\btask[_-]?id\b|\broutine[s]?\b|\barchived?\b|定时|计划任务|归档)"
)

# Heuristic 5-field bare crontab detector (with strict range validation + required wildcard
# + non-empty command after field 5 to avoid false positives on plain numbers or markdown dividers)
_CRON_MIN_F = r"(?:\*(?:/[1-5]?\d)?|[0-5]?\d(?:-[0-5]?\d)?(?:/[1-5]?\d)?(?:,(?:\*(?:/[1-5]?\d)?|[0-5]?\d(?:-[0-5]?\d)?(?:/[1-5]?\d)?))*)"
_CRON_HR_F = r"(?:\*(?:/(?:[01]?\d|2[0-3]))?|(?:[01]?\d|2[0-3])(?:-(?:[01]?\d|2[0-3]))?(?:/(?:[01]?\d|2[0-3]))?(?:,(?:\*(?:/(?:[01]?\d|2[0-3]))?|(?:[01]?\d|2[0-3])(?:-(?:[01]?\d|2[0-3]))?(?:/(?:[01]?\d|2[0-3]))?))*)"
_CRON_DOM_F = r"(?:\*(?:/[1-3]?\d)?|(?:[1-9]|[12]\d|3[01])(?:-(?:[1-9]|[12]\d|3[01]))?(?:/[1-3]?\d)?(?:,(?:\*(?:/[1-3]?\d)?|(?:[1-9]|[12]\d|3[01])(?:-(?:[1-9]|[12]\d|3[01]))?(?:/[1-3]?\d)?))*)"
_CRON_MON_ITEM = r"(?:\*(?:/1?\d)?|(?:[1-9]|1[0-2]|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)(?:-(?:[1-9]|1[0-2]|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec))?(?:/1?\d)?)"
_CRON_MON_F = rf"(?:{_CRON_MON_ITEM}(?:,{_CRON_MON_ITEM})*)"
_CRON_DOW_ITEM = r"(?:\*(?:/[1-7])?|(?:[0-7]|sun|mon|tue|wed|thu|fri|sat)(?:-(?:[0-7]|sun|mon|tue|wed|thu|fri|sat))?(?:/[1-7])?)"
_CRON_DOW_F = rf"(?:{_CRON_DOW_ITEM}(?:,{_CRON_DOW_ITEM})*)"

_BARE_CRON_5FIELD_RE = re.compile(
    rf"""(?i)^[\s\-*`"'|]*({_CRON_MIN_F})\s+({_CRON_HR_F})\s+({_CRON_DOM_F})\s+({_CRON_MON_F})\s+({_CRON_DOW_F})\s+([^\s*#|`"'=][^\r\n]*)$"""
)
_BARE_CRON_MACRO_RE = re.compile(
    r"""(?i)^[\s\-*`"'|]*@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)\s+([^\s#|`"'][^\r\n]*)$"""
)


def is_bare_crontab_line(line: str) -> bool:
    """Return True if line looks like a bare 5-field crontab (or @macro) entry with a real command."""
    s = line.strip()
    if not s:
        return False
    if _BARE_CRON_MACRO_RE.match(s):
        return True
    m = _BARE_CRON_5FIELD_RE.match(s)
    if not m:
        return False
    fields = m.groups()[:5]
    # Require at least one wildcard `*` across the 5 fields so plain numeric lists (`1 2 3 4 5 text`) never match
    if not any("*" in f for f in fields):
        return False
    # Reject markdown horizontal rules / decorative lines where all 5 fields are bare `*` and tail is only `*`/punctuation
    cmd = m.group(6).strip()
    if not any(ch.isalnum() for ch in cmd):
        return False
    return True


def extract_bare_crontab_uuids(text: str) -> List[str]:
    """Find UUIDs on the same line or +/-1 adjacent line of any bare crontab expression."""
    lines = text.splitlines()
    cron_idxs = {i for i, ln in enumerate(lines) if is_bare_crontab_line(ln)}
    if not cron_idxs:
        return []
    hits: List[str] = []
    for i, ln in enumerate(lines):
        if i in cron_idxs or (i - 1) in cron_idxs or (i + 1) in cron_idxs:
            hits.extend(UUID_RE.findall(ln))
    return hits

HANDOVER_REQUIRED_SECTIONS: List[Tuple[str, re.Pattern[str]]] = [
    ("identity_ui", re.compile(r"(?i)(identity|avatar|voice|persona|用户身份|助手身份|头像|语音)")),
    ("priority_conflict", re.compile(r"(?i)(priority|conflict|authoritative|memory\.md|优先级|冲突|为准)")),
    ("cron_schedules", re.compile(r"(?i)(cron|/loop|schedule|routine|定时|计划任务)")),
    ("spaces_purpose", re.compile(r"(?i)(spaces|ts-spaces|app\.db|空间|用途)")),
    ("todo_snapshot", re.compile(r"(?i)(to-?do|task|backlog|待办|权威待办|待办权威源)")),
    ("oauth_credentials", re.compile(r"(?i)(oauth|connector|credential|login|env|连接器|凭证|重建)")),
]

# Recommended v1.11 semantic-ceiling handover sections (validated when present)
HANDOVER_V111_SECTIONS: List[Tuple[str, re.Pattern[str]]] = [
    ("original_assets", re.compile(r"(?i)(original\s+assets?|原物清单|原物存放|原物)")),
    ("live_check_checklist", re.compile(r"(?i)(live[- ]?check|post[- ]?cutover|现查清单|实时核查)")),
]

HANDOVER_TEMPLATE_PLACEHOLDERS = (
    "YYYY-MM-DD",
    "<label>",
    "example-app",
    "muse-backup-YYYYMMDD-HHMMSS",
)

# Explicit "none / N/A / unconfigured" declaration matcher for HANDOVER.md sections:
# Accepts natural Chinese/English declarations (including "无本地原物文件", "暂无活跃任务",
# "未配置", "不适用", "None", "N/A", "Not applicable", "No local files") while still rejecting
# meaningless prose filler like "无论如何..." or "没有任何具体信息...".
_EXPLICIT_NONE_RE = re.compile(
    r"(?i)(?:"
    r"(?:^|[\s:：\-*•（(【\[，。；])(?:无|暂无|均无|目前无|当前无|没有|未配置|未启用|当前为空|目前为空|全部为空|为空|不适用|none|n/a|not\s+applicable)(?:$|[\s，。；：、）)】\].!！])"
    r"|"
    r"(?:^|[\s:：\-*•（(【\[，。；])(?:无|暂无|均无|目前无|当前无|没有|未配置|未启用)(?:任何|本地|磁盘|自定义|活跃|外部|现有)?(?:原物|本地原物|文件|头像|语音|待办|任务|空间|服务|服务器|定时|计划任务|连接器|凭证|变更|记录|条目|配置|OAuth|Spaces?|cron)"
    r"|"
    r"\b(?:no\s+(?:local\s+|active\s+|custom\s+)?(?:files?|assets?|originals?|spaces?|tasks?|to-?dos?|cron|schedules?|servers?|connectors?|oauth|credentials?))\b"
    r")"
)

# Structural verifiable anchor patterns for HANDOVER.md sections (no semantic guessing):
# Requires at least one path/filename, date/time/timezone, version/port/cron expr, slug/env/backtick,
# named service/entity, OR an explicit "无" / "None" / "N/A" declaration.
_ANCHOR_PATTERNS: List[re.Pattern[str]] = [
    _EXPLICIT_NONE_RE,
    # File / directory path or timezone (e.g. workspace/ts-spaces/app, /home/hatch, Asia/Shanghai)
    re.compile(r"(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]*"),
    # Filename with extension (e.g. MEMORY.md, app.db, morning.cron, settings.json)
    re.compile(
        r"(?i)\b[A-Za-z0-9_.-]+\.(?:md|json|yaml|yml|toml|db|sqlite3?|cron|py|ts|tsx|js|sh|png|jpg|jpeg|webp|mp3|wav|txt|env|zip|gz)\b"
    ),
    # Date, time, version, port, or cron schedule (e.g. 2026-12-12, 08:00, v1.11, :3000, 0 8 * * *)
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}:\d{2}\b|\bv\d+(?:\.\d+)*\b|:\d{2,5}\b|\b\d+\s+\d+\s+\*\s+\*\s+[\d*]"),
    # Backticked code/path/name or quoted Chinese entity name
    re.compile(r"`[^`\r\n]{2,}`|[「《『][^」》』\r\n]{2,}[」》』]"),
    # Kebab-case slug, UPPER_SNAKE env var, or capitalized service/proper noun (not just sentence-start word)
    re.compile(r"\b[a-z][a-z0-9]+-[a-z0-9-]{2,}\b|\b[A-Z][A-Z0-9_]{2,}\b"),
    # Mid-sentence proper noun / named service (e.g. Google Drive, Notion, Alex, Muse UI, OAuth)
    re.compile(r"(?<=[\s(（:：、，])[A-Z][A-Za-z0-9]{2,}\b"),
]


def _has_verifiable_anchor(body: str) -> bool:
    return any(pat.search(body) for pat in _ANCHOR_PATTERNS)


def validate_handover_text(text: str) -> Dict[str, object]:
    """Validate HANDOVER.md substantively:
    - Each markdown heading can satisfy AT MOST ONE required section (prevents keyword-stuffed single heading).
    - Each matched section needs >= 20 non-punctuation chars, >= 5 distinct chars, AND at least one
      verifiable anchor (path/filename/date/time/slug/name) or explicit '无'/'None' declaration.
    - Also checks v1.11 recommended sections (original_assets / live_check_checklist) when present.
    """
    stripped = text.strip()
    non_ws_chars = len(re.sub(r"\s+", "", stripped))

    heading_re = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
    sections: List[Tuple[str, str]] = []
    cur_heading: Optional[str] = None
    cur_body_lines: List[str] = []

    for line in stripped.splitlines():
        hm = heading_re.match(line)
        if hm:
            if cur_heading is not None:
                sections.append((cur_heading, "\n".join(cur_body_lines)))
            cur_heading = hm.group(2)
            cur_body_lines = []
        else:
            if cur_heading is not None:
                cur_body_lines.append(line)
    if cur_heading is not None:
        sections.append((cur_heading, "\n".join(cur_body_lines)))

    # Map each heading to candidate required sections; assign 1-to-1 (most-specific heading first)
    heading_candidates: List[Tuple[int, List[str], str]] = []
    for idx, (heading, body) in enumerate(sections):
        matches = [sec_name for sec_name, pat in HANDOVER_REQUIRED_SECTIONS if pat.search(heading)]
        if matches:
            heading_candidates.append((idx, matches, body))

    heading_candidates.sort(key=lambda x: (len(x[1]), x[0]))
    assigned_bodies: Dict[str, str] = {}
    used_indices: Set[int] = set()
    for idx, cand_secs, body in heading_candidates:
        for sec_name in cand_secs:
            if sec_name not in assigned_bodies:
                assigned_bodies[sec_name] = body
                used_indices.add(idx)
                break

    covered: List[str] = []
    thin_sections: List[str] = []
    missing_anchor_sections: List[str] = []
    missing: List[str] = []

    def _is_explicit_none(body_text: str) -> bool:
        return bool(_EXPLICIT_NONE_RE.search(body_text))

    for sec_name, _ in HANDOVER_REQUIRED_SECTIONS:
        if sec_name not in assigned_bodies:
            missing.append(sec_name)
            continue
        raw_body = assigned_bodies[sec_name]
        body_clean = re.sub(r"[\s\-*#|:>`.,;:!?/\\()\[\]{}\"'，。；：！？、（）【】《》]+", "", raw_body)
        # Allow concise explicit "无" / "None" declarations (with optional brief explanation)
        if _is_explicit_none(raw_body) and len(body_clean) >= 1:
            covered.append(sec_name)
            continue
        if len(body_clean) < 20 or len(set(body_clean.lower())) < 5:
            thin_sections.append(sec_name)
        elif not _has_verifiable_anchor(raw_body):
            missing_anchor_sections.append(sec_name)
        else:
            covered.append(sec_name)

    # Check optional/recommended v1.11 sections (原物清单 & 现查清单) when present
    v111_present: List[str] = []
    for sec_name, pat in HANDOVER_V111_SECTIONS:
        for idx, (heading, body) in enumerate(sections):
            if pat.search(heading):
                v111_present.append(sec_name)
                if idx not in used_indices and not _is_explicit_none(body):
                    body_clean = re.sub(
                        r"[\s\-*#|:>`.,;:!?/\\()\[\]{}\"'，。；：！？、（）【】《》]+", "", body
                    )
                    if len(body_clean) < 10 or not _has_verifiable_anchor(body):
                        missing_anchor_sections.append(sec_name)
                break

    leftover_placeholders = [tok for tok in HANDOVER_TEMPLATE_PLACEHOLDERS if tok in stripped]
    is_stub = non_ws_chars < 80 or len(covered) == 0

    return {
        "valid": (not is_stub)
        and len(missing) == 0
        and len(thin_sections) == 0
        and len(missing_anchor_sections) == 0
        and len(leftover_placeholders) == 0,
        "is_stub": is_stub,
        "non_ws_chars": non_ws_chars,
        "covered_sections": covered,
        "thin_sections": thin_sections,
        "missing_anchor_sections": missing_anchor_sections,
        "missing_sections": missing,
        "v111_sections_present": v111_present,
        "leftover_placeholders": leftover_placeholders,
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_artifact_path(
    output_dir: Path,
    stem: str,
    suffix: str,
    allow_rename: bool = True,
) -> Tuple[Path, bool]:
    """Return (path, collision_renamed). Appends -01, -02, ... if same-second archive exists."""
    cand = output_dir / f"{stem}{suffix}"
    if not cand.exists():
        return cand, False
    if not allow_rename:
        raise FileExistsError(
            f"Refusing to overwrite or rename existing same-second archive: {cand} "
            "(--no-rename-on-collision was set)."
        )
    for idx in range(1, 1000):
        cand = output_dir / f"{stem}-{idx:02d}{suffix}"
        if not cand.exists():
            return cand, True
    raise FileExistsError(f"Could not find unique filename for {stem}{suffix} in {output_dir}")


def build_restore_note(
    manifest: Dict[str, object],
    state_inventory: Dict[str, object],
    has_handover: bool,
    has_bundled_restore: bool,
) -> str:
    created = manifest["created_at_utc"]
    ws = manifest["source_workspace"]
    stats = manifest["summary"]
    sec = manifest["security"]

    lines = [
        "# Muse Backup Snapshot",
        "",
        f"- **Created (UTC):** `{created}`",
        f"- **Generator:** `muse-backup-kit` v{SCHEMA_VERSION} ({REPO_URL})",
        f"- **Source Root:** `{ws}` (`{manifest.get('layout', {}).get('type', 'unknown')}`)",
        f"- **Backup Profile:** `{manifest['profile']}` ({', '.join(manifest['selected_categories'])})",
        f"- **Files Backed Up:** {stats['total_files']} ({stats['total_bytes']} bytes)",
        f"- **Secret Mode:** `{sec['secret_mode']}`",
        f"- **Credential Files Excluded:** {sec['excluded_credential_files']} (paths hidden)",
        f"- **Inline/Binary Secrets Flagged/Redacted:** {len(sec['findings'])}",
        f"- **Audited Secret Exemptions:** {len(sec.get('exempted_findings', []))}",
        f"- **Self-Contained Restore Script:** {'`tools/restore_muse.py`' if has_bundled_restore else 'Not bundled'}",
        f"- **Live State Handover Sheet:** {'`HANDOVER.md`' if has_handover else 'Not attached (pass `--handover` to include)'}",
        "",
        "## Category Breakdown",
        "",
    ]
    for cat, count in stats["by_category"].items():
        lines.append(f"- `{cat}`: {count} files")

    if "spaces_data" in manifest.get("selected_categories", []):
        lines.extend(
            [
                "",
                "## WARNING: `spaces_data` (`app.db`) Included by Explicit Opt-In",
                "",
                "- This snapshot explicitly includes `spaces_data` (Space SQLite databases / `app.db`), which contain live user application data and may include sensitive personal records. Never share this snapshot publicly; ensure target Space servers are stopped and stale `-wal`/`-shm` files are cleared before restoring `app.db`.",
            ]
        )

    oversized = stats.get("skipped_oversized_files") or []
    if oversized:
        lines.extend(["", "## WARNING: Oversized Files Skipped", ""])
        for item in oversized:
            lines.append(f"- `{item['rel_path']}` ({item['size']} bytes, {item['reason']})")

    skipped_zones = stats.get("skipped_opt_in_zones", {})
    if skipped_zones:
        lines.extend(["", "## Opt-In Zones Skipped by Profile", ""])
        for zone, info in skipped_zones.items():
            lines.append(f"- `{zone}`: {info['count']} files ({info['total_bytes']} bytes)")

    lines.extend(["", "## Out-of-Filesystem State Summary (`STATE_INVENTORY.json`)", ""])
    lines.append(f"- **Spaces Detected:** {len(state_inventory['spaces'])}")
    for sp in state_inventory["spaces"]:
        db_str = f", DBs: {', '.join(d['rel_path'] for d in sp['databases'])}" if sp["databases"] else ""
        purpose_str = f" — {sp['purpose']}" if sp.get("purpose") else ""
        lines.append(f"  - `{sp['root_dir']}` ({sp['code_files']} code files{db_str}){purpose_str}")

    lines.append(f"- **Custom Connectors:** {len(state_inventory.get('custom_connectors', []))}")
    cron = state_inventory["cron_and_routines"]
    lines.append(
        f"- **Cron / Routines:** {len(cron['workspace_files'])} workspace file(s), "
        f"system crontab `{cron['system_crontab']['status']}` ({len(cron['system_crontab']['entries'])} entries)"
    )
    srv = state_inventory["running_servers"]
    lines.append(f"- **Listening Servers:** {len(srv['listening_ports'])} ({srv['status']})")
    lines.append(f"- **Local Avatar Assets:** {len(state_inventory['avatar_assets'])}")

    restore_cmd = "tools/restore_muse.py" if has_bundled_restore else "scripts/restore_muse.py"
    lines.extend(
        [
            "",
            "## Quick Verify, Drill & Restore",
            "",
            "```bash",
            "# 1. Verify SHA-256 integrity (add --expect-sha256 <out-of-band-hash> to detect simultaneous tamper) & run restore drill",
            f"python3 {restore_cmd} --backup <this-backup-path> --verify-only",
            f"python3 {restore_cmd} --backup <this-backup-path> --verify-only --expect-sha256 <saved-outside-hash>",
            f"python3 {restore_cmd} --backup <this-backup-path> --drill",
            "",
            "# 2. Preview restore (dry-run by default; writes zero files)",
            f"python3 {restore_cmd} --backup <this-backup-path> --target <workspace>",
            "",
            "# 3. Execute restore (requires --execute; auto-creates .muse-pre-restore-* safety copy)",
            f"python3 {restore_cmd} --backup <this-backup-path> --target <workspace> --execute",
            "```",
            "",
            "## Threat Model & Metadata Notes",
            "",
            "- **Unsigned SHA-256 integrity + Out-of-Band Hash:** `MANIFEST.json` detects accidental corruption, truncation, and payload-only tampering. To also detect simultaneous payload + `MANIFEST.json` tampering without managing signing keys, store the printed artifact SHA-256 OUTSIDE the backup (password manager or another device) and verify with `--expect-sha256 <saved-hash>`.",
            "- **Filesystem metadata:** Empty directories, POSIX executable bits (`chmod +x`), and original file `mtime` are not restored automatically.",
            "- **Treat as private:** Even with secret redaction, `MEMORY.md` and notes may contain personal details or server hostnames.",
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
    extras: List[Tuple[str, bytes]],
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

    for rel_extra, data in extras:
        out_extra = dest_dir / Path(rel_extra)
        out_extra.parent.mkdir(parents=True, exist_ok=True)
        out_extra.write_bytes(data)

    for rel_posix, data in payloads:
        out_path = files_root / Path(rel_posix)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)

    return dest_dir


def write_zip_snapshot(
    zip_path: Path,
    payloads: List[Tuple[str, bytes]],
    extras: List[Tuple[str, bytes]],
) -> Path:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rel_extra, data in extras:
            zf.writestr(rel_extra, data)
        for rel_posix, data in payloads:
            zf.writestr(f"files/{rel_posix}", data)
    return zip_path


def write_targz_snapshot(
    tar_path: Path,
    payloads: List[Tuple[str, bytes]],
    extras: List[Tuple[str, bytes]],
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
        for rel_extra, data in extras:
            _add_bytes(tf, rel_extra, data)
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
    allow_empty: bool = False,
    handover_path: Optional[Path] = None,
    require_handover: bool = False,
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
    allow_flat: bool = False,
    auto_drill: bool = True,
    fail_on_oversized: bool = False,
    no_rename_on_collision: bool = False,
    layout: Optional[Dict[str, object]] = None,
) -> Tuple[int, Dict[str, object]]:
    cats = list(selected_categories) if selected_categories is not None else resolve_categories(profile=profile)
    resolved_layout = layout or detect_layout(workspace)

    # In strict mode, reject single-layer (flat) layouts unless caller explicitly confirms --allow-flat
    if secret_mode == "strict" and resolved_layout.get("type") == "flat" and not allow_flat:
        return 5, {
            "status": "aborted_flat_layout_in_strict",
            "workspace": str(workspace),
            "layout": resolved_layout,
            "message": (
                "Single-layer (flat) layout detected in strict mode — no workspace/ second layer found. "
                "Verify --workspace points to your two-layer Muse home (e.g. /home/hatch), "
                "or pass --allow-flat if this workspace is intentionally single-layer."
            ),
        }

    # Prevent recursively backing up output_dir if it sits inside workspace
    included, excluded = scan_workspace(
        workspace=workspace,
        max_file_mb=max_file_mb,
        include_categories=cats,
        extra_include_globs=extra_include_globs,
        extra_exclude_globs=extra_exclude_globs,
        exclude_paths=[output_dir],
    )

    inv_findings: List[Dict[str, object]] = []
    inv_exempted: List[Dict[str, object]] = []
    state_inventory = build_state_inventory(
        workspace,
        probe_runtime=probe_runtime,
        secret_mode=secret_mode,
        allowlist=allowlist,
        trust_source_exemptions=trust_source_exemptions,
        findings_out=inv_findings,
        exempted_out=inv_exempted,
    )

    payloads: List[Tuple[str, bytes]] = []
    manifest_files: List[Dict[str, object]] = []
    all_secret_findings: List[Dict[str, object]] = []
    all_exempted_findings: List[Dict[str, object]] = []
    quarantined_binaries: List[Dict[str, object]] = []
    quarantined_secret_filenames: List[Dict[str, object]] = []
    category_counts: Dict[str, int] = {}
    cron_uuid_by_file: Dict[str, int] = {}

    # Seed from inventory_cron_and_routines (covers active cron.d + sibling archived cron dirs)
    inv_uuid_refs = state_inventory.get("cron_and_routines", {}).get("uuid_identifier_refs", {})
    if isinstance(inv_uuid_refs, dict) and isinstance(inv_uuid_refs.get("by_file"), dict):
        for r_path, cnt in inv_uuid_refs["by_file"].items():
            if int(cnt) > 0:
                cron_uuid_by_file[str(r_path)] = int(cnt)

    for item in included:
        masked_rel, fn_findings, fn_exempted = scan_path_secrets(
            item.rel_path, secret_mode=secret_mode, allowlist=allowlist
        )
        for f in fn_findings:
            all_secret_findings.append({"category": item.category, **f})
        for ex in fn_exempted:
            all_exempted_findings.append({"category": item.category, **ex})

        if fn_findings and secret_mode == "redact":
            quarantined_secret_filenames.append(
                {
                    "rel_path": masked_rel,
                    "reason": "secret_filename_quarantined",
                    "size": item.size,
                }
            )
            continue

        src_path = workspace / Path(item.rel_path)
        raw = src_path.read_bytes()
        processed, findings, exempted = scan_and_redact(
            raw,
            rel_path=item.rel_path,
            secret_mode=secret_mode,
            allowlist=allowlist,
            trust_source_exemptions=trust_source_exemptions,
        )

        for f in findings:
            # Never leak raw secret filename inside finding rel_path
            if masked_rel != item.rel_path:
                f = {**f, "rel_path": masked_rel}
            all_secret_findings.append({"category": item.category, **f})
        for ex in exempted:
            if masked_rel != item.rel_path:
                ex = {**ex, "rel_path": masked_rel}
            all_exempted_findings.append({"category": item.category, **ex})

        if processed is None:
            quarantined_binaries.append(
                {
                    "rel_path": masked_rel,
                    "reason": "binary_secret_quarantined",
                    "size": item.size,
                }
            )
            continue

        digest = sha256_bytes(processed)
        payloads.append((item.rel_path, processed))

        # Detect cron / archived automation UUID identifiers across ALL included core text files
        # (including heuristic bare 5-field crontab expressions with UUID on same or +/-1 adjacent line)
        if is_likely_text(processed):
            rel_low = item.rel_path.lower()
            text_body = processed.decode("utf-8", errors="replace")
            uuid_hits = UUID_RE.findall(text_body)
            if uuid_hits:
                if (
                    item.category == "automations"
                    or any(hint in rel_low for hint in CRON_ARCHIVE_PATH_HINTS)
                    or bool(CRON_CONTEXT_RE.search(text_body))
                ):
                    cron_uuid_by_file[masked_rel] = len(uuid_hits)
                else:
                    bare_cron_uuids = extract_bare_crontab_uuids(text_body)
                    if bare_cron_uuids:
                        cron_uuid_by_file[masked_rel] = len(bare_cron_uuids)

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

    # Merge STATE_INVENTORY.json findings (Space purpose / cron previews / crontab) using the SAME scanner!
    # Deduplicate against payload findings so included cron files aren't double-counted, while excluded
    # Space README/package.json purposes and system_crontab secrets ARE surfaced and ABORT strict mode!
    seen_finding_keys = {
        (str(f.get("rel_path")), f.get("line"), str(f.get("rule"))) for f in all_secret_findings
    }
    inventory_only_findings: List[Dict[str, object]] = []
    for f in inv_findings:
        key = (str(f.get("rel_path")), f.get("line"), str(f.get("rule")))
        if key not in seen_finding_keys:
            seen_finding_keys.add(key)
            all_secret_findings.append(f)
            inventory_only_findings.append(f)

    seen_exempt_keys = {
        (str(ex.get("rel_path")), ex.get("line"), str(ex.get("rule"))) for ex in all_exempted_findings
    }
    for ex in inv_exempted:
        key = (str(ex.get("rel_path")), ex.get("line"), str(ex.get("rule")))
        if key not in seen_exempt_keys:
            seen_exempt_keys.add(key)
            all_exempted_findings.append(ex)

    # Optional (or required) HANDOVER.md with completeness validation & secret scanning
    handover_bytes: Optional[bytes] = None
    handover_validation: Optional[Dict[str, object]] = None
    if handover_path is not None:
        hp = handover_path.expanduser().resolve()
        if not hp.is_file():
            raise FileNotFoundError(f"Handover file not found: {hp}")
        h_raw = hp.read_bytes()
        h_proc, h_findings, h_exempted = scan_and_redact(
            h_raw,
            rel_path="HANDOVER.md",
            secret_mode=secret_mode,
            allowlist=allowlist,
            trust_source_exemptions=trust_source_exemptions,
        )
        for f in h_findings:
            all_secret_findings.append({"category": "handover", **f})
        for ex in h_exempted:
            all_exempted_findings.append({"category": "handover", **ex})
        if h_proc is None:
            raise ValueError("Handover file must be UTF-8 markdown text without binary secrets.")
        handover_validation = validate_handover_text(h_proc.decode("utf-8", errors="replace"))
        if handover_validation["is_stub"] or (require_handover and not handover_validation["valid"]):
            detail_parts = []
            if handover_validation["is_stub"]:
                detail_parts.append("empty or unfilled stub")
            if handover_validation["missing_sections"]:
                detail_parts.append(
                    f"missing sections: {', '.join(handover_validation['missing_sections'])}"
                )
            if handover_validation.get("thin_sections"):
                detail_parts.append(
                    f"thin sections (<20 substantive chars): {', '.join(handover_validation['thin_sections'])}"
                )
            if handover_validation.get("missing_anchor_sections"):
                detail_parts.append(
                    f"missing verifiable anchor (path/date/name or explicit '无'/'None'): {', '.join(handover_validation['missing_anchor_sections'])}"
                )
            if handover_validation["leftover_placeholders"]:
                detail_parts.append(
                    f"template placeholders: {', '.join(handover_validation['leftover_placeholders'])}"
                )
            return 4, {
                "status": "aborted_invalid_handover",
                "workspace": str(workspace),
                "handover_validation": handover_validation,
                "message": (
                    f"HANDOVER.md failed validation ({'; '.join(detail_parts)}). "
                    "Provide 6 distinct Markdown headings (identity, priorities, cron, Spaces, to-dos, OAuth/credentials) "
                    "with substantive body text under each section."
                ),
            }
        handover_bytes = h_proc
    elif require_handover:
        return 4, {
            "status": "aborted_missing_handover",
            "workspace": str(workspace),
            "message": "--require-handover was set, but no --handover <HANDOVER.md> file was provided.",
        }

    if secret_mode == "strict" and all_secret_findings:
        return 2, {
            "status": "aborted_secrets_detected",
            "workspace": str(workspace),
            "profile": profile,
            "secret_findings": all_secret_findings,
            "exempted_findings": all_exempted_findings,
        }

    # Refuse accidental empty (0-file) backups unless explicitly allowed
    if len(manifest_files) == 0 and not allow_empty:
        return 3, {
            "status": "aborted_empty_backup",
            "workspace": str(workspace),
            "layout": resolved_layout,
            "profile": profile,
            "message": (
                "0 backup files matched under the active profile. "
                "Verify --workspace points to your Muse root (or pass --allow-empty if intentional)."
            ),
        }

    def _mask_excluded_path(rel_p: str) -> str:
        masked_p, _, _ = scan_path_secrets(rel_p, secret_mode="redact", allowlist=None)
        return masked_p

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    stamp = now_utc.strftime("%Y%m%d-%H%M%SZ")
    cred_excluded = [e for e in excluded if e.reason == "credential_file"]
    oversized_excluded = [
        {
            "rel_path": _mask_excluded_path(e.rel_path),
            "reason": e.reason,
            "size": e.size,
            "category": e.category,
        }
        for e in excluded
        if e.reason.startswith("exceeds_max_size_")
    ]

    skipped_opt_in: Dict[str, Dict[str, object]] = {}
    for e in excluded:
        if e.reason.startswith("opt_in_zone_skipped:") and e.category:
            bucket = skipped_opt_in.setdefault(
                e.category, {"count": 0, "total_bytes": 0, "sample_files": []}
            )
            bucket["count"] += 1
            bucket["total_bytes"] += e.size
            if len(bucket["sample_files"]) < 5:
                bucket["sample_files"].append(_mask_excluded_path(e.rel_path))

    warnings: List[str] = []
    core_id_count = category_counts.get("core_identity", 0)
    core_mem_count = category_counts.get("memory", 0)
    if core_id_count == 0 and core_mem_count == 0:
        warnings.append(
            "0 core_identity and 0 memory files found — double-check --workspace points to your real Muse root."
        )
    if resolved_layout.get("type") == "flat":
        if not resolved_layout.get("layer1_anchors"):
            warnings.append("No Muse anchor files (SOUL.md/MEMORY.md/custom-skills/) detected at root.")
        else:
            warnings.append(
                "Single-layer (flat) layout detected — no workspace/ second layer found. "
                "Verify this is intentional and that custom-skills/ or cron.d/ do not live in a separate layer."
            )
    if oversized_excluded:
        sample = ", ".join(x["rel_path"] for x in oversized_excluded[:5])
        if fail_on_oversized:
            return 7, {
                "status": "aborted_oversized_files",
                "workspace": str(workspace),
                "max_file_mb": max_file_mb,
                "skipped_oversized_files": oversized_excluded,
                "message": (
                    f"{len(oversized_excluded)} file(s) exceeded --max-file-mb ({max_file_mb:g} MB) "
                    f"with --fail-on-oversized enabled: {sample}"
                ),
            }
        warnings.append(
            f"{len(oversized_excluded)} file(s) skipped for exceeding --max-file-mb ({max_file_mb:g} MB): {sample}"
        )
    if quarantined_binaries:
        sample_b = ", ".join(x["rel_path"] for x in quarantined_binaries[:5])
        warnings.append(
            f"{len(quarantined_binaries)} binary file(s) excluded in redact mode due to embedded secrets: {sample_b}"
        )
    if quarantined_secret_filenames:
        sample_fn = ", ".join(x["rel_path"] for x in quarantined_secret_filenames[:5])
        warnings.append(
            f"{len(quarantined_secret_filenames)} file(s) excluded in redact mode due to secret-like tokens in filename: {sample_fn}"
        )
    if inventory_only_findings:
        sample_inv = ", ".join(
            f"{f['rel_path']}:{f['line']}[{f['rule']}]" if f.get("line") else f"{f['rel_path']}[{f['rule']}]"
            for f in inventory_only_findings[:5]
        )
        warnings.append(
            f"{len(inventory_only_findings)} secret(s) detected & redacted in STATE_INVENTORY.json/RESTORE_NOTE.md previews: {sample_inv}"
        )
    total_cron_uuids = sum(cron_uuid_by_file.values())
    total_cron_uuid_files = len(cron_uuid_by_file)
    if total_cron_uuids > 0:
        sample_uuid_files = ", ".join(sorted(cron_uuid_by_file.keys())[:5])
        more_u = f" (+{total_cron_uuid_files - 5} more)" if total_cron_uuid_files > 5 else ""
        warnings.append(
            f"Detected {total_cron_uuids} UUID-like environment/job identifier(s) across "
            f"{total_cron_uuid_files} cron/archived automation file(s) ({sample_uuid_files}{more_u}) "
            "— verify or remap IDs after migrating."
        )
    if "spaces_data" in cats:
        db_cnt = category_counts.get("spaces_data", 0)
        warnings.append(
            f"Opt-in zone 'spaces_data' INCLUDED ({db_cnt} file(s), e.g. app.db) — contains live user application data "
            "and may hold sensitive personal records (never enabled in default --profile core). Ensure Space servers are "
            "stopped or use sqlite3 .backup before archiving, and treat this snapshot as strictly private."
        )
    if handover_validation is not None and not handover_validation["valid"]:
        missing_s = ", ".join(handover_validation["missing_sections"])
        thin_s = ", ".join(handover_validation.get("thin_sections", []))
        anchor_s = ", ".join(handover_validation.get("missing_anchor_sections", []))
        leftover_s = ", ".join(handover_validation["leftover_placeholders"])
        parts = []
        if missing_s:
            parts.append(f"missing sections: {missing_s}")
        if thin_s:
            parts.append(f"thin/empty sections: {thin_s}")
        if anchor_s:
            parts.append(f"missing verifiable anchor: {anchor_s}")
        if leftover_s:
            parts.append(f"template placeholders still present: {leftover_s}")
        if parts:
            warnings.append(f"HANDOVER.md incomplete ({'; '.join(parts)}).")
    if all_exempted_findings:
        ex_refs = ", ".join(
            f"{ex['rel_path']}:{ex['line']}[{ex['rule']}]"
            if ex.get("line")
            else f"{ex['rel_path']}[{ex['rule']}]"
            for ex in all_exempted_findings[:8]
        )
        more = f" (+{len(all_exempted_findings) - 8} more)" if len(all_exempted_findings) > 8 else ""
        warnings.append(
            f"{len(all_exempted_findings)} secret finding(s) EXEMPTED via allowlist/marker: {ex_refs}{more}"
        )
    if allowlist is not None and allowlist.broad_path_exemptions and all_exempted_findings:
        warnings.append(
            f"Broad unscoped file-level exemption(s) active ({', '.join(allowlist.broad_path_exemptions[:5])}); "
            "prefer path_lines with line_sha256 or rule-scoped rules[]."
        )

    state_bytes = (json.dumps(state_inventory, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    # Bundle restore_muse.py for offline self-contained restore
    restore_script_path = SCRIPT_DIR / "restore_muse.py"
    bundled_restore_bytes: Optional[bytes] = (
        restore_script_path.read_bytes() if restore_script_path.is_file() else None
    )

    # Strip masked_context from MANIFEST.json findings to keep persisted manifest minimal & safe
    persisted_findings = [
        {k: v for k, v in f.items() if k != "masked_context"} for f in all_secret_findings
    ]

    manifest: Dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "generator": f"muse-backup-kit@{SCHEMA_VERSION}",
        "source_repo": REPO_URL,
        "created_at_utc": now_utc.isoformat(),
        "snapshot_id": f"muse-backup-{stamp}",
        "source_workspace": str(workspace),
        "layout": resolved_layout,
        "profile": profile,
        "selected_categories": cats,
        "state_inventory_sha256": sha256_bytes(state_bytes),
        "restore_note_sha256": None,
        "bundled_restore_script_sha256": (
            sha256_bytes(bundled_restore_bytes) if bundled_restore_bytes is not None else None
        ),
        "handover_sha256": sha256_bytes(handover_bytes) if handover_bytes is not None else None,
        "handover_validation": handover_validation,
        "warnings": warnings,
        "summary": {
            "total_files": len(manifest_files),
            "total_bytes": sum(int(f["size"]) for f in manifest_files),
            "by_category": category_counts,
            "excluded_files": len(excluded) + len(quarantined_binaries) + len(quarantined_secret_filenames),
            "skipped_oversized_files": oversized_excluded,
            "skipped_opt_in_zones": skipped_opt_in,
            "cron_uuid_refs": {
                "count": total_cron_uuids,
                "files": total_cron_uuid_files,
                "sample_files": sorted(cron_uuid_by_file.keys())[:10],
            },
        },
        "security": {
            "secret_mode": secret_mode,
            "excluded_credential_files": len(cred_excluded),
            "credential_paths_redacted": True,
            "quarantined_binary_files": len(quarantined_binaries),
            "quarantined_secret_filename_files": len(quarantined_secret_filenames),
            "inventory_preview_findings": len(inv_findings),
            "findings": persisted_findings,
            "exempted_findings": all_exempted_findings,
        },
        "files": manifest_files,
        "excluded": [
            {"rel_path": _mask_excluded_path(e.rel_path), "reason": e.reason, "size": e.size}
            for e in excluded
            if e.reason != "credential_file"
        ]
        + quarantined_binaries
        + quarantined_secret_filenames,
    }

    note_bytes = build_restore_note(
        manifest,
        state_inventory,
        has_handover=handover_bytes is not None,
        has_bundled_restore=bundled_restore_bytes is not None,
    ).encode("utf-8")
    manifest["restore_note_sha256"] = sha256_bytes(note_bytes)
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    extras: List[Tuple[str, bytes]] = [
        ("MANIFEST.json", manifest_bytes),
        ("STATE_INVENTORY.json", state_bytes),
        ("RESTORE_NOTE.md", note_bytes),
    ]
    if bundled_restore_bytes is not None:
        extras.append(("tools/restore_muse.py", bundled_restore_bytes))
    if handover_bytes is not None:
        extras.append(("HANDOVER.md", handover_bytes))

    artifacts: List[Dict[str, object]] = []
    auto_drill_summary: Dict[str, object] = {
        "enabled": bool(execute and auto_drill),
        "passed": None,
        "results": [],
    }
    if execute:
        output_dir.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            if fmt == "zip":
                base_name = f"muse-backup-{stamp}.zip"
                target_zip, collided = _unique_artifact_path(
                    output_dir, f"muse-backup-{stamp}", ".zip", allow_rename=not no_rename_on_collision
                )
                p = write_zip_snapshot(target_zip, payloads, extras)
                if collided:
                    warnings.append(
                        f"Same-second archive '{base_name}' already existed; saved as '{p.name}' to prevent overwrite."
                    )
                artifacts.append(
                    {
                        "format": "zip",
                        "path": str(p),
                        "sha256": compute_artifact_sha256(p),
                        "collision_renamed": collided,
                    }
                )
            elif fmt == "tar.gz":
                base_name = f"muse-backup-{stamp}.tar.gz"
                target_tar, collided = _unique_artifact_path(
                    output_dir, f"muse-backup-{stamp}", ".tar.gz", allow_rename=not no_rename_on_collision
                )
                p = write_targz_snapshot(target_tar, payloads, extras)
                if collided:
                    warnings.append(
                        f"Same-second archive '{base_name}' already existed; saved as '{p.name}' to prevent overwrite."
                    )
                artifacts.append(
                    {
                        "format": "tar.gz",
                        "path": str(p),
                        "sha256": compute_artifact_sha256(p),
                        "collision_renamed": collided,
                    }
                )
            elif fmt == "dir":
                folder = dir_name or f"muse-backup-{stamp}"
                p = write_dir_snapshot(
                    output_dir / folder,
                    payloads,
                    extras,
                    overwrite_dir=overwrite_dir,
                )
                artifacts.append(
                    {
                        "format": "dir",
                        "path": str(p),
                        "sha256": compute_artifact_sha256(p),
                        "collision_renamed": False,
                    }
                )
            else:
                raise ValueError(f"Unsupported format: {fmt}")

        # Default post-backup empty-directory restore drill (fails backup if drill fails!)
        if auto_drill and artifacts:
            drill_results: List[Dict[str, object]] = []
            all_drills_ok = True
            for art in artifacts:
                d_code, d_rep = drill_restore(
                    Path(str(art["path"])),
                    expect_sha256=str(art["sha256"]),
                )
                art["drill_status"] = "passed" if d_code == 0 else "failed"
                drill_results.append(
                    {
                        "format": art["format"],
                        "path": art["path"],
                        "passed": d_code == 0,
                        "report": d_rep,
                    }
                )
                if d_code != 0:
                    all_drills_ok = False
            auto_drill_summary = {
                "enabled": True,
                "passed": all_drills_ok,
                "results": drill_results,
            }
            if not all_drills_ok:
                return 6, {
                    "status": "aborted_drill_failed",
                    "executed": True,
                    "snapshot_id": manifest["snapshot_id"],
                    "workspace": str(workspace),
                    "artifacts": artifacts,
                    "auto_drill": auto_drill_summary,
                    "message": "Post-backup automatic empty-directory restore drill FAILED — do not trust this artifact.",
                }

    result = {
        "status": "success" if execute else "dry_run",
        "executed": execute,
        "snapshot_id": manifest["snapshot_id"],
        "workspace": str(workspace),
        "layout": resolved_layout,
        "profile": profile,
        "selected_categories": cats,
        "warnings": warnings,
        "self_contained_restore_bundled": bundled_restore_bytes is not None,
        "handover_included": handover_bytes is not None,
        "handover_validation": handover_validation,
        "auto_drill": auto_drill_summary,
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
            "Create a core-first, secret-safe, self-contained backup snapshot of a Meta Muse workspace. "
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
        help=(
            "Comma-separated opt-in zones to add "
            "(derived_memory,spaces_code,spaces_data,user_data,media,avatars,research,workspace_files)."
        ),
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Additional relative path/glob to exclude (repeatable or comma-separated, e.g. 'workspace/custom-skills/douyin*').",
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
        help="How to handle inline/binary secrets detected in files (default: redact).",
    )
    parser.add_argument(
        "--secret-allowlist",
        help="Path to external JSON allowlist file for verified false-positive secret findings.",
    )
    parser.add_argument(
        "--allow-secret-path",
        action="append",
        default=[],
        help="Exempt verified false-positive full relative path/glob from secret scanner (repeatable or comma-separated).",
    )
    parser.add_argument(
        "--trust-source-exemptions",
        action="store_true",
        help="Opt in to honoring source-embedded exemptions (inline 'muse-backup: allow-secret' markers and <root>/.muse-backup-allowlist.json). Off by default.",
    )
    parser.add_argument(
        "--allow-flat",
        action="store_true",
        help="Allow single-layer (flat) layout in --secret-mode strict (rejected by default to catch wrong root paths).",
    )
    parser.add_argument("--max-file-mb", type=float, default=None, help="Skip files larger than N MB.")
    parser.add_argument(
        "--fail-on-oversized",
        action="store_true",
        help="Abort (exit code 7) instead of skipping with warning when any file exceeds --max-file-mb.",
    )
    parser.add_argument(
        "--no-rename-on-collision",
        action="store_true",
        help="Refuse (instead of renaming to -01/-02 with warning) if a same-second .zip/.tar.gz archive already exists.",
    )
    parser.add_argument(
        "--no-drill",
        action="store_true",
        help="Skip automatic post-backup empty-directory restore drill (enabled by default on --execute).",
    )
    parser.add_argument(
        "--handover",
        help="Path to an agent-generated HANDOVER.md to validate, secret-scan, and bundle at archive root.",
    )
    parser.add_argument(
        "--require-handover",
        action="store_true",
        help="Abort if --handover is not provided (enforces live semantic handover sheet).",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Allow creating a 0-file backup (refused by default to prevent false-success backups).",
    )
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

        cli_allow_globs: List[str] = []
        for entry in args.allow_secret_path:
            cli_allow_globs.extend(p.strip() for p in entry.split(",") if p.strip())

        allowlist_path: Optional[Path] = None
        if args.secret_allowlist:
            allowlist_path = Path(args.secret_allowlist).expanduser().resolve()
            if not allowlist_path.is_file():
                raise FileNotFoundError(f"Secret allowlist file not found: {allowlist_path}")
        elif cfg.get("secret_allowlist"):
            allowlist_path = Path(str(cfg["secret_allowlist"])).expanduser().resolve()
        elif args.trust_source_exemptions:
            auto_allow = workspace / ".muse-backup-allowlist.json"
            if auto_allow.is_file():
                allowlist_path = auto_allow

        allowlist = (
            SecretAllowlist.from_file(allowlist_path, cli_globs=cli_allow_globs)
            if allowlist_path is not None
            else (SecretAllowlist(cli_globs=cli_allow_globs) if cli_allow_globs else None)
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
    for entry in args.exclude:
        extra_excludes.extend(p.strip() for p in entry.split(",") if p.strip())

    execute = bool(args.execute) and not bool(args.dry_run)
    probe_runtime = bool(args.probe_runtime) and not bool(args.skip_runtime_probes)
    handover_path = Path(args.handover) if args.handover else None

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
            allow_empty=args.allow_empty,
            handover_path=handover_path,
            require_handover=args.require_handover,
            allowlist=allowlist,
            trust_source_exemptions=args.trust_source_exemptions,
            allow_flat=args.allow_flat,
            auto_drill=not args.no_drill,
            fail_on_oversized=args.fail_on_oversized,
            no_rename_on_collision=args.no_rename_on_collision,
            layout=layout,
        )
    except (FileNotFoundError, FileExistsError, PermissionError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if code == 2:
            print("BACKUP ABORTED (strict mode): secrets detected in source files, filenames, or inventory previews:")
            for f in result["secret_findings"]:
                if f.get("line"):
                    loc = f":{f['line']}"
                elif f.get("filename_secret"):
                    loc = " (filename)"
                else:
                    loc = " (binary)"
                ctx = f"  |  {f['masked_context']}" if f.get("masked_context") else ""
                print(f"  - {f['rel_path']}{loc} [{f['category']}/{f['rule']}]{ctx}")
            if result.get("exempted_findings"):
                print()
                print(f"Exempted findings ({len(result['exempted_findings'])} via allowlist/marker):")
                for ex in result["exempted_findings"]:
                    loc = f":{ex['line']}" if ex.get("line") else (" (filename)" if ex.get("filename_secret") else " (binary)")
                    print(f"  ! EXEMPTED {ex['rel_path']}{loc} [{ex['rule']}] ({ex['exemption']})")
            print()
            print("How to resolve:")
            print("  1. If real secrets: move them to .env / secret store, or use --secret-mode redact.")
            print("  2. If verified false-positive examples: pass an external --secret-allowlist <file> (path_lines requires 12+ hex line_sha256)")
            print("     or --allow-secret-path <rel-path>[:RULE1,RULE2] (source exemptions require --trust-source-exemptions).")
        elif code == 3:
            print(f"BACKUP ABORTED (empty): {result['message']}")
        elif code == 4:
            print(f"BACKUP ABORTED (handover): {result['message']}")
        elif code == 5:
            print(f"BACKUP ABORTED (flat layout in strict mode): {result['message']}")
        elif code == 6:
            print(f"BACKUP ABORTED (auto-drill failed): {result['message']}")
        elif code == 7:
            print(f"BACKUP ABORTED (oversized files): {result['message']}")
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
                cats_str = ", ".join(f"{k}={v}" for k, v in summary["by_category"].items())
                print(f"Categories       : {cats_str}")
            for warn in result.get("warnings") or []:
                print(f"WARNING          : {warn}")
            oversized = summary.get("skipped_oversized_files") or []
            if oversized:
                print("Oversized Files Skipped:")
                for item in oversized[:10]:
                    print(f"  ! {item['rel_path']} ({item['size']} bytes, {item['reason']})")
            skipped = summary.get("skipped_opt_in_zones", {})
            if skipped:
                print("Skipped Opt-In Zones (pass --include <zone> to add):")
                for zone, info in skipped.items():
                    print(f"  - {zone}: {info['count']} files ({info['total_bytes']} bytes)")
            sec = result["security"]
            print(
                f"Security         : mode={sec['secret_mode']}, "
                f"credential_files_excluded={sec['excluded_credential_files']}, "
                f"quarantined_binaries={sec['quarantined_binary_files']}, "
                f"findings={len(sec['findings'])}, "
                f"exempted={len(sec.get('exempted_findings', []))}"
            )
            for finding in sec["findings"]:
                loc = f":{finding['line']}" if finding.get("line") else " (binary)"
                print(
                    f"  * {finding['rel_path']}{loc} "
                    f"[{finding['rule']}] -> {finding['action']}"
                )
            for ex in sec.get("exempted_findings") or []:
                loc = f":{ex['line']}" if ex.get("line") else " (binary)"
                print(
                    f"  ! EXEMPTED {ex['rel_path']}{loc} "
                    f"[{ex['rule']}] ({ex['exemption']})"
                )
            st = result["state_inventory_summary"]
            print(
                f"Runtime State    : spaces={st['spaces_count']} "
                f"(dbs={len(st['space_databases'])}), "
                f"connectors={st['custom_connectors']}, "
                f"cron_files={st['workspace_cron_files']} (crontab={st['system_crontab_status']}), "
                f"servers={st['listening_servers']}, avatars={st['avatar_assets']}"
            )
            if execute:
                for art in result["artifacts"]:
                    drill_tag = f"  [drill={art['drill_status']}]" if art.get("drill_status") else ""
                    print(f"Artifact ({art['format']}) : {art['path']}{drill_tag}")
                    if art.get("sha256"):
                        print(f"  SHA-256        : {art['sha256']}")
                ad = result.get("auto_drill") or {}
                if ad.get("enabled"):
                    print(f"Auto Drill       : {'PASSED' if ad.get('passed') else 'FAILED'} (isolated empty-dir extract + post-write SHA-256 + out-of-band hash checked)")
                if result["artifacts"]:
                    first_art = result["artifacts"][0]
                    print()
                    print("Out-of-Band Integrity Tip (defends against simultaneous payload+MANIFEST tamper):")
                    print("  Save the SHA-256 above OUTSIDE the backup (password manager or another device), then verify with:")
                    print(f"  python3 restore_muse.py --backup \"{first_art['path']}\" --verify-only --expect-sha256 {first_art['sha256']}")
            else:
                print()
                print("DRY RUN ONLY — review the plan above and re-run with --execute to write the backup.")

    return code


if __name__ == "__main__":
    raise SystemExit(main())
