#!/usr/bin/env python3
"""Create a secret-safe, SHA-256 verified, self-contained snapshot of a Meta Muse workspace.

Safety-first defaults (v1.6):
- Scope defaults to --profile core (core_identity, memory, goals, user_files, skills,
  connectors, automations, configs). Opt-in zones are skipped unless explicitly included.
- Execution defaults to DRY-RUN (approval gate): no files are written until --execute is passed.
- Refuses empty (0-file) backups by default (exit code 3 unless --allow-empty).
- Prevents same-second .zip / .tar.gz overwrite via automatic -01/-02 suffixes, and refuses to
  overwrite existing non-empty --format dir targets without --overwrite-dir + MANIFEST.json.
- Text + binary byte-level secret scanning (Bearer, JWT, URL credentials, Cookie/Session
  including bare 'Cookie: session=<val>', bare token/secret, short passwords >=8 chars,
  Chinese 密码/密钥/令牌, plus cloud/AI/VCS tokens) with span deduplication (no double-counting).
- Auditable secret exemptions for verified false positives: inline 'muse-backup: allow-secret'
  markers, .muse-backup-allowlist.json / --secret-allowlist, and --allow-secret-path.
- Bundles tools/restore_muse.py for offline self-contained restore, and validates optional
  --handover HANDOVER.md completeness (rejects empty stubs, checks 6 semantic sections).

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
from inventory_runtime import build_state_inventory  # noqa: E402

SCHEMA_VERSION = "1.7.0"
REPO_URL = "https://github.com/ccches/muse-backup-kit"
INLINE_EXEMPT_MARKER = re.compile(
    r"(?i)muse-backup\s*:\s*allow-secret(?:\[([A-Za-z0-9_,\s]+)\])?\b"
)

# Ordered text secret detection rules: (rule_name, regex, group_index_to_redact)
# More specific rules come first; overlapping spans matched by earlier rules are deduplicated.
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
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        0,
    ),
    (
        "BEARER_HEADER",
        re.compile(r"""(?i)\bAuthorization\s*[:=]\s*["']?Bearer\s+([A-Za-z0-9_\-./+=]{10,})["']?"""),
        1,
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"\bBearer\s+([A-Za-z0-9_\-./+=]{16,})"),
        1,
    ),
    (
        "URL_CREDENTIAL",
        re.compile(r"""\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@]{1,64}:([^/\s@]{6,128})@[^\s"'<>]+"""),
        1,
    ),
    (
        "COOKIE_SESSION",
        re.compile(
            r"""(?i)\b(?:set-cookie|cookie)\s*[:=]\s*["']?([^\r\n"']*(?:session|session[_-]?id|sid|sessid|token|auth|jwt|csrf|connect\.sid)\s*=\s*[A-Za-z0-9_\-./+=%]{8,}[^\r\n"']*)"""
        ),
        1,
    ),
    (
        "SESSION_COOKIE_KV",
        re.compile(
            r"""(?i)\b(?:session|session[_-]?id|sessid|connect\.sid|auth[_-]?session|csrftoken|session_token|sid)\s*=\s*["']?([A-Za-z0-9_\-./+=%]{8,})["']?"""
        ),
        1,
    ),
    (
        "TOKEN_OR_SECRET_ASSIGNMENT",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|api[_-]?secret|access[_-]?token|refresh[_-]?token|client[_-]?secret|bearer[_-]?token|auth[_-]?token|session[_-]?token|secret[_-]?key|private[_-]?token|signing[_-]?key|encryption[_-]?key|master[_-]?key|webhook[_-]?secret|token|secret)\b\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{10,})["']?"""
        ),
        1,
    ),
    (
        "PASSWORD_ASSIGNMENT",
        re.compile(r"""(?i)\b(?:db[_-]?)?(?:password|passwd|pwd)\b\s*[:=]\s*["']?([^\s"'`,;]{8,128})["']?"""),
        1,
    ),
    (
        "CHINESE_SECRET",
        re.compile(r"""(?:密码|口令|密钥|秘钥|令牌|私钥|授权码)\s*[:：=]\s*["'「『]?([^\s"'」』,，;；]{6,128})["'」』]?"""),
        1,
    ),
]

# Byte-level patterns for scanning binary / non-UTF-8 files so embedded secrets never slip through
BINARY_SECRET_PATTERNS: List[Tuple[str, re.Pattern[bytes]]] = [
    ("BINARY_PRIVATE_KEY_BLOCK", re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("BINARY_GITHUB_TOKEN", re.compile(rb"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("BINARY_GITHUB_PAT", re.compile(rb"github_pat_[A-Za-z0-9_]{20,}")),
    ("BINARY_ANTHROPIC_KEY", re.compile(rb"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("BINARY_OPENAI_OR_STRIPE_KEY", re.compile(rb"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("BINARY_OPENAI_KEY", re.compile(rb"sk-(?:proj-)?[A-Za-z0-9_-]{24,}")),
    ("BINARY_AWS_ACCESS_KEY", re.compile(rb"AKIA[0-9A-Z]{16}")),
    ("BINARY_GOOGLE_API_KEY", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("BINARY_SLACK_TOKEN", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("BINARY_META_ACCESS_TOKEN", re.compile(rb"EAA[A-Za-z0-9]{30,}")),
    ("BINARY_JWT_TOKEN", re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("BINARY_BEARER_TOKEN", re.compile(rb"(?i)Bearer\s+[A-Za-z0-9_\-./+=]{16,}")),
    (
        "BINARY_URL_CREDENTIAL",
        re.compile(rb"[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@]{1,64}:[^/\s@]{6,128}@[^\s\"'<>]+"),
    ),
    (
        "BINARY_COOKIE_SESSION",
        re.compile(
            rb"""(?i)(?:set-cookie|cookie)\s*[:=]\s*["']?[^\r\n"']*(?:session|sid|sessid|token|auth|jwt|csrf)\s*=\s*[A-Za-z0-9_\-./+=%]{8,}"""
        ),
    ),
    (
        "BINARY_TOKEN_OR_PASSWORD",
        re.compile(
            rb"""(?i)(?:api[_-]?key|access[_-]?token|bearer[_-]?token|secret[_-]?key|token|password|passwd)\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{10,}["']?"""
        ),
    ),
]

PLACEHOLDER_SUBSTRINGS = (
    "redacted",
    "your_",
    "your-",
    "<your",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "replace-me",
    "dummy",
    "fake_",
    "xxxx",
    "00000000",
    "见密码管理器",
    "密码管理器",
    "已脱敏",
    "请手动",
    "待填写",
    "不保存",
    "示例",
    "假样本",
    "占位",
)

NON_SECRET_LITERAL_WORDS = {
    "true",
    "false",
    "null",
    "none",
    "string",
    "number",
    "boolean",
    "object",
    "array",
    "required",
    "optional",
    "unknown",
    "undefined",
    "environment",
    "authentication",
    "authorization",
    "configuration",
    "password",
    "passwd",
    "secret",
    "token",
    "bearer",
    "session",
}

HANDOVER_REQUIRED_SECTIONS: List[Tuple[str, re.Pattern[str]]] = [
    ("identity_ui", re.compile(r"(?i)(identity|avatar|voice|persona|用户身份|助手身份|头像|语音)")),
    ("priority_conflict", re.compile(r"(?i)(priority|conflict|authoritative|memory\.md|优先级|冲突|为准)")),
    ("cron_schedules", re.compile(r"(?i)(cron|/loop|schedule|routine|定时|计划任务)")),
    ("spaces_purpose", re.compile(r"(?i)(spaces|ts-spaces|app\.db|空间|用途)")),
    ("todo_snapshot", re.compile(r"(?i)(to-?do|task|backlog|待办)")),
    ("oauth_credentials", re.compile(r"(?i)(oauth|connector|credential|login|env|连接器|凭证|重建)")),
]

HANDOVER_TEMPLATE_PLACEHOLDERS = (
    "YYYY-MM-DD",
    "<label>",
    "example-app",
    "muse-backup-YYYYMMDD-HHMMSS",
)


class SecretAllowlist:
    """Auditable allowlist for verified false-positive secret scanner findings."""

    def __init__(
        self,
        path_rules: Optional[List[Dict[str, object]]] = None,
        line_rules: Optional[List[Dict[str, object]]] = None,
        cli_globs: Sequence[str] = (),
    ):
        self.path_rules: List[Dict[str, object]] = list(path_rules or [])
        self.line_rules: List[Dict[str, object]] = list(line_rules or [])
        for g in cli_globs:
            if g.strip():
                self.path_rules.append(
                    {"glob": g.strip(), "reason": "cli --allow-secret-path", "rules": []}
                )

    @classmethod
    def from_file(cls, path: Path, cli_globs: Sequence[str] = ()) -> "SecretAllowlist":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            path_rules=data.get("paths", []),
            line_rules=data.get("path_lines", []),
            cli_globs=cli_globs,
        )

    def match_exemption(
        self,
        rel_path: str,
        line_no: Optional[int],
        rule_name: str,
        line_text: Optional[str] = None,
    ) -> Optional[str]:
        rel_l = rel_path.lower()
        rule_u = rule_name.upper()

        if line_no is not None:
            line_digest = (
                hashlib.sha256(line_text.strip().encode("utf-8")).hexdigest()
                if line_text is not None
                else None
            )
            for item in self.line_rules:
                target = str(item.get("rel_path", "")).lower()
                if target != rel_l:
                    continue
                lines = {int(x) for x in item.get("lines", [])}
                allowed_rules = {str(r).upper() for r in item.get("rules", [])}
                if line_no not in lines:
                    continue
                if allowed_rules and rule_u not in allowed_rules:
                    continue
                # Optional content hash binding prevents stale line-number drift from exempting real secrets
                expected_sha = str(item.get("line_sha256") or "").strip().lower()
                if expected_sha:
                    if not line_digest or not line_digest.startswith(expected_sha):
                        continue
                reason = str(item.get("reason") or "allowlist path_lines")
                return f"allowlist:line ({reason})"

        for item in self.path_rules:
            glob_pat = str(item.get("glob", "")).lower()
            if not glob_pat:
                continue
            # Match full workspace-relative path ONLY (never bare filename, prevents accidental cross-dir match)
            if fnmatch.fnmatch(rel_l, glob_pat):
                allowed_rules = {str(r).upper() for r in item.get("rules", [])}
                if not allowed_rules or rule_u in allowed_rules:
                    reason = str(item.get("reason") or f"allowlist path {glob_pat}")
                    return f"allowlist:path ({reason})"

        return None


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    low = stripped.lower()
    if low in NON_SECRET_LITERAL_WORDS:
        return True
    if any(tok in low for tok in PLACEHOLDER_SUBSTRINGS):
        return True
    if stripped.startswith("[REDACTED:") and stripped.endswith("]"):
        return True
    if stripped.startswith("${") or stripped.startswith("$"):
        return True
    if stripped.startswith("<") and stripped.endswith(">"):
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


def _masked_line_context(text: str, line_no: int, line_spans: Sequence[Tuple[int, int]]) -> str:
    """Return a safe single-line snippet with EVERY matched secret span on that line masked as ***."""
    line_start = 0
    if line_no > 1:
        pos = -1
        for _ in range(line_no - 1):
            pos = text.find("\n", pos + 1)
            if pos == -1:
                break
        line_start = pos + 1 if pos != -1 else 0
    line_end = text.find("\n", line_start)
    if line_end == -1:
        line_end = len(text)

    masked_line = text[line_start:line_end]
    # Replace ALL matched secret spans on this line from right to left so no sibling secret leaks
    rel_spans = sorted(
        (
            (max(0, s - line_start), min(line_end - line_start, e - line_start))
            for s, e in line_spans
            if s < line_end and e > line_start
        ),
        key=lambda x: x[0],
        reverse=True,
    )
    for rel_s, rel_e in rel_spans:
        masked_line = masked_line[:rel_s] + "***" + masked_line[rel_e:]

    snippet = masked_line.strip()
    if len(snippet) > 120:
        snippet = snippet[:117] + "..."
    return snippet


def _match_inline_exemption(line_text: str, rule_name: str) -> Optional[str]:
    m = INLINE_EXEMPT_MARKER.search(line_text)
    if not m:
        return None
    scoped = m.group(1)
    if scoped:
        allowed_rules = {r.strip().upper() for r in scoped.split(",") if r.strip()}
        if rule_name.upper() not in allowed_rules:
            return None
        return f"inline:muse-backup:allow-secret[{','.join(sorted(allowed_rules))}]"
    return "inline:muse-backup:allow-secret"


def _spans_overlap(a: Tuple[int, int], b: Tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def scan_binary_secrets(
    raw: bytes,
    rel_path: str,
    secret_mode: str,
    allowlist: Optional[SecretAllowlist] = None,
) -> Tuple[List[Dict[str, object]], List[Dict[str, object]]]:
    findings: List[Dict[str, object]] = []
    exempted: List[Dict[str, object]] = []
    for rule_name, pattern in BINARY_SECRET_PATTERNS:
        m = pattern.search(raw)
        if not m:
            continue
        matched_str = m.group(0).decode("ascii", errors="ignore")
        if _is_placeholder(matched_str):
            continue
        exemption = allowlist.match_exemption(rel_path, None, rule_name) if allowlist else None
        if exemption:
            exempted.append(
                {
                    "rel_path": rel_path,
                    "rule": rule_name,
                    "line": None,
                    "binary": True,
                    "exemption": exemption,
                }
            )
            continue
        action = "excluded_binary_secret" if secret_mode == "redact" else secret_mode
        findings.append(
            {
                "rel_path": rel_path,
                "rule": rule_name,
                "line": None,
                "binary": True,
                "action": action,
            }
        )
    return findings, exempted


def scan_and_redact(
    raw: bytes,
    rel_path: str,
    secret_mode: str,
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
) -> Tuple[Optional[bytes], List[Dict[str, object]], List[Dict[str, object]]]:
    """Scan bytes for inline secrets (text AND binary) with span deduplication and exemptions.

    Source-embedded inline markers (muse-backup: allow-secret) are ONLY honored when
    trust_source_exemptions=True. Every matched span on a line is masked simultaneously in
    masked_context so sibling secrets on the same line never leak into reports.

    Returns (processed_bytes_or_None_if_quarantined, active_findings, exempted_findings).
    """
    if not _is_likely_text(raw):
        bin_findings, bin_exempted = scan_binary_secrets(
            raw, rel_path=rel_path, secret_mode=secret_mode, allowlist=allowlist
        )
        if bin_findings and secret_mode == "redact":
            return None, bin_findings, bin_exempted
        return raw, bin_findings, bin_exempted

    text = raw.decode("utf-8")
    lines = text.splitlines()
    claimed_spans: List[Tuple[int, int]] = []
    spans_by_line: Dict[int, List[Tuple[int, int]]] = {}
    pending_active: List[Tuple[str, int, Tuple[int, int]]] = []
    exempted_findings: List[Dict[str, object]] = []
    redactions_to_apply: List[Tuple[int, int, str]] = []

    for rule_name, pattern, group_idx in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            secret_val = m.group(group_idx)
            if not secret_val or _is_placeholder(secret_val):
                continue

            span = (m.start(group_idx), m.end(group_idx))
            # Prevent same-line / overlapping rule double-counting (e.g. BEARER_HEADER + BEARER_TOKEN)
            if any(_spans_overlap(span, existing) for existing in claimed_spans):
                continue

            line_no = text.count("\n", 0, span[0]) + 1
            line_text = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""

            exemption: Optional[str] = None
            if trust_source_exemptions:
                exemption = _match_inline_exemption(line_text, rule_name)
            if exemption is None and allowlist is not None:
                exemption = allowlist.match_exemption(
                    rel_path, line_no, rule_name, line_text=line_text
                )

            claimed_spans.append(span)
            spans_by_line.setdefault(line_no, []).append(span)

            if exemption:
                exempted_findings.append(
                    {
                        "rel_path": rel_path,
                        "rule": rule_name,
                        "line": line_no,
                        "binary": False,
                        "exemption": exemption,
                    }
                )
                continue

            pending_active.append((rule_name, line_no, span))
            if secret_mode == "redact":
                redactions_to_apply.append((span[0], span[1], f"[REDACTED:{rule_name}]"))

    # Build masked_context AFTER collecting ALL spans on each line so NO sibling secret can ever leak
    active_findings: List[Dict[str, object]] = []
    for rule_name, line_no, _ in pending_active:
        active_findings.append(
            {
                "rel_path": rel_path,
                "rule": rule_name,
                "line": line_no,
                "binary": False,
                "action": "redacted" if secret_mode == "redact" else secret_mode,
                "masked_context": _masked_line_context(
                    text, line_no, spans_by_line.get(line_no, [])
                ),
            }
        )

    if secret_mode == "redact" and redactions_to_apply:
        redactions_to_apply.sort(key=lambda x: x[0], reverse=True)
        for start, end, replacement in redactions_to_apply:
            text = text[:start] + replacement + text[end:]
        return text.encode("utf-8"), active_findings, exempted_findings

    return raw, active_findings, exempted_findings


def validate_handover_text(text: str) -> Dict[str, object]:
    """Validate HANDOVER.md substantively: requires markdown section headings + real body text per section."""
    stripped = text.strip()
    non_ws_chars = len(re.sub(r"\s+", "", stripped))

    # Parse markdown headings (# / ## / ###) and their associated body text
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

    covered: List[str] = []
    thin_sections: List[str] = []
    missing: List[str] = []

    for sec_name, pat in HANDOVER_REQUIRED_SECTIONS:
        matched_bodies = [body for heading, body in sections if pat.search(heading)]
        if not matched_bodies:
            missing.append(sec_name)
            continue
        # Strip punctuation/bullets/whitespace to verify substantive content (>= 15 chars)
        body_chars = max(len(re.sub(r"[\s\-*#|:>`]+", "", b)) for b in matched_bodies)
        if body_chars < 15:
            thin_sections.append(sec_name)
        else:
            covered.append(sec_name)

    leftover_placeholders = [tok for tok in HANDOVER_TEMPLATE_PLACEHOLDERS if tok in stripped]
    is_stub = non_ws_chars < 80 or len(covered) == 0

    return {
        "valid": (not is_stub) and len(missing) == 0 and len(thin_sections) == 0 and len(leftover_placeholders) == 0,
        "is_stub": is_stub,
        "non_ws_chars": non_ws_chars,
        "covered_sections": covered,
        "thin_sections": thin_sections,
        "missing_sections": missing,
        "leftover_placeholders": leftover_placeholders,
    }


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_artifact_path(output_dir: Path, stem: str, suffix: str) -> Path:
    """Return a non-colliding path (appends -01, -02, ... if same-second archive exists)."""
    cand = output_dir / f"{stem}{suffix}"
    if not cand.exists():
        return cand
    for idx in range(1, 1000):
        cand = output_dir / f"{stem}-{idx:02d}{suffix}"
        if not cand.exists():
            return cand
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
            "# 1. Verify SHA-256 integrity & run mandatory empty-directory restore drill",
            f"python3 {restore_cmd} --backup <this-backup-path> --verify-only",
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
            "- **Unsigned SHA-256 integrity:** `MANIFEST.json` protects against accidental corruption, truncation, and payload-only tampering. It does NOT defend against an attacker who can simultaneously modify both files and `MANIFEST.json`—sign/encrypt the archive externally (e.g. GPG/age) if storing in untrusted locations.",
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

    state_inventory = build_state_inventory(workspace, probe_runtime=probe_runtime)

    payloads: List[Tuple[str, bytes]] = []
    manifest_files: List[Dict[str, object]] = []
    all_secret_findings: List[Dict[str, object]] = []
    all_exempted_findings: List[Dict[str, object]] = []
    quarantined_binaries: List[Dict[str, object]] = []
    category_counts: Dict[str, int] = {}

    for item in included:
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
            all_secret_findings.append({"category": item.category, **f})
        for ex in exempted:
            all_exempted_findings.append({"category": item.category, **ex})

        if processed is None:
            quarantined_binaries.append(
                {
                    "rel_path": item.rel_path,
                    "reason": "binary_secret_quarantined",
                    "size": item.size,
                }
            )
            continue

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
        if handover_validation["is_stub"]:
            return 4, {
                "status": "aborted_invalid_handover",
                "workspace": str(workspace),
                "handover_validation": handover_validation,
                "message": (
                    "HANDOVER.md is empty or an unfilled stub (<80 non-whitespace chars or 0 recognized sections). "
                    "Fill in live runtime state (identity, priorities, cron, Spaces, to-dos, OAuth/credential names) before bundling."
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

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    stamp = now_utc.strftime("%Y%m%d-%H%M%SZ")
    cred_excluded = [e for e in excluded if e.reason == "credential_file"]
    oversized_excluded = [
        {"rel_path": e.rel_path, "reason": e.reason, "size": e.size, "category": e.category}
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
                bucket["sample_files"].append(e.rel_path)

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
        warnings.append(
            f"{len(oversized_excluded)} file(s) skipped for exceeding --max-file-mb ({max_file_mb:g} MB): {sample}"
        )
    if quarantined_binaries:
        sample_b = ", ".join(x["rel_path"] for x in quarantined_binaries[:5])
        warnings.append(
            f"{len(quarantined_binaries)} binary file(s) excluded in redact mode due to embedded secrets: {sample_b}"
        )
    if handover_validation is not None and not handover_validation["valid"]:
        missing_s = ", ".join(handover_validation["missing_sections"])
        thin_s = ", ".join(handover_validation.get("thin_sections", []))
        leftover_s = ", ".join(handover_validation["leftover_placeholders"])
        parts = []
        if missing_s:
            parts.append(f"missing sections: {missing_s}")
        if thin_s:
            parts.append(f"thin/empty sections: {thin_s}")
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
            "excluded_files": len(excluded) + len(quarantined_binaries),
            "skipped_oversized_files": oversized_excluded,
            "skipped_opt_in_zones": skipped_opt_in,
        },
        "security": {
            "secret_mode": secret_mode,
            "excluded_credential_files": len(cred_excluded),
            "credential_paths_redacted": True,
            "quarantined_binary_files": len(quarantined_binaries),
            "findings": persisted_findings,
            "exempted_findings": all_exempted_findings,
        },
        "files": manifest_files,
        "excluded": [
            {"rel_path": e.rel_path, "reason": e.reason, "size": e.size}
            for e in excluded
            if e.reason != "credential_file"
        ]
        + quarantined_binaries,
    }

    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    note_bytes = build_restore_note(
        manifest,
        state_inventory,
        has_handover=handover_bytes is not None,
        has_bundled_restore=bundled_restore_bytes is not None,
    ).encode("utf-8")

    extras: List[Tuple[str, bytes]] = [
        ("MANIFEST.json", manifest_bytes),
        ("STATE_INVENTORY.json", state_bytes),
        ("RESTORE_NOTE.md", note_bytes),
    ]
    if bundled_restore_bytes is not None:
        extras.append(("tools/restore_muse.py", bundled_restore_bytes))
    if handover_bytes is not None:
        extras.append(("HANDOVER.md", handover_bytes))

    artifacts: List[Dict[str, str]] = []
    if execute:
        output_dir.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            if fmt == "zip":
                target_zip = _unique_artifact_path(output_dir, f"muse-backup-{stamp}", ".zip")
                p = write_zip_snapshot(target_zip, payloads, extras)
                artifacts.append({"format": "zip", "path": str(p)})
            elif fmt == "tar.gz":
                target_tar = _unique_artifact_path(output_dir, f"muse-backup-{stamp}", ".tar.gz")
                p = write_targz_snapshot(target_tar, payloads, extras)
                artifacts.append({"format": "tar.gz", "path": str(p)})
            elif fmt == "dir":
                folder = dir_name or f"muse-backup-{stamp}"
                p = write_dir_snapshot(
                    output_dir / folder,
                    payloads,
                    extras,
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
        "warnings": warnings,
        "self_contained_restore_bundled": bundled_restore_bytes is not None,
        "handover_included": handover_bytes is not None,
        "handover_validation": handover_validation,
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
            layout=layout,
        )
    except (FileNotFoundError, FileExistsError, PermissionError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if code == 2:
            print("BACKUP ABORTED (strict mode): inline/binary secrets detected in source files:")
            for f in result["secret_findings"]:
                loc = f":{f['line']}" if f.get("line") else " (binary)"
                ctx = f"  |  {f['masked_context']}" if f.get("masked_context") else ""
                print(f"  - {f['rel_path']}{loc} [{f['category']}/{f['rule']}]{ctx}")
            print()
            print("How to resolve:")
            print("  1. If real secrets: move them to .env / secret store, or use --secret-mode redact.")
            print("  2. If verified false-positive examples: pass an external --secret-allowlist <file> or --allow-secret-path <rel-path>")
            print("     (source-embedded inline markers / .muse-backup-allowlist.json require --trust-source-exemptions).")
        elif code == 3:
            print(f"BACKUP ABORTED (empty): {result['message']}")
        elif code == 4:
            print(f"BACKUP ABORTED (handover): {result['message']}")
        elif code == 5:
            print(f"BACKUP ABORTED (flat layout in strict mode): {result['message']}")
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
                    print(f"Artifact ({art['format']}) : {art['path']}")
            else:
                print()
                print("DRY RUN ONLY — review the plan above and re-run with --execute to write the backup.")

    return code


if __name__ == "__main__":
    raise SystemExit(main())
