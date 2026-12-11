#!/usr/bin/env python3
"""Shared secret scanning, span-union redaction, and auditable allowlist engine for muse-backup-kit.

Single source of truth used by BOTH backup_muse.py AND inventory_runtime.py so no preview,
Space purpose, cron snippet, or filename can ever bypass the main secret scanner.

Zero external dependencies (Python 3.8+ stdlib only).
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

# Inline scoped/unscoped exemption marker:
# - Unscoped:   muse-backup: allow-secret
# - Scoped:     muse-backup: allow-secret[RULE_A, RULE_B]
# Negative lookahead prevents `[` from backtracking into an unscoped match if brackets are malformed.
INLINE_EXEMPT_MARKER = re.compile(
    r"(?i)\bmuse-backup\s*:\s*allow-secret(?:\s*\[([^\]]*)\]|(?![A-Za-z0-9_\-\[]))"
)

HEX_SHA_PREFIX_RE = re.compile(r"^[0-9a-f]{12,64}$")

# Ordered text secret detection rules: (rule_name, regex, group_index_to_redact)
# More specific rules come first; overlapping spans are merged into their union so no secret tail leaks.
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
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    (
        "AWS_SECRET_ACCESS_KEY",
        re.compile(
            r"""(?i)\b(?:[a-z0-9]+[_-])?(?:secret[_-]?access[_-]?key|access[_-]?key[_-]?secret)\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+=_-]{16,128})["']?"""
        ),
        1,
    ),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), 0),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), 0),
    ("META_ACCESS_TOKEN", re.compile(r"\bEAA[A-Za-z0-9]{30,}\b"), 0),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"), 0),
    ("PYPI_TOKEN", re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{30,}\b"), 0),
    ("SENDGRID_KEY", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"), 0),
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
            r"""(?i)\b(?:[a-z0-9]+[_-]){0,4}(?:secret[_-]?access[_-]?key|access[_-]?key[_-]?secret|api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|service[_-]?account[_-]?key|auth[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|security[_-]?token|bearer[_-]?token|auth[_-]?token|bot[_-]?token|api[_-]?token|id[_-]?token|private[_-]?token|client[_-]?secret|app[_-]?secret|consumer[_-]?secret|webhook[_-]?secret|signing[_-]?secret|encryption[_-]?secret|token|secret)\b["']?\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{10,})["']?"""
        ),
        1,
    ),
    (
        "PASSWORD_ASSIGNMENT",
        re.compile(
            r"""(?i)\b(?:[a-z0-9]+[_-]){0,4}(?:password|passwd|pwd|passphrase)\b["']?\s*[:=]\s*["']?([^\s"'`,;]{8,128})["']?"""
        ),
        1,
    ),
    (
        "CHINESE_SECRET",
        re.compile(r"""(?:密码|口令|密钥|秘钥|令牌|私钥|授权码)["'」』]?\s*[:：=]\s*["'「『]?([^\s"'」』,，;；]{6,128})["'」』]?"""),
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
    ("BINARY_AWS_ACCESS_KEY", re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    (
        "BINARY_AWS_SECRET_ACCESS_KEY",
        re.compile(
            rb"""(?i)(?:[a-z0-9]+[_-])?(?:secret[_-]?access[_-]?key|access[_-]?key[_-]?secret)["']?\s*[:=]\s*["']?[A-Za-z0-9/+=_-]{16,128}["']?"""
        ),
    ),
    ("BINARY_GOOGLE_API_KEY", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("BINARY_SLACK_TOKEN", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("BINARY_META_ACCESS_TOKEN", re.compile(rb"EAA[A-Za-z0-9]{30,}")),
    ("BINARY_NPM_TOKEN", re.compile(rb"npm_[A-Za-z0-9]{30,}")),
    ("BINARY_PYPI_TOKEN", re.compile(rb"pypi-AgEI[A-Za-z0-9_-]{30,}")),
    ("BINARY_SENDGRID_KEY", re.compile(rb"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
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
            rb"""(?i)(?:[a-z0-9]+[_-]){0,4}(?:api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?token|bearer[_-]?token|client[_-]?secret|webhook[_-]?secret|token|secret|password|passwd|passphrase)["']?\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{10,}["']?"""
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
    "passphrase",
    "secret",
    "token",
    "bearer",
    "session",
    "disabled",
    "enabled",
    "encrypted",
    "configured",
    "plaintext",
    "inherited",
    "default",
    "automatic",
    "interactive",
}


class SecretAllowlist:
    """Auditable allowlist for verified false-positive secret scanner findings.

    Hardening rules (v1.8):
    - `path_lines` entries MUST include `line_sha256` (12-64 lowercase hex chars of SHA-256 of
      the stripped line) so line-number drift can never silently exempt a newly added secret.
    - `paths` globs match full workspace-relative paths ONLY (never bare filenames).
    - CLI `--allow-secret-path` supports optional `:RULE1,RULE2` rule scoping.
    """

    def __init__(
        self,
        path_rules: Optional[List[Dict[str, object]]] = None,
        line_rules: Optional[List[Dict[str, object]]] = None,
        cli_globs: Sequence[str] = (),
    ):
        self.path_rules: List[Dict[str, object]] = []
        self.line_rules: List[Dict[str, object]] = []
        self.broad_path_exemptions: List[str] = []

        for item in path_rules or []:
            glob_pat = str(item.get("glob", "")).strip()
            if not glob_pat:
                continue
            rules = [str(r).strip().upper() for r in item.get("rules", []) if str(r).strip()]
            entry = {
                "glob": glob_pat,
                "rules": rules,
                "reason": str(item.get("reason") or f"allowlist path {glob_pat}"),
            }
            self.path_rules.append(entry)
            if not rules:
                self.broad_path_exemptions.append(glob_pat)

        for idx, item in enumerate(line_rules or []):
            rel = str(item.get("rel_path", "")).strip()
            if not rel:
                raise ValueError(f"Invalid path_lines[{idx}]: 'rel_path' is required.")
            lines = [int(x) for x in item.get("lines", [])]
            if not lines:
                raise ValueError(f"Invalid path_lines[{idx}] ({rel}): 'lines' must be non-empty.")
            sha = str(item.get("line_sha256") or "").strip().lower()
            if not sha or not HEX_SHA_PREFIX_RE.fullmatch(sha):
                raise ValueError(
                    f"Invalid path_lines[{idx}] ({rel}): 'line_sha256' is required and must be "
                    "12-64 hex characters (SHA-256 prefix of stripped line) to prevent line-drift bypass."
                )
            rules = [str(r).strip().upper() for r in item.get("rules", []) if str(r).strip()]
            self.line_rules.append(
                {
                    "rel_path": rel,
                    "lines": lines,
                    "rules": rules,
                    "line_sha256": sha,
                    "reason": str(item.get("reason") or "allowlist path_lines"),
                }
            )

        for raw_g in cli_globs:
            g = raw_g.strip()
            if not g:
                continue
            rules: List[str] = []
            # Support optional scoped CLI syntax: "your_files/spec.md:COOKIE_SESSION,BEARER_HEADER"
            if ":" in g and not (len(g) >= 2 and g[1] == ":"):
                pat_part, rule_part = g.rsplit(":", 1)
                cand_rules = [r.strip().upper() for r in rule_part.split(",") if r.strip()]
                if pat_part.strip() and cand_rules and all(re.fullmatch(r"[A-Z0-9_]+", r) for r in cand_rules):
                    g = pat_part.strip()
                    rules = cand_rules
            self.path_rules.append(
                {"glob": g, "reason": "cli --allow-secret-path", "rules": rules}
            )
            if not rules:
                self.broad_path_exemptions.append(g)

    @classmethod
    def from_file(cls, path: Path, cli_globs: Sequence[str] = ()) -> "SecretAllowlist":
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Secret allowlist must be a JSON object: {path}")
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
                target = str(item["rel_path"]).lower()
                if target != rel_l:
                    continue
                if line_no not in item["lines"]:
                    continue
                allowed_rules = item["rules"]
                if allowed_rules and rule_u not in allowed_rules:
                    continue
                expected_sha = str(item["line_sha256"])
                if not line_digest or not line_digest.startswith(expected_sha):
                    continue
                return f"allowlist:line ({item['reason']})"

        for item in self.path_rules:
            glob_pat = str(item["glob"]).lower()
            if not glob_pat:
                continue
            # Match full workspace-relative path ONLY (never bare filename)
            if fnmatch.fnmatch(rel_l, glob_pat):
                allowed_rules = item["rules"]
                if not allowed_rules or rule_u in allowed_rules:
                    return f"allowlist:path ({item['reason']})"

        return None


def is_placeholder(value: str) -> bool:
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


def is_likely_text(raw: bytes) -> bool:
    if b"\x00" in raw[:8192]:
        return False
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def merge_intervals(spans: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Merge overlapping or adjacent [start, end) intervals into disjoint sorted spans."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda x: (x[0], x[1]))
    merged: List[Tuple[int, int]] = [ordered[0]]
    for s, e in ordered[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return merged


def masked_line_context(text: str, line_no: int, line_spans: Sequence[Tuple[int, int]]) -> str:
    """Return a safe single-line snippet with EVERY matched secret span (union-merged) masked as ***."""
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
    rel_spans = merge_intervals(
        [
            (max(0, s - line_start), min(line_end - line_start, e - line_start))
            for s, e in line_spans
            if s < line_end and e > line_start
        ]
    )
    for rel_s, rel_e in reversed(rel_spans):
        masked_line = masked_line[:rel_s] + "***" + masked_line[rel_e:]

    snippet = masked_line.strip()
    if len(snippet) > 120:
        snippet = snippet[:117] + "..."
    return snippet


def match_inline_exemption(line_text: str, rule_name: str) -> Optional[str]:
    """Check inline 'muse-backup: allow-secret' markers on a line.

    Scoped markers `allow-secret[RULE]` NEVER downgrade to whole-line exemption.
    Empty or malformed brackets fail closed (return None).
    """
    rule_u = rule_name.upper()
    for m in INLINE_EXEMPT_MARKER.finditer(line_text):
        scoped = m.group(1)
        if scoped is not None:
            allowed_rules = {r.strip().upper() for r in scoped.split(",") if r.strip()}
            if not allowed_rules:
                # Fail closed on empty brackets `allow-secret[]`
                continue
            if rule_u in allowed_rules:
                return f"inline:muse-backup:allow-secret[{','.join(sorted(allowed_rules))}]"
        else:
            return "inline:muse-backup:allow-secret"
    return None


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
        if is_placeholder(matched_str):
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


def scan_and_redact_text(
    text: str,
    rel_path: str,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
    line_offset: int = 0,
    always_redact_output: bool = False,
) -> Tuple[str, List[Dict[str, object]], List[Dict[str, object]]]:
    """Scan UTF-8 text using SECRET_PATTERNS with overlapping span-union merging.

    - Overlapping matches across rules are merged into a single union span [min_start, max_end)
      so NO overlapping tail can ever leak into masked_context or redacted text.
    - Every matched span on a line (active or exempted) is masked in masked_context.
    - If always_redact_output=True (used for metadata/inventory previews), matched active secrets
      are always replaced with [REDACTED:RULE] in the returned text regardless of secret_mode.
    """
    lines = text.splitlines()
    # Collect all raw hits: (start, end, rule_priority, rule_name)
    raw_hits: List[Tuple[int, int, int, str]] = []
    for prio, (rule_name, pattern, group_idx) in enumerate(SECRET_PATTERNS):
        for m in pattern.finditer(text):
            secret_val = m.group(group_idx)
            if not secret_val or is_placeholder(secret_val):
                continue
            span_s, span_e = m.start(group_idx), m.end(group_idx)
            if span_e <= span_s:
                continue
            raw_hits.append((span_s, span_e, prio, rule_name))

    if not raw_hits:
        return text, [], []

    # Sort by start ascending, then rule priority ascending, and cluster overlapping spans
    raw_hits.sort(key=lambda x: (x[0], x[2], -x[1]))
    clusters: List[List[Tuple[int, int, int, str]]] = []
    cur_cluster: List[Tuple[int, int, int, str]] = [raw_hits[0]]
    cur_end = raw_hits[0][1]

    for hit in raw_hits[1:]:
        if hit[0] < cur_end:
            cur_cluster.append(hit)
            if hit[1] > cur_end:
                cur_end = hit[1]
        else:
            clusters.append(cur_cluster)
            cur_cluster = [hit]
            cur_end = hit[1]
    clusters.append(cur_cluster)

    spans_by_line: Dict[int, List[Tuple[int, int]]] = {}
    pending_active: List[Tuple[str, int, Tuple[int, int]]] = []
    exempted_findings: List[Dict[str, object]] = []
    redactions_to_apply: List[Tuple[int, int, str]] = []

    for cluster in clusters:
        union_s = min(h[0] for h in cluster)
        union_e = max(h[1] for h in cluster)
        # Primary rule = highest-priority (lowest index in SECRET_PATTERNS) rule in cluster
        cluster_by_prio = sorted(cluster, key=lambda h: (h[2], h[0]))
        primary_rule = cluster_by_prio[0][3]

        local_line_no = text.count("\n", 0, union_s) + 1
        reported_line_no = local_line_no + line_offset
        line_text = lines[local_line_no - 1] if 1 <= local_line_no <= len(lines) else ""

        # Record union span on every line covered by this cluster (handles multi-line PEM blocks too)
        end_line_no = text.count("\n", 0, max(union_s, union_e - 1)) + 1
        for ln in range(local_line_no, end_line_no + 1):
            spans_by_line.setdefault(ln, []).append((union_s, union_e))

        # Check exemption: an overlapping cluster is exempted ONLY if the primary rule is exempted
        # AND no longer/different rule in the cluster extends beyond an exempted span unexempted.
        def _find_exemption(r_name: str) -> Optional[str]:
            ex: Optional[str] = None
            if trust_source_exemptions:
                ex = match_inline_exemption(line_text, r_name)
            if ex is None and allowlist is not None:
                ex = allowlist.match_exemption(
                    rel_path, reported_line_no, r_name, line_text=line_text
                )
            return ex

        primary_ex = _find_exemption(primary_rule)
        # Verify whether any other rule in the cluster covers bytes outside the primary span
        # and is NOT exempted (prevents a short exempted rule from swallowing a longer real secret)
        primary_end = max(h[1] for h in cluster if h[3] == primary_rule)
        primary_start = min(h[0] for h in cluster if h[3] == primary_rule)
        uncovered_active_rule: Optional[str] = None
        if primary_ex is not None:
            for h_s, h_e, _, h_rule in cluster_by_prio:
                if h_rule == primary_rule:
                    continue
                if h_s < primary_start or h_e > primary_end:
                    if _find_exemption(h_rule) is None:
                        uncovered_active_rule = h_rule
                        break

        if primary_ex is not None and uncovered_active_rule is None:
            exempted_findings.append(
                {
                    "rel_path": rel_path,
                    "rule": primary_rule,
                    "line": reported_line_no,
                    "binary": False,
                    "exemption": primary_ex,
                }
            )
            continue

        chosen_rule = uncovered_active_rule or primary_rule
        pending_active.append((chosen_rule, local_line_no, (union_s, union_e)))
        if always_redact_output or secret_mode == "redact":
            redactions_to_apply.append((union_s, union_e, f"[REDACTED:{chosen_rule}]"))

    # Build masked_context AFTER collecting ALL spans on each line so NO sibling or overlapping tail leaks
    active_findings: List[Dict[str, object]] = []
    for rule_name, local_line_no, _ in pending_active:
        reported_line_no = local_line_no + line_offset
        action = "redacted" if (always_redact_output or secret_mode == "redact") else secret_mode
        active_findings.append(
            {
                "rel_path": rel_path,
                "rule": rule_name,
                "line": reported_line_no,
                "binary": False,
                "action": action,
                "masked_context": masked_line_context(
                    text, local_line_no, spans_by_line.get(local_line_no, [])
                ),
            }
        )

    out_text = text
    if redactions_to_apply:
        redactions_to_apply.sort(key=lambda x: x[0], reverse=True)
        for start, end, replacement in redactions_to_apply:
            out_text = out_text[:start] + replacement + out_text[end:]

    return out_text, active_findings, exempted_findings


def scan_and_redact(
    raw: bytes,
    rel_path: str,
    secret_mode: str,
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
) -> Tuple[Optional[bytes], List[Dict[str, object]], List[Dict[str, object]]]:
    """Scan bytes for inline secrets (text AND binary) with span-union merging and exemptions.

    Returns (processed_bytes_or_None_if_quarantined, active_findings, exempted_findings).
    """
    if not is_likely_text(raw):
        bin_findings, bin_exempted = scan_binary_secrets(
            raw, rel_path=rel_path, secret_mode=secret_mode, allowlist=allowlist
        )
        if bin_findings and secret_mode == "redact":
            return None, bin_findings, bin_exempted
        return raw, bin_findings, bin_exempted

    text = raw.decode("utf-8")
    out_text, active_findings, exempted_findings = scan_and_redact_text(
        text,
        rel_path=rel_path,
        secret_mode=secret_mode,
        allowlist=allowlist,
        trust_source_exemptions=trust_source_exemptions,
        line_offset=0,
        always_redact_output=False,
    )
    if secret_mode == "redact" and out_text != text:
        return out_text.encode("utf-8"), active_findings, exempted_findings
    return raw, active_findings, exempted_findings


def scan_path_secrets(
    rel_path: str,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
) -> Tuple[str, List[Dict[str, object]], List[Dict[str, object]]]:
    """Scan a relative file/directory path for embedded secrets (tokens/keys in filenames).

    Returns (masked_rel_path, active_findings, exempted_findings).
    The returned findings always use masked_rel_path so raw tokens in filenames NEVER leak into
    MANIFEST.json, CLI output, or JSON reports.
    """
    # Replace path separators & underscores lightly? Keep original string for standard rules,
    # AND check each path segment with `_` split if a vendor token is prefixed with `foo_ghp_...`!
    raw_hits: List[Tuple[int, int, int, str]] = []
    for prio, (rule_name, pattern, group_idx) in enumerate(SECRET_PATTERNS):
        for m in pattern.finditer(rel_path):
            secret_val = m.group(group_idx)
            if not secret_val or is_placeholder(secret_val):
                continue
            s, e = m.start(group_idx), m.end(group_idx)
            if e > s:
                raw_hits.append((s, e, prio, rule_name))

    # Also detect vendor tokens glued after underscores/hyphens in filenames (e.g. notes_ghp_xxx.md)
    glued_patterns: List[Tuple[str, re.Pattern[str]]] = [
        ("GITHUB_TOKEN", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
        ("GITHUB_PAT", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
        ("ANTHROPIC_KEY", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
        ("OPENAI_OR_STRIPE_KEY", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
        ("OPENAI_KEY", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{24,}")),
        ("AWS_ACCESS_KEY", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
        ("GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
        ("SLACK_TOKEN", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
        ("META_ACCESS_TOKEN", re.compile(r"EAA[A-Za-z0-9]{30,}")),
        ("NPM_TOKEN", re.compile(r"npm_[A-Za-z0-9]{30,}")),
        ("PYPI_TOKEN", re.compile(r"pypi-AgEI[A-Za-z0-9_-]{30,}")),
        ("SENDGRID_KEY", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
        ("JWT_TOKEN", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ]
    base_prio = len(SECRET_PATTERNS)
    for idx, (rule_name, pat) in enumerate(glued_patterns):
        for m in pat.finditer(rel_path):
            val = m.group(0)
            if is_placeholder(val):
                continue
            raw_hits.append((m.start(0), m.end(0), base_prio + idx, rule_name))

    if not raw_hits:
        return rel_path, [], []

    raw_hits.sort(key=lambda x: (x[0], x[2], -x[1]))
    clusters: List[List[Tuple[int, int, int, str]]] = []
    cur = [raw_hits[0]]
    cur_end = raw_hits[0][1]
    for hit in raw_hits[1:]:
        if hit[0] < cur_end:
            cur.append(hit)
            cur_end = max(cur_end, hit[1])
        else:
            clusters.append(cur)
            cur = [hit]
            cur_end = hit[1]
    clusters.append(cur)

    all_spans = merge_intervals([(min(h[0] for h in c), max(h[1] for h in c)) for c in clusters])
    masked_path = rel_path
    for s, e in reversed(all_spans):
        masked_path = masked_path[:s] + "***" + masked_path[e:]

    active_findings: List[Dict[str, object]] = []
    exempted_findings: List[Dict[str, object]] = []
    for cluster in clusters:
        primary_rule = sorted(cluster, key=lambda h: (h[2], h[0]))[0][3]
        fn_rule = f"FILENAME_{primary_rule}"
        ex = (
            allowlist.match_exemption(rel_path, None, fn_rule)
            or allowlist.match_exemption(rel_path, None, primary_rule)
            if allowlist
            else None
        )
        if ex:
            exempted_findings.append(
                {
                    "rel_path": masked_path,
                    "rule": fn_rule,
                    "line": None,
                    "binary": False,
                    "filename_secret": True,
                    "exemption": ex,
                }
            )
            continue
        action = "excluded_secret_filename" if secret_mode == "redact" else secret_mode
        active_findings.append(
            {
                "rel_path": masked_path,
                "rule": fn_rule,
                "line": None,
                "binary": False,
                "filename_secret": True,
                "action": action,
                "masked_context": masked_path,
            }
        )

    return masked_path, active_findings, exempted_findings
