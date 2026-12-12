#!/usr/bin/env python3
"""Shared secret scanning, span-union redaction, and auditable allowlist engine for muse-backup-kit.

Architecture (v1.10.0):
- Data-driven rule tables loaded from secret_rules.json (same directory):
  1. vendor_prefixes: opaque vendor prefixes + length/charset thresholds (compiled across text,
     binary, and filename scanners automatically — add a vendor by adding 1 JSON entry).
  2. label_suffixes: token-suffix-driven compound label matching (arbitrary prefixes like
     azure_/gcp_/db_/supabase_/app_, snake_case, kebab-case, dot.case, and camelCase).
  3. connection_string_embedded_keys: standalone semicolon-delimited connection-string secrets
     (AccountKey=, SharedAccessKey=, Password=, Pwd=, AccessKey=) independent of outer label.
- Startup rule-table self-check (validate_rule_tables): verifies zero duplicate suffixes, zero
  dead suffixes shadowed by shorter suffixes, zero duplicate vendor prefixes, and safe prefix
  ordering (no shorter prefix shadowing a longer prefix).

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

SCRIPT_DIR = Path(__file__).resolve().parent
RULES_FILE = SCRIPT_DIR / "secret_rules.json"

# Inline scoped/unscoped exemption marker:
# - Unscoped:   muse-backup: allow-secret
# - Scoped:     muse-backup: allow-secret[RULE_A, RULE_B]
# Negative lookahead prevents `[` from backtracking into an unscoped match if brackets are malformed.
INLINE_EXEMPT_MARKER = re.compile(
    r"(?i)\bmuse-backup\s*:\s*allow-secret(?:\s*\[([^\]]*)\]|(?![A-Za-z0-9_\-\[]))"
)

HEX_SHA_PREFIX_RE = re.compile(r"^[0-9a-f]{12,64}$")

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

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[_.\-]+")
# Match label + separator only (never swallows sibling assignments on the same line)
_LABEL_ASSIGN_HEAD_RE = re.compile(r"""\b([A-Za-z][A-Za-z0-9_.-]{1,80})["']?\s*[:=]\s*""")
_VAL_QUOTED_DQ_RE = re.compile(r'"([^"\r\n]{1,512})"')
_VAL_QUOTED_SQ_RE = re.compile(r"'([^'\r\n]{1,512})'")
_VAL_UNQUOTED_TOKEN_RE = re.compile(r"([A-Za-z0-9_\-./+=]{1,512})")
_VAL_UNQUOTED_PASS_RE = re.compile(r"""([^\s"'`,;]{1,256})""")
_VAL_UNQUOTED_CONN_RE = re.compile(r"""([^\s"'`]{1,512})""")
_CONN_STR_CRED_HINT_RE = re.compile(
    r"(?i)(?:(?:accountkey|sharedaccesskey|password|pwd|accesskey|secret|token)\s*=|://[^/\s:@]{1,64}:[^/\s@]{6,128}@)"
)
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-./+=]{10,}$")
_PASSWORD_VAL_RE = re.compile(r"""^[^\s"'`,;]{8,128}$""")


def tokenize_label(label: str) -> Tuple[str, ...]:
    """Normalize snake_case / kebab-case / dot.case / camelCase label into lowercase token tuple."""
    expanded = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", label).lower()
    return tuple(tok for tok in _TOKEN_SPLIT_RE.split(expanded) if tok)


def validate_rule_tables(rules: Dict[str, object]) -> None:
    """Startup self-check for secret_rules.json:
    1. No duplicate vendor prefixes; no earlier shorter prefix shadowing a later longer prefix.
    2. No duplicate label suffixes (within or across groups).
    3. No dead label suffix shadowed/swallowed by a shorter suffix (e.g. service_account_key under account_key).
    4. No duplicate connection-string embedded keys; valid positive thresholds.
    """
    if not isinstance(rules, dict):
        raise ValueError("secret_rules.json must be a JSON object.")

    # 1. Validate vendor_prefixes
    vendor_entries = rules.get("vendor_prefixes")
    if not isinstance(vendor_entries, list) or not vendor_entries:
        raise ValueError("secret_rules.json: 'vendor_prefixes' must be a non-empty list.")
    seen_prefixes: List[str] = []
    seen_prefix_set: Set[str] = set()
    for idx, entry in enumerate(vendor_entries):
        if not isinstance(entry, dict):
            raise ValueError(f"vendor_prefixes[{idx}] must be an object.")
        rule_name = str(entry.get("rule") or "").strip()
        prefixes = entry.get("prefixes")
        if not rule_name or not isinstance(prefixes, list) or not prefixes:
            raise ValueError(f"vendor_prefixes[{idx}] requires non-empty 'rule' and 'prefixes'.")
        has_custom = bool(entry.get("custom_body_regex"))
        if not has_custom:
            body_chars = str(entry.get("body_chars") or "")
            min_len = entry.get("min_body_len")
            exact_len = entry.get("exact_body_len")
            if not body_chars or (min_len is None and exact_len is None):
                raise ValueError(
                    f"vendor_prefixes[{idx}] ({rule_name}) needs 'body_chars' and 'min_body_len' or 'exact_body_len'."
                )
            length_val = int(exact_len if exact_len is not None else min_len)
            if length_val < 8:
                raise ValueError(f"vendor_prefixes[{idx}] ({rule_name}) body length threshold must be >= 8.")
        for pref in prefixes:
            p_str = str(pref)
            if not p_str:
                raise ValueError(f"vendor_prefixes[{idx}] ({rule_name}) contains an empty prefix.")
            if p_str in seen_prefix_set:
                raise ValueError(f"Duplicate vendor prefix in secret_rules.json: {p_str!r}")
            for earlier in seen_prefixes:
                if p_str.startswith(earlier):
                    raise ValueError(
                        f"Vendor prefix ordering error: shorter prefix {earlier!r} precedes longer "
                        f"prefix {p_str!r} and would shadow it."
                    )
            seen_prefix_set.add(p_str)
            seen_prefixes.append(p_str)

    # 2. Validate label_suffixes (no duplicates, no dead shadowed suffixes)
    label_groups = rules.get("label_suffixes")
    if not isinstance(label_groups, dict) or not label_groups:
        raise ValueError("secret_rules.json: 'label_suffixes' must be a non-empty object.")

    all_suffix_tuples: List[Tuple[Tuple[str, ...], str, str]] = []
    seen_suffix_map: Dict[Tuple[str, ...], str] = {}
    for group_name, cfg in label_groups.items():
        if not isinstance(cfg, dict):
            raise ValueError(f"label_suffixes.{group_name} must be an object.")
        if not str(cfg.get("rule") or "").strip():
            raise ValueError(f"label_suffixes.{group_name} requires 'rule'.")
        if int(cfg.get("min_value_len", 0)) < 6:
            raise ValueError(f"label_suffixes.{group_name} min_value_len must be >= 6.")
        suffixes = cfg.get("suffixes")
        if not isinstance(suffixes, list) or not suffixes:
            raise ValueError(f"label_suffixes.{group_name} requires non-empty 'suffixes'.")
        for raw_suf in suffixes:
            tok_tuple = tokenize_label(str(raw_suf))
            if not tok_tuple:
                raise ValueError(f"label_suffixes.{group_name} contains empty suffix {raw_suf!r}.")
            if tok_tuple in seen_suffix_map:
                raise ValueError(
                    f"Duplicate label suffix {raw_suf!r} in {group_name} "
                    f"(already defined in {seen_suffix_map[tok_tuple]})."
                )
            seen_suffix_map[tok_tuple] = group_name
            all_suffix_tuples.append((tok_tuple, str(raw_suf), group_name))

    # Check no longer suffix is swallowed/shadowed by a shorter suffix
    for short_t, short_raw, short_grp in all_suffix_tuples:
        for long_t, long_raw, long_grp in all_suffix_tuples:
            if len(long_t) > len(short_t) and long_t[-len(short_t) :] == short_t:
                raise ValueError(
                    f"Dead/shadowed label suffix {long_raw!r} ({long_grp}) is swallowed by shorter "
                    f"suffix {short_raw!r} ({short_grp}). Remove the redundant longer suffix."
                )

    # 3. Validate connection_string_embedded_keys
    cs_cfg = rules.get("connection_string_embedded_keys")
    if not isinstance(cs_cfg, dict):
        raise ValueError("secret_rules.json: 'connection_string_embedded_keys' is required.")
    cs_keys = cs_cfg.get("keys")
    if not isinstance(cs_keys, list) or not cs_keys:
        raise ValueError("connection_string_embedded_keys.keys must be a non-empty list.")
    seen_cs: Set[str] = set()
    for k in cs_keys:
        kl = str(k).strip().lower()
        if not kl:
            raise ValueError("connection_string_embedded_keys contains empty key.")
        if kl in seen_cs:
            raise ValueError(f"Duplicate connection_string_embedded_keys entry: {k!r}")
        seen_cs.add(kl)
    if int(cs_cfg.get("min_value_len", 0)) < 6:
        raise ValueError("connection_string_embedded_keys.min_value_len must be >= 6.")


def _load_rules_file(path: Path = RULES_FILE) -> Dict[str, object]:
    data = json.loads(path.read_text(encoding="utf-8"))
    validate_rule_tables(data)
    return data


def _compile_vendor_patterns(
    vendor_entries: Sequence[Dict[str, object]],
) -> Tuple[
    List[Tuple[str, re.Pattern[str], int]],
    List[Tuple[str, re.Pattern[bytes]]],
    List[Tuple[str, re.Pattern[str]]],
]:
    text_pats: List[Tuple[str, re.Pattern[str], int]] = []
    bin_pats: List[Tuple[str, re.Pattern[bytes]]] = []
    glued_pats: List[Tuple[str, re.Pattern[str]]] = []

    for entry in vendor_entries:
        rule_name = str(entry["rule"])
        pref_alt = "|".join(re.escape(str(p)) for p in entry["prefixes"])
        if entry.get("custom_body_regex"):
            body_re = str(entry["custom_body_regex"])
        else:
            chars = str(entry["body_chars"])
            if entry.get("exact_body_len") is not None:
                body_re = f"[{chars}]{{{int(entry['exact_body_len'])}}}"
            else:
                body_re = f"[{chars}]{{{int(entry['min_body_len'])},}}"

        core_re = f"(?:{pref_alt}){body_re}"
        text_pats.append((rule_name, re.compile(rf"\b{core_re}\b"), 0))
        bin_pats.append((f"BINARY_{rule_name}", re.compile(core_re.encode("ascii"))))
        glued_pats.append((rule_name, re.compile(core_re)))

    return text_pats, bin_pats, glued_pats


def _compile_conn_string_embedded_patterns(
    cs_cfg: Dict[str, object],
) -> Tuple[Tuple[str, re.Pattern[str], int], Tuple[str, re.Pattern[bytes]]]:
    rule_name = str(cs_cfg["rule"])
    min_len = int(cs_cfg["min_value_len"])
    keys_alt = "|".join(re.escape(str(k)) for k in cs_cfg["keys"])
    # Matches genuine semicolon-delimited connection strings (e.g. Azure/SQL/ServiceBus):
    # either preceded by a `Key=Value;` segment OR followed by a `;Key=Value` segment.
    text_re = re.compile(
        rf"""(?i)(?:[A-Za-z][A-Za-z0-9 _.-]{{1,40}}=[^;\r\n"']{{1,128}};\s*(?:{keys_alt})\s*=\s*([^\s;"'`<>]{{{min_len},256}})|\b(?:{keys_alt})\s*=\s*([^\s;"'`<>]{{{min_len},256}})\s*;\s*[A-Za-z][A-Za-z0-9 _.-]{{1,40}}=)"""
    )
    bin_re = re.compile(
        rf"""(?i)(?:[A-Za-z][A-Za-z0-9 _.-]{{1,40}}=[^;\r\n"']{{1,128}};\s*(?:{keys_alt})\s*=\s*[^\s;"'`<>]{{{min_len},256}}|(?:{keys_alt})\s*=\s*[^\s;"'`<>]{{{min_len},256}}\s*;\s*[A-Za-z][A-Za-z0-9 _.-]{{1,40}}=)""".encode(
            "ascii"
        )
    )
    return (rule_name, text_re, 1), (f"BINARY_{rule_name}", bin_re)


def _build_suffix_lookup(
    label_groups: Dict[str, Dict[str, object]],
) -> Tuple[Dict[Tuple[str, ...], Tuple[str, str, Dict[str, object]]], int, re.Pattern[bytes]]:
    lookup: Dict[Tuple[str, ...], Tuple[str, str, Dict[str, object]]] = {}
    max_tokens = 1
    bin_suffix_alts: List[str] = []

    for group_name, cfg in label_groups.items():
        rule_name = str(cfg["rule"])
        for raw_suf in cfg["suffixes"]:
            toks = tokenize_label(str(raw_suf))
            lookup[toks] = (group_name, rule_name, cfg)
            max_tokens = max(max_tokens, len(toks))
            bin_suffix_alts.append("[_-]?".join(re.escape(t) for t in toks))

    bin_label_re = re.compile(
        (
            r"""(?i)(?:[a-z0-9]+[_-]){0,6}(?:"""
            + "|".join(bin_suffix_alts)
            + r""")["']?\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{10,}["']?"""
        ).encode("ascii")
    )
    return lookup, max_tokens, bin_label_re


# Load and self-check rule tables at import time!
RULE_TABLES = _load_rules_file(RULES_FILE)
_VENDOR_TEXT_PATTERNS, _VENDOR_BINARY_PATTERNS, _VENDOR_GLUED_PATTERNS = _compile_vendor_patterns(
    RULE_TABLES["vendor_prefixes"]
)
_CONN_EMBED_TEXT_SPEC, _CONN_EMBED_BINARY_SPEC = _compile_conn_string_embedded_patterns(
    RULE_TABLES["connection_string_embedded_keys"]
)
_SUFFIX_LOOKUP, _MAX_SUFFIX_TOKENS, _BINARY_SUFFIX_LABEL_RE = _build_suffix_lookup(
    RULE_TABLES["label_suffixes"]
)

# Ordered regex-based text secret detection rules: (rule_name, regex, group_index_to_redact)
# Note: Suffix-driven label assignments (from secret_rules.json) run right after regex rules
# and merge via overlapping span-union so no secret tail can ever leak.
SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], int]] = [
    (
        "PRIVATE_KEY_BLOCK",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        0,
    ),
    *_VENDOR_TEXT_PATTERNS,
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
    _CONN_EMBED_TEXT_SPEC,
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
        "CHINESE_SECRET",
        re.compile(
            r"""(?:密码|口令|密钥|秘钥|令牌|私钥|授权码)["'」』]?\s*[:：=]\s*["'「『]?([^\s"'」』,，;；]{6,128})["'」』]?"""
        ),
        1,
    ),
]

# Byte-level patterns for scanning binary / non-UTF-8 files (data-driven from secret_rules.json)
BINARY_SECRET_PATTERNS: List[Tuple[str, re.Pattern[bytes]]] = [
    ("BINARY_PRIVATE_KEY_BLOCK", re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    *_VENDOR_BINARY_PATTERNS,
    ("BINARY_JWT_TOKEN", re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("BINARY_BEARER_TOKEN", re.compile(rb"(?i)Bearer\s+[A-Za-z0-9_\-./+=]{16,}")),
    (
        "BINARY_URL_CREDENTIAL",
        re.compile(rb"[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@]{1,64}:[^/\s@]{6,128}@[^\s\"'<>]+"),
    ),
    _CONN_EMBED_BINARY_SPEC,
    (
        "BINARY_COOKIE_SESSION",
        re.compile(
            rb"""(?i)(?:set-cookie|cookie)\s*[:=]\s*["']?[^\r\n"']*(?:session|sid|sessid|token|auth|jwt|csrf)\s*=\s*[A-Za-z0-9_\-./+=%]{8,}"""
        ),
    ),
    ("BINARY_TOKEN_OR_PASSWORD", _BINARY_SUFFIX_LABEL_RE),
]


class SecretAllowlist:
    """Auditable allowlist for verified false-positive secret scanner findings.

    Hardening rules:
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


def _match_suffix_group(label: str) -> Optional[Tuple[str, str, Dict[str, object]]]:
    """Match label's trailing tokens against _SUFFIX_LOOKUP (arbitrary prefix allowed)."""
    tokens = tokenize_label(label)
    if not tokens:
        return None
    max_n = min(len(tokens), _MAX_SUFFIX_TOKENS)
    for n in range(max_n, 0, -1):
        tail = tokens[-n:]
        hit = _SUFFIX_LOOKUP.get(tail)
        if hit is not None:
            return hit
    return None


def _collect_suffix_label_hits(text: str, base_prio: int) -> List[Tuple[int, int, int, str]]:
    """Find compound label assignments driven by secret_rules.json label_suffixes table."""
    hits: List[Tuple[int, int, int, str]] = []
    group_prio_offset = {"token_or_secret": 0, "password": 1, "connection_string": 2}

    for m in _LABEL_ASSIGN_HEAD_RE.finditer(text):
        label = m.group(1)
        matched = _match_suffix_group(label)
        if matched is None:
            continue
        group_name, rule_name, cfg = matched
        val_pos = m.end()
        if val_pos >= len(text):
            continue

        ch = text[val_pos]
        if ch == '"':
            vm = _VAL_QUOTED_DQ_RE.match(text, val_pos)
        elif ch == "'":
            vm = _VAL_QUOTED_SQ_RE.match(text, val_pos)
        elif group_name == "connection_string":
            vm = _VAL_UNQUOTED_CONN_RE.match(text, val_pos)
        elif group_name == "password":
            vm = _VAL_UNQUOTED_PASS_RE.match(text, val_pos)
        else:
            vm = _VAL_UNQUOTED_TOKEN_RE.match(text, val_pos)

        if not vm:
            continue
        val = vm.group(1)
        span_s, span_e = vm.start(1), vm.end(1)

        min_len = int(cfg["min_value_len"])
        if len(val) < min_len or is_placeholder(val):
            continue

        if group_name == "token_or_secret":
            if not _OPAQUE_TOKEN_RE.fullmatch(val):
                continue
        elif group_name == "password":
            max_len = int(cfg.get("max_value_len", 128))
            if len(val) > max_len or not _PASSWORD_VAL_RE.fullmatch(val):
                continue
        elif group_name == "connection_string":
            # Require either an embedded credential inside the connection string OR an opaque secret token
            # (prevents false positives on harmless `Host=db.internal;Port=5432;Database=app`)
            if not _CONN_STR_CRED_HINT_RE.search(val) and not _OPAQUE_TOKEN_RE.fullmatch(val):
                continue
            # Also skip if every embedded key value in a doc template is a <placeholder>
            if "<" in val and ">" in val and not any(
                not is_placeholder(cm.group(1) or cm.group(2) or "")
                for cm in _CONN_EMBED_TEXT_SPEC[1].finditer(val)
            ):
                continue

        prio = base_prio + group_prio_offset.get(group_name, 3)
        hits.append((span_s, span_e, prio, rule_name))
    return hits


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


def _collect_regex_hits(text: str) -> List[Tuple[int, int, int, str]]:
    raw_hits: List[Tuple[int, int, int, str]] = []
    for prio, (rule_name, pattern, group_idx) in enumerate(SECRET_PATTERNS):
        for m in pattern.finditer(text):
            if rule_name == _CONN_EMBED_TEXT_SPEC[0]:
                # Two-branch regex: group 1 (;Key=Val) or group 2 (Key=Val;)
                g_idx = 1 if m.group(1) is not None else 2
                secret_val = m.group(g_idx)
                span_s, span_e = m.start(g_idx), m.end(g_idx)
            else:
                secret_val = m.group(group_idx)
                span_s, span_e = m.start(group_idx), m.end(group_idx)
            if not secret_val or is_placeholder(secret_val):
                continue
            if span_e <= span_s:
                continue
            raw_hits.append((span_s, span_e, prio, rule_name))
    return raw_hits


def scan_and_redact_text(
    text: str,
    rel_path: str,
    secret_mode: str = "redact",
    allowlist: Optional[SecretAllowlist] = None,
    trust_source_exemptions: bool = False,
    line_offset: int = 0,
    always_redact_output: bool = False,
) -> Tuple[str, List[Dict[str, object]], List[Dict[str, object]]]:
    """Scan UTF-8 text using regex rules + suffix-table label rules with overlapping span-union merging.

    - Overlapping matches across rules are merged into a single union span [min_start, max_end)
      so NO overlapping tail can ever leak into masked_context or redacted text.
    - Every matched span on a line (active or exempted) is masked in masked_context.
    - If always_redact_output=True (used for metadata/inventory previews), matched active secrets
      are always replaced with [REDACTED:RULE] in the returned text regardless of secret_mode.
    """
    lines = text.splitlines()
    raw_hits = _collect_regex_hits(text)
    raw_hits.extend(_collect_suffix_label_hits(text, base_prio=len(SECRET_PATTERNS)))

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
        cluster_by_prio = sorted(cluster, key=lambda h: (h[2], h[0]))
        primary_rule = cluster_by_prio[0][3]

        local_line_no = text.count("\n", 0, union_s) + 1
        reported_line_no = local_line_no + line_offset
        line_text = lines[local_line_no - 1] if 1 <= local_line_no <= len(lines) else ""

        end_line_no = text.count("\n", 0, max(union_s, union_e - 1)) + 1
        for ln in range(local_line_no, end_line_no + 1):
            spans_by_line.setdefault(ln, []).append((union_s, union_e))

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
    raw_hits = _collect_regex_hits(rel_path)
    raw_hits.extend(_collect_suffix_label_hits(rel_path, base_prio=len(SECRET_PATTERNS)))

    # Also detect data-driven vendor prefixes glued after underscores/hyphens (e.g. notes_ghp_xxx.md)
    base_prio = len(SECRET_PATTERNS) + 10
    glued_patterns = list(_VENDOR_GLUED_PATTERNS) + [
        ("JWT_TOKEN", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"))
    ]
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
