#!/usr/bin/env python3
"""Discover a Meta Muse (or compatible agent) workspace and inventory backup candidates.

Zero external dependencies (Python 3.8+ stdlib only). Read-only: never modifies workspace files.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

CORE_IDENTITY_FILES = {
    "soul.md",
    "identity.md",
    "user.md",
    "agents.md",
    "tools.md",
    "heartbeat.md",
    "bootstrap.md",
    "system.md",
    "persona.md",
    "preferences.md",
    "claude.md",
    "gemini.md",
}

MEMORY_ROOT_FILES = {
    "memory.md",
    "memories.md",
    "long_term_memory.md",
    "long-term-memory.md",
}

ANCHOR_FILES = CORE_IDENTITY_FILES | MEMORY_ROOT_FILES

MEMORY_DIRS = {"memory", "memories", "journal", "journals", "notes"}
AUTOMATION_DIRS = {"routines", "automations", "cron", "schedules", "workflows", "hooks"}
CONFIG_DIRS = {"config", "configs"}
CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}

EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    "dist",
    "build",
    "tmp",
    ".tmp",
    "temp",
    "backups",
    "muse-backups",
    ".Trash",
    "$RECYCLE.BIN",
}

EXCLUDED_DIR_PREFIXES = (".muse-pre-restore-",)

ALLOWED_ENV_TEMPLATES = {
    ".env.example",
    ".env.sample",
    ".env.template",
}

CREDENTIAL_FILE_GLOBS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_ecdsa",
    "id_ecdsa.*",
    "*credentials*.json",
    "*credential*.json",
    "*secret*.json",
    "*secrets*.json",
    "*token*.json",
    "*tokens*.json",
    "auth.json",
    "oauth*.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "cookies.sqlite",
    "cookies.json",
)

JUNK_FILE_GLOBS = (
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "*.pyc",
    "*.pyo",
    "*.swp",
    "*.swo",
    "*~",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "muse-backup-*.zip",
    "muse-backup-*.tar.gz",
    "muse-backup-*.tgz",
)

ALL_CATEGORIES = (
    "core_identity",
    "memory",
    "skills",
    "automations",
    "configs",
    "workspace_files",
)


@dataclass
class DiscoveredFile:
    rel_path: str
    category: str
    size: int
    mtime: float


@dataclass
class ExcludedFile:
    rel_path: str
    reason: str
    size: int


def _score_candidate(path: Path) -> Tuple[int, List[str]]:
    if not path.is_dir():
        return 0, []
    score = 0
    hits: List[str] = []
    try:
        entries = {entry.name.lower(): entry for entry in path.iterdir()}
    except OSError:
        return 0, []

    for anchor in ANCHOR_FILES:
        if anchor in entries and entries[anchor].is_file():
            score += 3 if anchor in {"soul.md", "memory.md", "identity.md"} else 2
            hits.append(entries[anchor].name)

    for folder in ("memory", "skills", "routines", "automations"):
        if folder in entries and entries[folder].is_dir():
            score += 2
            hits.append(f"{entries[folder].name}/")

    if (path / ".agents" / "skills").is_dir() or (path / ".muse" / "skills").is_dir():
        score += 2
        hits.append(".agents/skills/")

    return score, sorted(hits)


def find_workspace(explicit_path: Optional[str] = None) -> Tuple[Path, bool, List[str]]:
    """Locate the most likely Muse workspace root.

    Returns (workspace_path, anchors_found, matched_anchors).
    """
    if explicit_path:
        p = Path(explicit_path).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"Workspace path does not exist or is not a directory: {p}")
        score, hits = _score_candidate(p)
        return p, score > 0, hits

    candidates: List[Path] = []
    for env_var in ("MUSE_WORKSPACE", "AGENT_WORKSPACE", "WORKSPACE"):
        val = os.environ.get(env_var)
        if val:
            candidates.append(Path(val).expanduser())

    home = Path.home()
    candidates.extend(
        [
            Path.cwd(),
            home / "workspace",
            Path("/workspace"),
            home / ".muse",
            home / "muse",
            home / ".openclaw" / "workspace",
            home,
        ]
    )

    seen = set()
    best_path: Optional[Path] = None
    best_score = 0
    best_hits: List[str] = []

    for cand in candidates:
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        score, hits = _score_candidate(resolved)
        if score > best_score:
            best_score = score
            best_path = resolved
            best_hits = hits

    if best_path is not None:
        return best_path, True, best_hits

    return Path.cwd().resolve(), False, []


def _matches_any(name: str, rel_posix: str, patterns: Sequence[str]) -> bool:
    name_l = name.lower()
    rel_l = rel_posix.lower()
    for pat in patterns:
        pat_l = pat.lower()
        if fnmatch.fnmatch(name_l, pat_l) or fnmatch.fnmatch(rel_l, pat_l):
            return True
    return False


def is_credential_file(name: str, rel_posix: str) -> bool:
    if name.lower() in ALLOWED_ENV_TEMPLATES:
        return False
    if _matches_any(name, rel_posix, CREDENTIAL_FILE_GLOBS):
        return True
    parts_l = [p.lower() for p in Path(rel_posix).parts]
    if ".aws" in parts_l or ".ssh" in parts_l or ".gnupg" in parts_l:
        return True
    return False


def classify_file(rel_posix: str) -> str:
    parts = Path(rel_posix).parts
    parts_l = [p.lower() for p in parts]
    filename_l = parts_l[-1]

    # Top-level canonical markdown files
    if len(parts_l) == 1:
        if filename_l in MEMORY_ROOT_FILES:
            return "memory"
        if filename_l in CORE_IDENTITY_FILES:
            return "core_identity"

    # Skills directories
    if parts_l[0] == "skills":
        return "skills"
    if len(parts_l) >= 2 and parts_l[0] in {".agents", ".agent", ".muse", ".claude"}:
        if parts_l[1] == "skills":
            return "skills"
        if parts_l[1] in {"rules", "config"}:
            return "configs"

    # Memory directories
    if parts_l[0] in MEMORY_DIRS:
        return "memory"

    # Automation / routine directories
    if parts_l[0] in AUTOMATION_DIRS:
        return "automations"

    # Configs
    if parts_l[0] in CONFIG_DIRS or (
        len(parts_l) == 1 and Path(filename_l).suffix in CONFIG_EXTENSIONS
    ):
        return "configs"

    return "workspace_files"


def scan_workspace(
    workspace: Path,
    max_file_mb: float = 25.0,
    include_categories: Optional[Iterable[str]] = None,
    extra_include_globs: Sequence[str] = (),
    extra_exclude_globs: Sequence[str] = (),
    exclude_paths: Sequence[Path] = (),
) -> Tuple[List[DiscoveredFile], List[ExcludedFile]]:
    """Walk the workspace and partition files into included vs excluded lists."""
    workspace = workspace.resolve()
    max_bytes = int(max_file_mb * 1024 * 1024) if max_file_mb > 0 else 0
    allowed_categories = set(include_categories) if include_categories else set(ALL_CATEGORIES)
    resolved_exclude_paths = []
    for p in exclude_paths:
        try:
            resolved_exclude_paths.append(p.resolve())
        except OSError:
            pass

    included: List[DiscoveredFile] = []
    excluded: List[ExcludedFile] = []

    for root, dirs, files in os.walk(workspace, topdown=True, followlinks=False):
        root_path = Path(root)

        # Prune excluded directories in-place
        kept_dirs: List[str] = []
        for d in sorted(dirs):
            d_path = root_path / d
            if d_path.is_symlink():
                rel = d_path.relative_to(workspace).as_posix()
                excluded.append(ExcludedFile(rel_path=rel + "/", reason="symlink_dir_skipped", size=0))
                continue
            if d in EXCLUDED_DIRS or any(d.startswith(pref) for pref in EXCLUDED_DIR_PREFIXES):
                continue
            try:
                d_res = d_path.resolve()
            except OSError:
                continue
            if any(d_res == ex or ex in d_res.parents for ex in resolved_exclude_paths):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            fpath = root_path / fname
            rel_posix = fpath.relative_to(workspace).as_posix()

            if fpath.is_symlink():
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="symlink_skipped", size=0))
                continue

            try:
                st = fpath.stat()
            except OSError:
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="unreadable", size=0))
                continue

            size = st.st_size

            # Always protect credential files regardless of extra_include_globs
            if is_credential_file(fname, rel_posix):
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="credential_file", size=size))
                continue

            if _matches_any(fname, rel_posix, JUNK_FILE_GLOBS):
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="cache_or_junk", size=size))
                continue

            if extra_exclude_globs and _matches_any(fname, rel_posix, extra_exclude_globs):
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="user_excluded", size=size))
                continue

            if max_bytes and size > max_bytes:
                excluded.append(
                    ExcludedFile(
                        rel_path=rel_posix,
                        reason=f"exceeds_max_size_{max_file_mb:g}MB",
                        size=size,
                    )
                )
                continue

            category = classify_file(rel_posix)
            forced_include = bool(extra_include_globs and _matches_any(fname, rel_posix, extra_include_globs))
            if category not in allowed_categories and not forced_include:
                excluded.append(
                    ExcludedFile(rel_path=rel_posix, reason=f"category_filtered:{category}", size=size)
                )
                continue

            included.append(
                DiscoveredFile(
                    rel_path=rel_posix,
                    category=category,
                    size=size,
                    mtime=st.st_mtime,
                )
            )

    return included, excluded


def summarize_inventory(
    workspace: Path,
    anchors_found: bool,
    matched_anchors: List[str],
    included: List[DiscoveredFile],
    excluded: List[ExcludedFile],
) -> Dict[str, object]:
    by_category: Dict[str, Dict[str, object]] = {}
    for cat in ALL_CATEGORIES:
        cat_files = [f for f in included if f.category == cat]
        if cat_files:
            by_category[cat] = {
                "count": len(cat_files),
                "total_bytes": sum(f.size for f in cat_files),
                "files": [f.rel_path for f in cat_files],
            }

    return {
        "workspace": str(workspace),
        "anchors_found": anchors_found,
        "matched_anchors": matched_anchors,
        "total_included_files": len(included),
        "total_included_bytes": sum(f.size for f in included),
        "total_excluded_files": len(excluded),
        "categories": by_category,
        "excluded": [asdict(e) for e in excluded],
    }


def _human_size(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def print_human_report(summary: Dict[str, object]) -> None:
    print(f"Muse Workspace : {summary['workspace']}")
    anchors = summary["matched_anchors"]
    if summary["anchors_found"]:
        print(f"Anchors Found  : {', '.join(anchors)}")
    else:
        print("Anchors Found  : NONE (warning: no SOUL.md/MEMORY.md/skills found at root; pass --workspace <path>)")

    print(
        f"Included Files : {summary['total_included_files']} "
        f"({_human_size(int(summary['total_included_bytes']))})"
    )
    print(f"Excluded Files : {summary['total_excluded_files']}")
    print()

    categories = summary["categories"]
    if categories:
        print("Breakdown by Category:")
        for cat, info in categories.items():
            print(f"  - {cat:<16} {info['count']:>4} files  ({_human_size(info['total_bytes'])})")
            preview = info["files"][:8]
            for rel in preview:
                print(f"      * {rel}")
            if len(info["files"]) > 8:
                print(f"      ... and {len(info['files']) - 8} more")
    else:
        print("No backup candidate files discovered.")

    excluded = summary["excluded"]
    if excluded:
        print()
        print("Excluded Items (first 15):")
        for item in excluded[:15]:
            print(f"  - {item['rel_path']}  [{item['reason']}]")
        if len(excluded) > 15:
            print(f"  ... and {len(excluded) - 15} more")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Discover Meta Muse workspace files for backup.")
    parser.add_argument("--workspace", help="Explicit path to Muse workspace root.")
    parser.add_argument("--max-file-mb", type=float, default=25.0, help="Max file size in MB (default: 25).")
    parser.add_argument(
        "--categories",
        help="Comma-separated list of categories to include (default: all).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    try:
        workspace, anchors_found, matched_anchors = find_workspace(args.workspace)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    categories = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else None
    included, excluded = scan_workspace(
        workspace=workspace,
        max_file_mb=args.max_file_mb,
        include_categories=categories,
    )
    summary = summarize_inventory(workspace, anchors_found, matched_anchors, included, excluded)

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print_human_report(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
