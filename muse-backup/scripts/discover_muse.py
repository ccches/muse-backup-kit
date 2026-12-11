#!/usr/bin/env python3
"""Discover a Meta Muse (or compatible agent) workspace and inventory backup candidates.

Understands real Meta Muse Secure VM layout:
- Core (backed up by default under --profile core):
    core_identity : SOUL.md, IDENTITY.md, USER.md, AGENTS.md, TOOLS.md, HEARTBEAT.md, etc.
    memory        : MEMORY.md and human-authored memory/ journals (excluding derived/index/db)
    skills        : custom-skills/, skills/, .agents/skills/, .muse/skills/
    automations   : cron.d/, routines/, automations/, cron/, schedules/, workflows/, hooks/
    configs       : non-secret config files & rules
- Opt-in zones (excluded by default under --profile core; enable via --include or --profile):
    derived_memory  : memory/derived/, memory/index/, embeddings, memory caches & indexes
    spaces_code     : ts-spaces/, spaces/, muse-spaces/ source code (excluding DBs & caches)
    spaces_data     : app.db, *.sqlite*, and runtime data/ inside Spaces
    workspace_files : other miscellaneous user files in the workspace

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
DERIVED_MEMORY_DIR_NAMES = {
    "derived",
    "derived-memory",
    "derived_memory",
    "index",
    "indexes",
    "indices",
    "cache",
    "caches",
    "embeddings",
    "embedding",
    "vectors",
    "vectorstore",
    "auto-memory",
    "auto_memory",
    ".memory-index",
}
DERIVED_MEMORY_FILE_GLOBS = (
    "*derived*",
    "*.faiss",
    "*.index",
    "*.vec",
    "*.npy",
    "*.npz",
    "embeddings.*",
    "vector*.*",
)

SKILL_TOP_DIRS = {"skills", "custom-skills", "custom_skills"}
AUTOMATION_DIRS = {
    "cron.d",
    "routines",
    "automations",
    "cron",
    "schedules",
    "workflows",
    "hooks",
}
SPACES_DIRS = {"ts-spaces", "spaces", "muse-spaces"}
CONFIG_DIRS = {"config", "configs"}
CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}

DB_FILE_GLOBS = (
    "app.db",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.db-journal",
    "*.sqlite",
    "*.sqlite3",
    "*.sqlite-wal",
    "*.sqlite-shm",
    "*.sqlite3-wal",
    "*.sqlite3-shm",
)

EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".parcel-cache",
    ".vite",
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

ALLOWED_TEMPLATE_SUFFIXES = (
    ".example",
    ".sample",
    ".template",
)

# Hard-excluded credential filenames (with or without extensions)
CREDENTIAL_EXACT_NAMES = {
    ".env",
    "api-key",
    "api_key",
    "apikey",
    "api-keys",
    "api_keys",
    "apikeys",
    "secret",
    "secrets",
    "token",
    "tokens",
    "credential",
    "credentials",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "auth.json",
}

CREDENTIAL_FILE_GLOBS = (
    ".env.*",
    "api-key.*",
    "api_key.*",
    "apikey.*",
    "api-keys.*",
    "api_keys.*",
    "*-api-key",
    "*_api_key",
    "*-api-key.*",
    "*_api_key.*",
    "*.apikey",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa.*",
    "id_ed25519.*",
    "id_ecdsa.*",
    "id_dsa.*",
    "secret.*",
    "secrets.*",
    "*.secret",
    "*.secrets",
    "*secret*.json",
    "*secret*.yaml",
    "*secret*.yml",
    "*secret*.toml",
    "*secret*.txt",
    "*secret*.ini",
    "*secret*.env",
    "token.*",
    "tokens.*",
    "*.token",
    "*token*.json",
    "*token*.yaml",
    "*token*.yml",
    "*token*.txt",
    "*credential*",
    "oauth*.json",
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
    "bun.lockb",
    "muse-backup-*.zip",
    "muse-backup-*.tar.gz",
    "muse-backup-*.tgz",
)

CORE_CATEGORIES = (
    "core_identity",
    "memory",
    "skills",
    "automations",
    "configs",
)

OPT_IN_CATEGORIES = (
    "derived_memory",
    "spaces_code",
    "spaces_data",
    "workspace_files",
)

ALL_CATEGORIES = CORE_CATEGORIES + OPT_IN_CATEGORIES

BACKUP_PROFILES: Dict[str, Tuple[str, ...]] = {
    "core": CORE_CATEGORIES,
    "core+spaces": CORE_CATEGORIES + ("spaces_code",),
    "full": ALL_CATEGORIES,
}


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
    category: Optional[str] = None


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

    for folder in ("memory", "skills", "custom-skills", "cron.d", "ts-spaces", "spaces", "routines", "automations"):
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

    cwd = Path.cwd()
    home = Path.home()
    candidates.extend(
        [
            cwd,
            cwd / "workspace",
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

    return cwd.resolve(), False, []


def _matches_any(name: str, rel_posix: str, patterns: Sequence[str]) -> bool:
    name_l = name.lower()
    rel_l = rel_posix.lower()
    for pat in patterns:
        pat_l = pat.lower()
        if fnmatch.fnmatch(name_l, pat_l) or fnmatch.fnmatch(rel_l, pat_l):
            return True
    return False


def is_credential_file(name: str, rel_posix: str) -> bool:
    name_l = name.lower()
    if any(name_l.endswith(suf) for suf in ALLOWED_TEMPLATE_SUFFIXES):
        return False
    if name_l in CREDENTIAL_EXACT_NAMES:
        return True
    if _matches_any(name, rel_posix, CREDENTIAL_FILE_GLOBS):
        return True
    parts_l = [p.lower() for p in Path(rel_posix).parts]
    if any(seg in {".aws", ".ssh", ".gnupg", ".secrets", "secrets"} for seg in parts_l[:-1]):
        return True
    return False


def _is_db_file(name: str, rel_posix: str) -> bool:
    return _matches_any(name, rel_posix, DB_FILE_GLOBS)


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

    # Derived memory folders anywhere at top level
    if parts_l[0] in DERIVED_MEMORY_DIR_NAMES:
        return "derived_memory"

    # Memory directories: separate curated markdown from derived indexes/caches/DBs
    if parts_l[0] in MEMORY_DIRS:
        if any(seg in DERIVED_MEMORY_DIR_NAMES for seg in parts_l[1:-1]):
            return "derived_memory"
        if _is_db_file(filename_l, rel_posix) or _matches_any(
            filename_l, rel_posix, DERIVED_MEMORY_FILE_GLOBS
        ):
            return "derived_memory"
        return "memory"

    # Skills directories (including Meta Muse's workspace/custom-skills/)
    if parts_l[0] in SKILL_TOP_DIRS:
        return "skills"
    if len(parts_l) >= 2 and parts_l[0] in {".agents", ".agent", ".muse", ".claude"}:
        if parts_l[1] in SKILL_TOP_DIRS:
            return "skills"
        if parts_l[1] in {"rules", "config"}:
            return "configs"

    # Automations & scheduled tasks (including Meta Muse's workspace/cron.d/)
    if parts_l[0] in AUTOMATION_DIRS:
        return "automations"

    # Meta Muse Spaces (workspace/ts-spaces/ or workspace/spaces/)
    if parts_l[0] in SPACES_DIRS:
        if _is_db_file(filename_l, rel_posix):
            return "spaces_data"
        # Runtime data folders inside a Space (e.g. ts-spaces/<app>/data/...)
        if len(parts_l) >= 3 and parts_l[2] in {"data", "db", "storage", "uploads"}:
            return "spaces_data"
        return "spaces_code"

    # Standalone runtime DB files outside Spaces are never core config
    if _is_db_file(filename_l, rel_posix):
        return "workspace_files"

    # Configs
    if parts_l[0] in CONFIG_DIRS or (
        len(parts_l) == 1 and Path(filename_l).suffix in CONFIG_EXTENSIONS
    ):
        return "configs"

    return "workspace_files"


def resolve_categories(
    profile: str = "core",
    include_opt_in: Optional[Sequence[str]] = None,
    explicit_categories: Optional[Sequence[str]] = None,
) -> List[str]:
    if explicit_categories:
        unknown = [c for c in explicit_categories if c not in ALL_CATEGORIES]
        if unknown:
            raise ValueError(
                f"Unknown categories: {', '.join(unknown)}. Valid: {', '.join(ALL_CATEGORIES)}"
            )
        return list(dict.fromkeys(explicit_categories))

    if profile not in BACKUP_PROFILES:
        raise ValueError(
            f"Unknown profile: {profile!r}. Valid: {', '.join(BACKUP_PROFILES)}"
        )

    cats = list(BACKUP_PROFILES[profile])
    if include_opt_in:
        for zone in include_opt_in:
            if zone not in ALL_CATEGORIES:
                raise ValueError(
                    f"Unknown opt-in zone: {zone!r}. Valid: {', '.join(ALL_CATEGORIES)}"
                )
            if zone not in cats:
                cats.append(zone)
    return cats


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
    allowed_categories = (
        set(include_categories) if include_categories is not None else set(CORE_CATEGORIES)
    )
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

            # Always protect credential files regardless of profile or extra_include_globs
            if is_credential_file(fname, rel_posix):
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="credential_file", size=size))
                continue

            if _matches_any(fname, rel_posix, JUNK_FILE_GLOBS):
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="cache_or_junk", size=size))
                continue

            if extra_exclude_globs and _matches_any(fname, rel_posix, extra_exclude_globs):
                excluded.append(ExcludedFile(rel_path=rel_posix, reason="user_excluded", size=size))
                continue

            category = classify_file(rel_posix)
            forced_include = bool(
                extra_include_globs and _matches_any(fname, rel_posix, extra_include_globs)
            )
            if category not in allowed_categories and not forced_include:
                excluded.append(
                    ExcludedFile(
                        rel_path=rel_posix,
                        reason=f"opt_in_zone_skipped:{category}",
                        size=size,
                        category=category,
                    )
                )
                continue

            if max_bytes and size > max_bytes:
                excluded.append(
                    ExcludedFile(
                        rel_path=rel_posix,
                        reason=f"exceeds_max_size_{max_file_mb:g}MB",
                        size=size,
                        category=category,
                    )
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
    profile: str = "core",
    selected_categories: Optional[Sequence[str]] = None,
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

    return {
        "workspace": str(workspace),
        "profile": profile,
        "selected_categories": list(selected_categories) if selected_categories else list(CORE_CATEGORIES),
        "anchors_found": anchors_found,
        "matched_anchors": matched_anchors,
        "total_included_files": len(included),
        "total_included_bytes": sum(f.size for f in included),
        "total_excluded_files": len(excluded),
        "categories": by_category,
        "skipped_opt_in_zones": skipped_opt_in,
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
    print(f"Active Profile : {summary['profile']} ({', '.join(summary['selected_categories'])})")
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
        print("Included Breakdown by Category:")
        for cat, info in categories.items():
            print(f"  - {cat:<16} {info['count']:>4} files  ({_human_size(info['total_bytes'])})")
            for rel in info["files"][:8]:
                print(f"      * {rel}")
            if len(info["files"]) > 8:
                print(f"      ... and {len(info['files']) - 8} more")
    else:
        print("No backup candidate files discovered under the active profile.")

    skipped = summary["skipped_opt_in_zones"]
    if skipped:
        print()
        print("Available Opt-In Zones (NOT included by default; add with --include <zone>):")
        for zone, info in skipped.items():
            samples = ", ".join(info["sample_files"][:3])
            print(
                f"  - {zone:<16} {info['count']:>4} files  ({_human_size(info['total_bytes'])})  e.g. {samples}"
            )

    hard_excluded = [
        e for e in summary["excluded"] if not str(e["reason"]).startswith("opt_in_zone_skipped:")
    ]
    if hard_excluded:
        print()
        print("Security / Cache Exclusions (first 15):")
        for item in hard_excluded[:15]:
            print(f"  - {item['rel_path']}  [{item['reason']}]")
        if len(hard_excluded) > 15:
            print(f"  ... and {len(hard_excluded) - 15} more")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Discover Meta Muse workspace files for backup.")
    parser.add_argument("--workspace", help="Explicit path to Muse workspace root.")
    parser.add_argument(
        "--profile",
        choices=tuple(BACKUP_PROFILES.keys()),
        default="core",
        help="Backup scope preset: core (default), core+spaces, or full.",
    )
    parser.add_argument(
        "--include",
        help="Comma-separated opt-in zones to add (derived_memory,spaces_code,spaces_data,workspace_files).",
    )
    parser.add_argument(
        "--categories",
        help="Explicit comma-separated category override.",
    )
    parser.add_argument("--max-file-mb", type=float, default=25.0, help="Max file size in MB (default: 25).")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    try:
        workspace, anchors_found, matched_anchors = find_workspace(args.workspace)
        opt_in = [z.strip() for z in args.include.split(",") if z.strip()] if args.include else None
        explicit = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else None
        selected = resolve_categories(profile=args.profile, include_opt_in=opt_in, explicit_categories=explicit)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    included, excluded = scan_workspace(
        workspace=workspace,
        max_file_mb=args.max_file_mb,
        include_categories=selected,
    )
    summary = summarize_inventory(
        workspace,
        anchors_found,
        matched_anchors,
        included,
        excluded,
        profile=args.profile if not explicit else "custom",
        selected_categories=selected,
    )

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print_human_report(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
