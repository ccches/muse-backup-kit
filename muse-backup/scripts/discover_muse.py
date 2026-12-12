#!/usr/bin/env python3
"""Discover a Meta Muse (or compatible agent) workspace and inventory backup candidates.

Natively handles Meta Muse's REAL two-layer Secure VM layout (e.g. /home/hatch) as well as
flat single-layer agent workspaces:

  Two-layer layout (real Meta Muse Secure VM):
    <muse_root>/                         (Layer 1: e.g. /home/hatch or $HOME)
      ├── SOUL.md, IDENTITY.md, USER.md, MEMORY.md, AGENTS.md, TOOLS.md
      ├── memory/                        (curated logs; derived/index separated)
      └── workspace/                     (Layer 2: working directory)
          ├── custom-skills/             -> skills (Core)
          ├── custom-connectors/         -> connectors (Core)
          ├── cron.d/                    -> automations (Core)
          ├── memory/                    -> memory (Core; derived/index separated)
          └── ts-spaces/<app>/           -> spaces_code (Opt-in), app.db -> spaces_data (Opt-in)

  Single-layer / flat layout:
    All of the above directly at <muse_root>/ — also supported seamlessly.

Backup scope model:
- Core (included by default under --profile core):
    core_identity, memory, skills, connectors, automations, configs
- Opt-in zones (excluded by default under --profile core):
    derived_memory, spaces_code, spaces_data, workspace_files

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
    "proactive_preferences.md",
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
GOALS_DIRS = {"goals"}
USER_FILES_DIRS = {"your_files"}
DERIVED_MEMORY_DIR_NAMES = {
    "bank",
    "banks",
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
    # Ephemeral / runtime memory folders excluded from core (opt-in via derived_memory)
    "shopping",
    "runtime",
    "state",
    "logs",
    "log",
    "scratch",
    "ephemeral",
    "snapshots",
    "telemetry",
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
CONNECTOR_TOP_DIRS = {"custom-connectors", "custom_connectors", "connectors"}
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
USER_DATA_DIRS = {"user"}
USER_DOC_EXTENSIONS = {".md", ".markdown", ".rst", ".org"}
CURATED_MEMORY_EXTENSIONS = {".md", ".markdown", ".txt", ".org", ".rst"}
MEDIA_DIRS = {"imagine_media", "media", "uploads"}
AVATAR_DIRS = {"avatars"}
RESEARCH_DIRS = {"research", "research_notes", "research-notes"}
CONFIG_DIRS = {"config", "configs"}
CONFIG_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"}

# Subdirectories inside core areas (automations/configs/skills/user) holding archived or runtime-only state
ARCHIVE_OR_RUNTIME_SUBDIRS = {
    "archive",
    "archived",
    "disabled",
    "old",
    "deprecated",
    "legacy",
    "state",
    "runtime",
    "logs",
    "log",
    "cache",
    "caches",
    "tmp",
    "temp",
}

# Ephemeral runtime state / lock / log / disabled-archive filenames excluded from core
RUNTIME_STATE_FILE_GLOBS = (
    ".*_state.json",
    ".*-state.json",
    ".state.json",
    "*_state.json",
    "*-state.json",
    "state.json",
    ".*_cache.json",
    ".*-cache.json",
    "last_run*",
    "lastrun*",
    "*.state",
    "*.pid",
    "*.lock",
    "*.log",
    "*.tmp",
    "*.bak",
    "*.orig",
)

ARCHIVED_AUTOMATION_SUFFIXES = (
    ".disabled",
    ".bak",
    ".old",
    ".archived",
    ".off",
)

# Known Layer-2 wrapper directory name in Meta Muse VMs (/home/hatch/workspace)
LAYER2_DIR_NAMES = {"workspace"}

# Agent-owned hidden directories that SHOULD still be traversed when scanning a home root
ALLOWED_AGENT_HIDDEN_DIRS = {".agents", ".agent", ".muse", ".claude"}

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

# Directories never traversed (caches, VCS, OS/home runtime & package managers)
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
    # Linux/macOS home dotfiles & toolchain caches when root is /home/hatch or $HOME
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".gcp",
    ".kube",
    ".docker",
    ".pki",
    ".local",
    ".config",
    ".npm",
    ".pnpm-store",
    ".yarn",
    ".bun",
    ".nvm",
    ".fnm",
    ".cargo",
    ".rustup",
    ".pyenv",
    ".conda",
    ".m2",
    ".gradle",
    ".go",
    ".mozilla",
    ".chromium",
    ".vscode",
    ".vscode-server",
    ".cursor-server",
    ".ipython",
    ".jupyter",
    ".secrets",
    "secrets",
    "lost+found",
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
    ".muse-backup-allowlist.json",
    # Shell / home history and runtime dotfiles
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".python_history",
    ".node_repl_history",
    ".lesshst",
    ".viminfo",
    ".wget-hsts",
    ".bash_logout",
    ".bashrc",
    ".profile",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".sudo_as_admin_successful",
    ".motd_shown",
)

CORE_CATEGORIES = (
    "core_identity",
    "memory",
    "goals",
    "user_files",
    "skills",
    "connectors",
    "automations",
    "configs",
)

OPT_IN_CATEGORIES = (
    "derived_memory",
    "spaces_code",
    "spaces_data",
    "user_data",
    "media",
    "avatars",
    "research",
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


def _dir_signals(path: Path) -> Tuple[int, List[str], bool]:
    """Return (score, matched_anchor_names, has_identity_files) for a single directory level."""
    if not path.is_dir():
        return 0, [], False
    score = 0
    hits: List[str] = []
    has_identity = False
    try:
        entries = {entry.name.lower(): entry for entry in path.iterdir()}
    except OSError:
        return 0, [], False

    for anchor in ANCHOR_FILES:
        if anchor in entries and entries[anchor].is_file():
            score += 4 if anchor in {"soul.md", "memory.md", "identity.md"} else 2
            hits.append(entries[anchor].name)
            has_identity = True

    signal_dirs = (
        "memory",
        "goals",
        "your_files",
        "skills",
        "custom-skills",
        "custom-connectors",
        "cron.d",
        "ts-spaces",
        "spaces",
        "routines",
        "automations",
    )
    for folder in signal_dirs:
        if folder in entries and entries[folder].is_dir():
            score += 2
            hits.append(f"{entries[folder].name}/")

    if (path / ".agents" / "skills").is_dir() or (path / ".muse" / "skills").is_dir():
        score += 2
        hits.append(".agents/skills/")

    return score, sorted(hits), has_identity


def _score_candidate(path: Path) -> Tuple[int, List[str], str]:
    """Score a candidate Muse root, accounting for both flat and two-layer (<root>/workspace/) layouts.

    Returns (score, matched_anchors, layout_type) where layout_type is 'dual_layer' or 'flat'.
    """
    score1, hits1, has_id1 = _dir_signals(path)
    ws_sub = path / "workspace"
    if ws_sub.is_dir() and not ws_sub.is_symlink():
        score2, hits2, _ = _dir_signals(ws_sub)
        if score1 > 0 and score2 > 0:
            # Strong dual-layer bonus: Layer 1 holds identity/memory AND Layer 2 holds workspace/ dirs
            combined_hits = hits1 + [f"workspace/{h}" for h in hits2]
            return score1 + score2 + 6, combined_hits, "dual_layer"
        if score2 > 0 and has_id1:
            combined_hits = hits1 + [f"workspace/{h}" for h in hits2]
            return score1 + score2 + 4, combined_hits, "dual_layer"
    return score1, hits1, "flat"


def detect_layout(root: Path) -> Dict[str, object]:
    """Inspect a resolved Muse root and report whether it is dual-layer or flat."""
    root = root.resolve()
    _, hits1, has_id1 = _dir_signals(root)
    ws_sub = root / "workspace"
    if ws_sub.is_dir() and not ws_sub.is_symlink():
        score2, hits2, _ = _dir_signals(ws_sub)
        if score2 > 0 and (has_id1 or hits1):
            return {
                "type": "dual_layer",
                "root": str(root),
                "layer2_dir": str(ws_sub),
                "layer1_anchors": hits1,
                "layer2_anchors": [f"workspace/{h}" for h in hits2],
            }
    return {
        "type": "flat",
        "root": str(root),
        "layer2_dir": None,
        "layer1_anchors": hits1,
        "layer2_anchors": [],
    }


def find_workspace(
    explicit_path: Optional[str] = None,
    strict_root: bool = False,
) -> Tuple[Path, bool, List[str], Dict[str, object]]:
    """Locate the Muse root directory (supporting dual-layer /home/hatch + workspace/ layouts).

    If explicit_path points at <parent>/workspace while <parent> holds Layer-1 SOUL.md/MEMORY.md,
    automatically promotes to <parent> unless strict_root=True, preventing half-missing backups.

    Returns (root_path, anchors_found, matched_anchors, layout_info).
    """
    if explicit_path:
        p = Path(explicit_path).expanduser().resolve()
        if not p.is_dir():
            raise FileNotFoundError(f"Workspace path does not exist or is not a directory: {p}")

        promoted_from: Optional[str] = None
        if not strict_root and p.name.lower() in LAYER2_DIR_NAMES and p.parent != p:
            _, _, parent_has_id = _dir_signals(p.parent)
            _, _, child_has_id = _dir_signals(p)
            if parent_has_id and not child_has_id:
                promoted_from = str(p)
                p = p.parent.resolve()

        score, hits, _ = _score_candidate(p)
        layout = detect_layout(p)
        if promoted_from:
            layout["promoted_from"] = promoted_from
        return p, score > 0, hits, layout

    candidates: List[Path] = []
    for env_var in ("MUSE_HOME", "MUSE_WORKSPACE", "AGENT_WORKSPACE", "WORKSPACE"):
        val = os.environ.get(env_var)
        if val:
            candidates.append(Path(val).expanduser())

    cwd = Path.cwd()
    home = Path.home()
    candidates.extend(
        [
            cwd,
            cwd.parent if cwd.name.lower() in LAYER2_DIR_NAMES else cwd,
            Path("/home/hatch"),
            home,
            cwd / "workspace",
            home / "workspace",
            Path("/workspace"),
            home / ".muse",
            home / "muse",
            home / ".openclaw" / "workspace",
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
        score, hits, _ = _score_candidate(resolved)
        if score > best_score:
            best_score = score
            best_path = resolved
            best_hits = hits

    if best_path is not None:
        return best_path, True, best_hits, detect_layout(best_path)

    fallback = cwd.resolve()
    return fallback, False, [], detect_layout(fallback)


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


def _is_runtime_misc_file(filename_l: str, rel_posix: str) -> bool:
    """Detect ephemeral runtime state/lock/log/cache files that should not bloat core."""
    return _matches_any(filename_l, rel_posix, RUNTIME_STATE_FILE_GLOBS)


def _classify_logical_parts(
    parts_l: Sequence[str],
    rel_posix: str,
    from_layer2: bool = False,
) -> str:
    """Classify normalized path segments (after optional leading 'workspace/' unwrap)."""
    filename_l = parts_l[-1]
    ext_l = Path(filename_l).suffix.lower()

    # Top-level canonical markdown files (at Layer 1 root or Layer 2 workspace/ root)
    if len(parts_l) == 1:
        if filename_l in MEMORY_ROOT_FILES:
            return "memory"
        if filename_l in CORE_IDENTITY_FILES:
            return "core_identity"

    # Derived memory folders anywhere at layer root
    if parts_l[0] in DERIVED_MEMORY_DIR_NAMES:
        return "derived_memory"

    # Memory directories: separate curated markdown from derived indexes/caches/DBs/runtime noise
    if parts_l[0] in MEMORY_DIRS:
        if any(seg in DERIVED_MEMORY_DIR_NAMES for seg in parts_l[1:-1]):
            return "derived_memory"
        if (
            _is_db_file(filename_l, rel_posix)
            or _is_runtime_misc_file(filename_l, rel_posix)
            or filename_l.startswith(".")
            or _matches_any(filename_l, rel_posix, DERIVED_MEMORY_FILE_GLOBS)
        ):
            return "derived_memory"
        # In Layer-2 workspace/memory/, keep curated markdown/text docs in core memory,
        # and route machine-generated JSON/JSONL/binary runtime artifacts to opt-in derived_memory.
        if from_layer2 and ext_l not in CURATED_MEMORY_EXTENSIONS:
            return "derived_memory"
        return "memory"

    # Goals (goals/, workspace/goals/)
    if parts_l[0] in GOALS_DIRS:
        return "goals"

    # User-managed personal files (your_files/, workspace/your_files/)
    if parts_l[0] in USER_FILES_DIRS:
        return "user_files"

    # Skills directories (custom-skills/, skills/, .agents/skills/, etc.)
    if parts_l[0] in SKILL_TOP_DIRS:
        if any(seg in ARCHIVE_OR_RUNTIME_SUBDIRS for seg in parts_l[1:-1]) or _is_runtime_misc_file(
            filename_l, rel_posix
        ):
            return "workspace_files"
        return "skills"
    if len(parts_l) >= 2 and parts_l[0] in ALLOWED_AGENT_HIDDEN_DIRS:
        if parts_l[1] in SKILL_TOP_DIRS:
            return "skills"
        if parts_l[1] in CONNECTOR_TOP_DIRS:
            return "connectors"
        if parts_l[1] in {"rules", "config"}:
            return "configs"

    # Custom Connectors (custom-connectors/, connectors/)
    if parts_l[0] in CONNECTOR_TOP_DIRS:
        if _is_runtime_misc_file(filename_l, rel_posix):
            return "workspace_files"
        return "connectors"

    # Automations & scheduled tasks (cron.d/, routines/, automations/, hooks/, etc.)
    # Tighten: exclude archived/disabled cron definitions and runtime state/log/hidden files from core
    if parts_l[0] in AUTOMATION_DIRS:
        if (
            any(seg in ARCHIVE_OR_RUNTIME_SUBDIRS for seg in parts_l[1:-1])
            or filename_l.startswith(".")
            or any(filename_l.endswith(suf) for suf in ARCHIVED_AUTOMATION_SUFFIXES)
            or _is_runtime_misc_file(filename_l, rel_posix)
        ):
            return "workspace_files"
        return "automations"

    # Meta Muse Spaces (ts-spaces/, spaces/, muse-spaces/)
    if parts_l[0] in SPACES_DIRS:
        if _is_db_file(filename_l, rel_posix):
            return "spaces_data"
        # Runtime data folders inside a Space (e.g. ts-spaces/<app>/data/...)
        if len(parts_l) >= 3 and parts_l[2] in {"data", "db", "storage", "uploads"}:
            return "spaces_data"
        return "spaces_code"

    # User directory (user/, workspace/user/):
    # Include user-authored markdown documents (e.g. mini-orchestrator-plan.md, service-expiry.md,
    # tools-watchlist.md) in core `user_files`; keep non-doc data/state/cache blobs in opt-in `user_data`.
    if parts_l[0] in USER_DATA_DIRS:
        in_runtime_sub = any(
            seg in (ARCHIVE_OR_RUNTIME_SUBDIRS | {"data", "db", "media", "uploads", "downloads"})
            for seg in parts_l[1:-1]
        )
        if (
            not in_runtime_sub
            and not filename_l.startswith(".")
            and ext_l in USER_DOC_EXTENSIONS
            and not _is_runtime_misc_file(filename_l, rel_posix)
        ):
            return "user_files"
        return "user_data"

    if parts_l[0] in MEDIA_DIRS:
        return "media"
    if parts_l[0] in AVATAR_DIRS:
        return "avatars"
    if parts_l[0] in RESEARCH_DIRS:
        return "research"

    # Standalone runtime DB files outside Spaces are never core config
    if _is_db_file(filename_l, rel_posix):
        return "workspace_files"

    # Configs: exclude hidden runtime state dotfiles (e.g. .xkit_state.json) and runtime small files
    if parts_l[0] in CONFIG_DIRS:
        if (
            any(seg in ARCHIVE_OR_RUNTIME_SUBDIRS for seg in parts_l[1:-1])
            or filename_l.startswith(".")
            or _is_runtime_misc_file(filename_l, rel_posix)
        ):
            return "workspace_files"
        return "configs"

    if len(parts_l) == 1 and ext_l in CONFIG_EXTENSIONS:
        if filename_l.startswith(".") or _is_runtime_misc_file(filename_l, rel_posix):
            return "workspace_files"
        return "configs"

    return "workspace_files"


def classify_file(rel_posix: str) -> str:
    """Classify a workspace-relative POSIX path, supporting both flat and dual-layer workspace/ paths."""
    parts_l = [p.lower() for p in Path(rel_posix).parts]
    if not parts_l:
        return "workspace_files"

    # Dual-layer support: unwrap leading 'workspace/' when classifying, while preserving original rel_posix
    if parts_l[0] in LAYER2_DIR_NAMES and len(parts_l) >= 2:
        return _classify_logical_parts(parts_l[1:], rel_posix, from_layer2=True)

    return _classify_logical_parts(parts_l, rel_posix, from_layer2=False)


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
    """Walk the Muse root (Layer 1 + Layer 2 workspace/) and partition files into included vs excluded."""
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
        at_root_level = root_path == workspace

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
            # At Layer-1 root (e.g. /home/hatch), skip unknown hidden dot-directories except agent dirs
            if at_root_level and d.startswith(".") and d.lower() not in ALLOWED_AGENT_HIDDEN_DIRS:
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
    layout: Optional[Dict[str, object]] = None,
    show_credential_paths: bool = False,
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
    oversized_files: List[Dict[str, object]] = []
    cred_count = 0
    public_excluded: List[Dict[str, object]] = []
    for e in excluded:
        if e.reason == "credential_file":
            cred_count += 1
            if show_credential_paths:
                public_excluded.append(asdict(e))
            continue
        public_excluded.append(asdict(e))
        if e.reason.startswith("exceeds_max_size_"):
            oversized_files.append(asdict(e))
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
        "layout": layout or detect_layout(workspace),
        "profile": profile,
        "selected_categories": list(selected_categories) if selected_categories else list(CORE_CATEGORIES),
        "anchors_found": anchors_found,
        "matched_anchors": matched_anchors,
        "total_included_files": len(included),
        "total_included_bytes": sum(f.size for f in included),
        "total_excluded_files": len(excluded),
        "excluded_credential_files": cred_count,
        "skipped_oversized_files": oversized_files,
        "categories": by_category,
        "skipped_opt_in_zones": skipped_opt_in,
        "excluded": public_excluded,
    }


def _human_size(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def print_human_report(summary: Dict[str, object]) -> None:
    layout = summary.get("layout", {})
    print(f"Muse Root      : {summary['workspace']}  [layout={layout.get('type', 'unknown')}]")
    if layout.get("promoted_from"):
        print(f"Auto-Promoted  : from {layout['promoted_from']} -> parent root (captures both Layer 1 + workspace/)")
    print(f"Active Profile : {summary['profile']} ({', '.join(summary['selected_categories'])})")
    anchors = summary["matched_anchors"]
    if summary["anchors_found"]:
        print(f"Anchors Found  : {', '.join(anchors)}")
    else:
        print("Anchors Found  : NONE (warning: no SOUL.md/MEMORY.md/skills found; pass --workspace <path>)")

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

    oversized = summary.get("skipped_oversized_files") or []
    if oversized:
        print()
        print("WARNING — Oversized Files Skipped (increase --max-file-mb to include):")
        for item in oversized[:15]:
            print(f"  ! {item['rel_path']}  ({_human_size(int(item['size']))}, {item['reason']})")

    cred_count = int(summary.get("excluded_credential_files", 0))
    hard_excluded = [
        e for e in summary["excluded"] if not str(e["reason"]).startswith("opt_in_zone_skipped:")
    ]
    if cred_count or hard_excluded:
        print()
        print("Security / Cache Exclusions:")
        if cred_count:
            print(f"  - [credential files excluded: {cred_count} (paths hidden for privacy)]")
        for item in hard_excluded[:15]:
            print(f"  - {item['rel_path']}  [{item['reason']}]")
        if len(hard_excluded) > 15:
            print(f"  ... and {len(hard_excluded) - 15} more")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Discover Meta Muse workspace files for backup.")
    parser.add_argument("--workspace", help="Explicit path to Muse root (or workspace/ subdir).")
    parser.add_argument(
        "--strict-root",
        action="store_true",
        help="Disable automatic promotion from <root>/workspace to <root>.",
    )
    parser.add_argument(
        "--profile",
        choices=tuple(BACKUP_PROFILES.keys()),
        default="core",
        help="Backup scope preset: core (default), core+spaces, or full.",
    )
    parser.add_argument(
        "--include",
        help="Comma-separated opt-in zones to add (derived_memory,spaces_code,spaces_data,user_data,media,avatars,research,workspace_files).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Additional relative path/glob to exclude (repeatable or comma-separated, e.g. 'workspace/custom-skills/douyin*').",
    )
    parser.add_argument(
        "--categories",
        help="Explicit comma-separated category override.",
    )
    parser.add_argument("--max-file-mb", type=float, default=25.0, help="Max file size in MB (default: 25).")
    parser.add_argument(
        "--show-credential-paths",
        action="store_true",
        help="Include excluded credential file paths in local output (hidden by default for privacy).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    try:
        workspace, anchors_found, matched_anchors, layout = find_workspace(
            args.workspace, strict_root=args.strict_root
        )
        opt_in = [z.strip() for z in args.include.split(",") if z.strip()] if args.include else None
        explicit = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else None
        selected = resolve_categories(profile=args.profile, include_opt_in=opt_in, explicit_categories=explicit)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    cli_excludes: List[str] = []
    for entry in args.exclude:
        cli_excludes.extend(p.strip() for p in entry.split(",") if p.strip())

    included, excluded = scan_workspace(
        workspace=workspace,
        max_file_mb=args.max_file_mb,
        include_categories=selected,
        extra_exclude_globs=cli_excludes,
    )
    summary = summarize_inventory(
        workspace,
        anchors_found,
        matched_anchors,
        included,
        excluded,
        profile=args.profile if not explicit else "custom",
        selected_categories=selected,
        layout=layout,
        show_credential_paths=args.show_credential_paths,
    )

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print_human_report(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
