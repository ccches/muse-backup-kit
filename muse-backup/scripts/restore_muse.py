#!/usr/bin/env python3
"""Verify and safely restore a Meta Muse backup snapshot (.zip, .tar.gz, or directory).

Safety-first defaults (v1.3):
- Runs in DRY-RUN preview mode by default; pass --execute to write restored files.
- SHA-256 verification against MANIFEST.json (including STATE_INVENTORY.json)
- Path-traversal protection (prevents Zip Slip / Tar Slip)
- Dual-layer target auto-promotion (prevents accidental workspace/workspace/ nesting)
- Automatic pre-restore safety backup (.muse-pre-restore-<timestamp>/) before overwriting
- Optional selective restore by category (--categories core_identity,memory,goals)

Zero external dependencies (Python 3.8+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Sequence, Set, Tuple

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class CorruptedBackupError(ValueError):
    """Raised when a backup archive or its MANIFEST.json is corrupted, truncated, or malformed."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_artifact_sha256(backup_path: Path) -> str:
    """Compute a deterministic out-of-band SHA-256 digest for any backup artifact.

    - For .zip / .tar.gz files: exact raw file SHA-256 (matches standard `sha256sum <file>`).
    - For directory snapshots: canonical SHA-256 over sorted `<rel_posix>\\0<file_sha256>\\n`
      for every non-.git regular file (including MANIFEST.json and all files/*).
    """
    resolved = backup_path.expanduser().resolve()
    if resolved.is_file():
        return sha256_file(resolved)
    if resolved.is_dir():
        h = hashlib.sha256()
        rel_files: List[Tuple[str, Path]] = []
        for root, dirs, files in os.walk(resolved, topdown=True, followlinks=False):
            dirs[:] = [d for d in sorted(dirs) if d != ".git" and not (Path(root) / d).is_symlink()]
            for fname in sorted(files):
                fp = Path(root) / fname
                if fp.is_symlink():
                    continue
                rel_files.append((fp.relative_to(resolved).as_posix(), fp))
        rel_files.sort(key=lambda x: x[0])
        for rel_posix, fp in rel_files:
            h.update(f"{rel_posix}\0{sha256_file(fp)}\n".encode("utf-8"))
        return h.hexdigest()
    raise FileNotFoundError(f"Backup path not found: {resolved}")


def normalize_expected_sha256(raw_value: Optional[str]) -> Optional[str]:
    if raw_value is None:
        return None
    cleaned = raw_value.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :].strip()
    if not HEX64_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid --expect-sha256 value: expected 64 hex characters (got {len(cleaned)} chars)."
        )
    return cleaned


def validate_safe_rel_path(rel_path: str) -> PurePosixPath:
    """Ensure rel_path is a clean relative POSIX path with no traversal or drive prefix."""
    if not rel_path or rel_path.startswith("/") or rel_path.startswith("\\"):
        raise ValueError(f"Unsafe absolute path in manifest: {rel_path!r}")
    if "\\" in rel_path:
        raise ValueError(f"Non-POSIX path separator in manifest: {rel_path!r}")
    p = PurePosixPath(rel_path)
    if p.is_absolute() or ":" in p.parts[0]:
        raise ValueError(f"Unsafe drive/absolute path in manifest: {rel_path!r}")
    if any(part in ("", ".", "..") for part in p.parts):
        raise ValueError(f"Path traversal component in manifest: {rel_path!r}")
    return p


class BackupReader:
    """Unified read-only interface for .zip, .tar.gz, and directory backups."""

    def __init__(self, backup_path: Path):
        self.backup_path = backup_path.resolve()
        if not self.backup_path.exists():
            raise FileNotFoundError(f"Backup not found: {self.backup_path}")
        self.kind = self._detect_kind()
        self._entries: Dict[str, bytes] = {}
        self.unsafe_entries: List[str] = []
        self.duplicate_entries: List[str] = []
        self._load_all()

    def _detect_kind(self) -> str:
        if self.backup_path.is_dir():
            return "dir"
        name = self.backup_path.name.lower()
        if name.endswith(".zip"):
            return "zip"
        if name.endswith(".tar.gz") or name.endswith(".tgz"):
            return "tar.gz"
        if zipfile.is_zipfile(self.backup_path):
            return "zip"
        if tarfile.is_tarfile(self.backup_path):
            return "tar.gz"
        raise ValueError(f"Unsupported backup format: {self.backup_path}")

    def _normalize_archive_path(self, raw_name: str, is_dir: bool = False) -> Optional[str]:
        """Validate raw archive member path WITHOUT stripping leading '/' or '../'.

        Only strips benign leading './' prefix emitted by tar. Records any unsafe path
        (absolute, backslash, drive prefix, or '..' traversal) in self.unsafe_entries.
        """
        if not raw_name:
            return None
        if raw_name.startswith("/") or raw_name.startswith("\\"):
            self.unsafe_entries.append(f"Unsafe absolute path in archive: {raw_name!r}")
            return None
        if "\\" in raw_name:
            self.unsafe_entries.append(f"Unsafe backslash path in archive: {raw_name!r}")
            return None

        cleaned = raw_name
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        if is_dir:
            cleaned = cleaned.rstrip("/")
            if not cleaned or cleaned == ".":
                return None

        parts = cleaned.split("/")
        if not cleaned or any(part in ("", ".", "..") for part in parts):
            self.unsafe_entries.append(f"Unsafe traversal/malformed path in archive: {raw_name!r}")
            return None
        if ":" in parts[0]:
            self.unsafe_entries.append(f"Unsafe drive prefix in archive: {raw_name!r}")
            return None
        return cleaned

    def _strip_optional_wrapper(self, raw_map: Dict[str, bytes]) -> Dict[str, bytes]:
        if "MANIFEST.json" in raw_map:
            return raw_map
        # Support backups wrapped in a single top-level directory
        prefixes = {k.split("/", 1)[0] for k in raw_map if "/" in k}
        if len(prefixes) == 1 and all("/" in k for k in raw_map):
            prefix = next(iter(prefixes)) + "/"
            stripped = {k[len(prefix) :]: v for k, v in raw_map.items() if k.startswith(prefix)}
            if "MANIFEST.json" in stripped:
                return stripped
        return raw_map

    def _load_all(self) -> None:
        raw_map: Dict[str, bytes] = {}
        if self.kind == "dir":
            for root, dirs, files in os.walk(self.backup_path, topdown=True, followlinks=False):
                root_p = Path(root)
                # Ignore .git directory when restoring directly from a cloned backup repo
                kept_dirs: List[str] = []
                for d in sorted(dirs):
                    if d == ".git":
                        continue
                    d_path = root_p / d
                    if d_path.is_symlink():
                        rel_d = d_path.relative_to(self.backup_path).as_posix()
                        self.unsafe_entries.append(f"Unsafe symlink directory in backup: {rel_d}")
                        continue
                    kept_dirs.append(d)
                dirs[:] = kept_dirs

                for fname in sorted(files):
                    fpath = root_p / fname
                    rel = fpath.relative_to(self.backup_path).as_posix()
                    if fpath.is_symlink():
                        self.unsafe_entries.append(f"Unsafe symlink file in backup: {rel}")
                        continue
                    raw_map[rel] = fpath.read_bytes()
        elif self.kind == "zip":
            try:
                with zipfile.ZipFile(self.backup_path, "r") as zf:
                    for info in zf.infolist():
                        mode = info.external_attr >> 16
                        if stat.S_ISLNK(mode):
                            self.unsafe_entries.append(f"Unsafe symlink member in zip: {info.filename!r}")
                            continue
                        norm = self._normalize_archive_path(info.filename, is_dir=info.is_dir())
                        if info.is_dir() or norm is None:
                            continue
                        if norm in raw_map:
                            self.duplicate_entries.append(norm)
                            continue
                        raw_map[norm] = zf.read(info)
            except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, RuntimeError, OSError) as exc:
                raise CorruptedBackupError(f"Corrupted or unreadable zip archive ({self.backup_path.name}): {exc}") from exc
        elif self.kind == "tar.gz":
            try:
                with tarfile.open(self.backup_path, "r:*") as tf:
                    for member in tf.getmembers():
                        if member.issym() or member.islnk():
                            self.unsafe_entries.append(f"Unsafe symlink/hardlink member in tar: {member.name!r}")
                            continue
                        if member.isdir():
                            self._normalize_archive_path(member.name, is_dir=True)
                            continue
                        if not member.isfile():
                            self.unsafe_entries.append(f"Unsafe non-regular member in tar: {member.name!r}")
                            continue
                        norm = self._normalize_archive_path(member.name, is_dir=False)
                        if norm is None:
                            continue
                        if norm in raw_map:
                            self.duplicate_entries.append(norm)
                            continue
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            raw_map[norm] = extracted.read()
            except (tarfile.TarError, zlib.error, EOFError, OSError) as exc:
                raise CorruptedBackupError(f"Corrupted or unreadable tar.gz archive ({self.backup_path.name}): {exc}") from exc

        self._entries = self._strip_optional_wrapper(raw_map)

    def read_manifest(self) -> Dict[str, object]:
        if "MANIFEST.json" not in self._entries:
            raise CorruptedBackupError("MANIFEST.json not found inside backup.")
        try:
            data = json.loads(self._entries["MANIFEST.json"].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CorruptedBackupError(f"Malformed MANIFEST.json inside backup: {exc}") from exc
        if not isinstance(data, dict):
            raise CorruptedBackupError("Malformed MANIFEST.json: root must be a JSON object.")
        return data

    def read_state_inventory(self) -> Optional[Dict[str, object]]:
        if "STATE_INVENTORY.json" not in self._entries:
            return None
        return json.loads(self._entries["STATE_INVENTORY.json"].decode("utf-8"))

    def read_state_inventory_bytes(self) -> Optional[bytes]:
        return self._entries.get("STATE_INVENTORY.json")

    def read_entry_bytes(self, rel_name: str) -> Optional[bytes]:
        return self._entries.get(rel_name)

    def has_payload(self, rel_path: str) -> bool:
        return f"files/{rel_path}" in self._entries

    def read_payload(self, rel_path: str) -> bytes:
        return self._entries[f"files/{rel_path}"]

    def list_payload_paths(self) -> List[str]:
        return sorted(k[len("files/") :] for k in self._entries if k.startswith("files/"))

    def list_all_entry_paths(self) -> List[str]:
        return sorted(self._entries.keys())

    def compute_artifact_sha256(self) -> str:
        return compute_artifact_sha256(self.backup_path)


def verify_backup(
    reader: BackupReader,
    expect_sha256: Optional[str] = None,
) -> Tuple[bool, Dict[str, object]]:
    expected_outer_sha = normalize_expected_sha256(expect_sha256)
    actual_outer_sha = reader.compute_artifact_sha256()
    outer_sha_matched: Optional[bool] = None

    manifest = reader.read_manifest()
    entries = manifest.get("files", [])
    errors: List[str] = []
    verified_count = 0
    manifest_paths: Set[str] = set()

    if expected_outer_sha is not None:
        outer_sha_matched = actual_outer_sha == expected_outer_sha
        if not outer_sha_matched:
            errors.append(
                f"Artifact SHA-256 mismatch (possible simultaneous tamper): "
                f"expected {expected_outer_sha[:16]}..., got {actual_outer_sha[:16]}..."
            )

    # 1. Fail on any unsafe archive member (traversal, absolute path, backslash, symlink, duplicate)
    for unsafe_msg in reader.unsafe_entries:
        errors.append(unsafe_msg)
    for dup_name in sorted(set(reader.duplicate_entries)):
        errors.append(f"Duplicate archive entry detected: {dup_name}")

    # 2. Verify every payload file registered in MANIFEST.json
    for entry in entries:
        rel_path = str(entry["rel_path"])
        try:
            validate_safe_rel_path(rel_path)
        except ValueError as exc:
            errors.append(str(exc))
            continue

        manifest_paths.add(rel_path)
        if not reader.has_payload(rel_path):
            errors.append(f"Missing payload file: files/{rel_path}")
            continue

        data = reader.read_payload(rel_path)
        actual_sha = sha256_bytes(data)
        expected_sha = str(entry["sha256"])
        if actual_sha != expected_sha:
            errors.append(
                f"Checksum mismatch for {rel_path}: expected {expected_sha[:12]}..., got {actual_sha[:12]}..."
            )
            continue

        if len(data) != int(entry["size"]):
            errors.append(
                f"Size mismatch for {rel_path}: expected {entry['size']}, got {len(data)}"
            )
            continue

        verified_count += 1

    extra_payload = sorted(set(reader.list_payload_paths()) - manifest_paths)
    if extra_payload:
        errors.append(f"Unexpected unlisted files in backup payload: {', '.join(extra_payload[:5])}")

    # 3. Verify all registered metadata & extra artifacts in MANIFEST.json
    verified_extras: List[str] = []
    allowed_archive_entries: Set[str] = {"MANIFEST.json"} | {f"files/{p}" for p in manifest_paths}

    expected_state_sha = manifest.get("state_inventory_sha256")
    if expected_state_sha:
        allowed_archive_entries.add("STATE_INVENTORY.json")
        state_bytes = reader.read_state_inventory_bytes()
        if state_bytes is None:
            errors.append("Missing STATE_INVENTORY.json referenced by manifest.")
        elif sha256_bytes(state_bytes) != str(expected_state_sha):
            errors.append("Checksum mismatch for STATE_INVENTORY.json.")
        else:
            verified_extras.append("STATE_INVENTORY.json")

    expected_note_sha = manifest.get("restore_note_sha256")
    if expected_note_sha:
        allowed_archive_entries.add("RESTORE_NOTE.md")
        note_bytes = reader.read_entry_bytes("RESTORE_NOTE.md")
        if note_bytes is None:
            errors.append("Missing RESTORE_NOTE.md referenced by manifest.")
        elif sha256_bytes(note_bytes) != str(expected_note_sha):
            errors.append("Checksum mismatch for RESTORE_NOTE.md.")
        else:
            verified_extras.append("RESTORE_NOTE.md")
    else:
        # Backward compatibility for pre-v1.9 manifests that did not yet record restore_note_sha256
        schema_ver = str(manifest.get("schema_version") or "")
        if schema_ver.startswith(("1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8")):
            if reader.read_entry_bytes("RESTORE_NOTE.md") is not None:
                allowed_archive_entries.add("RESTORE_NOTE.md")

    expected_restore_sha = manifest.get("bundled_restore_script_sha256")
    if expected_restore_sha:
        allowed_archive_entries.add("tools/restore_muse.py")
        rs_bytes = reader.read_entry_bytes("tools/restore_muse.py")
        if rs_bytes is None:
            errors.append("Missing tools/restore_muse.py referenced by manifest.")
        elif sha256_bytes(rs_bytes) != str(expected_restore_sha):
            errors.append("Checksum mismatch for tools/restore_muse.py.")
        else:
            verified_extras.append("tools/restore_muse.py")

    expected_handover_sha = manifest.get("handover_sha256")
    if expected_handover_sha:
        allowed_archive_entries.add("HANDOVER.md")
        ho_bytes = reader.read_entry_bytes("HANDOVER.md")
        if ho_bytes is None:
            errors.append("Missing HANDOVER.md referenced by manifest.")
        elif sha256_bytes(ho_bytes) != str(expected_handover_sha):
            errors.append("Checksum mismatch for HANDOVER.md.")
        else:
            verified_extras.append("HANDOVER.md")

    # 4. Reject ANY unregistered entries anywhere in the archive (root, tools/, arbitrary subdirs)
    unregistered_entries = sorted(
        e for e in (set(reader.list_all_entry_paths()) - allowed_archive_entries) if not e.startswith("files/")
    )
    if unregistered_entries:
        errors.append(
            f"Unexpected unregistered entries in backup archive: {', '.join(unregistered_entries[:8])}"
        )

    report = {
        "valid": len(errors) == 0,
        "snapshot_id": manifest.get("snapshot_id"),
        "created_at_utc": manifest.get("created_at_utc"),
        "artifact_sha256": actual_outer_sha,
        "artifact_sha256_expected": expected_outer_sha,
        "artifact_sha256_matched": outer_sha_matched,
        "has_state_inventory": reader.read_state_inventory_bytes() is not None,
        "has_restore_note": reader.read_entry_bytes("RESTORE_NOTE.md") is not None,
        "has_bundled_restore_script": reader.read_entry_bytes("tools/restore_muse.py") is not None,
        "has_handover": reader.read_entry_bytes("HANDOVER.md") is not None,
        "verified_files": verified_count,
        "expected_files": len(entries),
        "verified_extras": verified_extras,
        "errors": errors,
    }
    return len(errors) == 0, report


def _corrupted_verify_report(
    backup_path: Path,
    error_msg: str,
    expect_sha256: Optional[str] = None,
) -> Dict[str, object]:
    expected_outer_sha = normalize_expected_sha256(expect_sha256)
    actual_outer_sha: Optional[str] = None
    outer_matched: Optional[bool] = None
    errors: List[str] = [error_msg]
    try:
        actual_outer_sha = compute_artifact_sha256(backup_path)
        if expected_outer_sha is not None:
            outer_matched = actual_outer_sha == expected_outer_sha
            if not outer_matched:
                errors.insert(
                    0,
                    f"Artifact SHA-256 mismatch (possible simultaneous tamper or corruption): "
                    f"expected {expected_outer_sha[:16]}..., got {actual_outer_sha[:16]}...",
                )
    except OSError:
        pass
    return {
        "valid": False,
        "snapshot_id": None,
        "created_at_utc": None,
        "artifact_sha256": actual_outer_sha,
        "artifact_sha256_expected": expected_outer_sha,
        "artifact_sha256_matched": outer_matched,
        "has_state_inventory": False,
        "has_restore_note": False,
        "has_bundled_restore_script": False,
        "has_handover": False,
        "verified_files": 0,
        "expected_files": 0,
        "verified_extras": [],
        "errors": errors,
    }


def restore_backup(
    backup_path: Path,
    target_dir: Path,
    categories: Optional[Sequence[str]] = None,
    execute: bool = False,
    skip_verify: bool = False,
    safety_backup: bool = True,
    strict_target: bool = False,
    restore_handover: bool = True,
    expect_sha256: Optional[str] = None,
) -> Tuple[int, Dict[str, object]]:
    # Validate --expect-sha256 syntax upfront (raises ValueError -> exit 1 if malformed)
    expected_outer_sha = normalize_expected_sha256(expect_sha256)

    # Always enforce out-of-band --expect-sha256 even when --skip-verify is set!
    if expected_outer_sha is not None:
        actual_outer_sha = compute_artifact_sha256(backup_path)
        if actual_outer_sha != expected_outer_sha:
            err = (
                f"Artifact SHA-256 mismatch (possible simultaneous tamper): "
                f"expected {expected_outer_sha[:16]}..., got {actual_outer_sha[:16]}..."
            )
            return 2, {
                "status": "verification_failed",
                "verification": {
                    "valid": False,
                    "artifact_sha256": actual_outer_sha,
                    "artifact_sha256_expected": expected_outer_sha,
                    "artifact_sha256_matched": False,
                    "verified_files": 0,
                    "expected_files": 0,
                    "verified_extras": [],
                    "errors": [err],
                },
            }

    try:
        reader = BackupReader(backup_path)
        manifest = reader.read_manifest()
    except CorruptedBackupError as exc:
        return 2, {
            "status": "verification_failed",
            "verification": _corrupted_verify_report(backup_path, str(exc), expect_sha256=expect_sha256),
        }

    if not skip_verify:
        ok, verify_report = verify_backup(reader, expect_sha256=expect_sha256)
        if not ok:
            return 2, {"status": "verification_failed", "verification": verify_report}
    else:
        verify_report = {
            "valid": None,
            "skipped": True,
            "artifact_sha256": reader.compute_artifact_sha256(),
            "artifact_sha256_expected": expected_outer_sha,
            "artifact_sha256_matched": True if expected_outer_sha is not None else None,
        }

    target_root = target_dir.expanduser().resolve()
    target_promoted_from: Optional[str] = None
    has_workspace_prefix = any(
        str(e.get("rel_path", "")).lower().startswith("workspace/")
        for e in manifest.get("files", [])
    )
    if (
        not strict_target
        and has_workspace_prefix
        and target_root.name.lower() == "workspace"
        and target_root.parent != target_root
    ):
        target_promoted_from = str(target_root)
        target_root = target_root.parent.resolve()

    allowed_cats = set(categories) if categories else None

    plan_create: List[str] = []
    plan_overwrite: List[str] = []
    plan_unchanged: List[str] = []
    plan_filtered: List[str] = []

    selected_entries: List[Tuple[str, bytes, str]] = []

    for entry in manifest.get("files", []):
        rel_path = str(entry["rel_path"])
        cat = str(entry.get("category", "workspace_files"))
        if allowed_cats is not None and cat not in allowed_cats:
            plan_filtered.append(rel_path)
            continue

        safe_rel = validate_safe_rel_path(rel_path)
        dest_path = (target_root / Path(*safe_rel.parts)).resolve()
        if dest_path != target_root and target_root not in dest_path.parents:
            raise ValueError(f"Resolved path escapes target directory: {rel_path}")

        data = reader.read_payload(rel_path)
        expected_sha = str(entry["sha256"])

        if not dest_path.exists():
            plan_create.append(rel_path)
            selected_entries.append((rel_path, data, expected_sha))
        else:
            existing_sha = sha256_bytes(dest_path.read_bytes())
            if existing_sha == expected_sha:
                plan_unchanged.append(rel_path)
            else:
                plan_overwrite.append(rel_path)
                selected_entries.append((rel_path, data, expected_sha))

    # Also restore bundled HANDOVER.md to <target>/HANDOVER.md unless disabled
    handover_bytes = reader.read_entry_bytes("HANDOVER.md")
    should_restore_handover = (
        restore_handover
        and handover_bytes is not None
        and (allowed_cats is None or "handover" in allowed_cats or "core_identity" in allowed_cats)
        and all(e.get("rel_path") != "HANDOVER.md" for e in manifest.get("files", []))
    )
    handover_status: Optional[str] = None
    if should_restore_handover and handover_bytes is not None:
        ho_sha = str(manifest.get("handover_sha256") or sha256_bytes(handover_bytes))
        ho_dest = target_root / "HANDOVER.md"
        if not ho_dest.exists():
            plan_create.append("HANDOVER.md")
            selected_entries.append(("HANDOVER.md", handover_bytes, ho_sha))
            handover_status = "create"
        else:
            if sha256_bytes(ho_dest.read_bytes()) == ho_sha:
                plan_unchanged.append("HANDOVER.md")
                handover_status = "unchanged"
            else:
                plan_overwrite.append("HANDOVER.md")
                selected_entries.append(("HANDOVER.md", handover_bytes, ho_sha))
                handover_status = "overwrite"

    safety_dir: Optional[Path] = None
    if execute:
        target_root.mkdir(parents=True, exist_ok=True)
        if safety_backup and plan_overwrite:
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
            safety_dir = target_root / f".muse-pre-restore-{stamp}"
            for rel_path in plan_overwrite:
                src = target_root / Path(*PurePosixPath(rel_path).parts)
                dst = safety_dir / Path(*PurePosixPath(rel_path).parts)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

        for rel_path, data, expected_sha in selected_entries:
            dest_path = target_root / Path(*PurePosixPath(rel_path).parts)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(data)
            if not skip_verify and sha256_bytes(dest_path.read_bytes()) != expected_sha:
                raise RuntimeError(f"Post-write verification failed for {rel_path}")

    state_inv = reader.read_state_inventory()
    out_of_band = state_inv.get("out_of_band_checklist", []) if isinstance(state_inv, dict) else []

    result = {
        "status": "restored" if execute else "dry_run",
        "executed": execute,
        "snapshot_id": manifest.get("snapshot_id"),
        "target": str(target_root),
        "target_promoted_from": target_promoted_from,
        "handover_restore_action": handover_status,
        "verification": verify_report,
        "safety_backup_dir": str(safety_dir) if safety_dir else None,
        "counts": {
            "create": len(plan_create),
            "overwrite": len(plan_overwrite),
            "unchanged": len(plan_unchanged),
            "filtered_out": len(plan_filtered),
        },
        "create": plan_create,
        "overwrite": plan_overwrite,
        "unchanged": plan_unchanged,
        "out_of_band_checklist": out_of_band,
    }
    return 0, result


def drill_restore(
    backup_path: Path,
    categories: Optional[Sequence[str]] = None,
    expect_sha256: Optional[str] = None,
) -> Tuple[int, Dict[str, object]]:
    """Perform a real end-to-end restore drill into an isolated temporary empty directory,
    verify every restored file's SHA-256 on disk, and automatically clean up the temp dir.
    """
    with tempfile.TemporaryDirectory(prefix="muse-restore-drill-") as tmp_dir:
        drill_target = Path(tmp_dir) / "muse-root"
        code, res = restore_backup(
            backup_path=backup_path,
            target_dir=drill_target,
            categories=categories,
            execute=True,
            skip_verify=False,
            safety_backup=False,
            strict_target=True,
            expect_sha256=expect_sha256,
        )
        if code != 0:
            return code, {"status": "drill_failed", "details": res}

        restored_files = res.get("create", [])
        handover_restored = res.get("handover_restore_action") == "create"
        payload_restored = len(restored_files) - (1 if handover_restored else 0)
        return 0, {
            "status": "drill_passed",
            "snapshot_id": res.get("snapshot_id"),
            "artifact_sha256": res["verification"].get("artifact_sha256"),
            "artifact_sha256_matched": res["verification"].get("artifact_sha256_matched"),
            "verified_files": res["verification"]["verified_files"],
            "verified_extras": res["verification"].get("verified_extras", []),
            "restored_to_empty_dir": len(restored_files),
            "restored_payload_files": payload_restored,
            "restored_handover": handover_restored,
            "sample_restored_files": restored_files[:10],
            "temp_dir_cleaned": True,
        }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify and restore a Meta Muse backup snapshot. "
            "Runs in DRY-RUN preview mode by default; pass --execute to write files."
        )
    )
    parser.add_argument("--backup", required=True, help="Path to backup (.zip, .tar.gz, or directory).")
    parser.add_argument("--target", help="Target workspace directory to restore into.")
    parser.add_argument("--verify-only", action="store_true", help="Only verify MANIFEST.json SHA-256 hashes.")
    parser.add_argument(
        "--expect-sha256",
        help="Optional out-of-band 64-hex SHA-256 digest saved outside the backup to detect simultaneous payload+MANIFEST tampering.",
    )
    parser.add_argument(
        "--drill",
        action="store_true",
        help="Run a mandatory empty-directory restore drill in an isolated temp dir (verify + real extract + auto-cleanup).",
    )
    parser.add_argument(
        "--execute",
        "--yes",
        dest="execute",
        action="store_true",
        help="Actually write restored files (default without this flag is dry-run preview).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Explicit dry-run preview (overrides --execute; also the default behavior).",
    )
    parser.add_argument("--categories", help="Comma-separated categories to restore (e.g. core_identity,memory).")
    parser.add_argument("--skip-verify", action="store_true", help="Skip SHA-256 verification (not recommended).")
    parser.add_argument(
        "--no-safety-backup",
        action="store_true",
        help="Disable automatic .muse-pre-restore-* safety backup before overwriting.",
    )
    parser.add_argument(
        "--strict-target",
        action="store_true",
        help="Disable automatic target promotion when restoring a dual-layer backup into a workspace/ path.",
    )
    parser.add_argument(
        "--no-restore-handover",
        action="store_true",
        help="Do not write bundled HANDOVER.md into the target root directory.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    backup_path = Path(args.backup).expanduser().resolve()

    try:
        if args.verify_only:
            # Validate --expect-sha256 syntax before reading archive (exit 1 on bad CLI flag)
            normalize_expected_sha256(args.expect_sha256)
            try:
                reader = BackupReader(backup_path)
                ok, report = verify_backup(reader, expect_sha256=args.expect_sha256)
            except CorruptedBackupError as exc:
                ok = False
                report = _corrupted_verify_report(backup_path, str(exc), expect_sha256=args.expect_sha256)
            if args.json:
                print(json.dumps(report, indent=2, ensure_ascii=False))
            else:
                status = "VALID" if ok else "INVALID"
                print(f"[VERIFY: {status}] {report.get('snapshot_id')}")
                extras_list = report.get("verified_extras") or []
                extras_str = (
                    f" (+{len(extras_list)} verified extras: {', '.join(extras_list)})"
                    if extras_list
                    else ""
                )
                print(
                    f"Verified Files : {report['verified_files']} / {report['expected_files']} payload files{extras_str}"
                )
                sha_note = (
                    "MATCHED out-of-band --expect-sha256"
                    if report.get("artifact_sha256_matched") is True
                    else (
                        "MISMATCH against --expect-sha256"
                        if report.get("artifact_sha256_matched") is False
                        else "unsigned manifest; pass --expect-sha256 <saved-hash> to detect simultaneous tamper"
                    )
                )
                print(f"Artifact SHA256: {report.get('artifact_sha256')} ({sha_note})")
                for err in report["errors"]:
                    print(f"  ERROR: {err}")
            return 0 if ok else 2

        if args.drill:
            cats = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else None
            code, report = drill_restore(backup_path, categories=cats, expect_sha256=args.expect_sha256)
            if args.json:
                print(json.dumps(report, indent=2, ensure_ascii=False))
            else:
                if code == 0:
                    print(f"[RESTORE DRILL: PASSED] {report.get('snapshot_id')}")
                    ho_note = " + HANDOVER.md" if report.get("restored_handover") else ""
                    print(
                        f"Verified & Restored to Empty Dir : {report['restored_to_empty_dir']} files "
                        f"({report['restored_payload_files']} payload{ho_note}; post-write SHA-256 checked, temp dir cleaned)"
                    )
                else:
                    print("[RESTORE DRILL: FAILED]")
                    for err in report.get("details", {}).get("verification", {}).get("errors", []):
                        print(f"  ERROR: {err}")
            return code

        if not args.target:
            print("ERROR: --target is required unless --verify-only or --drill is specified.", file=sys.stderr)
            return 1

        cats = [c.strip() for c in args.categories.split(",") if c.strip()] if args.categories else None
        execute = bool(args.execute) and not bool(args.dry_run)
        code, result = restore_backup(
            backup_path=backup_path,
            target_dir=Path(args.target),
            categories=cats,
            execute=execute,
            skip_verify=args.skip_verify,
            safety_backup=not args.no_safety_backup,
            strict_target=args.strict_target,
            restore_handover=not args.no_restore_handover,
            expect_sha256=args.expect_sha256,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        if code != 0:
            print("RESTORE ABORTED: Backup integrity check failed.")
            for err in result.get("verification", {}).get("errors", []):
                print(f"  ERROR: {err}")
        else:
            is_executed = bool(result.get("executed"))
            label = "RESTORE COMPLETE" if is_executed else "DRY RUN (NO FILES WRITTEN)"
            c = result["counts"]
            print(f"[{label}] {result['snapshot_id']} -> {result['target']}")
            if result.get("target_promoted_from"):
                print(
                    f"Target Promoted : {result['target_promoted_from']} -> {result['target']} "
                    "(prevented workspace/workspace/ nesting for dual-layer backup)"
                )
            ho_act = result.get("handover_restore_action")
            ho_suffix = f", handover={ho_act}" if ho_act else ""
            print(
                f"Summary : create={c['create']}, overwrite={c['overwrite']}, "
                f"unchanged={c['unchanged']}, filtered_out={c['filtered_out']}{ho_suffix}"
            )
            if result["safety_backup_dir"]:
                print(f"Safety Backup : {result['safety_backup_dir']}")
            if result["overwrite"]:
                print("Overwritten files:")
                for p in result["overwrite"][:20]:
                    print(f"  ~ {p}")
            if result["create"]:
                print("Created files:")
                for p in result["create"][:20]:
                    print(f"  + {p}")
            if not is_executed:
                print()
                print("DRY RUN ONLY — review the plan above and re-run with --execute to restore files.")
            checklist = result.get("out_of_band_checklist") or []
            if checklist and is_executed:
                print()
                print("Out-of-Band Post-Restore Checklist (from STATE_INVENTORY.json):")
                for item in checklist:
                    print(f"  [!] {item['item']} ({item['status']}): {item['note']}")

    return code


if __name__ == "__main__":
    raise SystemExit(main())
