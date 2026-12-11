# Muse Restore & Migration Guide

Use `scripts/restore_muse.py` to verify a backup snapshot and restore it into the same Muse VM, a fresh Muse account/VM, or another Agent Skills compatible workspace.

---

## Supported Backup Inputs

`restore_muse.py` automatically detects and reads:
- A `.zip` archive created by `backup_muse.py`
- A `.tar.gz` archive created by `backup_muse.py`
- An uncompressed backup directory (including a cloned private GitHub backup repo containing `MANIFEST.json` and `files/`)

---

## Step-by-Step Restore Procedure

### 1. Verify Backup Integrity

Always run integrity verification before touching any target workspace:

```bash
python3 scripts/restore_muse.py --backup "<path-to-backup>" --verify-only
```

What this checks:
- `MANIFEST.json` exists and is valid JSON.
- Every file listed in `MANIFEST.json` is present inside `files/`.
- Every file's SHA-256 digest matches the recorded checksum.
- No path traversal entries (`..`, absolute paths, symlinks escaping root) exist.

### 2. Dry-Run Against the Target Workspace

Preview exactly what will be created, overwritten, or skipped:

```bash
python3 scripts/restore_muse.py \
  --backup "<path-to-backup>" \
  --target "<target-workspace>" \
  --dry-run
```

Share the diff summary with the user:
- **New files** (do not exist in target yet)
- **Overwrite files** (exist in target with different content)
- **Identical files** (already match checksum; skipped cleanly)

### 3. Choose Full or Selective Restore

- **Full restore** (all backed-up categories):
  ```bash
  python3 scripts/restore_muse.py \
    --backup "<path-to-backup>" \
    --target "<target-workspace>"
  ```
- **Persona & Memory only** (safest when migrating into a workspace that already has different skills/scripts):
  ```bash
  python3 scripts/restore_muse.py \
    --backup "<path-to-backup>" \
    --target "<target-workspace>" \
    --categories core_identity,memory
  ```
- **Skills only**:
  ```bash
  python3 scripts/restore_muse.py \
    --backup "<path-to-backup>" \
    --target "<target-workspace>" \
    --categories skills
  ```

### 4. Safety Snapshot & Rollback

By default, before overwriting any existing file in `<target-workspace>`, `restore_muse.py` copies the original file to:

```text
<target-workspace>/.muse-pre-restore-<YYYYMMDD-HHMMSS>/
```

If anything looks wrong after restoring, copy files back from that safety folder (or run `restore_muse.py` against a previous backup).

---

## Post-Restore Checklist

1. **Check redacted placeholders**: Inspect `MANIFEST.json` → `security.redactions`. If any config or script had API keys replaced with `[REDACTED:...]`, re-enter those credentials manually in the new environment's secret store or `.env` (never commit `.env` into backups).
2. **Reconnect external Connectors**: OAuth tokens for Google Drive, Calendar, Gmail, Instagram, etc. are intentionally excluded from backups for security. Re-authorize them in Muse settings.
3. **Reload / smoke-test Muse**: Start a fresh conversation and ask Muse to summarize its identity (`SOUL.md` / `IDENTITY.md`) and top long-term memories (`MEMORY.md`) to confirm it loaded the restored state.
4. **Re-enable scheduled routines**: If `automations/` or cron definitions were restored, confirm with the user before activating scheduled triggers so duplicate runs do not occur.
