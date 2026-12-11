# Muse Restore & Migration Guide

Use `scripts/restore_muse.py` to verify a backup snapshot and restore it into the same Muse VM, a fresh Muse account/VM, or another Agent Skills compatible workspace.

---

## Supported Backup Inputs

`restore_muse.py` automatically detects and reads:
- A `.zip` archive created by `backup_muse.py`
- A `.tar.gz` archive created by `backup_muse.py`
- An uncompressed backup directory (including a cloned private GitHub backup repo containing `MANIFEST.json`, `STATE_INVENTORY.json`, and `files/`)

---

## Step-by-Step Restore Procedure

### 1. Verify Backup Integrity

Always run integrity verification before touching any target workspace:

```bash
python3 scripts/restore_muse.py --backup "<path-to-backup>" --verify-only
```

What this checks:
- `MANIFEST.json` exists and is valid JSON.
- Every file listed in `MANIFEST.json` is present inside `files/` and matches its recorded SHA-256 digest and byte size.
- `STATE_INVENTORY.json` (if recorded in `MANIFEST.json`) matches its SHA-256 digest.
- No unexpected extra files exist inside `files/`.
- No path traversal entries (`..`, absolute paths, drive prefixes) exist.

### 2. Dry-Run Against the Target Workspace (Default)

`restore_muse.py` runs in **dry-run mode by default** (writes zero files). Preview exactly what will be created, overwritten, or skipped:

```bash
python3 scripts/restore_muse.py \
  --backup "<path-to-backup>" \
  --target "<target-workspace>"
```

Share the diff summary with the user:
- **New files** (do not exist in target yet)
- **Overwrite files** (exist in target with different content)
- **Identical files** (already match checksum; skipped cleanly)

### 3. Execute Full or Selective Restore (`--execute`)

- **Restore everything in the snapshot**:
  ```bash
  python3 scripts/restore_muse.py \
    --backup "<path-to-backup>" \
    --target "<target-workspace>" \
    --execute
  ```
- **Persona, Curated Memory & Goals only** (safest when migrating into a workspace that already has different skills/Spaces):
  ```bash
  python3 scripts/restore_muse.py \
    --backup "<path-to-backup>" \
    --target "<target-workspace>" \
    --categories core_identity,memory,goals \
    --execute
  ```
- **Custom Skills & Cron definitions only**:
  ```bash
  python3 scripts/restore_muse.py \
    --backup "<path-to-backup>" \
    --target "<target-workspace>" \
    --categories skills,automations \
    --execute
  ```

### 4. Safety Snapshot & Rollback

Before overwriting any existing file in `<target-workspace>`, `restore_muse.py` copies the original file to:

```text
<target-workspace>/.muse-pre-restore-<YYYYMMDD-HHMMSS>/
```

If anything looks wrong after restoring, copy files back from that safety folder.

---

## Post-Restore Out-of-Band Checklist (`STATE_INVENTORY.json`)

Filesystem restore recovers your files cleanly, but several Meta Muse states live outside workspace markdown files. Review `STATE_INVENTORY.json` after restore:

1. **Avatar, Display Name & Voice**: Re-verify or re-upload your Muse avatar and voice persona in Muse UI settings (and check `avatar_assets` if local images were recorded).
2. **OAuth Connectors**: Re-authorize connected services (Google Drive, Calendar, Gmail, Notion, Instagram, etc.) in Muse settings.
3. **Excluded Credentials & Redacted Placeholders**: Inspect `MANIFEST.json` → `security.excluded_credential_files` (count only; paths are intentionally hidden for privacy) and `security.findings`. Re-enter excluded `.env` / `api-key` files or `[REDACTED:...]` placeholders manually from your password manager.
4. **Spaces & Databases (`ts-spaces/` / `app.db`)**: If Spaces were backed up, run dependency install (`npm install` / `pnpm install`) and start Space servers; remember `app.db` is excluded from `--profile core` by default unless you opted into `spaces_data`.
5. **Cron Jobs / Loops**: Restoring files under `cron.d/` does not automatically activate `/loop` or OS `crontab` schedules. Review `cron_and_routines` in `STATE_INVENTORY.json` before re-enabling schedules so duplicate runs do not occur.
6. **Smoke Test**: Start a fresh Muse conversation and ask it to confirm its identity (`SOUL.md` / `IDENTITY.md`), top long-term memories (`MEMORY.md`), and installed `custom-skills/`.
