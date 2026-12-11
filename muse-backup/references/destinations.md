# Backup Destination Playbooks

Follow the section matching each destination the user selected. All examples below assume the user has already reviewed the default dry-run output and approved execution (`--execute`).

---

## 1. Downloadable Archive (`.zip` / `.tar.gz`)

Best for quick offline storage, local archiving, or sending as an attachment.

1. Preview first (dry-run by default):
   ```bash
   python3 scripts/backup_muse.py \
     --workspace "<workspace>" \
     --output "<output-dir>" \
     --profile core \
     --format zip \
     --secret-mode redact
   ```
2. After user approval, execute:
   ```bash
   python3 scripts/backup_muse.py \
     --workspace "<workspace>" \
     --output "<output-dir>" \
     --profile core \
     --format zip \
     --secret-mode redact \
     --execute
   ```
   *(Add `--include spaces_code` or `--profile core+spaces` if the user wants Spaces source code included; use `--format tar.gz` for Linux tarballs.)*
3. Verify the archive:
   ```bash
   python3 scripts/restore_muse.py --backup "<output-dir>/muse-backup-<ts>.zip" --verify-only
   ```
4. Provide the exact file path and/or attach the archive via the platform's download capability. Recommend storing archives in an encrypted location.

---

## 2. GitHub Private Repository (Versioned Diff Backup)

Best for tracking changes to `SOUL.md`, `MEMORY.md`, `custom-skills/`, and `cron.d/` with git history and easy rollback.

### Pre-flight Privacy Check (MANDATORY)
Before committing or pushing, verify that the target repository is **private**:
```bash
gh repo view <owner>/<repo> --json isPrivate --jq .isPrivate
```
**ABORT immediately** if `isPrivate` is `false` or cannot be verified. Do not push personal memory files to a public repository.

### Sync Procedure
1. After dry-run approval, generate a clean directory snapshot with `--secret-mode redact` (if updating an existing cloned backup repo directly, `--overwrite-dir` replaces old snapshot files only when `MANIFEST.json` exists and preserves `.git/`):
   ```bash
   python3 scripts/backup_muse.py \
     --workspace "<workspace>" \
     --output "<temp-snapshot-parent>" \
     --profile core \
     --format dir \
     --dir-name snapshot \
     --secret-mode redact \
     --execute
   ```
2. Clone (or pull) the user's private backup repository into a temporary working folder.
3. Mirror `snapshot/files/`, `MANIFEST.json`, `STATE_INVENTORY.json`, and `RESTORE_NOTE.md` into the repo root (keeping `.git/` intact and removing deleted files so the repo reflects current state).
   - Keeping `MANIFEST.json`, `STATE_INVENTORY.json`, and `files/` at the repo root allows `restore_muse.py --backup <repo-dir>` to verify and restore directly from the cloned repo.
4. Review `git status --short` and `git diff --stat` to confirm no `.env`, `api-key*`, `app.db`, or unexpected binaries were staged.
5. Commit and push:
   ```bash
   git add -A
   git commit -m "chore(muse-backup): snapshot <YYYY-MM-DD HH:MM UTC>"
   git push origin main
   ```
6. Report the commit SHA and summary of changed files to the user.

---

## 3. Connected Cloud Storage / Notes (Google Drive, Notion, etc.)

Best for users who manage backups through Muse's built-in Connectors.

### Google Drive / OneDrive / Dropbox
1. Run with `--profile core --format zip --secret-mode redact --execute` (plus any user-approved `--include` zones).
2. Confirm the destination folder (e.g., `Muse Backups/` — create it if missing).
3. Upload the timestamped `.zip` archive (and optionally update a `latest/` folder with `SOUL.md`, `MEMORY.md`, `IDENTITY.md`, `USER.md`, `MANIFEST.json`, `STATE_INVENTORY.json` for quick mobile reading).
4. Record the uploaded folder/file link in the final report.

### Notion
1. Create or update a parent page named `Muse Backup - <YYYY-MM-DD>`.
2. Create sub-pages for core files (`SOUL.md`, `IDENTITY.md`, `USER.md`, `MEMORY.md`, `AGENTS.md`, `TOOLS.md`) plus a summary from `MANIFEST.json` and `STATE_INVENTORY.json`.
3. Attach the full `.zip` archive to the parent page (if supported by the connector) so `custom-skills/` and `cron.d/` are preserved losslessly.

---

## 4. Local / Mounted Directory Snapshot

Best for syncing into an Obsidian vault, iCloud/OneDrive synced folder, or external drive.

```bash
python3 scripts/backup_muse.py \
  --workspace "<workspace>" \
  --output "<target-backup-dir>" \
  --profile core \
  --format dir \
  --secret-mode redact \
  --execute
```

---

## Optional: Recurring Auto-Backups

If the user explicitly asks to automate backups on a schedule (e.g., every Sunday at 22:00):
1. Save their approved profile, opt-in zones, and destination to `<workspace>/.muse-backup.json` based on `assets/backup-config.example.json`.
2. Configure a Muse Routine / `/loop` / cron job that runs `backup_muse.py --config .muse-backup.json --execute` and verifies with `restore_muse.py --verify-only`, notifying the user if backup fails or secrets were redacted.
3. Run one test pass immediately to verify credentials/connectors work unattended.
