# Backup Destination Playbooks

Follow the section matching each destination the user selected. Multiple destinations can be executed in sequence from a single backup run.

---

## 1. Downloadable Archive (`.zip` / `.tar.gz`)

Best for quick offline storage, local archiving, or sending as an attachment.

1. Run:
   ```bash
   python3 scripts/backup_muse.py \
     --workspace "<workspace>" \
     --output "<output-dir>" \
     --format zip \
     --secret-mode redact
   ```
   *(Use `--format tar.gz` if the user prefers Linux tarballs, or `--secret-mode warn` only if the user explicitly wants unredacted offline archives stored encrypted locally.)*
2. Verify the archive:
   ```bash
   python3 scripts/restore_muse.py --backup "<output-dir>/muse-backup-<ts>.zip" --verify-only
   ```
3. Provide the exact file path and/or attach the archive via the platform's file download / artifact export capability.
4. Recommend storing the archive in an encrypted drive or password-protected folder because `USER.md` and `MEMORY.md` contain personal context.

---

## 2. GitHub Private Repository (Versioned Diff Backup)

Best for tracking changes to `SOUL.md`, `MEMORY.md`, and `skills/` over time with git history and easy rollback.

### Pre-flight Privacy Check (MANDATORY)
Before committing or pushing, verify that the target repository is **private**:
- With GitHub CLI:
  ```bash
  gh repo view <owner>/<repo> --json isPrivate --jq .isPrivate
  ```
- **ABORT immediately** if `isPrivate` is `false` or cannot be verified. Do not push personal memory files to a public repository.

### Sync Procedure
1. Generate a clean directory snapshot with `--secret-mode redact` (always redact secrets before git commits):
   ```bash
   python3 scripts/backup_muse.py \
     --workspace "<workspace>" \
     --output "<temp-snapshot-parent>" \
     --format dir \
     --dir-name snapshot \
     --secret-mode redact
   ```
2. Clone (or pull) the user's private backup repository into a temporary working folder.
3. Mirror the `snapshot/files/` directory and `MANIFEST.json` + `RESTORE_NOTE.md` into the repo root (keeping `.git/` intact and removing deleted files so the repo reflects current state):
   - Keep `files/` (the backed-up workspace tree), `MANIFEST.json`, and `RESTORE_NOTE.md` at the repo root so `restore_muse.py --backup <repo-dir>` works directly without extra extraction.
4. Review `git status --short` and `git diff --stat` to ensure no `.env`, credentials, or unexpected large binaries were staged.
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
1. Create a `.zip` archive with `--secret-mode redact` (and optionally a `dir` snapshot if the user wants browsable `.md` files).
2. Confirm the destination folder (e.g., `Muse Backups/` — create it if missing).
3. Upload the timestamped `.zip` archive (and optionally update a `latest/` folder containing `SOUL.md`, `MEMORY.md`, `IDENTITY.md`, `USER.md`, `MANIFEST.json` for quick mobile reading).
4. Record the folder/file link in the final report (and optionally remember the preferred Drive folder ID in `MEMORY.md` if the user asks).

### Notion
1. Notion works best for human-readable markdown files rather than large archives:
   - Create or update a parent page named `Muse Backup - <YYYY-MM-DD>`.
   - Create sub-pages for core files (`SOUL.md`, `IDENTITY.md`, `USER.md`, `MEMORY.md`, `AGENTS.md`, `TOOLS.md`) and a summary table from `MANIFEST.json`.
   - Attach the full `.zip` archive to the parent page (if supported by the connector) so `skills/` and scripts are preserved losslessly.

---

## 4. Local / Mounted Directory Snapshot

Best for syncing into an Obsidian vault, iCloud/OneDrive synced folder, or external drive.

1. Run:
   ```bash
   python3 scripts/backup_muse.py \
     --workspace "<workspace>" \
     --output "<target-backup-dir>" \
     --format dir \
     --secret-mode redact
   ```
2. Optionally keep the last N snapshots (e.g., last 5 timestamped folders) and prune older ones only with explicit user confirmation.

---

## Optional: Setting Up Recurring Auto-Backups

If the user asks to automate backups on a schedule (e.g., every Sunday at 22:00):
1. Save their chosen destination and options to `<workspace>/.muse-backup.json` based on `assets/backup-config.example.json`.
2. Configure a Muse Routine / Cron job that invokes this skill with:
   > "Run `muse-backup` using `.muse-backup.json` in non-interactive mode, redact secrets, verify the manifest, and notify me only if backup fails or secrets were redacted."
3. Run one test pass immediately to confirm credentials/connectors work unattended.
