---
name: muse-backup
description: >-
  Full-snapshot backup, verification, and restore workflow for Meta Muse personal AI agents
  (including SOUL.md, IDENTITY.md, USER.md, MEMORY.md, AGENTS.md, TOOLS.md, memory/ history,
  custom skills/, routines/automations, and workspace scripts). Automatically filters caches
  and sensitive credentials, generates SHA-256 manifests, and lets the user choose one or more
  backup destinations (downloadable zip/tar.gz archive, private GitHub repository, connected
  cloud storage/notes like Google Drive or Notion, or local directory). Use when the user asks
  to back up, snapshot, export, migrate, or restore their Muse persona, memory, or skills.
license: MIT
metadata:
  author: user
  version: "1.0.0"
  compatibility: "Meta Muse Secure VM, Agent Skills compatible runtimes (Python 3.8+ stdlib only)"
---

# Muse Full Backup & Restore (`muse-backup`)

Create verifiable, secret-safe full snapshots of a Meta Muse workspace—covering persona, long-term memory, custom skills, automations, and helper scripts—and restore or migrate them cleanly.

> **Why this skill exists:** Standard account exports typically omit live agent state such as `SOUL.md`, `MEMORY.md`, `memory/` journals, and custom `skills/`. This skill snapshots the live workspace directly with integrity verification.

---

## Mode Selection

Determine whether the user wants to **Backup**, **Verify**, or **Restore**:
- **Backup** ("备份我的 Muse", "backup muse", "export soul and memory"): Follow [Backup Workflow](#backup-workflow).
- **Restore / Migrate** ("恢复 Muse", "migrate to new Muse", "restore backup"): Follow [Restore Workflow](#restore-workflow) and [references/restore-guide.md](./references/restore-guide.md).
- **Verify** ("校验备份", "check backup integrity"): Run `restore_muse.py --verify-only`.

---

## Backup Workflow

### Step 1: Discover the Muse Workspace

Run the discovery script to locate the workspace root and inventory all backup candidates without modifying any files:

```bash
python3 scripts/discover_muse.py --json
```

If the workspace lives in a non-standard directory, pass `--workspace <path>`.

Summarize the discovered inventory concisely for the user:
- **Core Identity & Rules**: `SOUL.md`, `IDENTITY.md`, `USER.md`, `MEMORY.md`, `AGENTS.md`, `TOOLS.md`, `HEARTBEAT.md`, etc.
- **Memory History**: files under `memory/` (or `memories/`, `journal/`).
- **Custom Skills**: installed skills under `skills/` or `.agents/skills/`.
- **Automations & Configs**: routines, schedules, workflows, non-secret configs.
- **Excluded Automatically**: caches (`node_modules`, `__pycache__`, `.venv`, `.git`), oversized binaries, and credential files (`.env`, `*.pem`, `*.key`, etc.).

If **no** core `.md` files are found on disk (for example, when running in a restricted chat surface without VM filesystem access), fall back to asking Muse to inspect its active system files via available tools or UI and compile them manually into a snapshot bundle.

### Step 2: Let the User Choose Backup Destination(s)

Unless the user already specified a destination (or saved a default in `backup-config.json`), **always ask the user to choose one or more targets**:

1. **Archive Download (`.zip` or `.tar.gz`)** — Package a timestamped archive for direct download or attachment export. *(Best for quick offline backup)*
2. **GitHub Private Repository** — Sync an uncompressed directory snapshot to a **private** GitHub repo for version history and line-by-line diffs. *(Never push to a public repo!)*
3. **Connected Cloud Storage / Notes** — Upload the archive or structured markdown files to a connected service (e.g., Google Drive folder, Notion database/page, Dropbox).
4. **Custom Directory Snapshot** — Write a clean snapshot tree to a specific path (e.g., synced folder or Obsidian vault).

Also confirm if they want:
- **Secret handling mode**: `redact` (recommended default for cloud/GitHub — masks inline API keys/tokens in the backup copy without editing originals), `warn` (keep intact for local-only encrypted storage), or `strict` (abort if any secret pattern is found).
- **Optional recurring schedule**: Offer to set up a weekly/daily automated backup routine after the first manual run succeeds.

### Step 3: Build the Snapshot

Run `scripts/backup_muse.py` using the chosen format(s). Multiple formats can be generated in a single pass (comma-separated: `zip`, `tar.gz`, `dir`).

```bash
# Example A: Timestamped zip archive (default safe redaction)
python3 scripts/backup_muse.py \
  --workspace "<detected-workspace>" \
  --output "<output-dir>" \
  --format zip \
  --secret-mode redact

# Example B: Both zip archive AND clean directory (for GitHub push)
python3 scripts/backup_muse.py \
  --workspace "<detected-workspace>" \
  --output "<output-dir>" \
  --format zip,dir \
  --secret-mode redact
```

Optional flags:
- `--config <path>`: Load custom include/exclude rules (see [assets/backup-config.example.json](./assets/backup-config.example.json)).
- `--max-file-mb <N>`: Skip individual binary/data files larger than `N` MB (default `25`).
- `--categories <list>`: Limit to specific buckets (`core_identity,memory,skills,automations,configs,workspace_files`).
- `--dry-run`: Preview included, excluded, and secret-flagged files without writing anything.

### Step 4: Deliver to Selected Destination(s)

Follow the destination-specific checklist in [references/destinations.md](./references/destinations.md):
- **Archive Download**: Present the generated `.zip` / `.tar.gz` path or attach/export it directly to the user.
- **GitHub Private Repo**: Verify repository visibility is `private` before pushing; commit the clean `dir` snapshot with a timestamped summary message.
- **Google Drive / Notion / Cloud Connector**: Upload via the active connector and verify the uploaded file/folder link.

### Step 5: Verify & Report

Verify the generated snapshot before finishing:

```bash
python3 scripts/restore_muse.py --backup "<artifact-path>" --verify-only
```

Report a concise completion summary to the user:
- Snapshot timestamp & artifact location / link(s)
- File count & total size by category
- Integrity verification result (`MANIFEST.json` SHA-256 check passed)
- Security summary: count of excluded credential files and any inline secrets redacted (report file paths and rule types only — **never print raw secret values**)

---

## Restore Workflow

Read [references/restore-guide.md](./references/restore-guide.md) before restoring. Always follow this safety sequence:

1. **Verify integrity first**:
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --verify-only
   ```
2. **Dry-run against target workspace** to inspect additions and overwrites:
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --target "<target-workspace>" --dry-run
   ```
3. **Confirm with the user** before overwriting any existing `SOUL.md`, `MEMORY.md`, or `skills/`.
4. **Execute restore** (automatically creates a `.muse-pre-restore-<timestamp>/` safety copy of overwritten files):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --target "<target-workspace>"
   ```
   Use `--categories core_identity,memory` if the user only wants to restore persona and memories without touching skills or scripts.

---

## Safety Guardrails

- **Never modify source files** during backup; redaction applies strictly to the copied backup payload.
- **Never push to a public GitHub repository** — `MEMORY.md` and `USER.md` contain personal information even after API-key redaction. Always verify `private: true` before pushing.
- **Never echo secret values** in chat output, logs, or commit messages.
- **Always confirm before destructive restore** and keep the pre-restore safety backup enabled by default.
