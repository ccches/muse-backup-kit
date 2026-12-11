---
name: muse-backup
description: >-
  Secret-safe backup, runtime state inventory, SHA-256 verification, and restore workflow for
  Meta Muse personal AI agents. Understands real Muse Secure VM layout (SOUL.md, IDENTITY.md,
  USER.md, MEMORY.md, AGENTS.md, TOOLS.md, memory/, custom-skills/, cron.d/, ts-spaces/),
  defaults to a clean core profile plus explicit opt-in zones and a dry-run approval gate,
  captures out-of-filesystem state (Spaces, cron, servers, avatar/OAuth checklist), and supports
  multiple user-selected destinations (zip/tar.gz archive, private GitHub repo, cloud connectors,
  or local directory). Use when the user asks to back up, snapshot, export, migrate, or restore
  their Muse persona, memory, skills, or state.
license: MIT
metadata:
  author: ccches
  version: "1.3.0"
  compatibility: "Meta Muse Secure VM (dual-layer /home/hatch + workspace/ & flat layouts), Python 3.8+ stdlib only"
---

# Muse Backup & Restore (`muse-backup`)

Create verifiable, secret-safe snapshots of a Meta Muse workspace—using a **Core + Opt-In** scope model, a **dry-run approval gate by default**, and an **out-of-filesystem runtime state inventory** (`STATE_INVENTORY.json`).

> **Why this skill exists:** Standard account exports typically omit live agent state such as `SOUL.md`, `MEMORY.md`, `custom-skills/`, and `cron.d/`, while naive full-directory tarballs sweep in derived memory indexes, Spaces' `app.db`, and credential files. This skill separates core state from opt-in zones and verifies every file with SHA-256.

---

## Mode Selection

Determine whether the user wants to **Backup**, **Inventory**, **Verify**, or **Restore**:
- **Backup** ("备份我的 Muse", "backup muse", "export soul and memory"): Follow [Backup Workflow](#backup-workflow).
- **Runtime Inventory only** ("盘点我的 Spaces / cron / 运行状态"): Run `python3 scripts/inventory_runtime.py`.
- **Verify** ("校验备份", "check backup integrity"): Run `python3 scripts/restore_muse.py --backup <path> --verify-only`.
- **Restore / Migrate** ("恢复 Muse", "migrate to new Muse", "restore backup"): Follow [Restore Workflow](#restore-workflow), [references/restore-guide.md](./references/restore-guide.md), and [references/runtime-handover.md](./references/runtime-handover.md) (for managed Spaces, cron schedules, and servers).

---

## Scope Model: Dual-Layer Layout + Core (Default) + Opt-In Zones

Meta Muse Secure VMs typically use a **two-layer layout** (`/home/hatch/` holding `SOUL.md`, `MEMORY.md`, `memory/` at Layer 1, and `/home/hatch/workspace/` holding `custom-skills/`, `custom-connectors/`, `cron.d/`, `ts-spaces/` at Layer 2). All scripts detect and preserve both layers automatically (and also support flat single-layer workspaces). Passing `--workspace /home/hatch/workspace` automatically promotes to `/home/hatch` so Layer-1 files are never silently missed (pass `--strict-root` to disable).

By default (`--profile core`), only clean, portable core agent state is included across both layers:

| Zone | Default? | What It Covers (Layer 1 & `workspace/` Layer 2) |
| :--- | :--- | :--- |
| `core_identity` | **Core (Included)** | `SOUL.md`, `IDENTITY.md`, `USER.md`, `PROACTIVE_PREFERENCES.md`, `AGENTS.md`, `TOOLS.md`, `HEARTBEAT.md`, `BOOTSTRAP.md` |
| `memory` | **Core (Included)** | `MEMORY.md` and human-authored markdown logs under `memory/`, `workspace/memory/`, `journal/`, `notes/` (excludes `memory/bank/` & `derived/`) |
| `goals` | **Core (Included)** | `goals/`, `workspace/goals/` |
| `user_files` | **Core (Included)** | `your_files/`, `workspace/your_files/` |
| `skills` | **Core (Included)** | `custom-skills/`, `workspace/custom-skills/`, `skills/`, `.agents/skills/`, `.muse/skills/` |
| `connectors` | **Core (Included)** | `custom-connectors/`, `workspace/custom-connectors/`, `connectors/` |
| `automations` | **Core (Included)** | `cron.d/`, `workspace/cron.d/`, `routines/`, `automations/`, `cron/`, `schedules/`, `workflows/`, `hooks/` |
| `configs` | **Core (Included)** | Non-secret config files under `config/`, `.agents/rules/`, top-level JSON/YAML/TOML |
| `derived_memory` | Opt-in (`--include`) | Derived memory banks, caches, indexes & embeddings (`memory/bank/`, `memory/derived/`, `workspace/memory/bank/`, `memory/index/`, `*.faiss`, `memory.db`) |
| `spaces_code` | Opt-in (`--include`) | Muse Spaces source code (`ts-spaces/`, `workspace/ts-spaces/`, `spaces/`) excluding databases & build caches |
| `spaces_data` | Opt-in (`--include`) | Space databases & runtime data (`app.db`, `*.sqlite*`, `ts-spaces/*/data/`) |
| `workspace_files` | Opt-in (`--include`) | Other miscellaneous workspace files/scripts |

**Always excluded (security & home hygiene):** `.env`, `api-key*`, `api_key*`, `*.pem`, `*.key`, `id_rsa*`, `*credential*`, `secret*`, `token*` (only aggregate count is logged — **credential file paths are never written to `MANIFEST.json`**), shell histories (`.bash_history`, `.zsh_history`), OS/toolchain dot-dirs (`.ssh/`, `.npm/`, `.local/`, `.nvm/`, `.cargo/`, `.cache/`), `node_modules/`, `__pycache__/`, `.venv/`, `.git/`, `.next/`, `dist/`, lockfiles, and previous backup archives.

---

## Backup Workflow (Approval-Gated)

### Step 1: Run Default Dry-Run Preview & State Inventory

`scripts/backup_muse.py` **runs in DRY-RUN mode by default** (writes zero files until `--execute` is passed). Run it first to inspect the exact scope, skipped opt-in zones, secret scan results, and runtime state:

```bash
python3 scripts/backup_muse.py --json
```

If the workspace is at a non-standard path, pass `--workspace <path>`. For a deeper filesystem breakdown or standalone runtime probe, you may also run:
- `python3 scripts/discover_muse.py`
- `python3 scripts/inventory_runtime.py`

### Step 2: Approval Gate — Confirm Scope, Opt-In Zones & Destination(s)

Present the dry-run summary concisely to the user and ask them to confirm before writing anything:

1. **Scope confirmation**:
   - Confirm `--profile core` (default), or ask whether to add any detected opt-in zones (e.g., `--include spaces_code`, `--include spaces_data`, `--include derived_memory`, `--include workspace_files`, or `--profile core+spaces` / `--profile full`).
   - Flag any detected Space `app.db` files and advise stopping the Space server before snapshotting `spaces_data` if they choose to opt in.
2. **Backup destination(s) (multi-select)**:
   - **Archive Download (`.zip` or `.tar.gz`)** — Timestamped archive for offline download.
   - **GitHub Private Repository** — Clean `dir` snapshot pushed to a verified **private** repo for git diff history.
   - **Connected Cloud Storage / Notes** — Upload via active connector (Google Drive, Notion, etc.).
   - **Custom Local Directory** — Write clean snapshot tree to a specified folder.
3. **Secret handling mode**:
   - `redact` (recommended default — masks inline API keys/tokens in the backup copy without modifying source files), `warn` (local encrypted use only), or `strict` (abort on any inline secret).

### Step 3: Execute Approved Backup

Only after user approval, pass `--execute` along with the chosen profile/opt-in zones and output format(s):

```bash
# Example A: Default core profile -> zip archive
python3 scripts/backup_muse.py \
  --workspace "<detected-workspace>" \
  --output "<output-dir>" \
  --profile core \
  --format zip \
  --secret-mode redact \
  --execute

# Example B: Core + Spaces source code (still excluding app.db) -> zip + clean dir for GitHub
python3 scripts/backup_muse.py \
  --workspace "<detected-workspace>" \
  --output "<output-dir>" \
  --profile core \
  --include spaces_code \
  --format zip,dir \
  --secret-mode redact \
  --execute
```

Every snapshot contains:
- `MANIFEST.json` — SHA-256 digests for every backed-up file + `STATE_INVENTORY.json`, exclusions, and redaction log
- `STATE_INVENTORY.json` — Spaces metadata, `cron.d`/crontab inventory, listening servers, local avatar assets, and out-of-band restore checklist
- `RESTORE_NOTE.md` — Human-readable summary and restore commands
- `files/` — Preserved relative workspace tree

### Step 4: Deliver & Verify

1. Deliver the artifact(s) according to [references/destinations.md](./references/destinations.md).
2. Verify snapshot integrity before reporting completion:
   ```bash
   python3 scripts/restore_muse.py --backup "<artifact-path>" --verify-only
   ```
3. Report a concise summary: snapshot ID, active profile/opt-in zones, file counts & size, SHA-256 verification status, excluded credential count, inline secret redactions (paths + rule names only — **never echo raw secret values**), and out-of-band items recorded in `STATE_INVENTORY.json`.

---

## Restore Workflow

Read [references/restore-guide.md](./references/restore-guide.md) before restoring. Always follow this safety sequence:

1. **Verify integrity first** (verifies all files + `STATE_INVENTORY.json` SHA-256):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --verify-only
   ```
2. **Dry-run against target workspace** (`restore_muse.py` defaults to dry-run; writes zero files):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --target "<target-workspace>"
   ```
3. **Confirm with the user** before overwriting any existing files.
4. **Execute restore** (requires `--execute`; automatically saves overwritten originals into `.muse-pre-restore-<timestamp>/`):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --target "<target-workspace>" --execute
   ```
   Use `--categories core_identity,memory,goals` for selective persona/memory/goals-only restore.
5. **Review `STATE_INVENTORY.json` & [references/runtime-handover.md](./references/runtime-handover.md)** with the user to handle out-of-band items (Muse UI avatar/voice, OAuth Connectors, excluded secrets, `app.db` handover, re-registering cron/loops without duplicate firing, and restarting Space servers).

---

## Safety Guardrails

- **Approval gate on both backup and restore**: Both `backup_muse.py` and `restore_muse.py` default to dry-run. Never pass `--execute` until the user has reviewed the dry-run plan (or explicitly requested unattended scheduled backup via a saved config).
- **No silent directory deletion**: `--format dir` refuses to overwrite existing non-empty directories unless `--overwrite-dir` is explicitly passed AND the target already contains a `MANIFEST.json` (while preserving `.git/`).
- **Minimal-footprint probing**: OS-level probes (`crontab -l`, `ss`/`lsof`) are off by default; only pass `--probe-runtime` if the user wants live socket/crontab capture.
- **Never modify source files** during backup; redaction applies strictly to the copied payload.
- **Never push to a public GitHub repository** — `MEMORY.md` and `USER.md` contain personal data even after secret redaction. Always verify `isPrivate == true`.
- **Never echo raw secret values or leak excluded credential paths** in manifests, chat output, logs, or commit messages.
