# Managed Spaces, Cron Schedules & Server Handover Guide

File snapshots (`MANIFEST.json` + `files/`) preserve your Muse persona, memory, skills, connectors, and source code—but **live runtime state** (running Space servers, SQLite WAL files, active cron/loop registrations, listening ports, and OAuth/UI settings) cannot be handed over by copying files alone.

Use this runbook together with `STATE_INVENTORY.json` whenever you back up, migrate, or hand over a Meta Muse Secure VM.

---

## 0. Capture a Runtime Snapshot Before Handover

By default, OS-level probes are off for minimal footprint. When preparing for a migration or handover, run one explicit read-only runtime probe:

```bash
python3 scripts/inventory_runtime.py --workspace "<muse-root>" --probe-runtime
```

Or embed live probes directly into the backup snapshot:

```bash
# Preview first (dry-run)
python3 scripts/backup_muse.py --workspace "<muse-root>" --profile core+spaces --probe-runtime

# Execute after review
python3 scripts/backup_muse.py --workspace "<muse-root>" --profile core+spaces --probe-runtime --execute
```

Review `STATE_INVENTORY.json` before decommissioning or switching environments.

---

## 1. Managed Spaces Handover (`workspace/ts-spaces/` & `spaces/`)

Meta Muse Spaces are split into two distinct opt-in zones so large builds or live databases never bloat or corrupt core backups:
- **`spaces_code`**: Source files, `package.json`, configs (auto-excludes `node_modules/`, `.next/`, `dist/`, build caches, and DBs).
- **`spaces_data`**: Stateful databases (`app.db`, `*.sqlite*`, `*-wal`, `*-shm`) and runtime `data/` folders.

> **Important `spaces_data` Privacy & Consistency Warning:** `spaces_data` is **excluded by default** (`--profile core` and `--profile core+spaces` omit it). Only when explicitly opted in via `--include spaces_data` (or `--profile full`) are Space databases (`app.db`) archived, triggering an explicit warning in both CLI output and `RESTORE_NOTE.md`. Always stop Space servers or use `sqlite3 .backup` before archiving, and treat any snapshot containing `spaces_data` as strictly private.
>
> **Semantic Recovery Reference (`core` vs `opt-in`):** On one real `core` snapshot + `HANDOVER.md`, the author's non-blind R20 evaluation scored **17.5 / 20** (`R16`–`R20` at `0.5` each). Opting into `spaces_code`, `spaces_data`, and local `avatars` can cover additional Space/avatar files (not formally re-scored in R20), while `R17` (live servers) and `R19` (OAuth grants) always remain out-of-band (`0.5`) by design.

### Pre-Backup Checklist (Spaces)
1. **List every Space** from `STATE_INVENTORY.json` → `spaces[]` (directory, entrypoints, `app.db` presence).
2. **Back up SQLite (`app.db`) safely — avoid dirty hot copies**:
   - **Option A (Safest):** Stop the Space server briefly so SQLite flushes its `-wal`/`-shm` journal, then include `--include spaces_data`.
   - **Option B (Online consistent snapshot):** Use SQLite's online backup API to write a clean snapshot before archiving:
     ```bash
     python3 -c "
     import sqlite3
     src = sqlite3.connect('workspace/ts-spaces/<app>/app.db')
     dst = sqlite3.connect('workspace/ts-spaces/<app>/app.db.clean-snapshot')
     src.backup(dst)
     dst.close(); src.close()
     "
     ```
3. **Record env var NAMES only** (never values): note which `.env` keys each Space requires (e.g., `DATABASE_URL`, `PORT`, `WEBHOOK_SECRET`) so they can be restored from your password manager.

### Target Restore & Verification (Spaces)
1. Restore `spaces_code` (and `spaces_data` if migrating app state):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup>" --target "<new-home>" --categories spaces_code --execute
   ```
2. Before placing a restored `app.db`, ensure the Space server is **stopped** and remove any stale `app.db-wal` / `app.db-shm` files from the target directory so SQLite does not replay mismatched journals.
3. Reinstall dependencies cleanly inside each Space directory (`npm ci` / `pnpm install` / `bun install` / `pip install -r requirements.txt`).
4. Recreate required `.env` / secret files manually.
5. Start each Space, confirm it binds to its expected port, and verify one read + one write action in the UI.

---

## 2. Cron Schedules & Loop Routines Handover (`workspace/cron.d/`, `/loop`, `crontab`)

Scheduled tasks in Meta Muse can exist in three places:
1. **Workspace definitions** (`workspace/cron.d/*`, `routines/*`, `automations/*`) — backed up automatically under `--profile core`.
2. **OS user crontab** (`crontab -l`) — captured into `STATE_INVENTORY.json` when `--probe-runtime` is used.
3. **Platform-managed loops / UI schedules** (e.g., `/loop` jobs or UI routines) — live outside the filesystem and must be recorded manually in the handover sheet below.

### Golden Rule: Prevent Duplicate Firing
> **Never enable restored cron jobs on the new VM while the old VM is still running them.** Duplicate schedules can double-send emails, double-post messages, or corrupt external state.

### Handover Steps (Cron)
1. **Pause/disable** schedules on the source VM before enabling them on the target VM.
2. **Inspect restored definitions** in `workspace/cron.d/` and `STATE_INVENTORY.json` → `cron_and_routines`:
   - Check hardcoded paths (e.g., `/home/hatch/...`) match the new VM.
   - Check timezone assumptions (`UTC` vs local timezone like `Asia/Shanghai`).
   - Restore executable bits on any helper scripts (`chmod +x <script>`).
   - Confirm required Connectors and `.env` secrets are already active.
3. **Dry-run each job manually once** from the shell before registering it on a timer.
4. **Re-register schedules explicitly** (restoring files under `cron.d/` does not automatically activate OS `crontab` or Muse `/loop` registrations).

---

## 3. Background Servers & Listening Processes Handover

Check `STATE_INVENTORY.json` → `running_servers.listening_ports` (captured with `--probe-runtime`) for every active local listener (Space servers, MCP servers, webhook relays, preview daemons).

### What to Document Per Service
- **Service name & working directory**
- **Process supervisor**: Muse-managed Space runtime, `pm2`, `systemd`, `supervisord`, or manual background script
- **Start command & expected port** (never paste inline API keys into start commands; read from `.env`)
- **Upstream dependencies**: local `app.db`, custom connectors, OAuth grants, external webhooks
- **Health check**: e.g., `curl -fsS http://127.0.0.1:<port>/health`

---

## 4. Recommended End-to-End Cutover Order

Follow this sequence to avoid half-working migrations or duplicate side effects:

1. **Verify backup integrity**:
   ```bash
   python3 scripts/restore_muse.py --backup "<backup>" --verify-only
   ```
2. **Dry-run & restore core files first** (`core_identity`, `memory`, `goals`, `user_files`, `skills`, `connectors`, `automations`, `configs`):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup>" --target "<new-home>"
   python3 scripts/restore_muse.py --backup "<backup>" --target "<new-home>" --execute
   ```
3. **Restore out-of-band identity & secrets**:
   - Check Muse UI avatar, display name, and voice settings.
   - Re-authorize OAuth Connectors (Google Drive, Gmail, Calendar, Notion, Instagram, etc.).
   - Restore excluded `.env` / API key files and replace any `[REDACTED:...]` placeholders from your password manager.
4. **Restore Spaces & databases**:
   - Restore `spaces_code`, reinstall dependencies, restore clean `app.db` while servers are stopped.
5. **Bring up servers & verify health**:
   - Start custom MCP servers and managed Spaces; confirm expected ports and UI rendering.
6. **Cut over cron & `/loop` schedules**:
   - Disable schedules on the old VM → manually test each job once on the new VM → re-enable schedules one by one.
7. **Final smoke test**:
   - Open a fresh Muse session and verify persona (`SOUL.md`), preferences (`PROACTIVE_PREFERENCES.md`), memories (`MEMORY.md`), goals (`goals/`), custom skills (`workspace/custom-skills/`), Spaces access, and the first scheduled run.

---

## 5. Copy-Paste Handover Sheet Template (`v1.11` Anchor-Ready)

Fill this out (without any raw secret values) and pass it via `--handover /tmp/muse-handover.md`. Every section must include at least one **verifiable anchor** (file path, filename, date/time, port, slug/service name) or an explicit `无` / `None` declaration:

```markdown
# Muse Runtime Handover Sheet
- Captured At (UTC): 2026-12-12 08:00
- Snapshot ID: muse-backup-20261212-080000Z
- Source VM / Account: /home/hatch (Asia/Shanghai)

## 1. Identity, Avatar & Voice (`identity_ui`)
- Operator: Alex (Asia/Shanghai); persona defined in `SOUL.md` and `IDENTITY.md`.
- Assistant UI avatar & voice preset configured in Muse UI settings.

## 2. Original Assets Inventory (`原物清单` — R16)
- Avatar originals: `avatars/muse_smile.png` (or explicitly write `无` if UI-only with no local files).
- Voice profile export: `无` (Muse UI voice setting only; re-select in Muse UI -> Settings -> Voice after migration).

## 3. Priority & Conflict Rule (`priority_conflict`)
- Authoritative rule: When older `goals/` notes conflict with `MEMORY.md`, treat `MEMORY.md` as authoritative.
- Active focus: `muse-backup-kit` release & verification.

## 4. Cron Schedules & `/loop` Routines (`cron_schedules`)
| Job Name | Type (cron.d / crontab / /loop) | Schedule & TZ | Dependencies | Old VM Disabled? | Manual Test OK? | Re-enabled? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| morning-brief | `workspace/cron.d/morning.cron` | `0 8 * * *` (Asia/Shanghai) | Gmail OAuth | [ ] | [ ] | [ ] |

## 5. Spaces Purpose Map (`spaces_purpose`)
| Space Name | Path | Port | Has app.db? | DB Backup Method | Required Env Var Names |
| :--- | :--- | :--- | :--- | :--- | :--- |
| habit-tracker | `workspace/ts-spaces/habit-tracker` | `:3000` | Yes (`app.db`) | `sqlite3 .backup` (opt-in `spaces_data`) | `PORT`, `APP_SECRET` |

## 6. Authoritative To-Do Source (`待办权威源` — R20)
- Authoritative source: `goals/2026-q4.md` (and `workspace/ts-spaces/habit-tracker/app.db` for daily check-ins).
- Snapshot timestamp: `2026-12-12 08:00 UTC` (staleness window: ~24h; re-query live Space DB after cutover).
- Open items: Complete migration verification and smoke-test `morning-brief`.

## 7. OAuth & Credential Rebuild Checklist (`oauth_credentials` — Names Only)
- OAuth grants to re-authorize: Google Drive, Gmail, Notion.
- Excluded secret files/env var names to restore from vault: `workspace/.env` (`OPENAI_API_KEY`, `NOTION_TOKEN`).

## 8. Post-Cutover Live-Check Checklist (`现查清单` — R17 Servers & R19 OAuth; Always 0.5 by Design)
- [ ] Live listening ports/servers: run `ss -tlnp` on target VM and confirm `:3000` (`habit-tracker`) / `:8080` (`custom-mcp`) health check `/health -> 200`.
- [ ] Live OAuth sessions: open Muse UI -> Connectors and run one read test on Google Drive & Notion.
- [ ] Fresh-session smoke test: confirm `SOUL.md`, `MEMORY.md`, `workspace/custom-skills/`, and first cron dry-run.
```
