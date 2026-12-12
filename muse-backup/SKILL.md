---
name: muse-backup
description: >-
  Core-first private backup, runtime state inventory, SHA-256 verification, empty-directory
  restore drill, and file restore workflow for Meta Muse personal AI agents. Designed for the
  tested two-layer Muse layout (/home/hatch + workspace/) and compatible with flat single-layer
  layouts. Defaults to --profile core (excluding Spaces code/app.db, memory/bank/, uploads/media
  unless opted in), local timestamped .zip output (zero network/uploads), dry-run approval gates
  on both backup and restore, credential-filename hard exclusions, best-effort secret scanning,
  and post-backup restore drill. Not a full clone or absolute redaction tool. Use when the user
  asks to back up, snapshot, export, verify, migrate, or restore their Muse agent.
license: MIT
metadata:
  author: ccches
  version: "1.13.0"
  compatibility: "Meta Muse Secure VM (dual-layer /home/hatch + workspace/ & flat layouts), Python 3.8+ stdlib only"
---

# Muse Core-First Private Backup & File Restore (`muse-backup`)

Create SHA-256 verified local snapshots of a Meta Muse agent using a **Core-First + Opt-In Zones** scope model, **local `.zip` by default (zero network, no built-in upload)**, **dry-run approval gates on both backup and restore**, **credential-filename hard exclusions + best-effort secret scanning**, and an **automatic post-backup empty-directory restore drill**.

> **Important Scope & Boundary Notice (Not a Full Clone, Not Absolute Redaction):**
> Default `--profile core` backs up your portable agent brain & workflows (`SOUL.md`, `PROACTIVE_PREFERENCES.md`, `MEMORY.md`, curated `memory/` logs, `goals/`, `your_files/`, user-authored `.md` docs under `user/`, `custom-skills/`, `custom-connectors/`, `cron.d/` definitions, configs; single files >25MB skipped with warning). It **excludes by default** Spaces source code (`ts-spaces/`), Space databases (`app.db`), derived/ephemeral memory (`memory/bank/`, `memory/derived/`, `memory/shopping/`, Layer-2 machine `.json`/`.jsonl`), uploads/media, local `avatars/`, OAuth/login state, live platform runtime state, and credential filenames. Secret scanning is **best-effort** (unlisted vendor keys or edge-case formats can still slip through — never publish backups; encrypt strongly before any private upload). **Restore only restores files**: cron schedules must be checked and re-registered manually, and Spaces data, OAuth grants, avatar/voice originals, and live server state must be rebuilt out-of-band.

> **Note on Execution Approval:** Running scripts cloned from GitHub in Meta Muse may trigger a script-execution confirmation prompt. All scripts use Python 3 standard library only (zero third-party packages, zero network calls) and default to `dry-run` (writing zero backup/target files) so the user can review the plan before any write occurs.

---

## Mode Selection

- **Backup** ("备份我的 Muse", "backup muse"): Follow [Backup Workflow](#backup-workflow).
- **Runtime Inventory only** ("盘点我的 Spaces / cron / 运行状态"): Run `python3 scripts/inventory_runtime.py` (add `--probe-runtime` to capture live `crontab`/`ss`/`lsof`).
- **Verify / Drill** ("校验备份", "恢复演练"): Run `python3 scripts/restore_muse.py --backup <path> --drill`.
- **Restore / Migrate** ("恢复 Muse", "migrate to new Muse"): Follow [Restore Workflow](#restore-workflow), [references/restore-guide.md](./references/restore-guide.md), and [references/runtime-handover.md](./references/runtime-handover.md).

---

## Scope Model: Dual-Layer Layout + Core (Default) + Opt-In Zones

Meta Muse Secure VMs typically use a **two-layer layout** (`/home/hatch/` at Layer 1 + `/home/hatch/workspace/` at Layer 2). All scripts detect and preserve both layers automatically (and also support flat single-layer layouts). Passing `--workspace /home/hatch/workspace` automatically promotes to `/home/hatch` so Layer-1 files are never silently missed (pass `--strict-root` to disable).

| Zone | Default? | What It Covers (Layer 1 & `workspace/` Layer 2) |
| :--- | :--- | :--- |
| `core_identity` | **Core (Included)** | `SOUL.md`, `IDENTITY.md`, `USER.md`, `PROACTIVE_PREFERENCES.md`, `AGENTS.md`, `TOOLS.md`, `HEARTBEAT.md`, `BOOTSTRAP.md` |
| `memory` | **Core (Included)** | `MEMORY.md` and human-authored markdown logs under `memory/`, `workspace/memory/` (curated `.md`/`.txt`), `journal/`, `notes/` (excludes `memory/bank/`, `derived/`, `memory/shopping/`, runtime state/logs & Layer-2 machine `.json`/`.jsonl` files) |
| `goals` | **Core (Included)** | `goals/`, `workspace/goals/` |
| `user_files` | **Core (Included)** | `your_files/`, `workspace/your_files/` (files >25MB skipped with warning by default), plus user-authored Markdown docs under `user/` and `workspace/user/` (e.g. plans, checklists, expiry notes) |
| `skills` | **Core (Included)** | `custom-skills/`, `workspace/custom-skills/`, `skills/`, `.agents/skills/`, `.muse/skills/` (**includes third-party installed skills by default**; excludes runtime state/logs; pass `--exclude <glob>` to omit specific skills) |
| `connectors` | **Core (Included)** | `custom-connectors/`, `workspace/custom-connectors/`, `connectors/` |
| `automations` | **Core (Included)** | `cron.d/`, `workspace/cron.d/`, `routines/`, `automations/`, `cron/`, `schedules/`, `workflows/`, `hooks/` (excludes `archive/`/`archived/`/`disabled/`/`old/` subdirs, `*.disabled`/`*.bak`, and runtime state/log/hidden files; custom archive names like `_archive/` or expired one-shot jobs may still remain) |
| `configs` | **Core (Included)** | Config files under `config/`, `.agents/rules/`, top-level non-hidden JSON/YAML/TOML (excludes hidden runtime dotfiles like `.xkit_state.json` and `*_state.json`/`*.pid`/`*.lock`/`*.log`; directory alone does not guarantee all remaining files are non-sensitive) |
| `derived_memory` | Opt-in (`--include`) | Derived memory banks, caches, indexes, ephemeral folders & Layer-2 machine memory artifacts (`memory/bank/`, `memory/derived/`, `memory/shopping/`, `workspace/memory/*.json`, `*.faiss`, `memory.db`) |
| `spaces_code` | Opt-in (`--include`) | Muse Spaces source code (`ts-spaces/`, `workspace/ts-spaces/`, `spaces/`) excluding databases & build caches |
| `spaces_data` | Opt-in (`--include`) | Space databases & runtime data (`app.db`, `*.sqlite*`, `ts-spaces/*/data/`; excluded by default, triggers warning when opted in) |
| `user_data` | Opt-in (`--include`) | Non-markdown data/state/cache blobs under `user/`, `workspace/user/` (authored `.md` docs are already in core `user_files`) |
| `media` | Opt-in (`--include`) | `imagine_media/`, `media/`, `uploads/` (both layers) |
| `avatars` | Opt-in (`--include`) | Local `avatars/`, `workspace/avatars/` directories only (does not capture hosted UI avatar or voice originals) |
| `research` | Opt-in (`--include`) | `research/`, `research_notes/`, `workspace/research/`, `workspace/research_notes/` |
| `workspace_files` | Opt-in (`--include`) | Other miscellaneous workspace scripts, archived/disabled cron definitions, and runtime state/dotfiles outside core |

**Always excluded (security & home hygiene):** `.env`, `api-key*`, `api_key*`, `*.pem`, `*.key`, `id_rsa*`, `*credential*`, `secret*`, `token*` (only aggregate count is logged — **credential paths are never written to `MANIFEST.json`**), shell histories (`.bash_history`, `.zsh_history`), OS/toolchain dot-dirs (`.ssh/`, `.npm/`, `.local/`, `.nvm/`, `.cargo/`, `.cache/`), `node_modules/`, `__pycache__/`, `.venv/`, `.git/`, `.next/`, `dist/`, lockfiles, and previous backup archives.

---

## Backup Workflow (Approval-Gated + Mandatory Restore Drill)

### Step 1: Run Default Dry-Run Preview

`scripts/backup_muse.py` **runs in DRY-RUN mode by default** (writes zero files until `--execute` is passed). If the user requested Spaces source code (e.g., "core 加 Spaces 源码"), pass `--include spaces_code` (or `--profile core+spaces`) right away:

```bash
# Default core preview
python3 scripts/backup_muse.py --json

# Or core + Spaces source code preview
python3 scripts/backup_muse.py --profile core --include spaces_code --json
```

### Step 2: Mandatory Scope Disclosure & Approval Gate

Present the dry-run summary concisely and ask for approval before running `--execute`:

1. **Always state what IS included and what is NOT included by default**:
   - Included counts & total size by category (`core_identity`, `memory`, `goals`, `user_files`, `skills`, `connectors`, `automations`, `configs`, plus any opted-in zones).
   - **Mandatory reminder**: Explicitly list any detected skipped opt-in zones (especially `spaces_code`, `spaces_data` / `app.db`, `derived_memory` / `memory/bank/`, and `workspace_files` uploads/media) so the user never mistakenly assumes they were included.
   - Security summary: count of excluded credential files (never print their paths) and any inline secrets that will be redacted (`--secret-mode redact`).
2. **Default destination = local timestamped `.zip` (do NOT overwhelm the user with a multi-choice destination menu!)**:
   - State clearly: *"将默认生成本地带时间戳的 `.zip` 压缩包（零外部依赖）；如需同时推到 GitHub 私有库或 Google Drive/Notion，直接告诉我即可。"*
   - Only follow extra destination steps in [references/destinations.md](./references/destinations.md) if the user explicitly asks for them.

### Step 2.5: Generate Live Runtime Handover (`HANDOVER.md`, Strongly Recommended)

To lift semantic recovery without bloating `--profile core`, compile a concise temporary `/tmp/muse-handover.md` using your live Muse tools/context (with **zero raw secret values**) and pass `--handover /tmp/muse-handover.md` when executing backup:
- **User & Assistant UI Metadata**: preferred name, timezone, assistant character/vibe/emoji, avatar & voice notes.
- **Original Assets Inventory (`原物清单`, R16)**: exact path/location of original avatar image & voice files (plus export steps if exportable), or explicitly write `无` if UI-only with no files on disk.
- **Conflict Precedence & Priorities**: state explicitly *"When older `GOAL.md` or notes conflict with `MEMORY.md`, treat `MEMORY.md` as authoritative"* and list active project priorities.
- **Active Cron / `/loop` Table**: live schedule, full instruction summary, enabled status, delivery target.
- **Spaces Purpose Map**: each Space slug → 1-line purpose and whether `app.db` stores live authoritative data (note: `spaces_data` / `app.db` is strictly opt-in with an explicit privacy/consistency warning — never enabled in `--profile core`).
- **Authoritative To-Do Source (`待办权威源`, R20)**: query live tasks right before backup, state **which source is authoritative** (e.g. Space DB path or `goals/*.md`), **snapshot timestamp (`YYYY-MM-DD HH:MM`)**, and **expiry/staleness window** so the restoring agent knows what is current.
- **OAuth & Credential Rebuild Checklist (Names Only)**: connected OAuth integrations and required login/env var names to re-enter after migration (never secret values).
- **Post-Cutover Live-Check Checklist (`现查清单`, R17 / R19)**: live server ports/processes and OAuth grants are intentionally NEVER packed into the backup; list exact commands/UI screens to verify live after cutover (R17 & R19 are expected to remain `0.5` by design).

`backup_muse.py` validates `HANDOVER.md` **structurally only**: each Markdown heading satisfies **at most one** required section, and every section requires `>=20` substantive characters AND **at least one verifiable anchor** (file/dir path, filename, date/time, port/version, slug/service name) or an explicit `无` / `None` declaration. Structural validation does **not** verify whether handover facts or timestamps are accurate or up to date. With `--handover` alone, stubs abort (exit code 4) while incomplete/anchorless sections warn; with `--require-handover`, **any** missing, thin, anchorless, or invalid handover aborts (exit code 4). `restore_muse.py` restores `HANDOVER.md` to `<target>/HANDOVER.md` (unless `--no-restore-handover`).

> **Semantic Recovery Reference (Not a Guarantee):** On one real `core` snapshot + freshly written `HANDOVER.md`, the author's non-blind R20 evaluation scored **17.5 / 20** (`R16`–`R20` at `0.5` each under `core`). Your actual recovery completeness depends on your memory files, handover quality, and opt-in zones; live servers (`R17`) and OAuth grants (`R19`) are out-of-band by design.

### Handling Verified False Positives in `strict` Mode

In `strict` mode, `secret_scanner.py` performs **best-effort** scanning across payload files (text + binary), filenames, `HANDOVER.md`, and `STATE_INVENTORY.json` previews / Space `purpose` fields (remember: best-effort scanning is not absolute redaction and can miss unlisted key formats). If `strict` aborts on verified synthetic examples (such as regex specification tables), inspect the masked context snippet (`***`). For confirmed false positives:
- **External allowlist file (Recommended)**: Create an external JSON allowlist outside the workspace (e.g. `/tmp/allowlist.json`, see [assets/secret-allowlist.example.json](./assets/secret-allowlist.example.json)) specifying exact `rel_path`, `lines`, `rules`, and **mandatory** `line_sha256` (12–64 hex chars of SHA-256 of the stripped line to prevent line-drift bypass), then pass `--secret-allowlist /tmp/allowlist.json`.
- **One-off CLI exemption**: Pass `--allow-secret-path "your_files/secret-scanner-spec.md:COOKIE_SESSION,BEARER_HEADER"` (matches full relative path only; optional `:RULE1,RULE2` scopes rules).
- **Source-embedded exemptions are NOT trusted by default**: Inline `muse-backup: allow-secret[RULE]` markers (strictly scoped — never silently downgrading to whole-line) and `<root>/.muse-backup-allowlist.json` are ignored unless `--trust-source-exemptions` is explicitly passed (and `.muse-backup-allowlist.json` is never backed up into snapshots). Every active exemption is surfaced as a loud `WARNING` in JSON/CLI output (including `strict` abort reports).

### Step 3: Execute Approved Backup

Only after user confirmation, pass `--execute` (default `--format zip`, `--secret-mode redact`, self-contained `tools/restore_muse.py` is bundled automatically):

```bash
# Example A: Default core + live handover -> local zip
python3 scripts/backup_muse.py \
  --workspace "<detected-root>" \
  --output "<output-dir>" \
  --profile core \
  --handover /tmp/muse-handover.md \
  --format zip \
  --secret-mode redact \
  --execute

# Example B: Core + Spaces source code (excludes app.db & credentials) -> local zip
python3 scripts/backup_muse.py \
  --workspace "<detected-root>" \
  --output "<output-dir>" \
  --profile core \
  --include spaces_code \
  --handover /tmp/muse-handover.md \
  --format zip \
  --secret-mode redact \
  --execute
```

### Step 4: Automatic Post-Backup Drill & Independent Verification

`backup_muse.py --execute` runs an **automatic empty-directory restore drill (`auto-drill`) by default** against every created artifact (verifying `MANIFEST.json` and post-write per-file SHA-256 in an isolated temp dir) and prints the outer artifact SHA-256. If auto-drill fails, backup exits with **code 6** — do **not** treat any written archive as usable. Note that out-of-band tamper verification only takes effect when you save the printed artifact SHA-256 **outside** the backup and pass `--expect-sha256` during restore/verification:

```bash
# 1. Verify SHA-256 manifest, STATE_INVENTORY.json, RESTORE_NOTE.md & optional out-of-band artifact SHA-256
python3 scripts/restore_muse.py --backup "<artifact-path>" --verify-only --expect-sha256 "<printed-artifact-sha256>"

# 2. Standalone empty-directory restore drill (real extract in isolated temp dir + post-write SHA-256 check + auto-cleanup)
python3 scripts/restore_muse.py --backup "<artifact-path>" --drill
```

### Step 5: Report Final Result

Deliver a concise completion summary:
- Backup file path (`.zip` / `.tar.gz` / `dir`), snapshot ID, and the **standalone artifact SHA-256** (remind the user to save this SHA-256 outside the backup — e.g. in a password manager or another device — so `--expect-sha256` catches simultaneous payload+`MANIFEST.json` tampering without key management)
- Active profile & opt-in zones included vs skipped (and highlight any `spaces_data` / `app.db` warning if opted in)
- SHA-256 verification status **AND** empty-directory `--drill` restore result (`N` files extracted & verified cleanly)
- Security summary (excluded credential count; inline redaction file + rule names only — never raw values)
- Brief pointer to `STATE_INVENTORY.json` & [references/runtime-handover.md](./references/runtime-handover.md) for out-of-band items (UI avatar/voice, OAuth Connectors, Space `app.db`, cron/server cutover)

---

## Restore Workflow

Read [references/restore-guide.md](./references/restore-guide.md) and [references/runtime-handover.md](./references/runtime-handover.md) before restoring:

1. **Verify & drill first**:
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --verify-only
   python3 scripts/restore_muse.py --backup "<backup-path>" --drill
   ```
2. **Dry-run against target root** (`restore_muse.py` defaults to dry-run; writes zero files):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --target "<target-home>"
   ```
3. **Confirm with the user** before overwriting any existing files.
4. **Execute restore** (requires `--execute`; auto-creates `.muse-pre-restore-<timestamp>/` safety copy of overwritten files):
   ```bash
   python3 scripts/restore_muse.py --backup "<backup-path>" --target "<target-home>" --execute
   ```
5. **Follow [references/runtime-handover.md](./references/runtime-handover.md)** for Spaces (`app.db`), cron/loop anti-duplicate cutover, servers, OAuth Connectors, and Muse UI avatar/voice.

---

## Safety Guardrails

- **Approval gate on both backup and restore**: Both `backup_muse.py` and `restore_muse.py` default to dry-run. Never pass `--execute` before user review.
- **Empty backup, oversized & collision guards**: `backup_muse.py` refuses 0-file backups by default (exit code 3), warns on 0 core files, explicitly warns on every oversized skipped file (`--fail-on-oversized` turns this into exit code 7 rejection), and warns whenever same-second `.zip`/`.tar.gz` archives are renamed to `-01`/`-02` (`--no-rename-on-collision` turns this into rejection).
- **Automatic restore drill**: `backup_muse.py --execute` automatically drills every created artifact into an isolated temporary empty directory by default (exit code 6 on failure; pass `--no-drill` only if explicitly skipping).
- **No silent dir overwrites**: `--format dir` refuses existing non-empty directories unless `--overwrite-dir` + existing `MANIFEST.json` (preserving `.git/`).
- **Threat model & metadata limits**: Without `--expect-sha256`, unsigned SHA-256 hashes defend against accidental corruption and payload-only tampering, NOT simultaneous modification of both files and `MANIFEST.json` (directory artifact hashes also exclude `.git/`). Save the printed outer artifact SHA-256 outside the backup and pass `--expect-sha256 <saved-hash>` at restore time to detect simultaneous tampering (and encrypt externally with a strong passphrase before any private upload). Empty directories, POSIX executable bits, and `mtime` are not restored automatically.
- **Treat backups as private**: Secret scanning is **best-effort** (unlisted vendor keys, HTTP Basic, SAS tokens, unusual punctuation/whitespace values, or long-value tails can still be missed), and memory prose naturally contains personal identifiers and hostnames. Never push to a public repo or share backups publicly.
