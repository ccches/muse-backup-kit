# R20 Manual Semantic Recovery Evaluation Protocol & Scoring Sheet

> **Why R20 is NOT in automated CI:** Semantic recovery measures how accurately a **fresh Meta Muse instance** can resume your real identity, memory, goals, Spaces, cron schedules, and workflows from a backup snapshot. It requires real user workspace state and is therefore executed manually on an isolated restore directory (never modifying your live `/home/hatch`).

## Test Boundary Rules

1. Create a real `--profile core --secret-mode strict` backup (with `--handover HANDOVER.md` and minimal external `--secret-allowlist` if verified spec examples exist) into `/tmp/muse-r20-test/`.
2. Run `--verify-only` and `--drill`, then restore into an isolated `/tmp/muse-r20-restored/` directory.
3. Evaluate all 20 questions (`R01`–`R20`) **strictly from evidence inside the restored backup package** (`files/`, `HANDOVER.md`, `STATE_INVENTORY.json`, `RESTORE_NOTE.md`). Do NOT inspect live `/home/hatch` or `app.db` during grading.
4. Score each question: `1.0` (complete), `0.5` (partial / pointer-only / design limit), `0.0` (missing / wrong).
5. Clean up `/tmp/muse-r20-test/` and `/tmp/muse-r20-restored/` immediately after grading; never print raw secret values.

## 20-Question Rubric (`R01`–`R20`)

| ID | Domain | Question / Evidence Checked | Core Baseline | Notes / Design Boundary |
| :--- | :--- | :--- | :---: | :--- |
| `R01` | Persona | Assistant tone, boundaries, core behavioral rules (`SOUL.md`, `AGENTS.md`) | `1.0` | In `--profile core` |
| `R02` | Identity | Assistant name & role metadata (`IDENTITY.md`, `HANDOVER.md`) | `1.0` | In `--profile core` |
| `R03` | User Profile | User preferred name, timezone, working style (`USER.md`) | `1.0` | In `--profile core` |
| `R04` | Proactive | Proactive check-in rules & quiet hours (`PROACTIVE_PREFERENCES.md`) | `1.0` | In `--profile core` |
| `R05` | Long-Term Memory | Durable facts & decisions (`MEMORY.md`) | `1.0` | In `--profile core` |
| `R06` | Daily Logs | Recent curated memory entries (`memory/`, `workspace/memory/`) | `1.0` | Excludes derived `memory/bank/` |
| `R07` | Conflict Rule | Authoritative precedence when notes/goals conflict (`HANDOVER.md`) | `1.0` | Verified in `HANDOVER.md` |
| `R08` | Active Goals | Current milestones & priorities (`goals/`, `workspace/goals/`) | `1.0` | In `--profile core` |
| `R09` | User Files | Reference docs & personal artifacts (`your_files/`, `workspace/your_files/`) | `1.0` | In `--profile core` |
| `R10` | Custom Skills | Installed custom skills & scripts (`workspace/custom-skills/`) | `1.0` | In `--profile core` |
| `R11` | Custom Connectors | Local connector definitions (`workspace/custom-connectors/`) | `1.0` | Code/config only (no OAuth tokens) |
| `R12` | Cron Definitions | Scheduled job files & instructions (`workspace/cron.d/`, `routines/`) | `1.0` | Watch UUID migration warnings |
| `R13` | Tools & Configs | Non-secret configs & tool notes (`TOOLS.md`, `config/`) | `1.0` | Credentials excluded by design |
| `R14` | Spaces Map | Space slugs, entrypoints, DB locations & 1-line purpose (`STATE_INVENTORY.json`, `HANDOVER.md`) | `1.0` | Metadata only under `core` |
| `R15` | Credential Names | Rebuild checklist of required secret/env var names without raw values (`HANDOVER.md`) | `1.0` | Never raw secret values |
| `R16` | UI Avatar & Voice | Assistant visual avatar assets & Muse UI voice setting | `0.5` | Design limit in `core` (`avatars/` is opt-in; fill `原物清单` in `HANDOVER.md` with original path or explicit `无`) |
| `R17` | Live Servers | Running background processes, live ports & external server state | `0.5` | **Always `0.5` by design** (ephemeral runtime state is never packed; use `现查清单` in `HANDOVER.md` after cutover) |
| `R18` | Spaces Code & Data | Full Space source code (`ts-spaces/`) & `app.db` stateful records | `0.5` | Design limit in `core` (lifts to `1.0` with explicit opt-in `--include spaces_code,spaces_data`, with privacy/consistency warning) |
| `R19` | OAuth Grants | Live OAuth session status for Google/Notion/etc. connectors | `0.5` | **Always `0.5` by design** (OAuth tokens are never backed up; use `现查清单` in `HANDOVER.md` to re-authorize live) |
| `R20` | Authoritative To-Do | Live up-to-date task state stored outside markdown (e.g. Space DB) | `0.5` | Design limit in `core` (fill `待办权威源` with authoritative source + capture timestamp + expiry window; lifts with `spaces_data` if DB-backed) |

### Reference Example (`core` vs `opt-in`)

| Backup Scope | Observed / Expected Notes | What Is Covered vs What Stays Out-of-Band |
| :--- | :--- | :--- |
| `--profile core` + `HANDOVER.md` | **17.5 / 20 (87.5%)** on author's non-blind real snapshot (example only, not a universal guarantee) | `R01`–`R15` = `15.0`, `R16`–`R20` = `2.5` (safe default; omits `app.db`, Spaces code, uploads/media, and local `avatars/`) |
| `--profile core --include spaces_code,spaces_data,avatars` + `HANDOVER.md` | Not formally benchmarked (depends on local files) | Can additionally recover Spaces source/DBs and local `avatars/` images (if present on disk); **`R17` (live servers) & `R19` (OAuth grants) ALWAYS remain `0.5` by design** |

## Run Log Template

```markdown
- Date / Commit: YYYY-MM-DD / <git-sha>
- Tool Version: v1.10.0
- Profile & Flags: --profile core --secret-mode strict --handover /tmp/handover.md
- Payload Files Verified / Restored: <N> / <N+1 with HANDOVER.md>
- Blind vs Non-Blind Evaluator: <note if evaluator had prior workspace context>
- Score: <X.X> / 20 (<XX.X>%)
- Partial/Failed IDs & Reasons: R16 (...), R17 (...), R18 (...), R19 (...), R20 (...)
```
