#!/usr/bin/env python3
"""End-to-end verification suite for muse-backup-kit (v1.3.0).

Built around Meta Muse's REAL two-layer Secure VM structure (/home/hatch + /home/hatch/workspace/):
- Layer 1 (<muse_root>/): SOUL.md, IDENTITY.md, USER.md, PROACTIVE_PREFERENCES.md, MEMORY.md,
  AGENTS.md, TOOLS.md, memory/, memory/bank/, memory/derived/, goals/, your_files/,
  Linux home dotfiles (.bash_history, .ssh/, .npm/, .local/), api-key
- Layer 2 (<muse_root>/workspace/): custom-skills/, custom-connectors/, cron.d/, goals/, your_files/,
  ts-spaces/<app>/ (including app.db & node_modules), workspace/memory/, workspace/memory/bank/,
  workspace/assets/avatar.png, .env, api-key.txt

Explicitly verifies:
- PROACTIVE_PREFERENCES.md, goals/, and your_files/ are included in default --profile core
- memory/bank/ (both layers) is classified as derived_memory and excluded from default core
- BOTH backup_muse.py AND restore_muse.py default to DRY-RUN (require --execute to write)
- --format dir refuses to overwrite existing non-empty directories (and --overwrite-dir only
  replaces existing muse-backup snapshots with MANIFEST.json while preserving .git/)
- OS runtime probes (crontab/ss/lsof) are OFF by default
- Credential file paths NEVER leak into MANIFEST.json or default discovery output
- Dual-layer auto-promotion on both backup and restore + flat single-layer compatibility
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
DISCOVER = SCRIPTS_DIR / "discover_muse.py"
INVENTORY = SCRIPTS_DIR / "inventory_runtime.py"
BACKUP = SCRIPTS_DIR / "backup_muse.py"
RESTORE = SCRIPTS_DIR / "restore_muse.py"

# Build synthetic test tokens dynamically so static scanners don't treat tests as real leaks
FAKE_GH_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3"
FAKE_OAI_KEY = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"


def run_cli(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def build_dual_layer_muse_home(root: Path) -> None:
    """Create a realistic /home/hatch-style two-layer Meta Muse directory tree."""
    files = {
        # --- Layer 1: Muse Home root (/home/hatch/) ---
        "SOUL.md": "# Soul\nBe concise, honest, and helpful.\n",
        "IDENTITY.md": "# Identity\nName: Muse Assistant\n",
        "USER.md": "# User\nTimezone: Asia/Shanghai\n",
        "PROACTIVE_PREFERENCES.md": "# Proactive Preferences\nMorning check-in at 08:30.\n",
        "MEMORY.md": "# Long-Term Memory\n- Prefers Python stdlib scripts.\n",
        "AGENTS.md": "# Rules\nAlways confirm before external actions.\n",
        "TOOLS.md": (
            "# Tools\n"
            f"github_token = {FAKE_GH_TOKEN}\n"
            f"openai_key = {FAKE_OAI_KEY}\n"
            "example_key = YOUR_API_KEY_HERE\n"
        ),
        "memory/2026-12-10.md": "## Daily Log\nReviewed Q4 roadmap.\n",
        "memory/bank/entities.json": '{"bank": true, "entities": 42}\n',
        "memory/derived/summary_cache.json": '{"auto": true}\n',
        "goals/2026-q4.md": "# Q4 Goals\nShip muse-backup-kit v1.3.\n",
        "your_files/reading-list.md": "# Reading List\n- Designing Data-Intensive Applications\n",
        # Realistic Linux home clutter & secrets that MUST NEVER be backed up or leaked in manifests
        ".bash_history": "ls -la\nexport SECRET=123\n",
        ".bashrc": "# shell rc\n",
        ".ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
        ".npm/_cacache/index-v5/cache.json": '{"cached": true}\n',
        ".local/share/tool/state.bin": "localstate",
        "api-key": "synthetic-home-api-key-123456\n",
        # --- Layer 2: workspace/ subdir (/home/hatch/workspace/) ---
        "workspace/custom-skills/weekly-digest/SKILL.md": (
            "---\nname: weekly-digest\ndescription: Weekly digest.\n---\n"
        ),
        "workspace/custom-connectors/notion-sync/connector.json": (
            '{"name": "notion-sync", "endpoint": "https://api.example.com/mcp"}\n'
        ),
        "workspace/cron.d/morning-brief.cron": "0 8 * * * /usr/bin/echo hello\n",
        "workspace/routines/sunday-review.yaml": "schedule: '0 21 * * 0'\ntask: weekly_review\n",
        "workspace/goals/fitness.md": "# Fitness Goal\nRun 3x per week.\n",
        "workspace/your_files/travel-notes.md": "# Travel Notes\nKyoto itinerary.\n",
        "workspace/memory/2026-12-11.md": "## Layer-2 Memory Log\nSynced project milestones.\n",
        "workspace/memory/bank/auto_facts.md": "# Auto Bank Facts\nDerived content.\n",
        "workspace/memory/derived/embeddings.faiss": "fake-faiss-bytes",
        "workspace/memory/memory.db": "sqlite-memory-index",
        "workspace/config/settings.json": '{"theme": "dark", "language": "zh-CN"}\n',
        "workspace/ts-spaces/habit-tracker/package.json": (
            '{"name": "habit-tracker", "description": "Daily habit tracking mini-app"}\n'
        ),
        "workspace/ts-spaces/habit-tracker/index.tsx": "export default function App() { return null; }\n",
        "workspace/ts-spaces/habit-tracker/app.db": "SQLite format 3 fake db content",
        "workspace/ts-spaces/habit-tracker/node_modules/react/index.js": "module.exports = {};\n",
        "workspace/ts-spaces/.proposals/draft-space/index.tsx": "export default 1;\n",
        "workspace/assets/avatar.png": "fakepngbytes",
        "workspace/scratch_helper.py": "print('helper')\n",
        # Layer-2 credentials & template
        "workspace/.env": "SECRET_KEY=super_secret_env_value_1234567890\n",
        "workspace/.env.example": "SECRET_KEY=YOUR_SECRET_KEY_HERE\n",
        "workspace/api-key.txt": "synthetic-text-api-key-value-123456\n",
        "workspace/my_api_key": "synthetic-prefixed-api-key-value-123456\n",
        "workspace/token.txt": "synthetic-token-value-123456\n",
        "workspace/google_credentials.json": '{"client_secret": "very_secret_value_123456789"}\n',
        "workspace/node_modules/pkg/index.js": "module.exports = 42;\n",
        "workspace/__pycache__/scratch_helper.cpython-311.pyc": "binarycache",
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class MuseBackupKitV13Tests(unittest.TestCase):
    def test_dual_layer_discovery_core_coverage_bank_exclusion_and_privacy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hatch = Path(td) / "hatch"
            hatch.mkdir()
            build_dual_layer_muse_home(hatch)
            ws_layer2 = hatch / "workspace"

            # 1. Discover from Layer-1 root (/home/hatch)
            res = run_cli(DISCOVER, "--workspace", str(hatch), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            inv = json.loads(res.stdout)
            self.assertEqual(inv["layout"]["type"], "dual_layer")
            self.assertEqual(inv["profile"], "core")

            # Core coverage including PROACTIVE_PREFERENCES.md, goals/, your_files/ across both layers
            self.assertIn("SOUL.md", inv["categories"]["core_identity"]["files"])
            self.assertIn("PROACTIVE_PREFERENCES.md", inv["categories"]["core_identity"]["files"])
            self.assertIn("MEMORY.md", inv["categories"]["memory"]["files"])
            self.assertIn("memory/2026-12-10.md", inv["categories"]["memory"]["files"])
            self.assertIn("workspace/memory/2026-12-11.md", inv["categories"]["memory"]["files"])
            self.assertIn("goals/2026-q4.md", inv["categories"]["goals"]["files"])
            self.assertIn("workspace/goals/fitness.md", inv["categories"]["goals"]["files"])
            self.assertIn("your_files/reading-list.md", inv["categories"]["user_files"]["files"])
            self.assertIn("workspace/your_files/travel-notes.md", inv["categories"]["user_files"]["files"])
            self.assertIn(
                "workspace/custom-skills/weekly-digest/SKILL.md",
                inv["categories"]["skills"]["files"],
            )
            self.assertIn(
                "workspace/custom-connectors/notion-sync/connector.json",
                inv["categories"]["connectors"]["files"],
            )
            self.assertIn(
                "workspace/cron.d/morning-brief.cron",
                inv["categories"]["automations"]["files"],
            )

            included_paths = {p for cat in inv["categories"].values() for p in cat["files"]}
            # memory/bank/ (both layers), derived/, Spaces, and credentials MUST NOT be in core
            for should_skip in (
                "memory/bank/entities.json",
                "workspace/memory/bank/auto_facts.md",
                "memory/derived/summary_cache.json",
                "workspace/memory/derived/embeddings.faiss",
                "workspace/memory/memory.db",
                "workspace/ts-spaces/habit-tracker/index.tsx",
                "workspace/ts-spaces/habit-tracker/app.db",
                "workspace/scratch_helper.py",
                ".bash_history",
                ".ssh/id_ed25519",
                "api-key",
                "workspace/.env",
                "workspace/api-key.txt",
                "workspace/my_api_key",
                "workspace/token.txt",
                "workspace/google_credentials.json",
            ):
                self.assertNotIn(should_skip, included_paths)

            # Credential paths MUST NOT appear in default JSON discovery output
            self.assertEqual(inv["excluded_credential_files"], 6)
            for secret_name in ("api-key.txt", "my_api_key", "google_credentials.json", "token.txt"):
                self.assertNotIn(secret_name, res.stdout)

            # 2. Passing Layer-2 (--workspace /home/hatch/workspace) MUST auto-promote to /home/hatch
            promo_res = run_cli(DISCOVER, "--workspace", str(ws_layer2), "--json")
            self.assertEqual(promo_res.returncode, 0, promo_res.stderr)
            promo_inv = json.loads(promo_res.stdout)
            self.assertEqual(Path(promo_inv["workspace"]), hatch.resolve())
            self.assertIn("PROACTIVE_PREFERENCES.md", promo_inv["categories"]["core_identity"]["files"])
            self.assertIn("goals/2026-q4.md", promo_inv["categories"]["goals"]["files"])

            # 3. Runtime inventory defaults to OS probes OFF (skipped)
            rt_res = run_cli(INVENTORY, "--workspace", str(hatch), "--json")
            self.assertEqual(rt_res.returncode, 0, rt_res.stderr)
            rt = json.loads(rt_res.stdout)
            self.assertEqual(rt["cron_and_routines"]["system_crontab"]["status"], "skipped")
            self.assertEqual(rt["running_servers"]["status"], "skipped")
            self.assertEqual(rt["spaces"][0]["root_dir"], "workspace/ts-spaces/habit-tracker")
            self.assertEqual(rt["spaces"][0]["purpose"], "Daily habit tracking mini-app")
            self.assertEqual(
                rt["spaces"][0]["databases"][0]["rel_path"],
                "workspace/ts-spaces/habit-tracker/app.db",
            )

    def test_gates_dir_overwrite_protection_privacy_manifest_and_restore_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            hatch = base / "hatch"
            out = hatch / "workspace" / "muse-backups"
            hatch.mkdir()
            build_dual_layer_muse_home(hatch)

            # 1. Default backup WITHOUT --execute MUST be dry-run and probes OFF by default
            dry_res = run_cli(
                BACKUP,
                "--workspace",
                str(hatch / "workspace"),
                "--output",
                str(out),
                "--json",
            )
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            dry_data = json.loads(dry_res.stdout)
            self.assertEqual(dry_data["status"], "dry_run")
            self.assertFalse(dry_data["executed"])
            self.assertFalse(out.exists())
            self.assertEqual(dry_data["state_inventory_summary"]["system_crontab_status"], "skipped")
            self.assertEqual(dry_data["state_inventory_summary"]["listening_servers"], 0)
            self.assertNotIn("excluded_credential_paths", dry_data["security"])

            # 2. Execute core + opt-in spaces_code across zip, tar.gz, dir
            exec_res = run_cli(
                BACKUP,
                "--workspace",
                str(hatch),
                "--output",
                str(out),
                "--profile",
                "core",
                "--include",
                "spaces_code",
                "--format",
                "zip,tar.gz,dir",
                "--dir-name",
                "snapshot-dir",
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
            )
            self.assertEqual(exec_res.returncode, 0, exec_res.stderr)
            b_data = json.loads(exec_res.stdout)
            snap_dir = out / "snapshot-dir"

            # Verify MANIFEST.json does NOT leak any credential filenames/paths
            manifest_raw = (snap_dir / "MANIFEST.json").read_text(encoding="utf-8")
            manifest = json.loads(manifest_raw)
            self.assertEqual(manifest["security"]["excluded_credential_files"], 6)
            self.assertTrue(manifest["security"]["credential_paths_redacted"])
            excluded_rel_paths = {e["rel_path"] for e in manifest["excluded"]}
            for secret_name in ("api-key", "workspace/.env", "workspace/api-key.txt", "workspace/my_api_key", "workspace/token.txt", "workspace/google_credentials.json"):
                self.assertNotIn(secret_name, excluded_rel_paths)
                self.assertNotIn(f'"{secret_name}"', manifest_raw)

            # Verify new core files present & memory/bank/ absent
            self.assertTrue((snap_dir / "files" / "PROACTIVE_PREFERENCES.md").is_file())
            self.assertTrue((snap_dir / "files" / "goals" / "2026-q4.md").is_file())
            self.assertTrue((snap_dir / "files" / "workspace" / "goals" / "fitness.md").is_file())
            self.assertTrue((snap_dir / "files" / "your_files" / "reading-list.md").is_file())
            self.assertTrue((snap_dir / "files" / "workspace" / "your_files" / "travel-notes.md").is_file())
            self.assertFalse((snap_dir / "files" / "memory" / "bank").exists())
            self.assertFalse((snap_dir / "files" / "workspace" / "memory" / "bank").exists())

            # 3. Directory snapshot safety: MUST refuse overwriting existing directory by default
            collide_res = run_cli(
                BACKUP,
                "--workspace",
                str(hatch),
                "--output",
                str(out),
                "--format",
                "dir",
                "--dir-name",
                "snapshot-dir",
                "--execute",
            )
            self.assertEqual(collide_res.returncode, 1)
            self.assertIn("Refusing to overwrite", collide_res.stderr)

            # 4. --overwrite-dir MUST STILL refuse deleting a non-backup user directory
            user_dir = out / "unrelated-user-folder"
            user_dir.mkdir(parents=True)
            (user_dir / "important.txt").write_text("do not delete me", encoding="utf-8")
            non_backup_res = run_cli(
                BACKUP,
                "--workspace",
                str(hatch),
                "--output",
                str(out),
                "--format",
                "dir",
                "--dir-name",
                "unrelated-user-folder",
                "--overwrite-dir",
                "--execute",
            )
            self.assertEqual(non_backup_res.returncode, 1)
            self.assertTrue((user_dir / "important.txt").is_file())

            # 5. --overwrite-dir succeeds on existing muse-backup snapshot AND preserves .git/
            git_marker = snap_dir / ".git" / "HEAD"
            git_marker.parent.mkdir(parents=True)
            git_marker.write_text("ref: refs/heads/main\n", encoding="utf-8")
            overwrite_ok = run_cli(
                BACKUP,
                "--workspace",
                str(hatch),
                "--output",
                str(out),
                "--format",
                "dir",
                "--dir-name",
                "snapshot-dir",
                "--overwrite-dir",
                "--execute",
                "--json",
            )
            self.assertEqual(overwrite_ok.returncode, 0, overwrite_ok.stderr)
            self.assertTrue(git_marker.is_file(), ".git/ must be preserved during --overwrite-dir")

            # 6. Restore WITHOUT --execute MUST default to DRY-RUN (writes ZERO files)
            artifacts_by_fmt = {a["format"]: Path(a["path"]) for a in b_data["artifacts"]}
            new_hatch = base / "new-hatch"
            (new_hatch / "workspace").mkdir(parents=True)
            (new_hatch / "SOUL.md").write_text("# Old Soul\nKeep safe.\n", encoding="utf-8")

            r_dry = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["tar.gz"]),
                "--target",
                str(new_hatch / "workspace"),
                "--json",
            )
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            r_dry_data = json.loads(r_dry.stdout)
            self.assertEqual(r_dry_data["status"], "dry_run")
            self.assertFalse(r_dry_data["executed"])
            self.assertIsNone(r_dry_data["safety_backup_dir"])
            self.assertIn("Old Soul", (new_hatch / "SOUL.md").read_text(encoding="utf-8"))
            self.assertFalse((new_hatch / "PROACTIVE_PREFERENCES.md").exists())

            # 7. Restore WITH --execute writes files, creates safety backup, and prevents workspace/workspace/
            r_exec = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["tar.gz"]),
                "--target",
                str(new_hatch / "workspace"),
                "--execute",
                "--json",
            )
            self.assertEqual(r_exec.returncode, 0, r_exec.stderr)
            r_exec_data = json.loads(r_exec.stdout)
            self.assertEqual(r_exec_data["status"], "restored")
            self.assertTrue(r_exec_data["executed"])
            self.assertTrue((new_hatch / "PROACTIVE_PREFERENCES.md").is_file())
            self.assertTrue((new_hatch / "goals" / "2026-q4.md").is_file())
            self.assertTrue((new_hatch / "your_files" / "reading-list.md").is_file())
            self.assertTrue((new_hatch / "workspace" / "custom-skills" / "weekly-digest" / "SKILL.md").is_file())
            self.assertFalse((new_hatch / "workspace" / "workspace").exists())
            self.assertTrue((Path(r_exec_data["safety_backup_dir"]) / "SOUL.md").is_file())

            # 8. Verify integrity, mandatory empty-dir --drill, & tamper detection
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(artifacts_by_fmt["zip"]), "--verify-only").returncode,
                0,
            )
            drill_res = run_cli(RESTORE, "--backup", str(artifacts_by_fmt["zip"]), "--drill", "--json")
            self.assertEqual(drill_res.returncode, 0, drill_res.stderr)
            drill_data = json.loads(drill_res.stdout)
            self.assertEqual(drill_data["status"], "drill_passed")
            self.assertTrue(drill_data["temp_dir_cleaned"])
            self.assertGreater(drill_data["restored_to_empty_dir"], 10)

            orig_state = (snap_dir / "STATE_INVENTORY.json").read_text(encoding="utf-8")
            (snap_dir / "STATE_INVENTORY.json").write_text(orig_state + " ", encoding="utf-8")
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only").returncode,
                2,
            )
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(snap_dir), "--drill").returncode,
                2,
            )
            (snap_dir / "STATE_INVENTORY.json").write_text(orig_state, encoding="utf-8")

    def test_flat_single_layer_backward_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            flat = Path(td) / "flat-agent"
            (flat / "custom-skills" / "demo").mkdir(parents=True)
            (flat / "cron.d").mkdir(parents=True)
            (flat / "goals").mkdir(parents=True)
            (flat / "your_files").mkdir(parents=True)
            (flat / "memory" / "bank").mkdir(parents=True)
            (flat / "SOUL.md").write_text("# Flat Soul\n", encoding="utf-8")
            (flat / "PROACTIVE_PREFERENCES.md").write_text("# Prefs\n", encoding="utf-8")
            (flat / "MEMORY.md").write_text("# Flat Memory\n", encoding="utf-8")
            (flat / "memory" / "bank" / "cache.json").write_text("{}\n", encoding="utf-8")
            (flat / "goals" / "g1.md").write_text("# Goal 1\n", encoding="utf-8")
            (flat / "your_files" / "doc.md").write_text("# Doc\n", encoding="utf-8")
            (flat / "custom-skills" / "demo" / "SKILL.md").write_text("---\nname: demo\n---\n", encoding="utf-8")
            (flat / "cron.d" / "job.cron").write_text("0 9 * * * echo hi\n", encoding="utf-8")

            res = run_cli(DISCOVER, "--workspace", str(flat), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            inv = json.loads(res.stdout)
            self.assertEqual(inv["layout"]["type"], "flat")
            self.assertIn("PROACTIVE_PREFERENCES.md", inv["categories"]["core_identity"]["files"])
            self.assertIn("goals/g1.md", inv["categories"]["goals"]["files"])
            self.assertIn("your_files/doc.md", inv["categories"]["user_files"]["files"])
            self.assertIn("derived_memory", inv["skipped_opt_in_zones"])

    def test_v15_extended_secrets_binary_empty_guard_handover_self_contained_and_split_zones(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "muse-v15"
            out = base / "out"
            ws.mkdir()

            # Build synthetic secrets dynamically
            fake_jwt = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
            fake_bearer = "b3ar3r_T0k3n_Value_987654321"
            fake_url_pw = "PgS3cr3tPass99"
            fake_cookie = "sess_9a8b7c6d5e4f3a2b1c0d"
            fake_bare_tok = "tok_barevalue12345"
            fake_short_pw = "Abc1234567"
            fake_zh_pw = "MyZhPass2026"
            fake_zh_key = "zhkey_9876543210"

            (ws / "SOUL.md").write_text("# Soul\nDirect and honest.\n", encoding="utf-8")
            (ws / "MEMORY.md").write_text(
                "# Memory\n"
                f"Authorization: Bearer {fake_bearer}\n"
                f"jwt = {fake_jwt}\n"
                f"db = postgres://admin:{fake_url_pw}@db.internal:5432/app\n"
                f"Cookie: sid={fake_cookie}\n"
                f"token: {fake_bare_tok}\n"
                f"password = {fake_short_pw}\n"
                f"密码：{fake_zh_pw}\n"
                f"密钥：{fake_zh_key}\n"
                "密码：见密码管理器\n",
                encoding="utf-8",
            )
            # Binary file containing an embedded token
            (ws / "your_files").mkdir()
            (ws / "your_files" / "payload.bin").write_bytes(
                b"\x89PNG\r\n\x1a\n\x00\x00" + FAKE_GH_TOKEN.encode("ascii") + b"\x00\xff\xfe"
            )
            # Oversized core file (test with --max-file-mb 0.001 = ~1 KB)
            (ws / "your_files" / "big_note.md").write_text("A" * 3000, encoding="utf-8")

            # New split opt-in zones
            for rel, txt in (
                ("user/profile.txt", "user data\n"),
                ("imagine_media/pic.png", "png"),
                ("avatars/muse.png", "avatar"),
                ("research/paper.md", "# Notes\n"),
            ):
                p = ws / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8")

            # Handover sheet (complete 6 sections + accidental secret to verify secret scanning)
            handover = base / "handover.md"
            handover.write_text(
                "# Muse Runtime Handover\n\n"
                "## 1. Identity & UI Metadata\n"
                "- User: Test Operator (Asia/Shanghai); Assistant avatar & voice configured in UI.\n\n"
                "## 2. Priority & Conflict Rule\n"
                "- Conflict rule: MEMORY.md is authoritative over outdated GOAL.md.\n\n"
                "## 3. Cron Schedules & Loops\n"
                "- morning-brief: 0 8 * * * (enabled).\n\n"
                "## 4. Spaces Purpose Map\n"
                "- habit-tracker (ts-spaces/habit-tracker): tracks daily habits in app.db.\n\n"
                "## 5. To-Do Snapshot\n"
                "- Ship muse-backup-kit v1.6 and run blind restore check.\n\n"
                "## 6. OAuth & Credential Rebuild Checklist\n"
                "- Reconnect Google Drive OAuth; restore OPENAI_API_KEY env var.\n"
                f"- Accidental secret: token: {fake_bare_tok}\n",
                encoding="utf-8",
            )

            # 1. Strict mode MUST abort on binary-only or Bearer-only secret
            bin_only_ws = base / "bin-only"
            (bin_only_ws / "your_files").mkdir(parents=True)
            (bin_only_ws / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
            (bin_only_ws / "your_files" / "cache_blob.bin").write_bytes(
                b"\x00\x01Bearer " + fake_bearer.encode("ascii") + b"\x00"
            )
            strict_bin = run_cli(
                BACKUP,
                "--workspace",
                str(bin_only_ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--allow-flat",
                "--execute",
                "--json",
            )
            self.assertEqual(strict_bin.returncode, 2)

            # 2. Empty directory MUST refuse to create fake-success empty backup (exit code 3)
            empty_ws = base / "empty-ws"
            empty_ws.mkdir()
            empty_res = run_cli(
                BACKUP, "--workspace", str(empty_ws), "--output", str(out), "--execute", "--json"
            )
            self.assertEqual(empty_res.returncode, 3)
            self.assertEqual(json.loads(empty_res.stdout)["status"], "aborted_empty_backup")

            # 3. Verify split opt-in zones are independently selectable
            split_res = run_cli(
                DISCOVER, "--workspace", str(ws), "--include", "avatars,research", "--json"
            )
            self.assertEqual(split_res.returncode, 0, split_res.stderr)
            split_inv = json.loads(split_res.stdout)
            self.assertIn("avatars", split_inv["categories"])
            self.assertIn("research", split_inv["categories"])
            self.assertIn("user_data", split_inv["skipped_opt_in_zones"])
            self.assertIn("media", split_inv["skipped_opt_in_zones"])

            # 4. Execute backup with redact mode, --max-file-mb 0.001, and --handover
            b_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--format",
                "zip,dir",
                "--dir-name",
                "v15-snap",
                "--max-file-mb",
                "0.001",
                "--handover",
                str(handover),
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
            )
            self.assertEqual(b_res.returncode, 0, b_res.stderr)
            b_data = json.loads(b_res.stdout)
            self.assertTrue(b_data["self_contained_restore_bundled"])
            self.assertTrue(b_data["handover_included"])
            self.assertEqual(b_data["security"]["quarantined_binary_files"], 1)
            self.assertEqual(len(b_data["summary"]["skipped_oversized_files"]), 1)
            self.assertEqual(
                b_data["summary"]["skipped_oversized_files"][0]["rel_path"],
                "your_files/big_note.md",
            )
            self.assertTrue(any("big_note.md" in w for w in b_data["warnings"]))

            # All 8 text secret types MUST be redacted in MEMORY.md; Chinese placeholder preserved
            snap_dir = out / "v15-snap"
            backed_mem = (snap_dir / "files" / "MEMORY.md").read_text(encoding="utf-8")
            for raw_secret in (
                fake_jwt,
                fake_bearer,
                fake_url_pw,
                fake_cookie,
                fake_bare_tok,
                fake_short_pw,
                fake_zh_pw,
                fake_zh_key,
            ):
                self.assertNotIn(raw_secret, backed_mem, f"Secret leaked in MEMORY.md: {raw_secret}")
            self.assertIn("密码：见密码管理器", backed_mem)
            # Binary secret file MUST be quarantined (not present in backup payload)
            self.assertFalse((snap_dir / "files" / "your_files" / "payload.bin").exists())

            # Handover file present & redacted; bundled tools/restore_muse.py present & runnable!
            backed_ho = (snap_dir / "HANDOVER.md").read_text(encoding="utf-8")
            self.assertIn("MEMORY.md is authoritative", backed_ho)
            self.assertNotIn(fake_bare_tok, backed_ho)
            bundled_restore = snap_dir / "tools" / "restore_muse.py"
            self.assertTrue(bundled_restore.is_file())

            # Run the BUNDLED restore script directly to prove true self-contained restore + drill!
            bundled_drill = run_cli(bundled_restore, "--backup", str(snap_dir), "--drill", "--json")
            self.assertEqual(bundled_drill.returncode, 0, bundled_drill.stderr)
            self.assertEqual(json.loads(bundled_drill.stdout)["status"], "drill_passed")

            # Tampering HANDOVER.md or tools/restore_muse.py MUST fail verification
            (snap_dir / "HANDOVER.md").write_text(backed_ho + "x", encoding="utf-8")
            self.assertEqual(run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only").returncode, 2)
            (snap_dir / "HANDOVER.md").write_text(backed_ho, encoding="utf-8")

            # 5. Same-second zip protection: running twice produces two distinct zip files!
            zip_out = base / "zip-collision"
            r1 = run_cli(BACKUP, "--workspace", str(ws), "--output", str(zip_out), "--format", "zip", "--execute", "--json")
            r2 = run_cli(BACKUP, "--workspace", str(ws), "--output", str(zip_out), "--format", "zip", "--execute", "--json")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            p1 = Path(json.loads(r1.stdout)["artifacts"][0]["path"])
            p2 = Path(json.loads(r2.stdout)["artifacts"][0]["path"])
            self.assertNotEqual(p1, p2)
            self.assertTrue(p1.is_file() and p2.is_file())

    def test_v16_cookie_session_exemptions_dedup_handover_validation_and_flat_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "flat-muse"
            out = base / "out"
            (ws / "your_files").mkdir(parents=True)

            cookie_val = "s3ss10n_FirstCookieValue_998877"
            set_cookie_val = "s3ss10n_SetCookieValue_112233"
            bare_sess_val = "b4r3_SessionTokenValue_445566"
            bearer_val = "b3ar3r_DedupCheckToken_778899"

            (ws / "SOUL.md").write_text("# Soul\nConcise.\n", encoding="utf-8")
            (ws / "MEMORY.md").write_text(
                "# Memory\n"
                f"Cookie: session={cookie_val}\n"
                f"Set-Cookie: session={set_cookie_val}; HttpOnly; Path=/\n"
                f"session={bare_sess_val}\n"
                f"Authorization: Bearer {bearer_val}\n",
                encoding="utf-8",
            )

            # 1. Flat layout in strict mode MUST be rejected (exit 5) unless --allow-flat is passed
            flat_strict = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(out), "--secret-mode", "strict", "--json"
            )
            self.assertEqual(flat_strict.returncode, 5)
            self.assertEqual(json.loads(flat_strict.stdout)["status"], "aborted_flat_layout_in_strict")

            # 2. With --allow-flat, strict mode catches Cookie: session=, Set-Cookie, bare session=, Bearer
            #    AND MUST NOT double-count overlapping rules on the same line (4 lines -> exactly 4 findings!)
            strict_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--allow-flat",
                "--json",
            )
            self.assertEqual(strict_res.returncode, 2)
            s_data = json.loads(strict_res.stdout)
            self.assertEqual(len(s_data["secret_findings"]), 4)
            rules_hit = [f["rule"] for f in s_data["secret_findings"]]
            self.assertEqual(rules_hit.count("BEARER_HEADER"), 1)
            self.assertEqual(rules_hit.count("BEARER_TOKEN"), 0)
            self.assertEqual(rules_hit.count("COOKIE_SESSION"), 2)
            self.assertEqual(rules_hit.count("SESSION_COOKIE_KV"), 1)
            for f in s_data["secret_findings"]:
                self.assertIn("***", f["masked_context"])
                for raw_v in (cookie_val, set_cookie_val, bare_sess_val, bearer_val):
                    self.assertNotIn(raw_v, f["masked_context"])

            # 3. Redact mode redacts all 4 secrets cleanly + warns on flat layout + UTC 'Z' snapshot ID
            red_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--format",
                "zip,dir",
                "--dir-name",
                "redacted-flat",
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
            )
            self.assertEqual(red_res.returncode, 0, red_res.stderr)
            r_data = json.loads(red_res.stdout)
            self.assertTrue(r_data["snapshot_id"].endswith("Z"))
            self.assertTrue(any("Single-layer (flat)" in w for w in r_data["warnings"]))
            backed_mem = (out / "redacted-flat" / "files" / "MEMORY.md").read_text(encoding="utf-8")
            for raw_v in (cookie_val, set_cookie_val, bare_sess_val, bearer_val):
                self.assertNotIn(raw_v, backed_mem)

            # 4. Strict exemptions hardening:
            #    - Source-embedded inline marker & .muse-backup-allowlist.json IGNORED by default!
            #    - External --secret-allowlist with line_sha256 content binding works & emits loud WARNING!
            spec_ws = base / "spec-muse"
            (spec_ws / "your_files").mkdir(parents=True)
            (spec_ws / "workspace" / "custom-skills").mkdir(parents=True)
            (spec_ws / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
            (spec_ws / "MEMORY.md").write_text(
                f"Authorization: Bearer {bearer_val} <!-- muse-backup: allow-secret[BEARER_HEADER] -->\n",
                encoding="utf-8",
            )
            line1 = f"| Cookie | Cookie: session={cookie_val} |"
            line2 = f"| Bearer | Authorization: Bearer {bearer_val} |"
            (spec_ws / "your_files" / "secret-spec.md").write_text(
                f"{line1}\n{line2}\n",
                encoding="utf-8",
            )
            # Drop a source-root allowlist that MUST be ignored unless --trust-source-exemptions is passed
            (spec_ws / ".muse-backup-allowlist.json").write_text(
                json.dumps({"paths": [{"glob": "your_files/secret-spec.md", "reason": "untrusted source"}]}),
                encoding="utf-8",
            )

            # Without --trust-source-exemptions, BOTH inline marker AND source-root allowlist are IGNORED (3 findings!)
            blocked_default = run_cli(
                BACKUP, "--workspace", str(spec_ws), "--output", str(out), "--secret-mode", "strict", "--json"
            )
            self.assertEqual(blocked_default.returncode, 2)
            bd_json = json.loads(blocked_default.stdout)
            self.assertEqual(len(bd_json["secret_findings"]), 3)
            self.assertEqual(len(bd_json["exempted_findings"]), 0)

            # With --trust-source-exemptions, both inline marker & source-root allowlist activate + loud WARNING
            trusted = run_cli(
                BACKUP,
                "--workspace",
                str(spec_ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--trust-source-exemptions",
                "--format",
                "dir",
                "--dir-name",
                "trusted-snap",
                "--execute",
                "--json",
            )
            self.assertEqual(trusted.returncode, 0, trusted.stderr)
            t_json = json.loads(trusted.stdout)
            self.assertEqual(len(t_json["security"]["exempted_findings"]), 3)
            self.assertTrue(any("EXEMPTED" in w for w in t_json["warnings"]))
            # .muse-backup-allowlist.json itself MUST NOT be backed up into files/
            self.assertFalse((out / "trusted-snap" / "files" / ".muse-backup-allowlist.json").exists())

            # External allowlist: bare filename glob 'secret-spec.md' MUST NOT exempt 'your_files/secret-spec.md'
            bare_allow = base / "bare-allow.json"
            bare_allow.write_text(
                json.dumps({"paths": [{"glob": "secret-spec.md", "reason": "bare name"}]}),
                encoding="utf-8",
            )
            bare_res = run_cli(
                BACKUP,
                "--workspace",
                str(spec_ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--secret-allowlist",
                str(bare_allow),
                "--json",
            )
            self.assertEqual(bare_res.returncode, 2)

            # External allowlist with line_sha256 binding: matches exact content, fails if line drifts!
            import hashlib

            line1_sha = hashlib.sha256(line1.strip().encode("utf-8")).hexdigest()[:12]
            line2_sha = hashlib.sha256(line2.strip().encode("utf-8")).hexdigest()[:12]
            ext_allow = base / "ext-allow.json"
            ext_allow.write_text(
                json.dumps(
                    {
                        "path_lines": [
                            {
                                "rel_path": "your_files/secret-spec.md",
                                "lines": [1],
                                "rules": ["COOKIE_SESSION"],
                                "line_sha256": line1_sha,
                                "reason": "pinned line 1",
                            },
                            {
                                "rel_path": "your_files/secret-spec.md",
                                "lines": [2],
                                "rules": ["BEARER_HEADER"],
                                "line_sha256": line2_sha,
                                "reason": "pinned line 2",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            # Reset MEMORY.md to clean text so only secret-spec.md is tested via external allowlist
            (spec_ws / "MEMORY.md").write_text("# Memory\nClean notes.\n", encoding="utf-8")
            pinned_ok = run_cli(
                BACKUP,
                "--workspace",
                str(spec_ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--secret-allowlist",
                str(ext_allow),
                "--json",
            )
            self.assertEqual(pinned_ok.returncode, 0, pinned_ok.stderr)
            self.assertEqual(len(json.loads(pinned_ok.stdout)["security"]["exempted_findings"]), 2)

            # Simulate line drift (replace line 1 with a new real secret) -> line_sha256 rejects exemption!
            (spec_ws / "your_files" / "secret-spec.md").write_text(
                f"| Cookie | Cookie: session=DRIFTED_REAL_SECRET_999 |\n{line2}\n",
                encoding="utf-8",
            )
            drifted_fail = run_cli(
                BACKUP,
                "--workspace",
                str(spec_ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--secret-allowlist",
                str(ext_allow),
                "--json",
            )
            self.assertEqual(drifted_fail.returncode, 2)

            # 5. Multi-secret same-line masked_context MUST mask ALL secrets on that line (zero plaintext leak!)
            multi_ws = base / "multi-secret"
            (multi_ws / "workspace" / "custom-skills").mkdir(parents=True)
            (multi_ws / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
            sec_a = "MultiLineTokenA_99887766"
            sec_b = "MultiLinePassB_55443322"
            (multi_ws / "MEMORY.md").write_text(
                f"token: {sec_a}; password = {sec_b}\n",
                encoding="utf-8",
            )
            multi_cli = run_cli(
                BACKUP, "--workspace", str(multi_ws), "--output", str(out), "--secret-mode", "strict"
            )
            self.assertEqual(multi_cli.returncode, 2)
            self.assertNotIn(sec_a, multi_cli.stdout)
            self.assertNotIn(sec_b, multi_cli.stdout)
            multi_json = run_cli(
                BACKUP, "--workspace", str(multi_ws), "--output", str(out), "--secret-mode", "strict", "--json"
            )
            self.assertEqual(multi_json.returncode, 2)
            self.assertNotIn(sec_a, multi_json.stdout)
            self.assertNotIn(sec_b, multi_json.stdout)

            # 6. HANDOVER.md substantive validation + restore writes HANDOVER.md to target root
            keyword_stuffed = base / "fake-handover.md"
            keyword_stuffed.write_text(
                "identity priority conflict cron spaces todo oauth " * 4 + "\n",
                encoding="utf-8",
            )
            ks_res = run_cli(
                BACKUP,
                "--workspace",
                str(multi_ws),
                "--output",
                str(out),
                "--handover",
                str(keyword_stuffed),
                "--json",
            )
            self.assertEqual(ks_res.returncode, 4)
            self.assertEqual(json.loads(ks_res.stdout)["status"], "aborted_invalid_handover")

            # Clean real handover -> backup -> restore MUST write <target>/HANDOVER.md!
            (multi_ws / "MEMORY.md").write_text("# Memory\nClean.\n", encoding="utf-8")
            real_ho = base / "real-handover.md"
            real_ho.write_text(
                "# Muse Runtime Handover\n\n"
                "## Identity & Avatar\n"
                "Preferred operator name is Alex (Asia/Shanghai), assistant voice set in Muse UI.\n\n"
                "## Priority & Conflict Rule\n"
                "When older GOAL.md conflicts with MEMORY.md, treat MEMORY.md as authoritative.\n\n"
                "## Cron Schedules\n"
                "morning-brief runs daily at 08:00 Asia/Shanghai and posts to inbox.\n\n"
                "## Spaces Purpose\n"
                "habit-tracker tracks daily check-ins inside app.db (not in core backup).\n\n"
                "## To-Do Snapshot\n"
                "Finish v1.7 release and run real restore verification.\n\n"
                "## OAuth & Credentials\n"
                "Reconnect Google Drive and Gmail OAuth; restore API keys from vault.\n",
                encoding="utf-8",
            )
            ho_bak = run_cli(
                BACKUP,
                "--workspace",
                str(multi_ws),
                "--output",
                str(out),
                "--format",
                "zip",
                "--handover",
                str(real_ho),
                "--require-handover",
                "--execute",
                "--json",
            )
            self.assertEqual(ho_bak.returncode, 0, ho_bak.stderr)
            ho_bak_data = json.loads(ho_bak.stdout)
            self.assertTrue(ho_bak_data["handover_validation"]["valid"])
            ho_zip = Path(ho_bak_data["artifacts"][0]["path"])
            self.assertTrue(ho_zip.name.endswith("Z.zip"))

            restored_home = base / "restored-with-handover"
            ho_res = run_cli(
                RESTORE, "--backup", str(ho_zip), "--target", str(restored_home), "--execute", "--json"
            )
            self.assertEqual(ho_res.returncode, 0, ho_res.stderr)
            ho_res_data = json.loads(ho_res.stdout)
            self.assertEqual(ho_res_data["handover_restore_action"], "create")
            self.assertTrue((restored_home / "HANDOVER.md").is_file())
            self.assertIn("MEMORY.md as authoritative", (restored_home / "HANDOVER.md").read_text(encoding="utf-8"))

    def test_v18_inventory_scanner_inline_scope_handover_strict_line_sha_filename_and_alignment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            hatch = base / "hatch-v18"
            out = base / "out"
            (hatch / "workspace" / "custom-skills").mkdir(parents=True)
            (hatch / "workspace" / "cron.d").mkdir(parents=True)
            (hatch / "workspace" / "ts-spaces" / "leaky-space" / "out").mkdir(parents=True)
            (hatch / "workspace" / "ts-spaces" / "pkg-space").mkdir(parents=True)
            (hatch / "avatars" / "v2").mkdir(parents=True)
            (hatch / "your_files").mkdir(parents=True)

            # Synthetic secrets spanning all 8 classes tested in v4 audit
            s_bearer = "b3ar3r_InvLeakToken_998877"
            s_jwt = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiI5ODc2NTQzMjEifQ." + "XyzAbcDef1234567890_sigValue"
            s_urlpw = "UrlInvPass9988"
            s_cookie = "c00k1e_InvSessValue_112233"
            s_zhpw = "ZhInvPass2026"
            s_shortpw = "InvPwd1234"
            s_slack = "xoxb-" + "123456789012-123456789012-AbCdEfGhIjKlMnOp"
            s_gh = FAKE_GH_TOKEN

            (hatch / "SOUL.md").write_text("# Soul\nSafe.\n", encoding="utf-8")
            (hatch / "MEMORY.md").write_text("# Memory\nSafe.\n", encoding="utf-8")

            # 1. Put secrets inside EXCLUDED Space README.md (line 1) & package.json description,
            #    AND inside core cron.d/ preview lines!
            (hatch / "workspace" / "ts-spaces" / "leaky-space" / "README.md").write_text(
                f"# Space Bearer {s_bearer} | {s_jwt} | postgres://u:{s_urlpw}@h/db | "
                f"Cookie: session={s_cookie} | 密码：{s_zhpw} | password={s_shortpw} | {s_slack} | {s_gh}\n",
                encoding="utf-8",
            )
            (hatch / "workspace" / "ts-spaces" / "pkg-space" / "package.json").write_text(
                json.dumps({"name": "pkg-space", "description": f"Uses Cookie: session={s_cookie} and 密码：{s_zhpw}"}),
                encoding="utf-8",
            )
            # Primary DB + WAL/SHM sidecars + build copy inside out/
            (hatch / "workspace" / "ts-spaces" / "leaky-space" / "app.db").write_text("db", encoding="utf-8")
            (hatch / "workspace" / "ts-spaces" / "leaky-space" / "app.db-wal").write_text("wal", encoding="utf-8")
            (hatch / "workspace" / "ts-spaces" / "leaky-space" / "app.db-shm").write_text("shm", encoding="utf-8")
            (hatch / "workspace" / "ts-spaces" / "leaky-space" / "out" / "app.db").write_text("build-copy", encoding="utf-8")

            # Cron file with secrets in preview AND UUID environment identifiers
            (hatch / "workspace" / "cron.d" / "daily.cron").write_text(
                f"0 8 * * * curl -H 'Authorization: Bearer {s_bearer}' --job 11111111-2222-3333-4444-555555555555\n"
                f"0 9 * * * run postgres://u:{s_urlpw}@h/db {s_slack} Cookie: session={s_cookie} "
                f"密码：{s_zhpw} password={s_shortpw} {s_jwt} aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n",
                encoding="utf-8",
            )

            # Avatars inside avatars/ WITHOUT 'avatar' in filename
            (hatch / "avatars" / "muse_smile.png").write_text("png1", encoding="utf-8")
            (hatch / "avatars" / "v2" / "happy.webp").write_text("webp2", encoding="utf-8")

            all_8 = (s_bearer, s_jwt, s_urlpw, s_cookie, s_zhpw, s_shortpw, s_slack, s_gh)

            # A) Standalone inventory_runtime.py --json MUST have ZERO plaintext across all 8 types
            #    AND align avatars/ + deduplicate DB WAL/SHM & build copies + count cron UUIDs!
            inv_res = run_cli(INVENTORY, "--workspace", str(hatch), "--json")
            self.assertEqual(inv_res.returncode, 0, inv_res.stderr)
            for raw_s in all_8:
                self.assertNotIn(raw_s, inv_res.stdout, f"Inventory leaked secret: {raw_s}")
            inv_data = json.loads(inv_res.stdout)
            av_paths = {a["rel_path"] for a in inv_data["avatar_assets"]}
            self.assertIn("avatars/muse_smile.png", av_paths)
            self.assertIn("avatars/v2/happy.webp", av_paths)
            leaky_sp = next(sp for sp in inv_data["spaces"] if sp["name"] == "leaky-space")
            self.assertEqual(len(leaky_sp["databases"]), 1)
            self.assertTrue(leaky_sp["databases"][0]["has_wal_or_shm"])
            self.assertEqual(leaky_sp["databases"][0]["sidecars"], 2)
            self.assertEqual(inv_data["cron_and_routines"]["uuid_identifier_refs"]["count"], 2)
            self.assertEqual(inv_data["cron_and_routines"]["uuid_identifier_refs"]["files"], 1)

            # B) backup_muse.py --profile core --secret-mode strict MUST ABORT (exit 2) even if cron.d is clean
            #    when excluded Space README/package.json purpose has secrets!
            (hatch / "workspace" / "cron.d" / "daily.cron").write_text(
                "0 8 * * * echo ok --job 11111111-2222-3333-4444-555555555555\n",
                encoding="utf-8",
            )
            strict_inv = run_cli(
                BACKUP, "--workspace", str(hatch), "--output", str(out), "--profile", "core", "--secret-mode", "strict", "--json"
            )
            self.assertEqual(strict_inv.returncode, 2)
            for raw_s in all_8:
                self.assertNotIn(raw_s, strict_inv.stdout, f"Strict abort leaked inventory secret: {raw_s}")
            s_inv_data = json.loads(strict_inv.stdout)
            self.assertTrue(any(f["category"] == "state_inventory" for f in s_inv_data["secret_findings"]))

            # C) backup_muse.py --profile core --secret-mode redact --execute MUST redact ALL 8 types
            #    in BOTH STATE_INVENTORY.json AND RESTORE_NOTE.md + emit inventory & UUID warnings!
            red_inv = run_cli(
                BACKUP,
                "--workspace",
                str(hatch),
                "--output",
                str(out),
                "--profile",
                "core",
                "--format",
                "dir",
                "--dir-name",
                "inv-redacted",
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
            )
            self.assertEqual(red_inv.returncode, 0, red_inv.stderr)
            r_inv_data = json.loads(red_inv.stdout)
            self.assertTrue(any("STATE_INVENTORY.json" in w for w in r_inv_data["warnings"]))
            self.assertTrue(any("UUID-like" in w for w in r_inv_data["warnings"]))
            snap_inv_dir = out / "inv-redacted"
            state_txt = (snap_inv_dir / "STATE_INVENTORY.json").read_text(encoding="utf-8")
            note_txt = (snap_inv_dir / "RESTORE_NOTE.md").read_text(encoding="utf-8")
            for raw_s in all_8:
                self.assertNotIn(raw_s, state_txt, f"STATE_INVENTORY.json leaked: {raw_s}")
                self.assertNotIn(raw_s, note_txt, f"RESTORE_NOTE.md leaked: {raw_s}")

            # 2. Inline scoped exemption MUST NOT downgrade to whole-line exemption!
            scope_ws = base / "scope-ws"
            (scope_ws / "workspace" / "custom-skills").mkdir(parents=True)
            (scope_ws / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
            sibling_pw = "SiblingSecretPass_8877"
            (scope_ws / "MEMORY.md").write_text(
                f"Authorization: Bearer {s_bearer}; password = {sibling_pw} <!-- muse-backup: allow-secret[BEARER_HEADER] -->\n",
                encoding="utf-8",
            )
            scoped_cli = run_cli(
                BACKUP,
                "--workspace",
                str(scope_ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--trust-source-exemptions",
            )
            self.assertEqual(scoped_cli.returncode, 2, "Sibling password MUST NOT be exempted by allow-secret[BEARER_HEADER]!")
            self.assertIn("PASSWORD_ASSIGNMENT", scoped_cli.stdout)
            self.assertIn("EXEMPTED", scoped_cli.stdout, "Strict abort CLI output must list exempted findings too")
            self.assertNotIn(s_bearer, scoped_cli.stdout)
            self.assertNotIn(sibling_pw, scoped_cli.stdout)

            # Empty/malformed brackets MUST fail closed (never act as whole-line exemption)
            (scope_ws / "MEMORY.md").write_text(
                f"password = {sibling_pw} <!-- muse-backup: allow-secret[] -->\n"
                f"password = {s_shortpw} <!-- muse-backup: allow-secret[UNCLOSED -->\n",
                encoding="utf-8",
            )
            malformed_res = run_cli(
                BACKUP,
                "--workspace",
                str(scope_ws),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--trust-source-exemptions",
                "--json",
            )
            self.assertEqual(malformed_res.returncode, 2)
            self.assertEqual(len(json.loads(malformed_res.stdout)["secret_findings"]), 2)

            # 3. HANDOVER.md: 1 heading MUST only count for 1 section, AND --require-handover aborts on invalid!
            (scope_ws / "MEMORY.md").write_text("# Memory\nClean.\n", encoding="utf-8")
            stuffed_ho = base / "stuffed-handover.md"
            stuffed_ho.write_text(
                "## Identity Priority Conflict Cron Spaces Todo OAuth Credentials\n"
                "This single heading mentions MEMORY.md and tries to stuff all six required sections into one block.\n",
                encoding="utf-8",
            )
            stuffed_res = run_cli(
                BACKUP,
                "--workspace",
                str(scope_ws),
                "--output",
                str(out),
                "--handover",
                str(stuffed_ho),
                "--require-handover",
                "--json",
            )
            self.assertEqual(stuffed_res.returncode, 4)
            st_ho_data = json.loads(stuffed_res.stdout)
            self.assertEqual(len(st_ho_data["handover_validation"]["covered_sections"]), 1)
            self.assertEqual(len(st_ho_data["handover_validation"]["missing_sections"]), 5)

            # Filler repetition in a section MUST fail --require-handover
            filler_ho = base / "filler-handover.md"
            filler_ho.write_text(
                "## Identity & Avatar\nPreferred operator Alex (Asia/Shanghai), UI avatar configured.\n\n"
                "## Priority & Conflict Rule\nMEMORY.md is authoritative over outdated GOAL.md.\n\n"
                "## Cron Schedules\nmorning-brief runs daily at 08:00 Asia/Shanghai.\n\n"
                "## Spaces Purpose\nhabit-tracker stores check-ins inside app.db.\n\n"
                "## To-Do Snapshot\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\n"
                "## OAuth & Credentials\nReconnect Google Drive OAuth and restore env keys.\n",
                encoding="utf-8",
            )
            filler_res = run_cli(
                BACKUP,
                "--workspace",
                str(scope_ws),
                "--output",
                str(out),
                "--handover",
                str(filler_ho),
                "--require-handover",
                "--json",
            )
            self.assertEqual(filler_res.returncode, 4)
            self.assertIn("todo_snapshot", json.loads(filler_res.stdout)["handover_validation"]["thin_sections"])

            # 4. line_sha256 MUST be required and >= 12 hex chars in path_lines
            bad_allow_missing = base / "bad-allow-missing.json"
            bad_allow_missing.write_text(
                json.dumps({"path_lines": [{"rel_path": "MEMORY.md", "lines": [1], "reason": "no sha"}]}),
                encoding="utf-8",
            )
            self.assertEqual(
                run_cli(BACKUP, "--workspace", str(scope_ws), "--output", str(out), "--secret-allowlist", str(bad_allow_missing)).returncode,
                1,
            )
            bad_allow_short = base / "bad-allow-short.json"
            bad_allow_short.write_text(
                json.dumps({"path_lines": [{"rel_path": "MEMORY.md", "lines": [1], "line_sha256": "abcd", "reason": "too short"}]}),
                encoding="utf-8",
            )
            self.assertEqual(
                run_cli(BACKUP, "--workspace", str(scope_ws), "--output", str(out), "--secret-allowlist", str(bad_allow_short)).returncode,
                1,
            )

            # 5. Overlapping span union masking (zero unmasked tail in both strict context & redact output!)
            ov_ws = base / "overlap-ws"
            (ov_ws / "workspace" / "custom-skills").mkdir(parents=True)
            (ov_ws / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
            tail_secret = "TailShouldNeverLeak999"
            # Bearer token containing a session=... tail inside overlapping regexes
            (ov_ws / "MEMORY.md").write_text(
                f"Authorization: Bearer {s_gh}_{tail_secret}\n",
                encoding="utf-8",
            )
            ov_strict = run_cli(
                BACKUP, "--workspace", str(ov_ws), "--output", str(out), "--secret-mode", "strict", "--json"
            )
            self.assertEqual(ov_strict.returncode, 2)
            self.assertNotIn(s_gh, ov_strict.stdout)
            self.assertNotIn(tail_secret, ov_strict.stdout)

            ov_redact = run_cli(
                BACKUP,
                "--workspace",
                str(ov_ws),
                "--output",
                str(out),
                "--format",
                "dir",
                "--dir-name",
                "overlap-redacted",
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
            )
            self.assertEqual(ov_redact.returncode, 0, ov_redact.stderr)
            ov_backed = (out / "overlap-redacted" / "files" / "MEMORY.md").read_text(encoding="utf-8")
            self.assertNotIn(s_gh, ov_backed)
            self.assertNotIn(tail_secret, ov_backed)

            # 6. Filename secret scanning (strict aborts with masked name; redact quarantines with zero raw token!)
            fn_ws = base / "fn-ws"
            (fn_ws / "workspace" / "custom-skills").mkdir(parents=True)
            (fn_ws / "your_files").mkdir(parents=True)
            (fn_ws / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
            (fn_ws / "your_files" / f"notes_{s_gh}.md").write_text("# Clean body\n", encoding="utf-8")

            fn_strict = run_cli(
                BACKUP, "--workspace", str(fn_ws), "--output", str(out), "--secret-mode", "strict", "--json"
            )
            self.assertEqual(fn_strict.returncode, 2)
            self.assertNotIn(s_gh, fn_strict.stdout)

            fn_redact = run_cli(
                BACKUP,
                "--workspace",
                str(fn_ws),
                "--output",
                str(out),
                "--format",
                "dir",
                "--dir-name",
                "fn-redacted",
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
            )
            self.assertEqual(fn_redact.returncode, 0, fn_redact.stderr)
            fn_r_data = json.loads(fn_redact.stdout)
            self.assertEqual(fn_r_data["security"]["quarantined_secret_filename_files"], 1)
            self.assertNotIn(s_gh, fn_redact.stdout)
            self.assertNotIn(s_gh, (out / "fn-redacted" / "MANIFEST.json").read_text(encoding="utf-8"))
            self.assertFalse((out / "fn-redacted" / "files" / "your_files" / f"notes_{s_gh}.md").exists())

    def test_v19_aws_compound_labels_restore_note_hash_strict_verify_and_archived_cron_uuids(self) -> None:
        import io
        import tarfile
        import zipfile

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "hatch-v19"
            out = base / "out"
            (ws / "workspace" / "custom-skills").mkdir(parents=True)
            (ws / "workspace" / "cron.d" / "archive").mkdir(parents=True)
            (ws / "workspace" / "cron.d" / "backups").mkdir(parents=True)
            (ws / "memory" / "archive").mkdir(parents=True)
            (ws / "your_files").mkdir(parents=True)

            # Synthetic secrets testing aws_secret_access_key + compound full-name labels + JSON quotes
            s_aws_sec = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210"
            s_aws_sts = "ASIA" + "IOSFODNN7ABCDEFG"
            s_aliyun = "Al1yunSecr3tK3yValue998877"
            s_oai_generic = "oai_generic_998877665544"
            s_pg_pw = "PgSuperPass2026!"
            s_cf_tok = "cf_tok_9988776655443322"
            s_webhook = "whsec_9988776655443322"
            s_json_aws = "JsonAwsSecr3tValue/998877665544"
            s_json_pw = "JsonDbPass2026!"
            s_npm = "npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"

            (ws / "SOUL.md").write_text("# Soul\nDirect.\n", encoding="utf-8")
            (ws / "MEMORY.md").write_text(
                "# Memory\n"
                f"aws_secret_access_key = {s_aws_sec}\n"
                f"aws_access_key_id = {s_aws_sts}\n"
                f"aliyun_access_key_secret: {s_aliyun}\n"
                f"OPENAI_API_KEY={s_oai_generic}\n"
                f"POSTGRES_PASSWORD={s_pg_pw}\n"
                f"CLOUDFLARE_API_TOKEN={s_cf_tok}\n"
                f"STRIPE_WEBHOOK_SECRET={s_webhook}\n"
                f'{{"aws_secret_access_key": "{s_json_aws}", "database_password": "{s_json_pw}"}}\n'
                f"registry_auth = {s_npm}\n",
                encoding="utf-8",
            )
            # Negative samples (MUST produce 0 false positives!)
            (ws / "your_files" / "safe-config.json").write_text(
                json.dumps(
                    {
                        "secret_mode": "redact",
                        "password": "disabled",
                        "max_tokens": "123456789012",
                        "api_key_name": "OPENAI_API_KEY",
                        "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockPublicKeyOnly",
                    }
                ),
                encoding="utf-8",
            )

            all_v19_secrets = (
                s_aws_sec,
                s_aws_sts,
                s_aliyun,
                s_oai_generic,
                s_pg_pw,
                s_cf_tok,
                s_webhook,
                s_json_aws,
                s_json_pw,
                s_npm,
            )

            # 1. Strict mode MUST catch ALL compound full-name secrets (including aws_secret_access_key & JSON quotes)
            strict_res = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(out), "--secret-mode", "strict", "--json"
            )
            self.assertEqual(strict_res.returncode, 2)
            s_data = json.loads(strict_res.stdout)
            self.assertGreaterEqual(len(s_data["secret_findings"]), 10)
            for raw_s in all_v19_secrets:
                self.assertNotIn(raw_s, strict_res.stdout, f"Strict output leaked: {raw_s}")
            # Safe negative config MUST NOT appear in findings
            self.assertFalse(any(f["rel_path"].endswith("safe-config.json") for f in s_data["secret_findings"]))

            # Redact mode MUST redact all 10 secrets cleanly
            red_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--format",
                "dir",
                "--dir-name",
                "v19-redacted",
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
            )
            self.assertEqual(red_res.returncode, 0, red_res.stderr)
            backed_mem = (out / "v19-redacted" / "files" / "MEMORY.md").read_text(encoding="utf-8")
            for raw_s in all_v19_secrets:
                self.assertNotIn(raw_s, backed_mem, f"Redacted MEMORY.md leaked: {raw_s}")

            # 2. Clean workspace with active + archived cron UUIDs across multiple dirs
            (ws / "MEMORY.md").write_text("# Memory\nClean.\n", encoding="utf-8")
            (ws / "workspace" / "cron.d" / "active.cron").write_text(
                "0 8 * * * run --job 11111111-1111-1111-1111-111111111111\n", encoding="utf-8"
            )
            (ws / "workspace" / "cron.d" / "archive" / "old.cron").write_text(
                "0 9 * * * run --job 22222222-2222-2222-2222-222222222222\n", encoding="utf-8"
            )
            (ws / "workspace" / "cron.d" / "backups" / "bak.cron").write_text(
                "0 10 * * * run --job 33333333-3333-3333-3333-333333333333\n", encoding="utf-8"
            )
            (ws / "memory" / "archive" / "cron-history.md").write_text(
                "# Archived Cron Definitions\n"
                "- Old job A: 44444444-4444-4444-4444-444444444444\n"
                "- Old job B: 55555555-5555-5555-5555-555555555555\n",
                encoding="utf-8",
            )
            (ws / "your_files" / "old-schedules.json").write_text(
                json.dumps({"archived_job_id": "66666666-6666-6666-6666-666666666666", "schedule": "0 7 * * *"}),
                encoding="utf-8",
            )

            clean_bak = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--format",
                "zip,tar.gz,dir",
                "--dir-name",
                "v19-clean",
                "--secret-mode",
                "strict",
                "--execute",
                "--json",
            )
            self.assertEqual(clean_bak.returncode, 0, clean_bak.stderr)
            cb_data = json.loads(clean_bak.stdout)
            # Expanded UUID warning MUST capture ALL 6 UUIDs across ALL 5 files (active + archived)!
            self.assertEqual(cb_data["summary"]["cron_uuid_refs"]["count"], 6)
            self.assertEqual(cb_data["summary"]["cron_uuid_refs"]["files"], 5)
            self.assertTrue(any("6 UUID-like" in w and "5 cron/archived" in w for w in cb_data["warnings"]))

            artifacts = {a["format"]: Path(a["path"]) for a in cb_data["artifacts"]}
            snap_dir = artifacts["dir"]
            snap_zip = artifacts["zip"]
            snap_tar = artifacts["tar.gz"]

            # 3. RESTORE_NOTE.md SHA-256 MUST be in MANIFEST.json; tamper & delete MUST fail verify & drill!
            manifest = json.loads((snap_dir / "MANIFEST.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest.get("restore_note_sha256"))
            v_ok = run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json")
            self.assertEqual(v_ok.returncode, 0, v_ok.stderr)
            self.assertIn("RESTORE_NOTE.md", json.loads(v_ok.stdout)["verified_extras"])

            orig_note = (snap_dir / "RESTORE_NOTE.md").read_bytes()
            (snap_dir / "RESTORE_NOTE.md").write_bytes(orig_note + b"\ntampered")
            self.assertEqual(run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only").returncode, 2)
            self.assertEqual(run_cli(RESTORE, "--backup", str(snap_dir), "--drill").returncode, 2)

            (snap_dir / "RESTORE_NOTE.md").unlink()
            self.assertEqual(run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only").returncode, 2)
            (snap_dir / "RESTORE_NOTE.md").write_bytes(orig_note)
            self.assertEqual(run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only").returncode, 0)

            # 4. verify_backup MUST reject unregistered root files, traversal (../), absolute (/), backslash, symlinks!
            # 4a) Extra root file in dir backup
            (snap_dir / "unlisted-root.txt").write_text("sneaky", encoding="utf-8")
            v_root_dir = run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json")
            self.assertEqual(v_root_dir.returncode, 2)
            self.assertTrue(any("unregistered" in e.lower() for e in json.loads(v_root_dir.stdout)["errors"]))
            (snap_dir / "unlisted-root.txt").unlink()

            # 4b) Unlisted HANDOVER.md when manifest has handover_sha256=None
            (snap_dir / "HANDOVER.md").write_text("injected handover", encoding="utf-8")
            self.assertEqual(run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only").returncode, 2)
            (snap_dir / "HANDOVER.md").unlink()

            # 4c) Poisoned ZIPs: root extra, ../escape.txt, /etc/evil.txt, backslash
            def clone_zip_with(extra_name: str, extra_data: bytes = b"evil") -> Path:
                dst = base / f"poison-{abs(hash(extra_name))}.zip"
                with zipfile.ZipFile(snap_zip, "r") as zin, zipfile.ZipFile(dst, "w") as zout:
                    for info in zin.infolist():
                        zout.writestr(info, zin.read(info))
                    zout.writestr(extra_name, extra_data)
                return dst

            for bad_entry in (
                "sneaky-root.txt",
                "tools/backdoor.py",
                "../escape.txt",
                "/etc/evil.txt",
                "files\\backslash.txt",
            ):
                pz = clone_zip_with(bad_entry)
                res_pz = run_cli(RESTORE, "--backup", str(pz), "--verify-only", "--json")
                self.assertEqual(res_pz.returncode, 2, f"verify MUST reject zip entry {bad_entry!r}")

            # 4d) Poisoned TAR.GZ with ../escape.txt, /etc/passwd, and symlink member
            for mode_name, make_member in (
                ("traversal", lambda: (tarfile.TarInfo("../escape.txt"), b"x")),
                ("absolute", lambda: (tarfile.TarInfo("/etc/evil.txt"), b"x")),
                ("symlink", lambda: (self._make_tar_symlink("files/link.md", "/etc/passwd"), None)),
            ):
                ptar = base / f"poison-{mode_name}.tar.gz"
                with tarfile.open(snap_tar, "r:gz") as tin, tarfile.open(ptar, "w:gz") as tout:
                    for m in tin.getmembers():
                        fobj = tin.extractfile(m)
                        tout.addfile(m, fobj)
                    bad_ti, bad_bytes = make_member()
                    if bad_bytes is not None:
                        bad_ti.size = len(bad_bytes)
                        tout.addfile(bad_ti, io.BytesIO(bad_bytes))
                    else:
                        tout.addfile(bad_ti)
                res_pt = run_cli(RESTORE, "--backup", str(ptar), "--verify-only", "--json")
                self.assertEqual(res_pt.returncode, 2, f"verify MUST reject tar {mode_name}")

    @staticmethod
    def _make_tar_symlink(name: str, target: str):
        import tarfile

        ti = tarfile.TarInfo(name)
        ti.type = tarfile.SYMTYPE
        ti.linkname = target
        return ti

    def test_v111_expect_sha256_spaces_data_warning_and_handover_anchors(self) -> None:
        import hashlib
        import zipfile

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "hatch-v111"
            out = base / "out"
            (ws / "workspace" / "custom-skills").mkdir(parents=True)
            (ws / "workspace" / "ts-spaces" / "habit-tracker").mkdir(parents=True)
            (ws / "SOUL.md").write_text("# Soul\nConcise.\n", encoding="utf-8")
            (ws / "MEMORY.md").write_text("# Memory\nBaseline v1.11.\n", encoding="utf-8")
            (ws / "workspace" / "ts-spaces" / "habit-tracker" / "app.db").write_text("SQLite mock", encoding="utf-8")

            # 1. Backup with --include spaces_data emits explicit app.db warning + out-of-band SHA-256
            bak_cli = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--profile",
                "core",
                "--include",
                "spaces_data",
                "--format",
                "zip,dir",
                "--dir-name",
                "v111-snap",
                "--secret-mode",
                "strict",
                "--execute",
            )
            self.assertEqual(bak_cli.returncode, 0, bak_cli.stderr)
            self.assertIn("SHA-256", bak_cli.stdout)
            self.assertIn("--expect-sha256", bak_cli.stdout)
            self.assertIn("spaces_data", bak_cli.stdout)

            bak_j = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--profile",
                "core",
                "--include",
                "spaces_data",
                "--format",
                "zip,dir",
                "--dir-name",
                "v111-snap-j",
                "--secret-mode",
                "strict",
                "--execute",
                "--json",
            )
            self.assertEqual(bak_j.returncode, 0, bak_j.stderr)
            b_data = json.loads(bak_j.stdout)
            self.assertTrue(any("spaces_data" in w and "app.db" in w for w in b_data["warnings"]))

            arts = {a["format"]: a for a in b_data["artifacts"]}
            zip_path = Path(arts["zip"]["path"])
            zip_sha = arts["zip"]["sha256"]
            dir_path = Path(arts["dir"]["path"])
            dir_sha = arts["dir"]["sha256"]

            # Archive SHA-256 MUST equal standard file sha256sum
            self.assertEqual(zip_sha, hashlib.sha256(zip_path.read_bytes()).hexdigest())
            self.assertIn("spaces_data", (dir_path / "RESTORE_NOTE.md").read_text(encoding="utf-8"))

            # Verify & drill with matching --expect-sha256 (including sha256: prefix & uppercase)
            v_ok = run_cli(
                RESTORE,
                "--backup",
                str(zip_path),
                "--verify-only",
                "--expect-sha256",
                f"sha256:{zip_sha.upper()}",
                "--json",
            )
            self.assertEqual(v_ok.returncode, 0, v_ok.stderr)
            self.assertTrue(json.loads(v_ok.stdout)["artifact_sha256_matched"])

            dr_ok = run_cli(
                RESTORE,
                "--backup",
                str(dir_path),
                "--drill",
                "--expect-sha256",
                dir_sha,
                "--json",
            )
            self.assertEqual(dr_ok.returncode, 0, dr_ok.stderr)
            self.assertTrue(json.loads(dr_ok.stdout)["artifact_sha256_matched"])

            # Malformed --expect-sha256 returns exit code 1
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(zip_path), "--verify-only", "--expect-sha256", "not-hex").returncode,
                1,
            )

            # 2. Simultaneous payload + MANIFEST.json tamper (D20!) IS caught by --expect-sha256!
            new_soul = b"# Simultaneously Tampered Soul\n"
            (dir_path / "files" / "SOUL.md").write_bytes(new_soul)
            m = json.loads((dir_path / "MANIFEST.json").read_text(encoding="utf-8"))
            for ent in m["files"]:
                if ent["rel_path"] == "SOUL.md":
                    ent["sha256"] = hashlib.sha256(new_soul).hexdigest()
                    ent["size"] = len(new_soul)
            (dir_path / "MANIFEST.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")

            # Without --expect-sha256: unsigned design boundary passes
            self.assertEqual(run_cli(RESTORE, "--backup", str(dir_path), "--verify-only").returncode, 0)
            # With --expect-sha256: CAUGHT immediately (exit code 2)!
            v_tamper = run_cli(
                RESTORE,
                "--backup",
                str(dir_path),
                "--verify-only",
                "--expect-sha256",
                dir_sha,
                "--json",
            )
            self.assertEqual(v_tamper.returncode, 2)
            vt_data = json.loads(v_tamper.stdout)
            self.assertFalse(vt_data["artifact_sha256_matched"])
            self.assertTrue(any("Artifact SHA-256 mismatch" in e for e in vt_data["errors"]))

            # Same simultaneous tamper on ZIP archive
            tampered_zip = base / "simultaneous-tamper.zip"
            with zipfile.ZipFile(zip_path, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
                for info in zin.infolist():
                    if info.filename == "files/SOUL.md":
                        zout.writestr(info, new_soul)
                    elif info.filename == "MANIFEST.json":
                        zm = json.loads(zin.read(info).decode("utf-8"))
                        for ent in zm["files"]:
                            if ent["rel_path"] == "SOUL.md":
                                ent["sha256"] = hashlib.sha256(new_soul).hexdigest()
                                ent["size"] = len(new_soul)
                        zout.writestr(info, (json.dumps(zm, indent=2) + "\n").encode("utf-8"))
                    else:
                        zout.writestr(info, zin.read(info))
            self.assertEqual(run_cli(RESTORE, "--backup", str(tampered_zip), "--verify-only").returncode, 0)
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(tampered_zip), "--verify-only", "--expect-sha256", zip_sha).returncode,
                2,
            )

            # 3. HANDOVER.md verifiable anchor check (rejects anchorless prose filler; accepts v1.11 8-section template + explicit '无')
            anchorless_ho = base / "anchorless-handover.md"
            anchorless_ho.write_text(
                "## Identity & Avatar\nOperator Alex (Asia/Shanghai); avatar configured in Muse UI.\n\n"
                "## Priority & Conflict Rule\nWhen older GOAL.md conflicts with MEMORY.md, treat MEMORY.md as authoritative.\n\n"
                "## Cron Schedules\nmorning.cron runs daily at 08:00 Asia/Shanghai.\n\n"
                "## Spaces Purpose\nhabit-tracker tracks daily check-ins in app.db.\n\n"
                "## 待办权威源\n这个部分目前就是随便写一段凑字数的废话而已没有任何具体信息可以核对\n\n"
                "## OAuth & Credentials\nReconnect Google Drive OAuth and restore env keys.\n",
                encoding="utf-8",
            )
            ho_bad = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--handover",
                str(anchorless_ho),
                "--require-handover",
                "--json",
            )
            self.assertEqual(ho_bad.returncode, 4)
            hb_data = json.loads(ho_bad.stdout)
            self.assertIn("todo_snapshot", hb_data["handover_validation"]["missing_anchor_sections"])

            full_v111_ho = base / "v111-handover.md"
            full_v111_ho.write_text(
                "# Muse Runtime Handover\n\n"
                "## 1. Identity & Avatar\nOperator Alex (Asia/Shanghai); persona in `SOUL.md`.\n\n"
                "## 2. 原物清单\n无（头像与语音仅配置在 Muse UI，无本地原物文件）。\n\n"
                "## 3. Priority & Conflict Rule\nTreat `MEMORY.md` as authoritative over older `goals/` notes.\n\n"
                "## 4. Cron Schedules\n`workspace/cron.d/morning.cron` runs daily at 08:00 Asia/Shanghai.\n\n"
                "## 5. Spaces Purpose\n`habit-tracker` (`workspace/ts-spaces/habit-tracker/app.db`) tracks daily streaks.\n\n"
                "## 6. 待办权威源\n权威源为 `goals/2026-q4.md`，快照时间 2026-12-12 08:00，预计 24h 后需重新核对。\n\n"
                "## 7. OAuth & Credentials\nReconnect Google Drive & Notion OAuth; restore `OPENAI_API_KEY` from vault.\n\n"
                "## 8. 现查清单\n迁移后现查 `:3000` 服务状态并验证 Google Drive OAuth 连接可用。\n",
                encoding="utf-8",
            )
            ho_ok = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--handover",
                str(full_v111_ho),
                "--require-handover",
                "--json",
            )
            self.assertEqual(ho_ok.returncode, 0, ho_ok.stderr)
            hv = json.loads(ho_ok.stdout)["handover_validation"]
            self.assertTrue(hv["valid"])
            self.assertEqual(hv["missing_anchor_sections"], [])
            self.assertIn("original_assets", hv["v111_sections_present"])
            self.assertIn("live_check_checklist", hv["v111_sections_present"])

    def test_v112_bare_crontab_uuids_auto_drill_collision_and_oversized_gates(self) -> None:
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        import backup_muse

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "hatch-v112"
            out = base / "out"
            (ws / "workspace" / "custom-skills").mkdir(parents=True)
            (ws / "your_files").mkdir(parents=True)
            (ws / "SOUL.md").write_text("# Soul\nClean.\n", encoding="utf-8")
            (ws / "MEMORY.md").write_text("# Memory\nClean.\n", encoding="utf-8")

            # 1. Bare 5-field crontab heuristic positives (no word 'cron'/'schedule' in path or text!)
            (ws / "your_files" / "ops.md").write_text(
                "0 8 * * * /usr/bin/run --target 11111111-1111-1111-1111-111111111111\n\n"
                "# Runner 22222222-2222-2222-2222-222222222222\n"
                "*/15 * * * * /usr/bin/check\n\n"
                "30 9 * * 1-5 /usr/bin/digest\n"
                "# Ref 33333333-3333-3333-3333-333333333333\n\n"
                "@daily /usr/bin/cleanup 44444444-4444-4444-4444-444444444444\n"
                "\n\n\n\n"
                "Unrelated far-away UUID: 99999999-9999-9999-9999-999999999999\n",
                encoding="utf-8",
            )
            # Negative samples (MUST produce 0 false-positive bare-crontab UUID detections!)
            (ws / "your_files" / "orders.md").write_text(
                "Order ID: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
                "1 2 3 4 5 apples bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb\n"
                "* * * * *\n"
                "Divider note cccccccc-cccc-cccc-cccc-cccccccccccc\n",
                encoding="utf-8",
            )

            dry_res = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(out), "--secret-mode", "strict", "--json"
            )
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            d_data = json.loads(dry_res.stdout)
            # Exactly 4 UUIDs from ops.md (far-away 9999... excluded; orders.md completely excluded!)
            self.assertEqual(d_data["summary"]["cron_uuid_refs"]["count"], 4)
            self.assertEqual(d_data["summary"]["cron_uuid_refs"]["files"], 1)
            self.assertEqual(d_data["summary"]["cron_uuid_refs"]["sample_files"], ["your_files/ops.md"])

            # 2. Default auto-drill runs on --execute and reports PASSED; --no-drill skips it
            ex_cli = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(out), "--format", "zip", "--execute"
            )
            self.assertEqual(ex_cli.returncode, 0, ex_cli.stderr)
            self.assertIn("Auto Drill       : PASSED", ex_cli.stdout)

            ex_j = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(out), "--format", "zip", "--execute", "--json"
            )
            self.assertEqual(ex_j.returncode, 0, ex_j.stderr)
            ex_data = json.loads(ex_j.stdout)
            self.assertTrue(ex_data["auto_drill"]["enabled"])
            self.assertTrue(ex_data["auto_drill"]["passed"])
            self.assertEqual(ex_data["artifacts"][0]["drill_status"], "passed")

            no_drill = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(out), "--format", "zip", "--no-drill", "--execute", "--json"
            )
            self.assertEqual(no_drill.returncode, 0, no_drill.stderr)
            self.assertFalse(json.loads(no_drill.stdout)["auto_drill"]["enabled"])

            # Verify failed auto-drill aborts with exit code 6 (never pretends backup succeeded!)
            orig_drill = backup_muse.drill_restore
            try:
                backup_muse.drill_restore = lambda *a, **kw: (2, {"status": "drill_failed", "details": {"verification": {"errors": ["simulated failure"]}}})
                fail_code, fail_res = backup_muse.run_backup(
                    workspace=ws,
                    output_dir=base / "drill-fail-out",
                    formats=["zip"],
                    execute=True,
                    auto_drill=True,
                )
                self.assertEqual(fail_code, 6)
                self.assertEqual(fail_res["status"], "aborted_drill_failed")
            finally:
                backup_muse.drill_restore = orig_drill

            # 3. Same-second zip collision warns when renaming (-01), and refuses with --no-rename-on-collision
            coll_out = base / "coll-out"
            # Pre-seed current second + next second filenames so collision is deterministic even across second boundaries
            import datetime

            now = datetime.datetime.now(datetime.timezone.utc)
            coll_out.mkdir(parents=True)
            for delta in range(0, 4):
                st = (now + datetime.timedelta(seconds=delta)).strftime("%Y%m%d-%H%M%SZ")
                (coll_out / f"muse-backup-{st}.zip").write_bytes(b"existing")

            c_warn = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(coll_out), "--format", "zip", "--execute", "--json"
            )
            self.assertEqual(c_warn.returncode, 0, c_warn.stderr)
            cw_data = json.loads(c_warn.stdout)
            self.assertTrue(cw_data["artifacts"][0]["collision_renamed"])
            self.assertTrue(any("Same-second archive" in w for w in cw_data["warnings"]))

            c_refuse = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(coll_out),
                "--format",
                "zip",
                "--no-rename-on-collision",
                "--execute",
            )
            self.assertEqual(c_refuse.returncode, 1)
            self.assertIn("--no-rename-on-collision", c_refuse.stderr)

            # 4. --fail-on-oversized aborts with exit code 7 instead of skipping
            (ws / "your_files" / "large.txt").write_bytes(b"L" * 4096)
            ov_fail = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--max-file-mb",
                "0.001",
                "--fail-on-oversized",
                "--json",
            )
            self.assertEqual(ov_fail.returncode, 7)
            self.assertEqual(json.loads(ov_fail.stdout)["status"], "aborted_oversized_files")

    def test_v1121_skip_verify_expect_sha_corrupt_zip_and_handover_none(self) -> None:
        import zipfile

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "hatch-v1121"
            out = base / "out"
            (ws / "workspace" / "custom-skills").mkdir(parents=True)
            (ws / "SOUL.md").write_text("# Soul\nClean.\n", encoding="utf-8")
            (ws / "MEMORY.md").write_text("# Memory\nClean.\n", encoding="utf-8")

            bak = run_cli(
                BACKUP, "--workspace", str(ws), "--output", str(out), "--format", "zip", "--execute", "--json"
            )
            self.assertEqual(bak.returncode, 0, bak.stderr)
            art = json.loads(bak.stdout)["artifacts"][0]
            zip_path = Path(art["path"])
            good_sha = art["sha256"]
            wrong_sha = ("0" if good_sha[0] != "0" else "1") + good_sha[1:]

            # 1. --skip-verify + --expect-sha256 MUST STILL enforce outer SHA-256!
            t1 = base / "restore-skip-bad"
            r_bad = run_cli(
                RESTORE,
                "--backup",
                str(zip_path),
                "--target",
                str(t1),
                "--skip-verify",
                "--expect-sha256",
                wrong_sha,
                "--execute",
                "--json",
            )
            self.assertEqual(r_bad.returncode, 2)
            self.assertFalse(t1.exists())
            self.assertEqual(json.loads(r_bad.stdout)["status"], "verification_failed")

            t2 = base / "restore-skip-good"
            r_good = run_cli(
                RESTORE,
                "--backup",
                str(zip_path),
                "--target",
                str(t2),
                "--skip-verify",
                "--expect-sha256",
                good_sha,
                "--execute",
                "--json",
            )
            self.assertEqual(r_good.returncode, 0, r_good.stderr)
            self.assertTrue((t2 / "SOUL.md").is_file())

            # 2. Corrupted/truncated zip, corrupted tar.gz, and malformed MANIFEST.json MUST return exit 2
            #    with clean JSON and ZERO Python traceback!
            corrupt_zip = base / "corrupt.zip"
            corrupt_zip.write_bytes(zip_path.read_bytes()[:32])
            corrupt_tar = base / "corrupt.tar.gz"
            corrupt_tar.write_bytes(b"not-a-valid-gzip-tar-stream")
            bad_manifest_zip = base / "bad-manifest.zip"
            with zipfile.ZipFile(bad_manifest_zip, "w") as zf:
                zf.writestr("MANIFEST.json", "{broken json")

            for bad_arc in (corrupt_zip, corrupt_tar, bad_manifest_zip):
                for mode_args in (
                    ["--verify-only", "--json"],
                    ["--drill", "--json"],
                    ["--target", str(base / "t-corrupt"), "--json"],
                ):
                    res = run_cli(RESTORE, "--backup", str(bad_arc), *mode_args)
                    self.assertEqual(res.returncode, 2, f"{bad_arc.name} {mode_args} expected rc=2, got {res.returncode}: {res.stderr}")
                    self.assertNotIn("Traceback", res.stderr)
                    self.assertNotIn("Traceback", res.stdout)
                    parsed = json.loads(res.stdout)
                    self.assertTrue(parsed.get("valid") is False or parsed.get("status") in ("verification_failed", "drill_failed"))

            # 3. Broadened HANDOVER explicit-none declarations pass, while filler still fails!
            broad_none_ho = base / "broad-none-ho.md"
            broad_none_ho.write_text(
                "# Handover\n\n"
                "## 1. Identity & Avatar\n无本地原物文件\n\n"
                "## 2. Priority & Conflict Rule\n不适用\n\n"
                "## 3. Cron Schedules\n未配置定时任务\n\n"
                "## 4. Spaces Purpose\n无自定义空间\n\n"
                "## 5. 待办权威源\n暂无活跃任务\n\n"
                "## 6. OAuth & Credentials\nNot applicable — no local files.\n",
                encoding="utf-8",
            )
            ho_ok = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--handover",
                str(broad_none_ho),
                "--require-handover",
                "--json",
            )
            self.assertEqual(ho_ok.returncode, 0, ho_ok.stdout)
            self.assertTrue(json.loads(ho_ok.stdout)["handover_validation"]["valid"])

            filler_ho = base / "filler-wu-ho.md"
            filler_ho.write_text(
                "## 1. Identity & Avatar\n无本地原物文件\n\n"
                "## 2. Priority & Conflict Rule\n无论如何这里就是随便凑一些字数来糊弄过去吧\n\n"
                "## 3. Cron Schedules\n未配置定时任务\n\n"
                "## 4. Spaces Purpose\n无自定义空间\n\n"
                "## 5. 待办权威源\n暂无活跃任务\n\n"
                "## 6. OAuth & Credentials\nNot applicable.\n",
                encoding="utf-8",
            )
            ho_bad = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--handover",
                str(filler_ho),
                "--require-handover",
                "--json",
            )
            self.assertEqual(ho_bad.returncode, 4)
            self.assertIn("priority_conflict", json.loads(ho_bad.stdout)["handover_validation"]["missing_anchor_sections"])

    def test_v113_user_docs_included_and_runtime_misc_tightened(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "hatch-v113"
            out = base / "out"
            files = {
                # Core anchors + real user-authored docs in workspace/user/ & user/
                "SOUL.md": "# Soul\nClean.\n",
                "MEMORY.md": "# Memory\nClean.\n",
                "workspace/user/mini-orchestrator-plan.md": "# Plan\nOrchestrator design.\n",
                "workspace/user/service-expiry.md": "# Expiry\nRenewals list.\n",
                "workspace/user/tools-watchlist.md": "# Watchlist\nTools to track.\n",
                "user/handbook.md": "# Handbook\nPersonal handbook.\n",
                # Non-doc blobs / cache under user/ -> MUST stay opt-in user_data
                "workspace/user/app_state.json": '{"k": 1}\n',
                "workspace/user/cache/scratch.md": "# Cached\n",
                # Genuine core config, hook, active cron, Layer-2 curated memory & custom skill
                "workspace/config/settings.json": '{"theme": "dark"}\n',
                "workspace/hooks/pre-backup.sh": "#!/bin/sh\necho ok\n",
                "workspace/cron.d/active.cron": "0 8 * * * echo ok\n",
                "workspace/memory/2026-12-12.md": "## Log\nCurated note.\n",
                "workspace/custom-skills/my-skill/SKILL.md": "# Mine\n",
                "workspace/custom-skills/douyin-helper/SKILL.md": "# Third-party installed\n",
                # Runtime misc / clutter that MUST be tightened OUT of core
                ".xkit_state.json": '{"state": 1}\n',
                "workspace/.tool_state.json": '{"state": 2}\n',
                "workspace/config/last_run.json": '{"ts": 123}\n',
                "workspace/config/runtime/cursor.json": '{"cursor": 9}\n',
                "workspace/hooks/hook_state.json": '{"ok": true}\n',
                "workspace/hooks/.hook.lock": "locked\n",
                "workspace/cron.d/archive/old.cron": "0 9 * * * echo old\n",
                "workspace/cron.d/legacy.cron.disabled": "0 10 * * * echo off\n",
                "memory/shopping/cart.md": "# Shopping\nMilk.\n",
                "workspace/memory/telemetry.jsonl": '{"ev": 1}\n',
                "workspace/memory/runtime_cache.json": '{"c": 1}\n',
                "workspace/research_notes/paper.md": "# Paper\n",
            }
            for rel, content in files.items():
                p = ws / Path(rel)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")

            # 1. Discover default --profile core (with --exclude for installed third-party skill)
            res = run_cli(
                DISCOVER,
                "--workspace",
                str(ws),
                "--exclude",
                "workspace/custom-skills/douyin*",
                "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            inv = json.loads(res.stdout)
            included = {p for cat in inv["categories"].values() for p in cat["files"]}

            # User-authored markdown docs under workspace/user/ & user/ MUST be in core user_files!
            for must_include in (
                "workspace/user/mini-orchestrator-plan.md",
                "workspace/user/service-expiry.md",
                "workspace/user/tools-watchlist.md",
                "user/handbook.md",
                "workspace/config/settings.json",
                "workspace/hooks/pre-backup.sh",
                "workspace/cron.d/active.cron",
                "workspace/memory/2026-12-12.md",
                "workspace/custom-skills/my-skill/SKILL.md",
            ):
                self.assertIn(must_include, included, f"Expected in core: {must_include}")

            # Runtime misc, archived crons, shopping/machine memory, research_notes & --exclude skill MUST be out of core!
            for must_exclude in (
                "workspace/user/app_state.json",
                "workspace/user/cache/scratch.md",
                ".xkit_state.json",
                "workspace/.tool_state.json",
                "workspace/config/last_run.json",
                "workspace/config/runtime/cursor.json",
                "workspace/hooks/hook_state.json",
                "workspace/hooks/.hook.lock",
                "workspace/cron.d/archive/old.cron",
                "workspace/cron.d/legacy.cron.disabled",
                "memory/shopping/cart.md",
                "workspace/memory/telemetry.jsonl",
                "workspace/memory/runtime_cache.json",
                "workspace/research_notes/paper.md",
                "workspace/custom-skills/douyin-helper/SKILL.md",
            ):
                self.assertNotIn(must_exclude, included, f"Should be excluded from core: {must_exclude}")

            self.assertIn("research", inv["skipped_opt_in_zones"])
            self.assertIn("user_data", inv["skipped_opt_in_zones"])
            self.assertIn("derived_memory", inv["skipped_opt_in_zones"])

            # 2. End-to-end backup with --exclude confirms same clean core zip + auto-drill pass
            bak = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--exclude",
                "workspace/custom-skills/douyin*",
                "--secret-mode",
                "strict",
                "--execute",
                "--json",
            )
            self.assertEqual(bak.returncode, 0, bak.stderr)
            b_data = json.loads(bak.stdout)
            self.assertTrue(b_data["auto_drill"]["passed"])
            self.assertEqual(b_data["summary"]["total_files"], 11)


if __name__ == "__main__":
    unittest.main(verbosity=2)
