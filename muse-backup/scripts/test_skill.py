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
        "workspace/ts-spaces/habit-tracker/package.json": '{"name": "habit-tracker"}\n',
        "workspace/ts-spaces/habit-tracker/index.tsx": "export default function App() { return null; }\n",
        "workspace/ts-spaces/habit-tracker/app.db": "SQLite format 3 fake db content",
        "workspace/ts-spaces/habit-tracker/node_modules/react/index.js": "module.exports = {};\n",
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
