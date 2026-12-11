#!/usr/bin/env python3
"""End-to-end verification suite for muse-backup-kit (v1.2.0).

Built around Meta Muse's REAL two-layer Secure VM structure (/home/hatch + /home/hatch/workspace/):
- Layer 1 (<muse_root>/): SOUL.md, IDENTITY.md, USER.md, MEMORY.md, AGENTS.md, TOOLS.md,
  memory/, memory/derived/, Linux home dotfiles (.bash_history, .ssh/, .npm/, .local/), api-key
- Layer 2 (<muse_root>/workspace/): custom-skills/, custom-connectors/, cron.d/, ts-spaces/<app>/
  (including app.db & node_modules), workspace/memory/, workspace/assets/avatar.png, .env, api-key.txt

Also verifies:
- Auto-promotion when user passes --workspace <muse_root>/workspace (never misses Layer 1)
- Auto-promotion on restore when user passes --target <new_root>/workspace (prevents workspace/workspace/)
- Default --profile core vs --include / --profile core+spaces / --profile full
- Default DRY-RUN approval gate (writes zero files unless --execute is passed)
- STATE_INVENTORY.json capture + tamper detection, SHA-256 checks, extra-file & path-traversal checks
- Flat single-layer workspace backward compatibility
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
        "MEMORY.md": "# Long-Term Memory\n- Prefers Python stdlib scripts.\n",
        "AGENTS.md": "# Rules\nAlways confirm before external actions.\n",
        "TOOLS.md": (
            "# Tools\n"
            f"github_token = {FAKE_GH_TOKEN}\n"
            f"openai_key = {FAKE_OAI_KEY}\n"
            "example_key = YOUR_API_KEY_HERE\n"
        ),
        "memory/2026-12-10.md": "## Daily Log\nReviewed Q4 roadmap.\n",
        "memory/derived/summary_cache.json": '{"auto": true}\n',
        # Realistic Linux home clutter & secrets that MUST NEVER be backed up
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
        "workspace/memory/2026-12-11.md": "## Layer-2 Memory Log\nSynced project milestones.\n",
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


class MuseBackupKitV12Tests(unittest.TestCase):
    def test_dual_layer_discovery_promotion_and_filtering(self) -> None:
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

            # Both Layer-1 AND Layer-2 core items MUST be present and properly categorized
            self.assertIn("SOUL.md", inv["categories"]["core_identity"]["files"])
            self.assertIn("MEMORY.md", inv["categories"]["memory"]["files"])
            self.assertIn("memory/2026-12-10.md", inv["categories"]["memory"]["files"])
            self.assertIn("workspace/memory/2026-12-11.md", inv["categories"]["memory"]["files"])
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
            self.assertIn(
                "workspace/routines/sunday-review.yaml",
                inv["categories"]["automations"]["files"],
            )
            self.assertIn(
                "workspace/config/settings.json",
                inv["categories"]["configs"]["files"],
            )

            included_paths = {p for cat in inv["categories"].values() for p in cat["files"]}
            # Derived memory, Spaces code & app.db, and misc workspace files excluded from core
            for should_skip in (
                "memory/derived/summary_cache.json",
                "workspace/memory/derived/embeddings.faiss",
                "workspace/memory/memory.db",
                "workspace/ts-spaces/habit-tracker/index.tsx",
                "workspace/ts-spaces/habit-tracker/app.db",
                "workspace/scratch_helper.py",
                ".bash_history",
                ".bashrc",
                ".ssh/id_ed25519",
                ".npm/_cacache/index-v5/cache.json",
                ".local/share/tool/state.bin",
                "api-key",
                "workspace/.env",
                "workspace/api-key.txt",
                "workspace/my_api_key",
                "workspace/token.txt",
                "workspace/google_credentials.json",
            ):
                self.assertNotIn(should_skip, included_paths)

            self.assertIn("derived_memory", inv["skipped_opt_in_zones"])
            self.assertIn("spaces_code", inv["skipped_opt_in_zones"])
            self.assertIn("spaces_data", inv["skipped_opt_in_zones"])
            self.assertIn("workspace_files", inv["skipped_opt_in_zones"])

            # 2. Passing Layer-2 (--workspace /home/hatch/workspace) MUST auto-promote to /home/hatch
            promo_res = run_cli(DISCOVER, "--workspace", str(ws_layer2), "--json")
            self.assertEqual(promo_res.returncode, 0, promo_res.stderr)
            promo_inv = json.loads(promo_res.stdout)
            self.assertEqual(Path(promo_inv["workspace"]), hatch.resolve())
            self.assertEqual(promo_inv["layout"]["type"], "dual_layer")
            self.assertTrue(promo_inv["layout"].get("promoted_from"))
            self.assertIn("SOUL.md", promo_inv["categories"]["core_identity"]["files"])
            self.assertIn(
                "workspace/custom-skills/weekly-digest/SKILL.md",
                promo_inv["categories"]["skills"]["files"],
            )

            # 3. --strict-root disables auto-promotion if caller explicitly wants Layer 2 only
            strict_root_res = run_cli(
                DISCOVER, "--workspace", str(ws_layer2), "--strict-root", "--json"
            )
            self.assertEqual(strict_root_res.returncode, 0, strict_root_res.stderr)
            strict_inv = json.loads(strict_root_res.stdout)
            self.assertEqual(Path(strict_inv["workspace"]), ws_layer2.resolve())
            self.assertNotIn("core_identity", strict_inv["categories"])
            self.assertIn(
                "custom-skills/weekly-digest/SKILL.md", strict_inv["categories"]["skills"]["files"]
            )

            # 4. --profile core+spaces includes workspace/ts-spaces code, STILL skips app.db & secrets
            sp_res = run_cli(DISCOVER, "--workspace", str(hatch), "--profile", "core+spaces", "--json")
            sp_inv = json.loads(sp_res.stdout)
            sp_paths = {p for cat in sp_inv["categories"].values() for p in cat["files"]}
            self.assertIn("workspace/ts-spaces/habit-tracker/index.tsx", sp_paths)
            self.assertNotIn("workspace/ts-spaces/habit-tracker/app.db", sp_paths)
            self.assertNotIn("workspace/ts-spaces/habit-tracker/node_modules/react/index.js", sp_paths)

            # 5. Even --profile full MUST STILL exclude all secrets & Linux home dotfiles
            full_res = run_cli(DISCOVER, "--workspace", str(hatch), "--profile", "full", "--json")
            full_inv = json.loads(full_res.stdout)
            full_paths = {p for cat in full_inv["categories"].values() for p in cat["files"]}
            self.assertIn("workspace/ts-spaces/habit-tracker/app.db", full_paths)
            self.assertIn("workspace/.env.example", full_paths)
            for forbidden in (
                "api-key",
                "workspace/.env",
                "workspace/api-key.txt",
                "workspace/my_api_key",
                "workspace/token.txt",
                "workspace/google_credentials.json",
                ".bash_history",
                ".ssh/id_ed25519",
                ".npm/_cacache/index-v5/cache.json",
            ):
                self.assertNotIn(forbidden, full_paths)

            # 6. Runtime inventory from Layer-1 root finds Layer-2 Spaces, app.db, connectors, cron.d, avatar
            rt_res = run_cli(INVENTORY, "--workspace", str(hatch), "--skip-runtime-probes", "--json")
            self.assertEqual(rt_res.returncode, 0, rt_res.stderr)
            rt = json.loads(rt_res.stdout)
            self.assertEqual(rt["layout"]["type"], "dual_layer")
            self.assertEqual(len(rt["spaces"]), 1)
            self.assertEqual(rt["spaces"][0]["root_dir"], "workspace/ts-spaces/habit-tracker")
            self.assertEqual(
                rt["spaces"][0]["databases"][0]["rel_path"],
                "workspace/ts-spaces/habit-tracker/app.db",
            )
            self.assertEqual(rt["custom_connectors"][0]["rel_path"], "workspace/custom-connectors/notion-sync")
            cron_paths = [j["rel_path"] for j in rt["cron_and_routines"]["workspace_files"]]
            self.assertIn("workspace/cron.d/morning-brief.cron", cron_paths)
            avatar_paths = [a["rel_path"] for a in rt["avatar_assets"]]
            self.assertIn("workspace/assets/avatar.png", avatar_paths)

    def test_dual_layer_backup_dry_run_execute_verify_and_roundtrip_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            hatch = base / "hatch"
            out = hatch / "workspace" / "muse-backups"  # Inside Layer 2 to test self-exclusion
            hatch.mkdir()
            build_dual_layer_muse_home(hatch)

            # 1. Default run WITHOUT --execute MUST be dry-run (zero writes)
            dry_res = run_cli(
                BACKUP,
                "--workspace",
                str(hatch / "workspace"),  # Deliberately pass Layer 2 to test auto-promotion
                "--output",
                str(out),
                "--skip-runtime-probes",
                "--json",
            )
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            dry_data = json.loads(dry_res.stdout)
            self.assertEqual(dry_data["status"], "dry_run")
            self.assertFalse(dry_data["executed"])
            self.assertFalse(out.exists())
            self.assertEqual(Path(dry_data["workspace"]), hatch.resolve())
            self.assertEqual(dry_data["state_inventory_summary"]["spaces_count"], 1)
            self.assertEqual(dry_data["state_inventory_summary"]["custom_connectors"], 1)

            # 2. Strict mode aborts on inline secrets in Layer-1 TOOLS.md
            strict_res = run_cli(
                BACKUP,
                "--workspace",
                str(hatch),
                "--output",
                str(out),
                "--secret-mode",
                "strict",
                "--execute",
                "--skip-runtime-probes",
                "--json",
            )
            self.assertEqual(strict_res.returncode, 2)
            self.assertEqual(json.loads(strict_res.stdout)["status"], "aborted_secrets_detected")

            # 3. Execute core + opt-in spaces_code across zip, tar.gz, dir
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
                "--skip-runtime-probes",
                "--json",
            )
            self.assertEqual(exec_res.returncode, 0, exec_res.stderr)
            b_data = json.loads(exec_res.stdout)
            self.assertEqual(b_data["status"], "success")
            self.assertEqual(len(b_data["artifacts"]), 3)

            snap_dir = out / "snapshot-dir"
            # Source untouched; backup copy redacted
            self.assertIn(FAKE_GH_TOKEN, (hatch / "TOOLS.md").read_text(encoding="utf-8"))
            backed_tools = (snap_dir / "files" / "TOOLS.md").read_text(encoding="utf-8")
            self.assertNotIn(FAKE_GH_TOKEN, backed_tools)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", backed_tools)
            self.assertIn("YOUR_API_KEY_HERE", backed_tools)

            # Exact dual-layer paths preserved inside snapshot
            self.assertTrue((snap_dir / "files" / "SOUL.md").is_file())
            self.assertTrue((snap_dir / "files" / "workspace" / "custom-skills" / "weekly-digest" / "SKILL.md").is_file())
            self.assertTrue((snap_dir / "files" / "workspace" / "custom-connectors" / "notion-sync" / "connector.json").is_file())
            self.assertTrue((snap_dir / "files" / "workspace" / "cron.d" / "morning-brief.cron").is_file())
            self.assertTrue((snap_dir / "files" / "workspace" / "ts-spaces" / "habit-tracker" / "index.tsx").is_file())
            self.assertFalse((snap_dir / "files" / "workspace" / "ts-spaces" / "habit-tracker" / "app.db").exists())

            # 4. Verify all three formats
            artifacts_by_fmt = {a["format"]: Path(a["path"]) for a in b_data["artifacts"]}
            for fmt, art_path in artifacts_by_fmt.items():
                v_res = run_cli(RESTORE, "--backup", str(art_path), "--verify-only", "--json")
                self.assertEqual(v_res.returncode, 0, f"Verify failed for {fmt}: {v_res.stderr}")
                v_data = json.loads(v_res.stdout)
                self.assertTrue(v_data["valid"])
                self.assertTrue(v_data["has_state_inventory"])

            # 5. Restore when caller passes <new_hatch>/workspace -> MUST promote to <new_hatch>
            #    and NOT create <new_hatch>/workspace/workspace/!
            new_hatch = base / "new-hatch"
            (new_hatch / "workspace").mkdir(parents=True)
            (new_hatch / "SOUL.md").write_text("# Old Soul\nSave me.\n", encoding="utf-8")

            r_res = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["tar.gz"]),
                "--target",
                str(new_hatch / "workspace"),
                "--json",
            )
            self.assertEqual(r_res.returncode, 0, r_res.stderr)
            r_data = json.loads(r_res.stdout)
            self.assertEqual(Path(r_data["target"]), new_hatch.resolve())
            self.assertTrue(r_data["target_promoted_from"])
            self.assertTrue((new_hatch / "SOUL.md").is_file())
            self.assertTrue((new_hatch / "workspace" / "custom-skills" / "weekly-digest" / "SKILL.md").is_file())
            self.assertTrue((new_hatch / "workspace" / "cron.d" / "morning-brief.cron").is_file())
            self.assertFalse((new_hatch / "workspace" / "workspace").exists())
            self.assertTrue((Path(r_data["safety_backup_dir"]) / "SOUL.md").is_file())

            # 6. Selective restore (core_identity,memory only) restores both layers' curated memory
            sel_hatch = base / "selective-hatch"
            sel_res = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["zip"]),
                "--target",
                str(sel_hatch),
                "--categories",
                "core_identity,memory",
                "--json",
            )
            self.assertEqual(sel_res.returncode, 0, sel_res.stderr)
            self.assertTrue((sel_hatch / "SOUL.md").is_file())
            self.assertTrue((sel_hatch / "MEMORY.md").is_file())
            self.assertTrue((sel_hatch / "memory" / "2026-12-10.md").is_file())
            self.assertTrue((sel_hatch / "workspace" / "memory" / "2026-12-11.md").is_file())
            self.assertFalse((sel_hatch / "workspace" / "custom-skills").exists())

            # 7. Tamper checks (STATE_INVENTORY.json, extra file, path traversal)
            orig_state = (snap_dir / "STATE_INVENTORY.json").read_text(encoding="utf-8")
            (snap_dir / "STATE_INVENTORY.json").write_text(orig_state + " ", encoding="utf-8")
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json").returncode,
                2,
            )
            (snap_dir / "STATE_INVENTORY.json").write_text(orig_state, encoding="utf-8")

            (snap_dir / "files" / "injected.txt").write_text("x", encoding="utf-8")
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json").returncode,
                2,
            )
            (snap_dir / "files" / "injected.txt").unlink()

            manifest_path = snap_dir / "MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"][0]["rel_path"] = "../escape.txt"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(
                run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json").returncode,
                2,
            )

    def test_flat_single_layer_backward_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            flat = Path(td) / "flat-agent"
            (flat / "custom-skills" / "demo").mkdir(parents=True)
            (flat / "cron.d").mkdir(parents=True)
            (flat / "SOUL.md").write_text("# Flat Soul\n", encoding="utf-8")
            (flat / "MEMORY.md").write_text("# Flat Memory\n", encoding="utf-8")
            (flat / "custom-skills" / "demo" / "SKILL.md").write_text("---\nname: demo\n---\n", encoding="utf-8")
            (flat / "cron.d" / "job.cron").write_text("0 9 * * * echo hi\n", encoding="utf-8")

            res = run_cli(DISCOVER, "--workspace", str(flat), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            inv = json.loads(res.stdout)
            self.assertEqual(inv["layout"]["type"], "flat")
            self.assertIn("SOUL.md", inv["categories"]["core_identity"]["files"])
            self.assertIn("custom-skills/demo/SKILL.md", inv["categories"]["skills"]["files"])
            self.assertIn("cron.d/job.cron", inv["categories"]["automations"]["files"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
