#!/usr/bin/env python3
"""End-to-end verification suite for muse-backup-kit (v1.1.0).

Explicitly tests realistic Meta Muse VM layouts including:
- workspace/custom-skills/, workspace/cron.d/, workspace/ts-spaces/<app>/app.db
- memory/derived/ and memory/index/ separation from curated MEMORY.md & memory/*.md
- extensionless & plaintext api-key / token / secret credential file blocking
- default --profile core vs opt-in --include / --profile core+spaces / --profile full
- default DRY-RUN approval gate (writes zero files unless --execute is passed)
- STATE_INVENTORY.json generation and tamper detection
- SHA-256 verification, extra-file detection, path traversal protection, selective restore,
  and pre-restore safety snapshots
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


def build_realistic_muse_workspace(root: Path) -> None:
    files = {
        # Core identity & curated memory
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
        # Derived memory (MUST be excluded under default core profile)
        "memory/derived/summary_cache.json": '{"auto": true}\n',
        "memory/index/embeddings.faiss": "fake-index-bytes",
        "memory/memory.db": "sqlite-cache-bytes",
        # Real Meta Muse custom-skills/ & skills/
        "custom-skills/weekly-digest/SKILL.md": "---\nname: weekly-digest\ndescription: Weekly digest.\n---\n",
        "skills/daily-brief/SKILL.md": "---\nname: daily-brief\ndescription: Morning summary.\n---\n",
        # Real Meta Muse cron.d/ & routines/
        "cron.d/morning-brief.cron": "0 8 * * * /usr/bin/echo hello\n",
        "routines/sunday-review.yaml": "schedule: '0 21 * * 0'\ntask: weekly_review\n",
        # Non-secret config
        "config/settings.json": '{"theme": "dark", "language": "zh-CN"}\n',
        # Real Meta Muse Spaces (ts-spaces/<app>/ with source code + app.db)
        "ts-spaces/habit-tracker/package.json": '{"name": "habit-tracker"}\n',
        "ts-spaces/habit-tracker/index.tsx": "export default function App() { return null; }\n",
        "ts-spaces/habit-tracker/app.db": "SQLite format 3 fake db content",
        "ts-spaces/habit-tracker/node_modules/react/index.js": "module.exports = {};\n",
        # Local avatar asset & misc workspace script (opt-in workspace_files)
        "assets/avatar.png": "fakepngbytes",
        "notes_helper.py": "print('hello muse')\n",
        # Sensitive credential files (MUST ALWAYS be excluded, even under --profile full)
        ".env": "SECRET_KEY=super_secret_env_value_1234567890\n",
        ".env.example": "SECRET_KEY=YOUR_SECRET_KEY_HERE\n",
        "api-key": "synthetic-plain-api-key-value-123456\n",
        "api-key.txt": "synthetic-text-api-key-value-123456\n",
        "my_api_key": "synthetic-prefixed-api-key-value-123456\n",
        "token.txt": "synthetic-token-value-123456\n",
        "id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nfakekey\n-----END OPENSSH PRIVATE KEY-----\n",
        "google_credentials.json": '{"client_secret": "very_secret_value_123456789"}\n',
        # Caches
        "node_modules/pkg/index.js": "module.exports = 42;\n",
        "__pycache__/notes_helper.cpython-311.pyc": "binarycache",
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class MuseBackupKitV11Tests(unittest.TestCase):
    def test_real_muse_layout_profiles_and_credential_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            ws.mkdir()
            build_realistic_muse_workspace(ws)

            # 1. Default discovery (--profile core)
            res = run_cli(DISCOVER, "--workspace", str(ws), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            inv = json.loads(res.stdout)
            self.assertEqual(inv["profile"], "core")
            self.assertTrue(inv["anchors_found"])

            included_paths = {p for cat in inv["categories"].values() for p in cat["files"]}
            # Core Muse real paths MUST be included & properly classified
            self.assertIn("custom-skills/weekly-digest/SKILL.md", inv["categories"]["skills"]["files"])
            self.assertIn("skills/daily-brief/SKILL.md", inv["categories"]["skills"]["files"])
            self.assertIn("cron.d/morning-brief.cron", inv["categories"]["automations"]["files"])
            self.assertIn("routines/sunday-review.yaml", inv["categories"]["automations"]["files"])
            self.assertIn("SOUL.md", inv["categories"]["core_identity"]["files"])
            self.assertIn("MEMORY.md", inv["categories"]["memory"]["files"])
            self.assertIn("memory/2026-12-10.md", inv["categories"]["memory"]["files"])

            # Opt-in zones MUST NOT be in default core profile
            self.assertNotIn("memory/derived/summary_cache.json", included_paths)
            self.assertNotIn("memory/index/embeddings.faiss", included_paths)
            self.assertNotIn("memory/memory.db", included_paths)
            self.assertNotIn("ts-spaces/habit-tracker/index.tsx", included_paths)
            self.assertNotIn("ts-spaces/habit-tracker/app.db", included_paths)
            self.assertNotIn("notes_helper.py", included_paths)
            self.assertIn("derived_memory", inv["skipped_opt_in_zones"])
            self.assertIn("spaces_code", inv["skipped_opt_in_zones"])
            self.assertIn("spaces_data", inv["skipped_opt_in_zones"])
            self.assertIn("workspace_files", inv["skipped_opt_in_zones"])

            # All credential files (including extensionless api-key!) MUST be excluded
            for secret_file in (
                ".env",
                "api-key",
                "api-key.txt",
                "my_api_key",
                "token.txt",
                "id_rsa",
                "google_credentials.json",
            ):
                self.assertNotIn(secret_file, included_paths)

            # 2. --profile core+spaces includes Spaces code, STILL excludes app.db & derived memory
            sp_res = run_cli(DISCOVER, "--workspace", str(ws), "--profile", "core+spaces", "--json")
            self.assertEqual(sp_res.returncode, 0, sp_res.stderr)
            sp_inv = json.loads(sp_res.stdout)
            sp_paths = {p for cat in sp_inv["categories"].values() for p in cat["files"]}
            self.assertIn("ts-spaces/habit-tracker/index.tsx", sp_paths)
            self.assertNotIn("ts-spaces/habit-tracker/app.db", sp_paths)
            self.assertNotIn("ts-spaces/habit-tracker/node_modules/react/index.js", sp_paths)
            self.assertNotIn("memory/derived/summary_cache.json", sp_paths)

            # 3. Even --profile full MUST STILL hard-exclude credential files & caches
            full_res = run_cli(DISCOVER, "--workspace", str(ws), "--profile", "full", "--json")
            self.assertEqual(full_res.returncode, 0, full_res.stderr)
            full_inv = json.loads(full_res.stdout)
            full_paths = {p for cat in full_inv["categories"].values() for p in cat["files"]}
            self.assertIn("ts-spaces/habit-tracker/app.db", full_paths)
            self.assertIn("memory/derived/summary_cache.json", full_paths)
            self.assertIn(".env.example", full_paths)
            self.assertNotIn("api-key", full_paths)
            self.assertNotIn("api-key.txt", full_paths)
            self.assertNotIn("my_api_key", full_paths)
            self.assertNotIn("token.txt", full_paths)
            self.assertNotIn(".env", full_paths)
            self.assertNotIn("id_rsa", full_paths)

            # 4. Standalone runtime inventory captures Spaces, app.db, cron.d, and avatar
            rt_res = run_cli(INVENTORY, "--workspace", str(ws), "--skip-runtime-probes", "--json")
            self.assertEqual(rt_res.returncode, 0, rt_res.stderr)
            rt = json.loads(rt_res.stdout)
            self.assertEqual(len(rt["spaces"]), 1)
            self.assertEqual(rt["spaces"][0]["name"], "habit-tracker")
            self.assertEqual(rt["spaces"][0]["databases"][0]["rel_path"], "ts-spaces/habit-tracker/app.db")
            cron_paths = [j["rel_path"] for j in rt["cron_and_routines"]["workspace_files"]]
            self.assertIn("cron.d/morning-brief.cron", cron_paths)
            avatar_paths = [a["rel_path"] for a in rt["avatar_assets"]]
            self.assertIn("assets/avatar.png", avatar_paths)

    def test_default_dry_run_gate_execute_verify_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "workspace"
            out = ws / "muse-backups"  # Inside workspace to verify self-exclusion
            ws.mkdir()
            build_realistic_muse_workspace(ws)

            # 1. Default backup WITHOUT --execute MUST be a dry-run (writes ZERO files)
            dry_default = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--skip-runtime-probes",
                "--json",
            )
            self.assertEqual(dry_default.returncode, 0, dry_default.stderr)
            dry_data = json.loads(dry_default.stdout)
            self.assertEqual(dry_data["status"], "dry_run")
            self.assertFalse(dry_data["executed"])
            self.assertEqual(dry_data["artifacts"], [])
            self.assertFalse(out.exists(), "Default dry-run must not create output directory")
            self.assertEqual(dry_data["security"]["excluded_credential_files"], 7)

            # 2. Strict mode aborts on inline secrets in TOOLS.md
            strict_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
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

            # 3. Execute core + opt-in spaces_code across zip, tar.gz, and dir
            exec_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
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
            self.assertTrue(b_data["executed"])
            self.assertEqual(len(b_data["artifacts"]), 3)

            # Source TOOLS.md untouched; backup copy redacted
            self.assertIn(FAKE_GH_TOKEN, (ws / "TOOLS.md").read_text(encoding="utf-8"))
            snap_dir = out / "snapshot-dir"
            backed_tools = (snap_dir / "files" / "TOOLS.md").read_text(encoding="utf-8")
            self.assertNotIn(FAKE_GH_TOKEN, backed_tools)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", backed_tools)
            self.assertIn("YOUR_API_KEY_HERE", backed_tools)

            # STATE_INVENTORY.json present inside snapshot
            self.assertTrue((snap_dir / "STATE_INVENTORY.json").is_file())
            self.assertTrue((snap_dir / "files" / "custom-skills" / "weekly-digest" / "SKILL.md").is_file())
            self.assertTrue((snap_dir / "files" / "cron.d" / "morning-brief.cron").is_file())
            self.assertTrue((snap_dir / "files" / "ts-spaces" / "habit-tracker" / "index.tsx").is_file())
            self.assertFalse((snap_dir / "files" / "ts-spaces" / "habit-tracker" / "app.db").exists())
            self.assertFalse((snap_dir / "files" / "api-key").exists())

            # 4. Verify all three formats
            artifacts_by_fmt = {a["format"]: Path(a["path"]) for a in b_data["artifacts"]}
            for fmt, art_path in artifacts_by_fmt.items():
                v_res = run_cli(RESTORE, "--backup", str(art_path), "--verify-only", "--json")
                self.assertEqual(v_res.returncode, 0, f"Verify failed for {fmt}: {v_res.stderr}")
                v_data = json.loads(v_res.stdout)
                self.assertTrue(v_data["valid"])
                self.assertTrue(v_data["has_state_inventory"])

            # 5. Restore dry-run, full restore with safety backup, and selective restore
            target_ws = base / "restored-ws"
            target_ws.mkdir()
            (target_ws / "SOUL.md").write_text("# Old Soul\nKeep in safety backup.\n", encoding="utf-8")

            r_res = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["tar.gz"]),
                "--target",
                str(target_ws),
                "--json",
            )
            self.assertEqual(r_res.returncode, 0, r_res.stderr)
            r_data = json.loads(r_res.stdout)
            self.assertEqual(r_data["status"], "restored")
            self.assertTrue(r_data["safety_backup_dir"])
            self.assertTrue((Path(r_data["safety_backup_dir"]) / "SOUL.md").is_file())
            self.assertTrue((target_ws / "custom-skills" / "weekly-digest" / "SKILL.md").is_file())
            self.assertTrue((target_ws / "cron.d" / "morning-brief.cron").is_file())
            self.assertGreaterEqual(len(r_data["out_of_band_checklist"]), 4)

            # Selective restore (core_identity,memory only)
            sel_ws = base / "selective-ws"
            sel_res = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["zip"]),
                "--target",
                str(sel_ws),
                "--categories",
                "core_identity,memory",
                "--json",
            )
            self.assertEqual(sel_res.returncode, 0, sel_res.stderr)
            self.assertTrue((sel_ws / "SOUL.md").is_file())
            self.assertTrue((sel_ws / "MEMORY.md").is_file())
            self.assertFalse((sel_ws / "custom-skills" / "weekly-digest" / "SKILL.md").exists())
            self.assertFalse((sel_ws / "ts-spaces" / "habit-tracker" / "index.tsx").exists())

            # 6. Tampering STATE_INVENTORY.json MUST fail verification
            orig_state = (snap_dir / "STATE_INVENTORY.json").read_text(encoding="utf-8")
            (snap_dir / "STATE_INVENTORY.json").write_text(orig_state + " ", encoding="utf-8")
            st_tamper = run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json")
            self.assertEqual(st_tamper.returncode, 2)
            self.assertFalse(json.loads(st_tamper.stdout)["valid"])
            (snap_dir / "STATE_INVENTORY.json").write_text(orig_state, encoding="utf-8")

            # 7. Unlisted extra file detection
            (snap_dir / "files" / "injected.txt").write_text("surprise", encoding="utf-8")
            extra_res = run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json")
            self.assertEqual(extra_res.returncode, 2)
            (snap_dir / "files" / "injected.txt").unlink()

            # 8. Path traversal protection
            manifest_path = snap_dir / "MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["files"][0]["rel_path"] = "../escape.txt"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            trav_res = run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json")
            self.assertEqual(trav_res.returncode, 2)
            self.assertFalse(json.loads(trav_res.stdout)["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
