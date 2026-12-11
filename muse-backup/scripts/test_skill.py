#!/usr/bin/env python3
"""End-to-end verification suite for muse-backup skill scripts."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
DISCOVER = SCRIPTS_DIR / "discover_muse.py"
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


def build_mock_muse_workspace(root: Path) -> None:
    files = {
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
        "skills/daily-brief/SKILL.md": "---\nname: daily-brief\ndescription: Morning summary.\n---\n",
        "routines/sunday-review.yaml": "schedule: '0 21 * * 0'\ntask: weekly_review\n",
        "config/settings.json": '{"theme": "dark", "language": "zh-CN"}\n',
        "notes_helper.py": "print('hello muse')\n",
        # Sensitive / cache files that MUST be excluded
        ".env": "SECRET_KEY=super_secret_env_value_1234567890\n",
        ".env.example": "SECRET_KEY=YOUR_SECRET_KEY_HERE\n",
        "id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nfakekey\n-----END OPENSSH PRIVATE KEY-----\n",
        "google_credentials.json": '{"client_secret": "very_secret_value_123456789"}\n',
        "node_modules/pkg/index.js": "module.exports = 42;\n",
        "__pycache__/notes_helper.cpython-311.pyc": "binarycache",
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


class MuseBackupSkillTests(unittest.TestCase):
    def test_discover_backup_verify_restore_flow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ws = base / "muse-ws"
            out = ws / "muse-backups"  # Intentionally inside workspace to test self-exclusion
            ws.mkdir()
            build_mock_muse_workspace(ws)

            # 1. Discover
            res = run_cli(DISCOVER, "--workspace", str(ws), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            inv = json.loads(res.stdout)
            self.assertTrue(inv["anchors_found"])
            self.assertIn("core_identity", inv["categories"])
            self.assertIn("memory", inv["categories"])
            self.assertIn("skills", inv["categories"])
            self.assertIn("automations", inv["categories"])
            included_paths = {p for cat in inv["categories"].values() for p in cat["files"]}
            self.assertIn("SOUL.md", included_paths)
            self.assertIn("MEMORY.md", included_paths)
            self.assertIn("memory/2026-12-10.md", included_paths)
            self.assertIn("skills/daily-brief/SKILL.md", included_paths)
            self.assertIn(".env.example", included_paths)
            self.assertNotIn(".env", included_paths)
            self.assertNotIn("id_rsa", included_paths)
            self.assertNotIn("google_credentials.json", included_paths)
            self.assertNotIn("node_modules/pkg/index.js", included_paths)

            # 2. Strict mode should abort on inline secrets in TOOLS.md
            strict_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--format",
                "zip",
                "--secret-mode",
                "strict",
                "--json",
            )
            self.assertEqual(strict_res.returncode, 2)
            strict_data = json.loads(strict_res.stdout)
            self.assertEqual(strict_data["status"], "aborted_secrets_detected")

            # 3. Redact mode generating zip, tar.gz, and dir in one run
            b_res = run_cli(
                BACKUP,
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--format",
                "zip,tar.gz,dir",
                "--dir-name",
                "snapshot-dir",
                "--secret-mode",
                "redact",
                "--json",
            )
            self.assertEqual(b_res.returncode, 0, b_res.stderr)
            b_data = json.loads(b_res.stdout)
            self.assertEqual(len(b_data["artifacts"]), 3)
            self.assertGreaterEqual(len(b_data["security"]["findings"]), 2)
            self.assertEqual(b_data["security"]["excluded_credential_files"], 3)

            # Original source TOOLS.md must NEVER be modified
            orig_tools = (ws / "TOOLS.md").read_text(encoding="utf-8")
            self.assertIn(FAKE_GH_TOKEN, orig_tools)
            self.assertIn(FAKE_OAI_KEY, orig_tools)

            # Backup copy of TOOLS.md MUST be redacted (while keeping placeholder untouched)
            snap_dir = out / "snapshot-dir"
            backed_tools = (snap_dir / "files" / "TOOLS.md").read_text(encoding="utf-8")
            self.assertNotIn(FAKE_GH_TOKEN, backed_tools)
            self.assertNotIn(FAKE_OAI_KEY, backed_tools)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", backed_tools)
            self.assertIn("[REDACTED:OPENAI_KEY]", backed_tools)
            self.assertIn("YOUR_API_KEY_HERE", backed_tools)

            # 4. Verify all three artifact formats
            artifacts_by_fmt = {a["format"]: Path(a["path"]) for a in b_data["artifacts"]}
            for fmt, art_path in artifacts_by_fmt.items():
                v_res = run_cli(RESTORE, "--backup", str(art_path), "--verify-only", "--json")
                self.assertEqual(v_res.returncode, 0, f"Verify failed for {fmt}: {v_res.stderr}")
                v_data = json.loads(v_res.stdout)
                self.assertTrue(v_data["valid"])

            # 5. Dry-run and full restore into a partially populated workspace
            target_ws = base / "restored-ws"
            target_ws.mkdir()
            (target_ws / "SOUL.md").write_text("# Old Soul\nTo be backed up.\n", encoding="utf-8")
            (target_ws / "IDENTITY.md").write_text("# Identity\nName: Muse Assistant\n", encoding="utf-8")

            dry_res = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["zip"]),
                "--target",
                str(target_ws),
                "--dry-run",
                "--json",
            )
            self.assertEqual(dry_res.returncode, 0, dry_res.stderr)
            dry_data = json.loads(dry_res.stdout)
            self.assertEqual(dry_data["overwrite"], ["SOUL.md"])
            self.assertEqual(dry_data["unchanged"], ["IDENTITY.md"])
            self.assertIn("MEMORY.md", dry_data["create"])
            # Dry run must not have written MEMORY.md
            self.assertFalse((target_ws / "MEMORY.md").exists())

            # Full restore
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
            safety_soul = Path(r_data["safety_backup_dir"]) / "SOUL.md"
            self.assertTrue(safety_soul.is_file())
            self.assertIn("Old Soul", safety_soul.read_text(encoding="utf-8"))
            self.assertIn("Be concise", (target_ws / "SOUL.md").read_text(encoding="utf-8"))
            self.assertTrue((target_ws / "skills" / "daily-brief" / "SKILL.md").is_file())

            # 6. Selective category restore (only core_identity,memory)
            selective_ws = base / "selective-ws"
            sel_res = run_cli(
                RESTORE,
                "--backup",
                str(artifacts_by_fmt["zip"]),
                "--target",
                str(selective_ws),
                "--categories",
                "core_identity,memory",
                "--json",
            )
            self.assertEqual(sel_res.returncode, 0, sel_res.stderr)
            self.assertTrue((selective_ws / "SOUL.md").is_file())
            self.assertTrue((selective_ws / "MEMORY.md").is_file())
            self.assertTrue((selective_ws / "memory" / "2026-12-10.md").is_file())
            self.assertFalse((selective_ws / "skills" / "daily-brief" / "SKILL.md").exists())
            self.assertFalse((selective_ws / "notes_helper.py").exists())

            # 7. Tamper detection in dir backup
            (snap_dir / "files" / "SOUL.md").write_text("# Corrupted\n", encoding="utf-8")
            tamper_res = run_cli(RESTORE, "--backup", str(snap_dir), "--verify-only", "--json")
            self.assertEqual(tamper_res.returncode, 2)
            tamper_data = json.loads(tamper_res.stdout)
            self.assertFalse(tamper_data["valid"])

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
