#!/usr/bin/env python3
"""Fixed-seed deterministic fixture generator for muse-backup-kit Frozen Regression Suite v1.

Zero external dependencies (Python 3.8+ stdlib only).
Never embeds literal real credentials; all synthetic test secrets are generated deterministically
from SEED = 20261211 so runs are 100% reproducible across machines and commits.
"""

from __future__ import annotations

import json
import random
import string
from pathlib import Path
from typing import Dict, List, Tuple

SEED = 20261211


class SyntheticSecrets:
    """Deterministic generator for synthetic secret values across all frozen v1 + exploratory X cases."""

    def __init__(self, seed: int = SEED):
        self._rng = random.Random(seed)
        self.gh_classic = "ghp_" + self._alnum(28)
        self.gh_pat = "github_pat_" + self._alnum(24) + "_" + self._alnum(12)
        self.anthropic = "sk-ant-" + self._alnum(28)
        self.stripe_live = "sk_live_" + self._alnum(24)
        self.openai_proj = "sk-proj-" + self._alnum(28)
        self.aws_ak = "AKIA" + self._upper_alnum(16)
        self.aws_sk = self._b64(40)
        self.google_api = "AIza" + self._alnum(35)
        self.slack_bot = "xoxb-" + self._digits(12) + "-" + self._digits(12) + "-" + self._alnum(20)
        self.meta_tok = "EAA" + self._alnum(36)
        self.jwt = (
            "eyJhbGciOiJIUzI1NiJ9."
            + "eyJzdWIiOiJ"
            + self._alnum(14)
            + "In0."
            + self._alnum(32)
        )
        self.bearer = "BrR_" + self._alnum(24)
        self.url_pw = "UrlP_" + self._alnum(12)
        self.bare_tok = "tok_" + self._alnum(18)
        self.short_pw = "Pwd_" + self._alnum(10)
        self.zh_pw = "ZhPwd_" + self._alnum(10)
        self.pem_body = self._b64(48)
        self.pem_block = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            f"{self.pem_body}\n"
            "-----END RSA PRIVATE KEY-----"
        )
        # 7 Cookie / Session shapes
        self.cookie_sess = "cSess_" + self._alnum(18)
        self.set_cookie_sess = "scSess_" + self._alnum(18)
        self.cookie_sid = "cSid_" + self._alnum(18)
        self.cookie_auth = "cAuth_" + self._alnum(18)
        self.set_cookie_connect = "scConn_" + self._alnum(18)
        self.bare_session = "bSess_" + self._alnum(18)
        self.bare_csrf = "bCsrf_" + self._alnum(18)
        # Binary / filename / multi-secret / overlap
        self.bin_gh = "ghp_" + self._alnum(26)
        self.bin_bearer = "BinBr_" + self._alnum(20)
        self.bin_url_pw = "BinUrl_" + self._alnum(12)
        self.multi_a = "MultiA_" + self._alnum(14)
        self.multi_b = "MultiB_" + self._alnum(14)
        self.multi_c = "MultiC_" + self._alnum(14)
        self.overlap_tail = "TailNoLeak_" + self._alnum(10)
        self.fn_tok = "ghp_" + self._alnum(24)
        self.fn_excluded_tok = "ghp_" + self._alnum(24)
        self.inv_readme_tok = "InvRm_" + self._alnum(18)
        self.inv_pkg_pw = "InvPkg_" + self._alnum(12)
        self.inv_cron_tok = "InvCrn_" + self._alnum(18)
        self.ho_tok = "HoTok_" + self._alnum(18)
        # Exploratory X-1 ~ X-4
        self.x1_azure_acct = self._b64(64) + "=="
        self.x1_storage_acct = self._b64(44) + "=="
        self.x1_plain_acct = self._b64(40) + "="
        self.x1_azure_stor = self._b64(44) + "=="
        self.x2_conn_key = self._b64(86) + "=="
        self.x2_conn_str = (
            "DefaultEndpointsProtocol=https;"
            "AccountName=prodmuseblob;"
            f"AccountKey={self.x2_conn_key};"
            "EndpointSuffix=core.windows.net"
        )
        self.x3_supa_opaque = "supaOpaqueRole_" + self._alnum(28)
        self.x4_sb_secret = "sb_secret_" + self._alnum(28)

    def _alnum(self, n: int) -> str:
        chars = string.ascii_letters + string.digits
        return "".join(self._rng.choice(chars) for _ in range(n))

    def _upper_alnum(self, n: int) -> str:
        chars = string.ascii_uppercase + string.digits
        return "".join(self._rng.choice(chars) for _ in range(n))

    def _digits(self, n: int) -> str:
        return "".join(self._rng.choice(string.digits) for _ in range(n))

    def _b64(self, n: int) -> str:
        chars = string.ascii_letters + string.digits + "+/"
        return "".join(self._rng.choice(chars) for _ in range(n))


def build_integrity_workspace(root: Path) -> Tuple[List[str], List[str]]:
    """Build the exact frozen 37-file dual-layer Muse workspace (25 core + 12 opt-in).

    Returns (core_25_rel_paths, opt_in_12_rel_paths).
    """
    core_files: Dict[str, bytes] = {
        # Layer 1 core (15 files)
        "SOUL.md": b"# Soul\nBe concise, candid, and structured.\n",
        "IDENTITY.md": b"# Identity\nName: Muse Frozen Baseline\n",
        "USER.md": b"# User\nTimezone: Asia/Shanghai\n",
        "PROACTIVE_PREFERENCES.md": b"# Proactive\nDaily brief at 08:30.\n",
        "MEMORY.md": b"# Memory\n- Prefers Python stdlib.\n- Frozen seed: 20261211.\n",
        "AGENTS.md": b"# Agents\nConfirm before write.\n",
        "TOOLS.md": b"# Tools\n- python3 stdlib\n",
        "HEARTBEAT.md": b"# Heartbeat\nCheck daily queue.\n",
        "memory/2026-12-10.md": b"## 2026-12-10\nReviewed architecture.\n",
        "memory/2026-12-11 \xe4\xb8\xad\xe6\x96\x87\xe6\x97\xa5\xe5\xbf\x97.md": "## \u4e2d\u6587\u65e5\u5fd7\n\u5b8c\u6210\u51bb\u7ed3\u56de\u5f52\u96c6\u3002\n".encode(
            "utf-8"
        ),
        "goals/2026-q4.md": b"# Q4 Goal\nShip muse-backup-kit v1.10.\n",
        "your_files/empty_placeholder.txt": b"",
        "your_files/space in name/notes doc.md": b"# Spaced Path\nPreserved verbatim.\n",
        "your_files/deep/a/b/c/d/leaf.txt": b"deep-nested-payload\n",
        "your_files/diagram.bin": bytes(range(256)),
        # Layer 2 core (10 files)
        "workspace/custom-skills/weekly-digest/SKILL.md": b"---\nname: weekly-digest\n---\n",
        "workspace/custom-skills/weekly-digest/scripts/run.py": b"print('digest')\n",
        "workspace/custom-connectors/notion-sync/connector.json": b'{"name":"notion-sync","url":"https://api.example.com"}\n',
        "workspace/cron.d/morning.cron": b"0 8 * * * echo morning\n",
        "workspace/routines/sunday.yaml": b"schedule: '0 21 * * 0'\ntask: review\n",
        "workspace/goals/fitness.md": b"# Fitness\nRun 3x/week.\n",
        "workspace/your_files/kyoto.md": b"# Kyoto\nSpring itinerary.\n",
        "workspace/memory/2026-12-11.md": b"## Layer2 Log\nSynced tasks.\n",
        "workspace/config/settings.json": b'{"theme":"dark","lang":"zh-CN"}\n',
        "config/rules.yaml": b"strict: true\n",
    }

    opt_in_files: Dict[str, bytes] = {
        # 12 opt-in files across all 8 opt-in zones
        "memory/bank/entities.json": b'{"entities": 42}\n',
        "workspace/memory/derived/index.faiss": b"FAISS\x00\x01\x02",
        "workspace/ts-spaces/habit-tracker/package.json": b'{"name":"habit-tracker","description":"Track daily habits"}\n',
        "workspace/ts-spaces/habit-tracker/index.tsx": b"export default function App() { return null; }\n",
        "workspace/ts-spaces/habit-tracker/app.db": b"SQLite format 3\x00mockdb",
        "workspace/ts-spaces/habit-tracker/data/state.json": b'{"streak": 7}\n',
        "user/profile.json": b'{"tier":"pro"}\n',
        "imagine_media/banner.png": b"\x89PNG\r\n\x1a\nFAKEPNG",
        "media/clip.webp": b"RIFF0000WEBP",
        "avatars/muse_smile.png": b"\x89PNG\r\n\x1a\nAVATAR1",
        "research/paper-notes.md": b"# Paper Notes\nZero-dependency backup.\n",
        "workspace/scratch_helper.py": b"print('scratch')\n",
    }

    assert len(core_files) == 25, f"Expected 25 core files, got {len(core_files)}"
    assert len(opt_in_files) == 12, f"Expected 12 opt-in files, got {len(opt_in_files)}"

    for rel, raw in {**core_files, **opt_in_files}.items():
        p = root / Path(rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(raw)

    return sorted(core_files.keys()), sorted(opt_in_files.keys())


def build_valid_handover(extra_line: str = "") -> str:
    body = (
        "# Muse Runtime Handover\n\n"
        "## 1. Identity & UI Avatar\n"
        "Operator Alex (Asia/Shanghai); assistant persona uses concise mode and Muse UI voice profile.\n\n"
        "## 2. Priority & Conflict Rule\n"
        "When older GOAL.md or daily notes conflict with MEMORY.md, treat MEMORY.md as authoritative.\n\n"
        "## 3. Cron Schedules & Loops\n"
        "morning.cron runs daily at 08:00 Asia/Shanghai; sunday.yaml runs weekly review on Sundays.\n\n"
        "## 4. Spaces Purpose Map\n"
        "habit-tracker (workspace/ts-spaces/habit-tracker) tracks daily streaks inside app.db.\n\n"
        "## 5. To-Do Snapshot\n"
        "Complete frozen regression baseline v1 and verify strict zero-plaintext backup workflow.\n\n"
        "## 6. OAuth & Credential Rebuild Checklist\n"
        "Reconnect Google Drive and Notion OAuth grants; restore API keys manually from password vault.\n"
    )
    if extra_line:
        body += f"{extra_line}\n"
    return body


def make_minimal_dual_layer(root: Path, memory_text: str = "# Memory\nClean.\n") -> None:
    (root / "workspace" / "custom-skills").mkdir(parents=True, exist_ok=True)
    (root / "SOUL.md").write_text("# Soul\nClean.\n", encoding="utf-8")
    (root / "MEMORY.md").write_text(memory_text, encoding="utf-8")
