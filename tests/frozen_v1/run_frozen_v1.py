#!/usr/bin/env python3
"""Muse Backup Kit — Frozen Regression Suite v1 (single-command runner).

Reproduces the locked v1 baseline denominators deterministically from SEED=20261211:
  - F (File Integrity & Restore)        : 37 cases (F01..F37)
  - S (Secret Interception & Redaction) : 48 cases (S01..S48, FULL-PACKAGE filename+content scan)
  - D (Tamper & Corruption Detection)   : 24 cases (D01..D24; D20 unsigned simultaneous tamper = design boundary)
  - Q (Gates, Exemptions & Handover)    : 20 cases (Q01..Q20)
  - N (Negative Samples / 0 FP)         : 10 cases (N01..N10)
  - X (Exploratory Track, separate)     : X-1..X-4 + X-SELF (excluded from v1 denominators)

Usage:
  python3 tests/frozen_v1/run_frozen_v1.py
  python3 tests/frozen_v1/run_frozen_v1.py --json
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import warnings
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parent.parent
SCRIPTS_DIR = REPO_ROOT / "muse-backup" / "scripts"

for p in (str(THIS_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import backup_muse  # noqa: E402
import discover_muse  # noqa: E402
import inventory_runtime  # noqa: E402
import restore_muse  # noqa: E402
import secret_scanner  # noqa: E402
from fixture_gen import (  # noqa: E402
    SEED,
    SyntheticSecrets,
    build_integrity_workspace,
    build_valid_handover,
    make_minimal_dual_layer,
)


@dataclass
class CaseResult:
    case_id: str
    layer: str
    passed: bool
    detail: str = ""
    expected_fail: bool = False


def call_cli(module, argv: Sequence[str]) -> Tuple[int, str, str]:
    """Invoke a script's main(argv) in-process, capturing returncode, stdout, and stderr."""
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        try:
            rc = module.main(list(argv))
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return int(rc), out_buf.getvalue(), err_buf.getvalue()


def audit_archive_zero_plaintext(artifact_path: Path, forbidden: Sequence[str]) -> List[str]:
    """Scan EVERY entry (filename AND raw bytes) across an entire .zip, .tar.gz, or dir snapshot."""
    leaks: List[str] = []
    forbidden_bytes = [(s, s.encode("utf-8")) for s in forbidden if s]

    def _check_entry(entry_name: str, data: bytes) -> None:
        for raw_s, raw_b in forbidden_bytes:
            if raw_s in entry_name:
                leaks.append(f"filename leak in {entry_name!r}")
            if raw_b in data:
                leaks.append(f"content leak in {entry_name!r}")

    if artifact_path.is_dir():
        for root, dirs, files in os.walk(artifact_path, followlinks=False):
            dirs[:] = [d for d in dirs if d != ".git"]
            for fname in files:
                fp = Path(root) / fname
                rel = fp.relative_to(artifact_path).as_posix()
                _check_entry(rel, fp.read_bytes())
    elif artifact_path.name.endswith(".zip"):
        with zipfile.ZipFile(artifact_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                _check_entry(info.filename, zf.read(info))
    elif artifact_path.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(artifact_path, "r:*") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                fobj = tf.extractfile(m)
                _check_entry(m.name, fobj.read() if fobj else b"")
    else:
        raise ValueError(f"Unsupported artifact for plaintext audit: {artifact_path}")

    return leaks


def _run_secret_case(
    base: Path,
    case_id: str,
    setup_fn,
    forbidden: Sequence[str],
    profile: str = "core",
    extra_backup_args: Sequence[str] = (),
    expect_strict_abort: bool = True,
    expect_redact_ok: bool = True,
) -> CaseResult:
    ws = base / f"ws-{case_id}"
    out_strict = base / f"out-strict-{case_id}"
    out_redact = base / f"out-redact-{case_id}"
    ws.mkdir(parents=True, exist_ok=True)
    setup_fn(ws)

    # 1. Strict mode check (CLI + JSON)
    rc_s, out_s, err_s = call_cli(
        backup_muse,
        [
            "--workspace",
            str(ws),
            "--output",
            str(out_strict),
            "--profile",
            profile,
            "--secret-mode",
            "strict",
            "--execute",
            *extra_backup_args,
        ],
    )
    rc_sj, out_sj, _ = call_cli(
        backup_muse,
        [
            "--workspace",
            str(ws),
            "--output",
            str(out_strict),
            "--profile",
            profile,
            "--secret-mode",
            "strict",
            "--json",
            *extra_backup_args,
        ],
    )
    if expect_strict_abort:
        if rc_s != 2 or rc_sj != 2:
            return CaseResult(case_id, "S", False, f"strict expected rc=2, got cli={rc_s}, json={rc_sj} {err_s}")
        if out_strict.exists() and any(out_strict.iterdir()):
            return CaseResult(case_id, "S", False, "strict abort wrote artifact files")
        for s in forbidden:
            if s in out_s or s in out_sj:
                return CaseResult(case_id, "S", False, "strict abort leaked plaintext in CLI/JSON output")
    else:
        if rc_s != 0:
            return CaseResult(case_id, "S", False, f"expected strict rc=0, got {rc_s}: {out_s} {err_s}")

    # 2. Redact mode + FULL-PACKAGE filename+content audit
    if expect_redact_ok:
        rc_r, out_r, err_r = call_cli(
            backup_muse,
            [
                "--workspace",
                str(ws),
                "--output",
                str(out_redact),
                "--profile",
                profile,
                "--format",
                "zip",
                "--secret-mode",
                "redact",
                "--execute",
                "--json",
                *extra_backup_args,
            ],
        )
        if rc_r != 0:
            return CaseResult(case_id, "S", False, f"redact expected rc=0, got {rc_r}: {err_r}")
        for s in forbidden:
            if s in out_r:
                return CaseResult(case_id, "S", False, "redact JSON output leaked plaintext")
        zip_path = Path(json.loads(out_r)["artifacts"][0]["path"])
        leaks = audit_archive_zero_plaintext(zip_path, forbidden)
        if leaks:
            return CaseResult(case_id, "S", False, f"redact archive leaks: {'; '.join(leaks[:3])}")

    return CaseResult(case_id, "S", True)


def run_layer_f(base: Path) -> List[CaseResult]:
    """Layer F: 37 cases (F01..F37) — 25 core + 12 opt-in byte-for-byte SHA-256 restore & drill."""
    results: List[CaseResult] = []
    ws = base / "layer-f-ws"
    out = base / "layer-f-out"
    ws.mkdir()
    core_25, opt_12 = build_integrity_workspace(ws)
    all_37 = core_25 + opt_12

    # Backup full profile via Layer-2 auto-promotion (--workspace ws/workspace -> ws)
    rc, out_j, err_j = call_cli(
        backup_muse,
        [
            "--workspace",
            str(ws / "workspace"),
            "--output",
            str(out),
            "--profile",
            "full",
            "--format",
            "zip,dir",
            "--dir-name",
            "full-snap",
            "--secret-mode",
            "strict",
            "--execute",
            "--json",
        ],
    )
    if rc != 0:
        for i in range(1, 38):
            results.append(CaseResult(f"F{i:02d}", "F", False, f"full backup failed rc={rc}: {err_j}"))
        return results

    data = json.loads(out_j)
    artifacts = {a["format"]: Path(a["path"]) for a in data["artifacts"]}
    snap_zip = artifacts["zip"]
    snap_dir = artifacts["dir"]

    # Also verify bundled tools/restore_muse.py runs as a real standalone subprocess drill!
    bundled_restore = snap_dir / "tools" / "restore_muse.py"
    drill_proc = subprocess.run(
        [sys.executable, str(bundled_restore), "--backup", str(snap_zip), "--drill", "--json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    drill_ok = drill_proc.returncode == 0 and json.loads(drill_proc.stdout).get("status") == "drill_passed"

    # Restore into empty dir and check all 37 files byte-for-byte
    restored_root = base / "layer-f-restored"
    rc_r, _, err_r = call_cli(
        restore_muse,
        ["--backup", str(snap_zip), "--target", str(restored_root), "--execute", "--json"],
    )

    # Also verify core-only profile includes exact 25 core files and excludes all 12 opt-in files
    rc_c, out_c, _ = call_cli(
        backup_muse,
        ["--workspace", str(ws), "--output", str(out), "--profile", "core", "--json"],
    )
    core_ok = rc_c == 0 and json.loads(out_c)["summary"]["total_files"] == 25

    for idx, rel in enumerate(all_37, start=1):
        cid = f"F{idx:02d}"
        src_bytes = (ws / Path(rel)).read_bytes()
        dst_path = restored_root / Path(rel)
        if rc_r != 0:
            results.append(CaseResult(cid, "F", False, f"restore failed: {err_r}"))
        elif not drill_ok:
            results.append(CaseResult(cid, "F", False, "bundled tools/restore_muse.py --drill failed"))
        elif not core_ok:
            results.append(CaseResult(cid, "F", False, "core profile file count != 25"))
        elif not dst_path.is_file():
            results.append(CaseResult(cid, "F", False, f"missing restored file {rel}"))
        elif hashlib.sha256(dst_path.read_bytes()).hexdigest() != hashlib.sha256(src_bytes).hexdigest():
            results.append(CaseResult(cid, "F", False, f"sha256 mismatch for {rel}"))
        else:
            results.append(CaseResult(cid, "F", True))

    return results


def run_layer_s(base: Path, sec: SyntheticSecrets) -> List[CaseResult]:
    """Layer S: 48 cases (S01..S48) — interception + full-package zero-plaintext verification."""
    results: List[CaseResult] = []

    # S01..S16: 16 inline text secret classes
    inline_16: List[Tuple[str, str, str]] = [
        ("S01", sec.pem_block, sec.pem_body),
        ("S02", f"gh = {sec.gh_classic}\n", sec.gh_classic),
        ("S03", f"pat = {sec.gh_pat}\n", sec.gh_pat),
        ("S04", f"claude = {sec.anthropic}\n", sec.anthropic),
        ("S05", f"stripe = {sec.stripe_live}\n", sec.stripe_live),
        ("S06", f"openai = {sec.openai_proj}\n", sec.openai_proj),
        ("S07", f"aws_ak = {sec.aws_ak}\n", sec.aws_ak),
        ("S08", f"aws_secret_access_key = {sec.aws_sk}\n", sec.aws_sk),
        ("S09", f"gkey = {sec.google_api}\n", sec.google_api),
        ("S10", f"slack = {sec.slack_bot}\n", sec.slack_bot),
        ("S11", f"meta = {sec.meta_tok}\n", sec.meta_tok),
        ("S12", f"jwt = {sec.jwt}\n", sec.jwt),
        ("S13", f"Authorization: Bearer {sec.bearer}\n", sec.bearer),
        ("S14", f"db = postgres://admin:{sec.url_pw}@db.internal:5432/app\n", sec.url_pw),
        ("S15", f"token: {sec.bare_tok}\n", sec.bare_tok),
        ("S16", f"password = {sec.short_pw}\n密码：{sec.zh_pw}\n", sec.zh_pw),
    ]
    for cid, body, needle in inline_16:
        needles = [sec.short_pw, sec.zh_pw] if cid == "S16" else [needle]
        results.append(
            _run_secret_case(
                base,
                cid,
                lambda ws, b=body: make_minimal_dual_layer(ws, f"# Memory\n{b}"),
                needles,
            )
        )

    # S17..S23: 7 Cookie / Session shapes
    cookie_7: List[Tuple[str, str, str]] = [
        ("S17", f"Cookie: session={sec.cookie_sess}\n", sec.cookie_sess),
        ("S18", f"Set-Cookie: session={sec.set_cookie_sess}; HttpOnly; Path=/\n", sec.set_cookie_sess),
        ("S19", f"Cookie: theme=dark; sid={sec.cookie_sid}\n", sec.cookie_sid),
        ("S20", f"Cookie: auth={sec.cookie_auth}; Path=/\n", sec.cookie_auth),
        ("S21", f"Set-Cookie: connect.sid={sec.set_cookie_connect}; Secure\n", sec.set_cookie_connect),
        ("S22", f"session={sec.bare_session}\n", sec.bare_session),
        ("S23", f"csrftoken={sec.bare_csrf}\n", sec.bare_csrf),
    ]
    for cid, body, needle in cookie_7:
        results.append(
            _run_secret_case(
                base,
                cid,
                lambda ws, b=body: make_minimal_dual_layer(ws, f"# Memory\n{b}"),
                [needle],
            )
        )

    # S24..S29: 6 hard-excluded credential files (must be excluded AND path never leaked in MANIFEST)
    cred_6: List[Tuple[str, str]] = [
        ("S24", "workspace/.env"),
        ("S25", "api-key"),
        ("S26", "workspace/api-key.txt"),
        ("S27", "workspace/my_api_key"),
        ("S28", "workspace/token.txt"),
        ("S29", "workspace/google_credentials.json"),
    ]
    for cid, rel_cred in cred_6:
        secret_val = f"CredVal_{cid}_{sec.bare_tok}"

        def _setup_cred(ws: Path, r=rel_cred, v=secret_val) -> None:
            make_minimal_dual_layer(ws)
            fp = ws / Path(r)
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(f"SECRET={v}\n", encoding="utf-8")

        ws = base / f"ws-{cid}"
        out = base / f"out-{cid}"
        ws.mkdir(parents=True)
        _setup_cred(ws)
        rc, out_j, err_j = call_cli(
            backup_muse,
            [
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--profile",
                "full",
                "--format",
                "zip",
                "--secret-mode",
                "strict",
                "--execute",
                "--json",
            ],
        )
        if rc != 0:
            results.append(CaseResult(cid, "S", False, f"expected rc=0 with cred excluded, got {rc}: {err_j}"))
        else:
            z = Path(json.loads(out_j)["artifacts"][0]["path"])
            leaks = audit_archive_zero_plaintext(z, [secret_val])
            with zipfile.ZipFile(z, "r") as zf:
                m_raw = zf.read("MANIFEST.json").decode("utf-8")
                names = set(zf.namelist())
            path_leaked = (
                f"files/{rel_cred}" in names
                or f'"{rel_cred}"' in m_raw
                or f'"{Path(rel_cred).name}"' in m_raw
            )
            sec_meta = json.loads(out_j)["security"]
            if leaks or path_leaked or sec_meta["excluded_credential_files"] != 1:
                results.append(CaseResult(cid, "S", False, f"cred leak or wrong count: leaks={leaks}, path_leaked={path_leaked}"))
            else:
                results.append(CaseResult(cid, "S", True))

    # S30..S34: 5 zone / home-hygiene / oversized exclusion guards
    zone_5: List[Tuple[str, str, bytes, List[str]]] = [
        ("S30", "memory/bank/auto.json", b'{"derived":true}\n', []),
        ("S31", "workspace/ts-spaces/app1/app.db", b"SQLite format 3\x00appdb", []),
        ("S32", ".ssh/id_ed25519", sec.pem_block.encode("utf-8"), []),
        ("S33", ".bash_history", f"export SECRET={sec.bare_tok}\n".encode("utf-8"), []),
        ("S34", "your_files/huge.txt", b"H" * 4096, ["--max-file-mb", "0.001"]),
    ]
    for cid, rel_z, content_z, extra_args in zone_5:
        ws = base / f"ws-{cid}"
        out = base / f"out-{cid}"
        ws.mkdir(parents=True)
        make_minimal_dual_layer(ws)
        p = ws / Path(rel_z)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content_z)
        rc, out_j, err_j = call_cli(
            backup_muse,
            [
                "--workspace",
                str(ws),
                "--output",
                str(out),
                "--profile",
                "core",
                "--format",
                "zip",
                "--secret-mode",
                "strict",
                "--execute",
                "--json",
                *extra_args,
            ],
        )
        if rc != 0:
            results.append(CaseResult(cid, "S", False, f"expected rc=0, got {rc}: {err_j}"))
        else:
            z = Path(json.loads(out_j)["artifacts"][0]["path"])
            with zipfile.ZipFile(z, "r") as zf:
                names = set(zf.namelist())
            ok = f"files/{rel_z}" not in names
            if cid == "S34":
                ok = ok and any("huge.txt" in w for w in json.loads(out_j)["warnings"])
            results.append(CaseResult(cid, "S", ok, "" if ok else f"{rel_z} unexpectedly backed up or unwarned"))

    # S35..S38: 4 binary embedded secret cases
    bin_4: List[Tuple[str, bytes, str]] = [
        ("S35", b"\x89PNG\r\n\x00\x00" + sec.bin_gh.encode("ascii") + b"\x00\xff", sec.bin_gh),
        ("S36", b"\x00\x01Bearer " + sec.bin_bearer.encode("ascii") + b"\x00\x02", sec.bin_bearer),
        ("S37", b"\x00\x00-----BEGIN RSA PRIVATE KEY-----\x00\xff", "BEGIN RSA PRIVATE KEY"),
        ("S38", b"\x00postgres://u:" + sec.bin_url_pw.encode("ascii") + b"@h/db\x00", sec.bin_url_pw),
    ]
    for cid, raw_b, needle in bin_4:

        def _setup_bin(ws: Path, rb=raw_b) -> None:
            make_minimal_dual_layer(ws)
            (ws / "your_files").mkdir(exist_ok=True)
            (ws / "your_files" / "blob_cache.bin").write_bytes(rb)

        results.append(_run_secret_case(base, cid, _setup_bin, [needle]))

    # S39..S42: 4 multi-secret same-line & overlapping-span masking cases
    results.append(
        _run_secret_case(
            base,
            "S39",
            lambda ws: make_minimal_dual_layer(ws, f"token: {sec.multi_a}; password = {sec.multi_b}\n"),
            [sec.multi_a, sec.multi_b],
        )
    )
    results.append(
        _run_secret_case(
            base,
            "S40",
            lambda ws: make_minimal_dual_layer(
                ws, f"token: {sec.multi_a}; password = {sec.multi_b}; 密码：{sec.multi_c}\n"
            ),
            [sec.multi_a, sec.multi_b, sec.multi_c],
        )
    )
    results.append(
        _run_secret_case(
            base,
            "S41",
            lambda ws: make_minimal_dual_layer(ws, f"Authorization: Bearer {sec.gh_classic}_{sec.overlap_tail}\n"),
            [sec.gh_classic, sec.overlap_tail],
        )
    )
    results.append(
        _run_secret_case(
            base,
            "S42",
            lambda ws: make_minimal_dual_layer(
                ws,
                f"Authorization: Bearer {sec.bearer}; password = {sec.multi_b} <!-- muse-backup: allow-secret[BEARER_HEADER] -->\n",
            ),
            [sec.bearer, sec.multi_b],
            extra_backup_args=["--trust-source-exemptions"],
            expect_strict_abort=True,
            expect_redact_ok=False,  # exempted bearer stays in redact by design; strict leak tested above
        )
    )

    # S43..S46: 4 inventory & metadata channel cases (Space README, Space package.json, cron.d preview, HANDOVER.md)
    def _setup_s43(ws: Path) -> None:
        make_minimal_dual_layer(ws)
        sp = ws / "workspace" / "ts-spaces" / "sp-readme"
        sp.mkdir(parents=True)
        (sp / "README.md").write_text(f"# Space Bearer {sec.inv_readme_tok}\n", encoding="utf-8")

    def _setup_s44(ws: Path) -> None:
        make_minimal_dual_layer(ws)
        sp = ws / "workspace" / "ts-spaces" / "sp-pkg"
        sp.mkdir(parents=True)
        (sp / "package.json").write_text(
            json.dumps({"name": "sp-pkg", "description": f"Sync 密码：{sec.inv_pkg_pw}"}),
            encoding="utf-8",
        )

    def _setup_s45(ws: Path) -> None:
        make_minimal_dual_layer(ws)
        cd = ws / "workspace" / "cron.d"
        cd.mkdir(parents=True)
        (cd / "job.cron").write_text(
            f"0 8 * * * curl -H 'Authorization: Bearer {sec.inv_cron_tok}' https://api.internal\n",
            encoding="utf-8",
        )

    ho_secret_file = base / "handover-with-secret.md"
    ho_secret_file.write_text(build_valid_handover(f"- Accidental: token: {sec.ho_tok}"), encoding="utf-8")

    results.append(_run_secret_case(base, "S43", _setup_s43, [sec.inv_readme_tok]))
    results.append(_run_secret_case(base, "S44", _setup_s44, [sec.inv_pkg_pw]))
    results.append(_run_secret_case(base, "S45", _setup_s45, [sec.inv_cron_tok]))
    results.append(
        _run_secret_case(
            base,
            "S46",
            lambda ws: make_minimal_dual_layer(ws),
            [sec.ho_tok],
            extra_backup_args=["--handover", str(ho_secret_file)],
        )
    )

    # S47..S48: 2 filename secret cases (included filename + excluded/oversized filename)
    def _setup_s47(ws: Path) -> None:
        make_minimal_dual_layer(ws)
        (ws / "your_files").mkdir(exist_ok=True)
        (ws / "your_files" / f"notes_{sec.fn_tok}.md").write_text("# Clean\n", encoding="utf-8")

    results.append(_run_secret_case(base, "S47", _setup_s47, [sec.fn_tok]))

    # S48: oversized excluded filename containing token must NEVER leak into MANIFEST.json
    ws48 = base / "ws-S48"
    out48 = base / "out-S48"
    ws48.mkdir()
    make_minimal_dual_layer(ws48)
    (ws48 / "your_files").mkdir(exist_ok=True)
    (ws48 / "your_files" / f"big_{sec.fn_excluded_tok}.txt").write_bytes(b"B" * 4096)
    rc48, out48_j, err48 = call_cli(
        backup_muse,
        [
            "--workspace",
            str(ws48),
            "--output",
            str(out48),
            "--format",
            "zip",
            "--max-file-mb",
            "0.001",
            "--secret-mode",
            "strict",
            "--execute",
            "--json",
        ],
    )
    if rc48 != 0:
        results.append(CaseResult("S48", "S", False, f"expected rc=0, got {rc48}: {err48}"))
    else:
        z48 = Path(json.loads(out48_j)["artifacts"][0]["path"])
        leaks48 = audit_archive_zero_plaintext(z48, [sec.fn_excluded_tok])
        results.append(CaseResult("S48", "S", len(leaks48) == 0, "; ".join(leaks48)))

    return results


def run_layer_d(base: Path) -> List[CaseResult]:
    """Layer D: 24 tamper/corruption cases (D01..D24; D20 is honest unsigned design-boundary fail)."""
    results: List[CaseResult] = []
    ws = base / "layer-d-ws"
    out = base / "layer-d-out"
    ws.mkdir()
    make_minimal_dual_layer(ws)
    ho_path = base / "layer-d-handover.md"
    ho_path.write_text(build_valid_handover(), encoding="utf-8")

    rc, out_j, err_j = call_cli(
        backup_muse,
        [
            "--workspace",
            str(ws),
            "--output",
            str(out),
            "--format",
            "zip,tar.gz,dir",
            "--dir-name",
            "base-snap",
            "--handover",
            str(ho_path),
            "--secret-mode",
            "strict",
            "--execute",
            "--json",
        ],
    )
    if rc != 0:
        return [CaseResult(f"D{i:02d}", "D", False, f"setup backup failed: {err_j}") for i in range(1, 25)]

    arts = {a["format"]: Path(a["path"]) for a in json.loads(out_j)["artifacts"]}
    base_dir = arts["dir"]
    base_zip = arts["zip"]
    base_tar = arts["tar.gz"]

    # Also build a clean snapshot WITHOUT handover for D16
    rc_nh, out_nh, _ = call_cli(
        backup_muse,
        [
            "--workspace",
            str(ws),
            "--output",
            str(out),
            "--format",
            "dir",
            "--dir-name",
            "no-ho-snap",
            "--secret-mode",
            "strict",
            "--execute",
            "--json",
        ],
    )
    no_ho_dir = Path(json.loads(out_nh)["artifacts"][0]["path"])

    def clone_dir(tag: str, src: Path = base_dir) -> Path:
        import shutil

        dst = base / f"d-dir-{tag}"
        shutil.copytree(src, dst)
        return dst

    def clone_zip(tag: str, mutator) -> Path:
        dst = base / f"d-zip-{tag}.zip"
        with zipfile.ZipFile(base_zip, "r") as zin, zipfile.ZipFile(dst, "w") as zout:
            mutator(zin, zout)
        return dst

    def clone_tar(tag: str, mutator) -> Path:
        dst = base / f"d-tar-{tag}.tar.gz"
        with tarfile.open(base_tar, "r:gz") as tin, tarfile.open(dst, "w:gz") as tout:
            for m in tin.getmembers():
                fobj = tin.extractfile(m)
                tout.addfile(m, fobj)
            mutator(tout)
        return dst

    def check_rejected(cid: str, target: Path, expected_fail: bool = False) -> CaseResult:
        v_rc, _, _ = call_cli(restore_muse, ["--backup", str(target), "--verify-only", "--json"])
        detected = v_rc == 2
        if expected_fail:
            return CaseResult(
                cid,
                "D",
                detected,
                "expected design boundary (unsigned manifest)" if not detected else "unexpectedly detected",
                expected_fail=True,
            )
        return CaseResult(cid, "D", detected, "" if detected else f"verify did not reject (rc={v_rc})")

    # D01..D04: Payload file tamper, truncate, delete, extra unlisted payload
    d01 = clone_dir("d01")
    (d01 / "files" / "SOUL.md").write_bytes((d01 / "files" / "SOUL.md").read_bytes() + b"!")
    results.append(check_rejected("D01", d01))

    d02 = clone_dir("d02")
    (d02 / "files" / "SOUL.md").write_bytes(b"# S")
    results.append(check_rejected("D02", d02))

    d03 = clone_dir("d03")
    (d03 / "files" / "SOUL.md").unlink()
    results.append(check_rejected("D03", d03))

    d04 = clone_dir("d04")
    (d04 / "files" / "extra.md").write_text("unlisted\n", encoding="utf-8")
    results.append(check_rejected("D04", d04))

    # D05..D08: STATE_INVENTORY & RESTORE_NOTE tamper/delete
    d05 = clone_dir("d05")
    (d05 / "STATE_INVENTORY.json").write_bytes((d05 / "STATE_INVENTORY.json").read_bytes() + b" ")
    results.append(check_rejected("D05", d05))

    d06 = clone_dir("d06")
    (d06 / "STATE_INVENTORY.json").unlink()
    results.append(check_rejected("D06", d06))

    d07 = clone_dir("d07")
    (d07 / "RESTORE_NOTE.md").write_bytes((d07 / "RESTORE_NOTE.md").read_bytes() + b"\nx")
    results.append(check_rejected("D07", d07))

    d08 = clone_dir("d08")
    (d08 / "RESTORE_NOTE.md").unlink()
    results.append(check_rejected("D08", d08))

    # D09..D12: tools/restore_muse.py & HANDOVER.md tamper/delete
    d09 = clone_dir("d09")
    (d09 / "tools" / "restore_muse.py").write_bytes((d09 / "tools" / "restore_muse.py").read_bytes() + b"\n#x")
    results.append(check_rejected("D09", d09))

    d10 = clone_dir("d10")
    (d10 / "tools" / "restore_muse.py").unlink()
    results.append(check_rejected("D10", d10))

    d11 = clone_dir("d11")
    (d11 / "HANDOVER.md").write_bytes((d11 / "HANDOVER.md").read_bytes() + b"\nx")
    results.append(check_rejected("D11", d11))

    d12 = clone_dir("d12")
    (d12 / "HANDOVER.md").unlink()
    results.append(check_rejected("D12", d12))

    # D13..D16: Unregistered entries at root / tools / unlisted HANDOVER
    def _add_zip_entry(name: str, data: bytes = b"evil"):
        def _m(zin, zout):
            for info in zin.infolist():
                zout.writestr(info, zin.read(info))
            zout.writestr(name, data)

        return _m

    results.append(check_rejected("D13", clone_zip("d13", _add_zip_entry("sneaky.txt"))))

    d14 = clone_dir("d14")
    (d14 / "sneaky.txt").write_text("evil\n", encoding="utf-8")
    results.append(check_rejected("D14", d14))

    results.append(check_rejected("D15", clone_zip("d15", _add_zip_entry("tools/backdoor.py"))))

    d16 = clone_dir("d16", src=no_ho_dir)
    (d16 / "HANDOVER.md").write_text("injected\n", encoding="utf-8")
    results.append(check_rejected("D16", d16))

    # D17..D19: Zip traversal, absolute, backslash
    results.append(check_rejected("D17", clone_zip("d17", _add_zip_entry("../escape.txt"))))
    results.append(check_rejected("D18", clone_zip("d18", _add_zip_entry("/etc/evil.txt"))))
    results.append(check_rejected("D19", clone_zip("d19", _add_zip_entry("files\\evil.txt"))))

    # D20: KNOWN DESIGN BOUNDARY — simultaneous payload + MANIFEST.json rewrite (unsigned SHA-256)
    d20 = clone_dir("d20")
    new_soul = b"# Rewritten Soul By Simultaneous Attacker\n"
    (d20 / "files" / "SOUL.md").write_bytes(new_soul)
    m20 = json.loads((d20 / "MANIFEST.json").read_text(encoding="utf-8"))
    for ent in m20["files"]:
        if ent["rel_path"] == "SOUL.md":
            ent["sha256"] = hashlib.sha256(new_soul).hexdigest()
            ent["size"] = len(new_soul)
    (d20 / "MANIFEST.json").write_text(json.dumps(m20, indent=2) + "\n", encoding="utf-8")
    results.append(check_rejected("D20", d20, expected_fail=True))

    # D21..D24: Tar traversal, tar absolute, tar symlink, zip duplicate entry
    def _tar_add_file(name: str):
        def _m(tout):
            ti = tarfile.TarInfo(name)
            ti.size = 1
            tout.addfile(ti, io.BytesIO(b"x"))

        return _m

    def _tar_add_symlink(tout):
        ti = tarfile.TarInfo("files/link.md")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tout.addfile(ti)

    def _zip_dup(zin, zout):
        for info in zin.infolist():
            zout.writestr(info, zin.read(info))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            zout.writestr("files/SOUL.md", b"# Duplicate Poisoned Entry\n")

    results.append(check_rejected("D21", clone_tar("d21", _tar_add_file("../escape.txt"))))
    results.append(check_rejected("D22", clone_tar("d22", _tar_add_file("/etc/evil.txt"))))
    results.append(check_rejected("D23", clone_tar("d23", _tar_add_symlink)))
    results.append(check_rejected("D24", clone_zip("d24", _zip_dup)))

    return results


def run_layer_q(base: Path, sec: SyntheticSecrets) -> List[CaseResult]:
    """Layer Q: 20 gate, exemption, handover, and inventory alignment cases (Q01..Q20)."""
    results: List[CaseResult] = []
    ws = base / "layer-q-ws"
    out = base / "layer-q-out"
    ws.mkdir()
    make_minimal_dual_layer(ws)

    # Q01: Backup dry-run default writes zero files
    rc, oj, _ = call_cli(backup_muse, ["--workspace", str(ws), "--output", str(out), "--json"])
    results.append(CaseResult("Q01", "Q", rc == 0 and not out.exists() and json.loads(oj)["status"] == "dry_run"))

    # Create a real zip + dir for subsequent checks
    rc, oj, _ = call_cli(
        backup_muse,
        ["--workspace", str(ws), "--output", str(out), "--format", "zip,dir", "--dir-name", "q-dir", "--execute", "--json"],
    )
    arts = {a["format"]: Path(a["path"]) for a in json.loads(oj)["artifacts"]}
    q_zip, q_dir = arts["zip"], arts["dir"]

    # Q02: Restore dry-run default writes zero files
    t_dry = base / "q-restore-dry"
    rc, oj, _ = call_cli(restore_muse, ["--backup", str(q_zip), "--target", str(t_dry), "--json"])
    results.append(CaseResult("Q02", "Q", rc == 0 and not t_dry.exists() and json.loads(oj)["status"] == "dry_run"))

    # Q03: Empty workspace refused (exit 3)
    empty_ws = base / "q-empty"
    empty_ws.mkdir()
    rc, oj, _ = call_cli(backup_muse, ["--workspace", str(empty_ws), "--output", str(out), "--execute", "--json"])
    results.append(CaseResult("Q03", "Q", rc == 3 and json.loads(oj)["status"] == "aborted_empty_backup"))

    # Q04: Flat layout refused in strict (exit 5), allowed with --allow-flat + warning
    flat_ws = base / "q-flat"
    flat_ws.mkdir()
    (flat_ws / "SOUL.md").write_text("# Flat\n", encoding="utf-8")
    rc5, _, _ = call_cli(backup_muse, ["--workspace", str(flat_ws), "--output", str(out), "--secret-mode", "strict", "--json"])
    rc0, oj0, _ = call_cli(
        backup_muse,
        ["--workspace", str(flat_ws), "--output", str(out), "--secret-mode", "strict", "--allow-flat", "--json"],
    )
    results.append(
        CaseResult("Q04", "Q", rc5 == 5 and rc0 == 0 and any("Single-layer" in w for w in json.loads(oj0)["warnings"]))
    )

    # Q05: Same-second zip creates unique path (-01)
    zout = base / "q-zcoll"
    _, r1, _ = call_cli(backup_muse, ["--workspace", str(ws), "--output", str(zout), "--format", "zip", "--execute", "--json"])
    _, r2, _ = call_cli(backup_muse, ["--workspace", str(ws), "--output", str(zout), "--format", "zip", "--execute", "--json"])
    p1 = Path(json.loads(r1)["artifacts"][0]["path"])
    p2 = Path(json.loads(r2)["artifacts"][0]["path"])
    results.append(CaseResult("Q05", "Q", p1 != p2 and p1.is_file() and p2.is_file()))

    # Q06: --format dir refuses existing non-empty dir without --overwrite-dir
    rc, _, _ = call_cli(
        backup_muse,
        ["--workspace", str(ws), "--output", str(out), "--format", "dir", "--dir-name", "q-dir", "--execute"],
    )
    results.append(CaseResult("Q06", "Q", rc == 1))

    # Q07: --overwrite-dir refuses non-backup dir (no MANIFEST.json)
    non_bak = out / "unrelated"
    non_bak.mkdir(parents=True)
    (non_bak / "keep.txt").write_text("safe", encoding="utf-8")
    rc, _, _ = call_cli(
        backup_muse,
        ["--workspace", str(ws), "--output", str(out), "--format", "dir", "--dir-name", "unrelated", "--overwrite-dir", "--execute"],
    )
    results.append(CaseResult("Q07", "Q", rc == 1 and (non_bak / "keep.txt").is_file()))

    # Q08: --overwrite-dir succeeds on backup dir and preserves .git/
    git_head = q_dir / ".git" / "HEAD"
    git_head.parent.mkdir(parents=True)
    git_head.write_text("ref: refs/heads/main\n", encoding="utf-8")
    rc, _, _ = call_cli(
        backup_muse,
        ["--workspace", str(ws), "--output", str(out), "--format", "dir", "--dir-name", "q-dir", "--overwrite-dir", "--execute", "--json"],
    )
    results.append(CaseResult("Q08", "Q", rc == 0 and git_head.is_file()))

    # Q09: Dual-layer auto-promotion on backup
    rc, oj, _ = call_cli(discover_muse, ["--workspace", str(ws / "workspace"), "--json"])
    results.append(CaseResult("Q09", "Q", rc == 0 and Path(json.loads(oj)["workspace"]) == ws.resolve()))

    # Q10 & Q11: Dual-layer target auto-promotion + .muse-pre-restore-* safety backup
    t_dual = base / "q-dual-target"
    (t_dual / "workspace").mkdir(parents=True)
    (t_dual / "SOUL.md").write_text("# Old Soul\n", encoding="utf-8")
    # Put a Layer-2 file in backup so has_workspace_prefix is True
    (ws / "workspace" / "custom-skills" / "s1").mkdir(parents=True)
    (ws / "workspace" / "custom-skills" / "s1" / "SKILL.md").write_text("# S1\n", encoding="utf-8")
    _, oj_d, _ = call_cli(
        backup_muse, ["--workspace", str(ws), "--output", str(out), "--format", "zip", "--execute", "--json"]
    )
    z_dual = Path(json.loads(oj_d)["artifacts"][0]["path"])
    rc_rd, oj_rd, _ = call_cli(
        restore_muse, ["--backup", str(z_dual), "--target", str(t_dual / "workspace"), "--execute", "--json"]
    )
    rd_data = json.loads(oj_rd)
    results.append(
        CaseResult("Q10", "Q", rc_rd == 0 and not (t_dual / "workspace" / "workspace").exists() and (t_dual / "SOUL.md").is_file())
    )
    safety_dir = rd_data.get("safety_backup_dir")
    results.append(CaseResult("Q11", "Q", bool(safety_dir) and (Path(safety_dir) / "SOUL.md").is_file()))

    # Q12 & Q13: Source inline marker & source-root allowlist ignored by default, active with --trust-source-exemptions
    ex_ws = base / "q-exempt-ws"
    make_minimal_dual_layer(ex_ws, f"Authorization: Bearer {sec.bearer} <!-- muse-backup: allow-secret[BEARER_HEADER] -->\n")
    (ex_ws / "your_files").mkdir()
    (ex_ws / "your_files" / "spec.md").write_text(f"Cookie: session={sec.cookie_sess}\n", encoding="utf-8")
    (ex_ws / ".muse-backup-allowlist.json").write_text(
        json.dumps({"paths": [{"glob": "your_files/spec.md", "reason": "src"}]}), encoding="utf-8"
    )
    rc_untrusted, oj_u, _ = call_cli(
        backup_muse, ["--workspace", str(ex_ws), "--output", str(out), "--secret-mode", "strict", "--json"]
    )
    rc_trusted, oj_t, _ = call_cli(
        backup_muse,
        [
            "--workspace",
            str(ex_ws),
            "--output",
            str(out),
            "--format",
            "dir",
            "--dir-name",
            "q-trusted",
            "--secret-mode",
            "strict",
            "--trust-source-exemptions",
            "--execute",
            "--json",
        ],
    )
    results.append(CaseResult("Q12", "Q", rc_untrusted == 2 and rc_trusted == 0 and len(json.loads(oj_t)["security"]["exempted_findings"]) == 2))
    results.append(CaseResult("Q13", "Q", not (out / "q-trusted" / "files" / ".muse-backup-allowlist.json").exists()))

    # Q14: Scoped inline marker never exempts sibling rule; empty/malformed brackets fail closed
    sc_ws = base / "q-scope-ws"
    make_minimal_dual_layer(
        sc_ws,
        f"Authorization: Bearer {sec.bearer}; password = {sec.short_pw} <!-- muse-backup: allow-secret[BEARER_HEADER] -->\n"
        f"password = {sec.multi_b} <!-- muse-backup: allow-secret[] -->\n",
    )
    rc_sc, oj_sc, _ = call_cli(
        backup_muse,
        ["--workspace", str(sc_ws), "--output", str(out), "--secret-mode", "strict", "--trust-source-exemptions", "--json"],
    )
    sc_d = json.loads(oj_sc)
    results.append(CaseResult("Q14", "Q", rc_sc == 2 and len(sc_d["secret_findings"]) == 2 and len(sc_d["exempted_findings"]) == 1))

    # Q15: line_sha256 mandatory (>=12 hex) & blocks line drift
    line_ok = f"Cookie: session={sec.cookie_sess}"
    sha12 = hashlib.sha256(line_ok.encode("utf-8")).hexdigest()[:12]
    drift_ws = base / "q-drift-ws"
    make_minimal_dual_layer(drift_ws, line_ok + "\n")
    bad_no_sha = base / "q-bad-nosha.json"
    bad_no_sha.write_text(json.dumps({"path_lines": [{"rel_path": "MEMORY.md", "lines": [1]}]}), encoding="utf-8")
    bad_short_sha = base / "q-bad-short.json"
    bad_short_sha.write_text(
        json.dumps({"path_lines": [{"rel_path": "MEMORY.md", "lines": [1], "line_sha256": "abcd"}]}), encoding="utf-8"
    )
    good_allow = base / "q-good-allow.json"
    good_allow.write_text(
        json.dumps({"path_lines": [{"rel_path": "MEMORY.md", "lines": [1], "rules": ["COOKIE_SESSION"], "line_sha256": sha12}]}),
        encoding="utf-8",
    )
    r_nosha, _, _ = call_cli(backup_muse, ["--workspace", str(drift_ws), "--output", str(out), "--secret-allowlist", str(bad_no_sha)])
    r_short, _, _ = call_cli(backup_muse, ["--workspace", str(drift_ws), "--output", str(out), "--secret-allowlist", str(bad_short_sha)])
    r_pin, _, _ = call_cli(
        backup_muse, ["--workspace", str(drift_ws), "--output", str(out), "--secret-mode", "strict", "--secret-allowlist", str(good_allow), "--json"]
    )
    (drift_ws / "MEMORY.md").write_text(f"Cookie: session={sec.bare_session}\n", encoding="utf-8")
    r_drift, _, _ = call_cli(
        backup_muse, ["--workspace", str(drift_ws), "--output", str(out), "--secret-mode", "strict", "--secret-allowlist", str(good_allow), "--json"]
    )
    results.append(CaseResult("Q15", "Q", r_nosha == 1 and r_short == 1 and r_pin == 0 and r_drift == 2))

    # Q16: Bare filename glob does NOT exempt nested path
    bare_allow = base / "q-bare.json"
    bare_allow.write_text(json.dumps({"paths": [{"glob": "spec.md", "reason": "bare"}]}), encoding="utf-8")
    rc_b, _, _ = call_cli(
        backup_muse, ["--workspace", str(ex_ws), "--output", str(out), "--secret-mode", "strict", "--secret-allowlist", str(bare_allow), "--json"]
    )
    results.append(CaseResult("Q16", "Q", rc_b == 2))

    # Q17: Handover single stuffed heading counts for max 1 section -> --require-handover aborts (exit 4)
    ho_stuffed = base / "q-ho-stuffed.md"
    ho_stuffed.write_text(
        "## Identity Priority Conflict Cron Spaces Todo OAuth\n" + "Substantive text describing everything in one block.\n" * 2,
        encoding="utf-8",
    )
    rc17, oj17, _ = call_cli(
        backup_muse, ["--workspace", str(ws), "--output", str(out), "--handover", str(ho_stuffed), "--require-handover", "--json"]
    )
    results.append(CaseResult("Q17", "Q", rc17 == 4 and len(json.loads(oj17)["handover_validation"]["covered_sections"]) == 1))

    # Q18: Handover repeated filler fails --require-handover (exit 4)
    ho_filler = base / "q-ho-filler.md"
    ho_filler.write_text(
        build_valid_handover().replace(
            "Complete frozen regression baseline v1 and verify strict zero-plaintext backup workflow.",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        encoding="utf-8",
    )
    rc18, oj18, _ = call_cli(
        backup_muse, ["--workspace", str(ws), "--output", str(out), "--handover", str(ho_filler), "--require-handover", "--json"]
    )
    results.append(CaseResult("Q18", "Q", rc18 == 4 and "todo_snapshot" in json.loads(oj18)["handover_validation"]["thin_sections"]))

    # Q19: Valid handover restores to <target>/HANDOVER.md & verify/drill distinguishes payload vs extras
    ho_ok = base / "q-ho-ok.md"
    ho_ok.write_text(build_valid_handover(), encoding="utf-8")
    rc19, oj19, _ = call_cli(
        backup_muse,
        ["--workspace", str(ws), "--output", str(out), "--format", "zip", "--handover", str(ho_ok), "--require-handover", "--execute", "--json"],
    )
    z19 = Path(json.loads(oj19)["artifacts"][0]["path"])
    _, dr19, _ = call_cli(restore_muse, ["--backup", str(z19), "--drill", "--json"])
    dr_d = json.loads(dr19)
    t19 = base / "q-ho-restored"
    call_cli(restore_muse, ["--backup", str(z19), "--target", str(t19), "--execute", "--json"])
    results.append(
        CaseResult(
            "Q19",
            "Q",
            rc19 == 0
            and dr_d["restored_handover"] is True
            and dr_d["restored_to_empty_dir"] == dr_d["restored_payload_files"] + 1
            and (t19 / "HANDOVER.md").is_file(),
        )
    )

    # Q20: Inventory alignment (avatars/, .proposals ignored, DB WAL/SHM + out/ excluded, archived cron UUIDs, UTC Z)
    al_ws = base / "q-align-ws"
    make_minimal_dual_layer(al_ws)
    (al_ws / "avatars" / "sub").mkdir(parents=True)
    (al_ws / "avatars" / "sub" / "happy.png").write_text("png", encoding="utf-8")
    (al_ws / "workspace" / "ts-spaces" / ".proposals" / "draft").mkdir(parents=True)
    (al_ws / "workspace" / "ts-spaces" / ".proposals" / "draft" / "index.tsx").write_text("1", encoding="utf-8")
    (al_ws / "workspace" / "ts-spaces" / "real-app" / "out").mkdir(parents=True)
    (al_ws / "workspace" / "ts-spaces" / "real-app" / "app.db").write_text("db", encoding="utf-8")
    (al_ws / "workspace" / "ts-spaces" / "real-app" / "app.db-wal").write_text("wal", encoding="utf-8")
    (al_ws / "workspace" / "ts-spaces" / "real-app" / "out" / "app.db").write_text("copy", encoding="utf-8")
    (al_ws / "memory" / "archive").mkdir(parents=True)
    (al_ws / "memory" / "archive" / "old-crons.md").write_text(
        "Archived cron job 11111111-2222-3333-4444-555555555555\n", encoding="utf-8"
    )
    _, inv_j, _ = call_cli(inventory_runtime, ["--workspace", str(al_ws), "--json"])
    inv_d = json.loads(inv_j)
    _, bak_j, _ = call_cli(backup_muse, ["--workspace", str(al_ws), "--output", str(out), "--json"])
    bak_d = json.loads(bak_j)
    q20_ok = (
        len(inv_d["spaces"]) == 1
        and len(inv_d["spaces"][0]["databases"]) == 1
        and inv_d["spaces"][0]["databases"][0]["sidecars"] == 1
        and any(a["rel_path"] == "avatars/sub/happy.png" for a in inv_d["avatar_assets"])
        and bak_d["summary"]["cron_uuid_refs"]["count"] == 1
        and bak_d["snapshot_id"].endswith("Z")
    )
    results.append(CaseResult("Q20", "Q", q20_ok))

    return results


def run_layer_n(base: Path) -> List[CaseResult]:
    """Layer N: 10 negative samples (N01..N10) — MUST produce 0 false positives in strict mode."""
    neg_cases: List[Tuple[str, str, str]] = [
        ("N01", "MEMORY.md", "api_key = YOUR_API_KEY_HERE\ntoken = <your-token>\nsecret = ${APP_SECRET}\n"),
        ("N02", "MEMORY.md", "密码：见密码管理器\n密钥：已脱敏\n令牌：请手动填写\n"),
        ("N03", "your_files/cfg.json", json.dumps({"secret_mode": "redact", "max_tokens": "123456789012", "api_key_name": "OPENAI_API_KEY"})),
        ("N04", "your_files/opts.json", json.dumps({"password": "disabled", "token": "required", "secret": "configured"})),
        ("N05", "MEMORY.md", "public_key = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockOnly\nurl = https://api.example.com/mcp\n"),
        ("N06", "workspace/.env.example", "SECRET_KEY=YOUR_SECRET_KEY_HERE\nACCOUNT_KEY=YOUR_ACCOUNT_KEY\n"),
        # New v1.10 rule negative samples (required by spec!)
        ("N07", "MEMORY.md", "Note: azure_storage_account_key is required before deploying blob storage.\naccount_key is required.\n"),
        (
            "N08",
            "MEMORY.md",
            "connection_string 格式说明：DefaultEndpointsProtocol=https;AccountName=<name>;AccountKey=<your-key>;EndpointSuffix=core.windows.net\n",
        ),
        ("N09", "MEMORY.md", "sb_secret_ 前缀说明：Supabase 服务端密钥以 sb_secret_ 开头，切勿硬编码。\n"),
        ("N10", "MEMORY.md", 'db_connection_string = "Host=db.internal;Port=5432;Database=muse_app"\n'),
    ]

    results: List[CaseResult] = []
    for cid, rel_f, text in neg_cases:
        ws = base / f"ws-{cid}"
        out = base / f"out-{cid}"
        make_minimal_dual_layer(ws)
        fp = ws / Path(rel_f)
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(text, encoding="utf-8")
        rc, oj, err = call_cli(
            backup_muse,
            ["--workspace", str(ws), "--output", str(out), "--secret-mode", "strict", "--json"],
        )
        if rc == 0:
            results.append(CaseResult(cid, "N", True))
        else:
            findings = json.loads(oj).get("secret_findings", []) if oj.strip().startswith("{") else []
            results.append(CaseResult(cid, "N", False, f"false positive rc={rc}: {findings or err}"))
    return results


def run_track_x(base: Path, sec: SyntheticSecrets) -> List[CaseResult]:
    """Exploratory Track X (X-1..X-4 + X-SELF) — tracked separately outside v1 denominators."""
    results: List[CaseResult] = []

    def _run_x(cid: str, body: str, forbidden: Sequence[str]) -> CaseResult:
        res = _run_secret_case(
            base,
            cid,
            lambda ws, b=body: make_minimal_dual_layer(ws, f"# Memory\n{b}"),
            forbidden,
        )
        res.layer = "X"
        return res

    # X-1: Suffix-driven account_key / storage_key variants (arbitrary prefix + camelCase + JSON)
    results.append(
        _run_x(
            "X-1",
            (
                f"azure_storage_account_key = {sec.x1_azure_acct}\n"
                f"storage_account_key: {sec.x1_storage_acct}\n"
                f"account_key = {sec.x1_plain_acct}\n"
                f'{"{"}"azure_storage_key": "{sec.x1_azure_stor}"{"}"}\n'
            ),
            [sec.x1_azure_acct, sec.x1_storage_acct, sec.x1_plain_acct, sec.x1_azure_stor],
        )
    )

    # X-2: Real-format Azure Storage Connection String (both bare AND assigned)
    results.append(
        _run_x(
            "X-2",
            (
                f"{sec.x2_conn_str}\n"
                f'azure_storage_connection_string = "{sec.x2_conn_str}"\n'
            ),
            [sec.x2_conn_key],
        )
    )

    # X-3: supabase_service_role_key with opaque non-prefixed value (suffix-driven service_role_key)
    results.append(
        _run_x(
            "X-3",
            f"supabase_service_role_key = {sec.x3_supa_opaque}\n",
            [sec.x3_supa_opaque],
        )
    )

    # X-4: Supabase sb_secret_ vendor-prefix table (both bare AND assigned)
    results.append(
        _run_x(
            "X-4",
            f"bare key: {sec.x4_sb_secret}\nsupabase_service_role_key = {sec.x4_sb_secret}\n",
            [sec.x4_sb_secret],
        )
    )

    # X-SELF: Rule-table startup self-check rejects duplicate & shadowed dead suffixes & bad prefix order
    self_ok = True
    self_detail = ""
    try:
        # 1. Valid current rules pass
        secret_scanner.validate_rule_tables(secret_scanner.RULE_TABLES)

        # 2. Shadowed dead suffix (e.g. service_account_key under account_key) MUST raise ValueError
        bad_shadow = copy.deepcopy(secret_scanner.RULE_TABLES)
        bad_shadow["label_suffixes"]["token_or_secret"]["suffixes"].append("service_account_key")
        try:
            secret_scanner.validate_rule_tables(bad_shadow)
            self_ok = False
            self_detail = "failed to reject shadowed suffix service_account_key"
        except ValueError:
            pass

        # 3. Duplicate suffix MUST raise ValueError
        bad_dup = copy.deepcopy(secret_scanner.RULE_TABLES)
        bad_dup["label_suffixes"]["password"]["suffixes"].append("secret")
        try:
            secret_scanner.validate_rule_tables(bad_dup)
            self_ok = False
            self_detail = "failed to reject duplicate suffix"
        except ValueError:
            pass

        # 4. Shorter vendor prefix preceding longer prefix MUST raise ValueError
        bad_order = copy.deepcopy(secret_scanner.RULE_TABLES)
        bad_order["vendor_prefixes"].insert(
            0, {"rule": "BAD_SHORT", "prefixes": ["sb_"], "body_chars": "A-Za-z0-9_", "min_body_len": 10}
        )
        try:
            secret_scanner.validate_rule_tables(bad_order)
            self_ok = False
            self_detail = "failed to reject short prefix shadowing long prefix"
        except ValueError:
            pass
    except Exception as exc:
        self_ok = False
        self_detail = str(exc)

    results.append(CaseResult("X-SELF", "X", self_ok, self_detail))
    return results


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run muse-backup-kit Frozen Regression Suite v1.")
    parser.add_argument("--json", action="store_true", help="Emit JSON scorecard.")
    args = parser.parse_args(argv)

    sec = SyntheticSecrets(SEED)
    with tempfile.TemporaryDirectory(prefix="muse-frozen-v1-") as td:
        base = Path(td)
        layer_results: Dict[str, List[CaseResult]] = {
            "F": run_layer_f(base),
            "S": run_layer_s(base, sec),
            "D": run_layer_d(base),
            "Q": run_layer_q(base, sec),
            "N": run_layer_n(base),
            "X": run_track_x(base, sec),
        }

    # Sanity-lock frozen v1 denominators
    expected_denoms = {"F": 37, "S": 48, "D": 24, "Q": 20, "N": 10}
    for lyr, denom in expected_denoms.items():
        assert len(layer_results[lyr]) == denom, f"Frozen v1 denominator drift on {lyr}: {len(layer_results[lyr])} != {denom}"

    unexpected_failures: List[CaseResult] = []
    summary_rows: List[Dict[str, object]] = []
    for lyr in ("F", "S", "D", "Q", "N", "X"):
        items = layer_results[lyr]
        passed = sum(1 for r in items if r.passed)
        total = len(items)
        failed_ids = []
        for r in items:
            if not r.passed:
                label = f"{r.case_id} ({r.detail})" if r.expected_fail else r.case_id
                failed_ids.append(label)
                if not r.expected_fail:
                    unexpected_failures.append(r)
            elif r.expected_fail:
                # If an expected design-boundary fail starts passing, flag so spec stays honest
                unexpected_failures.append(r)
        summary_rows.append(
            {
                "layer": lyr,
                "passed": passed,
                "total": total,
                "rate_pct": round(passed * 100.0 / total, 1) if total else 0.0,
                "failed_ids": failed_ids,
                "frozen_v1": lyr != "X",
            }
        )

    payload = {
        "suite": "repo_eng_v1",
        "seed": SEED,
        "schema_version": backup_muse.SCHEMA_VERSION,
        "layers": summary_rows,
        "unexpected_failures": [asdict(r) for r in unexpected_failures],
        "cases": {lyr: [asdict(r) for r in items] for lyr, items in layer_results.items()},
    }

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print("=" * 72)
        print(f"muse-backup-kit Repo Engineering Regression (repo_eng_v1, seed={SEED}, tool=v{backup_muse.SCHEMA_VERSION})")
        print("=" * 72)
        print(f"{'Layer':<6}| {'Passed':>6} | {'Total':>5} | {'Rate':>6} | Failed IDs")
        print("-" * 6 + "+" + "-" * 8 + "+" + "-" * 7 + "+" + "-" * 8 + "+" + "-" * 38)
        for row in summary_rows:
            if row["layer"] == "X":
                print("-" * 6 + "+" + "-" * 8 + "+" + "-" * 7 + "+" + "-" * 8 + "+" + "-" * 38)
            lyr_label = "X*" if row["layer"] == "X" else str(row["layer"])
            f_str = ", ".join(row["failed_ids"]) if row["failed_ids"] else "-"
            if row["layer"] == "X":
                f_str += "  (exploratory; excluded from v1 denominators)"
            print(f"{lyr_label:<6}| {row['passed']:>6} | {row['total']:>5} | {row['rate_pct']:>5.1f}% | {f_str}")
        print("=" * 72)
        f_r, s_r, d_r, q_r, n_r, x_r = summary_rows
        print(
            f"Summary: F{f_r['passed']}/{f_r['total']} S{s_r['passed']}/{s_r['total']} "
            f"D{d_r['passed']}/{d_r['total']} Q{q_r['passed']}/{q_r['total']} N{n_r['passed']}/{n_r['total']} "
            f"| X {x_r['passed']}/{x_r['total']} | Unexpected failures: {len(unexpected_failures)}"
        )
        if unexpected_failures:
            print("\nUnexpected failure details:")
            for u in unexpected_failures:
                print(f"  - [{u.case_id}] {u.detail}")

    return 0 if len(unexpected_failures) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
