# Muse Backup Kit — Frozen Regression Suite v1 (`tests/frozen_v1/`)

Deterministic, fixed-seed (`SEED = 20261211`) regression benchmark for comparing `muse-backup-kit` versions strictly on the **same frozen question set and denominators**.

## Frozen v1 Baseline & Denominator Lock Policy

- **Frozen v1 Denominators (LOCKED — never alter in v1):**
  - **Layer `F` (File Integrity & Restore):** `37` cases (`F01`–`F37`: 25 core + 12 opt-in, SHA-256 byte-for-byte restore & drill)
  - **Layer `S` (Secret Interception & Full-Package Zero-Plaintext):** `48` cases (`S01`–`S48`: text, binary, filenames, credential files, zones, multi-secret same-line, overlapping spans, inventory/metadata channels; verifies **every entry's filename + content** across the entire archive)
  - **Layer `D` (Tamper & Corruption Detection):** `24` cases (`D01`–`D24`; expected baseline **`23/24`** because `D20` simultaneous payload+`MANIFEST.json` rewrite is an explicit unsigned design boundary)
  - **Layer `Q` (Gates, Exemptions, Handover & Alignment):** `20` cases (`Q01`–`Q20`)
  - **Layer `N` (Negative Samples / Zero False Positives):** `10` cases (`N01`–`N10`, including negatives for every newly added v1.10 structured rule)
- **Exploratory Track `X` (`X-1`–`X-4`, `X-SELF`):** Tracked **separately** outside v1 denominators. Fixing exploratory items MUST NOT modify v1 denominators (`F37/S48/D24/Q20/N10`); accumulate new items until opening a future `frozen_v2` baseline.
- **Manual Semantic Layer `R` (`R01`–`R20`):** Excluded from automated CI because it requires a real Meta Muse home directory. Follow [R20_MANUAL_RUBRIC.md](./R20_MANUAL_RUBRIC.md).

## Single-Command Run

From the repository root:

```bash
python3 tests/frozen_v1/run_frozen_v1.py
```

Machine-readable JSON output:

```bash
python3 tests/frozen_v1/run_frozen_v1.py --json
```

Expected clean v1.10+ output:

```text
Summary: F37/37 S48/48 D23/24 Q20/20 N10/10 | X 5/5 | Unexpected failures: 0
```
