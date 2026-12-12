# Muse Backup Kit — Repo Engineering Regression Suite (`tests/frozen_v1/`)

> **Scope Clarification (Important):** This directory is the **repository's self-contained engineering regression suite** (`repo_eng_v1`, fixed seed `SEED = 20261211`). Its layer letters (`F/S/D/Q/N`) and denominators (`37/48/24/20/10`) are locked for **in-repo commit-to-commit regression tracking**, and do **NOT** claim 1-to-1 question-bank equivalence with any external private Muse v1 evaluation rubric. Scores from this suite should only be compared against prior runs of this exact repo suite.

## Locked Repo Regression Denominators

- **Layer `F` (File Integrity & Restore):** `37` cases (`F01`–`F37`: 25 core + 12 opt-in, SHA-256 byte-for-byte restore & drill)
- **Layer `S` (Secret Interception & Full-Package Zero-Plaintext):** `48` cases (`S01`–`S48`: text, binary, filenames, credential files, zones, multi-secret same-line, overlapping spans, inventory/metadata channels; verifies **every entry's filename + content** across the entire archive)
- **Layer `D` (Tamper & Corruption Detection):** `24` cases (`D01`–`D24`; expected baseline **`23/24`** because `D20` simultaneous payload+`MANIFEST.json` rewrite is an explicit unsigned design boundary)
- **Layer `Q` (Engineering Gates, Exemptions, Handover & Alignment):** `20` cases (`Q01`–`Q20`)
- **Layer `N` (Negative Samples / Zero False Positives):** `10` cases (`N01`–`N10`, including negatives for every newly added v1.10 structured rule)
- **Exploratory Track `X` (`X-1`–`X-4`, `X-SELF`):** Tracked **separately** outside locked denominators. Fixing exploratory items MUST NOT modify `repo_eng_v1` denominators (`F37/S48/D24/Q20/N10`); accumulate new items until opening a future `v2` baseline.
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
