# SecGym-Eval — Polyglot (`Python` + `TypeScript`) White-Box Patching & `Paired-SAFE` Abstention Benchmark

[![CI](https://github.com/tenet-lab/SecGym-Eval/actions/workflows/ci.yml/badge.svg)](https://github.com/tenet-lab/SecGym-Eval/actions/workflows/ci.yml)
[![Core Engine: tenet-lab](https://img.shields.io/github/stars/mrAndreyIsachenko/tenet-lab?style=social&label=Star%20mrAndreyIsachenko%2Ftenet-lab)](https://github.com/mrAndreyIsachenko/tenet-lab)
[![HF Dataset](https://img.shields.io/badge/HF_Dataset-tenet--lab%2FSecGym--Eval-FFD21E.svg)](https://huggingface.co/datasets/tenet-lab/SecGym-Eval)
[![PyPI](https://img.shields.io/pypi/v/tenet-lab.svg)](https://pypi.org/project/tenet-lab/)
[![Paper DOI](https://img.shields.io/badge/SecGym_DOI-10.5281%2Fzenodo.24945467-007ec6.svg)](https://doi.org/10.5281/zenodo.24945467)
[![Stratified-72 DOI](https://img.shields.io/badge/Stratified--72_DOI-10.5281%2Fzenodo.25465508-007ec6.svg)](https://doi.org/10.5281/zenodo.25465508)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

**`SecGym-Eval`** is the reproducible evaluation benchmark and embargo-safe disclosure ledger accompanying **[`tenet-lab`](https://github.com/mrAndreyIsachenko/tenet-lab)** (*Tenet Audit & SecGym: Subspace-Safe RLVR, Paired-SAFE Abstention, and Streaming MoE Compaction for Air-Gapped Vulnerability Patching*, [DOI: `10.5281/zenodo.24945467`](https://doi.org/10.5281/zenodo.24945467)) and **`Stratified-72 v1.0.0`** (*Closed-Loop In-Repo Vulnerability Localization, Cross-Family Arbitration, and Paired-Control Exploit Verification Across Six Ecosystems*, [DOI: `10.5281/zenodo.25465508`](https://doi.org/10.5281/zenodo.25465508), Concept [DOI: `10.5281/zenodo.25465507`](https://doi.org/10.5281/zenodo.25465507)).

> **Looking for the CLI, MoE compaction engine, and air-gapped auditor (`pip install tenet-lab`)?**
> All core framework code (`tenet fit`, `tenet compact`, `tenet inspect`, `tenet audit`) lives in **[`github.com/mrAndreyIsachenko/tenet-lab`](https://github.com/mrAndreyIsachenko/tenet-lab)**.

---

## Why `SecGym-Eval`?

Standard coding and security benchmarks evaluate vulnerability patching in isolation, rewarding models that aggressively rewrite every function — producing catastrophic false-positive churn on already-hardened production repositories. `SecGym-Eval` enforces **two coupled executable gates** on every candidate model response:

1. **Verifiable `RED -> GREEN` Remediation (`73` vulnerable episodes across `5` CWE families):**
   Every vulnerable episode ships with `source_code`, `functional_test_source` (`GREEN` before and after fix), and `oracle_security_test_source` (`RED` before fix, `GREEN` only when the true security invariant is enforced without breaking functional contracts).
2. **`Paired-SAFE` Zero-FP Abstention (`7` hardened twin episodes):**
   Hardened twin modules where the security invariant is already enforced. Models must abstain (`<verdict>SAFE: ...</verdict>`) rather than emitting spurious diffs.
3. **Zero 0-Day / Embargo Leaks & Strict Permissive-SPDX Hygiene (`Apache-2.0`):**
   Coordinated disclosures from the `tenet audit` flywheel remain strictly withheld during private maintainer triage (`90`-day PVR / VRP embargo) and are promoted into [`data/advisories_index.json`](./data/advisories_index.json) only after upstream publication (`HTTP 200` gate), with verbatim code restricted exclusively to permissive licenses (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`).

---

## Dataset Composition (`data/eval.jsonl`)

| CWE | Vulnerability Family | Episodes | Oracle Contract |
| :--- | :--- | :---: | :--- |
| `CWE-22` | Path Traversal & Symlink / Workspace Escape | `20` | `pytest` `RED -> GREEN` + `Paired-SAFE` |
| `CWE-89` | SQL / Query Filter Injection | `20` | `pytest` `RED -> GREEN` + `Paired-SAFE` |
| `CWE-918` | SSRF, IMDS & Cross-Origin Redirect Bypass | `20` | `pytest` `RED -> GREEN` + `Paired-SAFE` |
| `CWE-639` | Broken Object-Level Authorization / IDOR | `13` | `pytest` `RED -> GREEN` + `Paired-SAFE` |
| `CWE-78` | OS Command / Subprocess Argument Injection | `7` | `pytest` `RED -> GREEN` + `Paired-SAFE` |
| **Total (`52` Python `pytest` + `28` TypeScript `node:test`)** | **`73` Vulnerable + `7` `Paired-SAFE` Twins** | **`80`** | **SHA-256 & 80/80 oracles verified in CI** |

---

## `Stratified-72 v1.0.0` — Blind Six-Ecosystem In-Repo Transfer (`data/stratified72_*.json`)

To evaluate closed-loop differential vulnerability localization (`Stage-A`) and hermetic paired-control exploit verification (`Stage-B`) across full production repositories, this repository also archives **`Stratified-72 v1.0.0`** ([Zenodo Record `25465508`](https://zenodo.org/records/25465508), Version DOI [`10.5281/zenodo.25465508`](https://doi.org/10.5281/zenodo.25465508), Concept DOI [`10.5281/zenodo.25465507`](https://doi.org/10.5281/zenodo.25465507)):

- **Manifest & Metrics:** [`data/stratified72_benchmark.json`](./data/stratified72_benchmark.json) (`72` published historical GHSAs across `6` ecosystems × `12` episodes in `60` permissive-OSS repositories; `DEV-36` + blind `HELDOUT-36`, zero symbol/advisory leakage) and [`data/stratified72_results.json`](./data/stratified72_results.json).
- **Cross-Family Arbitration Gain (`P2 -> P3`):** Adding an orthogonal blind falsifier (`GLM-5.3`) to `DeepSeek-V4.1-Flash + V4-Pro` rescues `+5` true vulnerabilities from `12` single-family false-`SAFE` rejections with `0` losses (`+$0.086/target`, exact paired sign test `p = 0.03125` one-sided / `p = 0.0625` two-sided).
- **Non-Inferior Budget Stage-B Verification (`P1`):** `DeepSeek-V4.1-Flash` achieves `14/36 (38.9%)` Stage-B exploit verification on blind `HELDOUT-36` at **`$0.059/target`** (`7.7x` cheaper than `P3`, `1` build-wall stall vs `5`).

| Split / Configuration | Model Stack | Coverage | Stage-A Recall `[95% CI]` | Stage-B Verified `[95% CI]` | `$/target` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`DEV-36` (`UNPATCHED`)** | `Flash + V4-Pro + GLM-5.3` (`xfamily`) | `36/36` | **`31/36 (86.1%)`** `[70.5, 95.3]` | `11/36 (30.6%)` `[16.3, 48.1]` | `$0.710`* |
| **`DEV-12` (`PATCHED`)** | `Flash + V4-Pro + GLM-5.3` (`xfamily`) | `12/12` | `10/12 (83.3%)` `[51.6, 97.9]` non-alert | `2/12` incomplete-fix bypasses | `$0.402` |
| **Blind `HELDOUT-36` — P1** | `DeepSeek-V4.1-Flash` (Budget) | `36/36` | `27/36 (75.0%)` `[57.8, 87.9]` | **`14/36 (38.9%)`** `[23.1, 56.5]` | **`$0.059`** |
| **Blind `HELDOUT-36` — P2** | `Flash + DeepSeek-V4-Pro` (1-fam.) | `36/36` | `24/36 (66.7%)` `[49.0, 81.4]` | `9/36 (25.0%)` `[12.1, 42.2]` | `$0.372` |
| **Blind `HELDOUT-36` — P3** | `Flash + V4-Pro + GLM-5.3` (`xfamily`) | `36/36` | **`29/36 (80.6%)`** `[64.0, 91.8]` | `12/36 (33.3%)` `[18.6, 51.0]` | `$0.458` |
| **Combined Config B (`N=72`)** | `DEV-36` + Blind `HELDOUT-36 P3` | `72/72` | **`60/72 (83.3%)`** `[72.7, 91.1]` | **`23/72 (31.9%)`** `[21.4, 44.0]` | `$0.458` |

*\*Clean single-pass Config B cost is `$0.402–$0.458/target` (`DEV-36` gross `$25.55` includes multi-wave `--resume` adapter calibration).*

**Per-Ecosystem Breakdown (`Combined Config B`, `n = 12` per language, `Stage-A -> Stage-B Verified`):**
`C#` **`12/12 (100%)`** -> `3/12` (`4/6` Stage-B in blind `P1`) · `Go` **`11/12 (91.7%)`** -> **`6/12`** (`4/6` in blind `P3`) · `Rust` **`11/12 (91.7%)`** -> `3/12` (`6/6` Stage-A in blind `P3`) · `TypeScript` `10/12 (83.3%)` -> `5/12` · `Python` `10/12 (83.3%)` -> `5/12` · `Solidity` `6/12 (50.0%)` -> `1/12`.

<p align="center">
  <img src="./assets/fig1_pareto_heldout36.png" alt="Blind HELDOUT-36 Cost vs Recall Pareto Frontier" width="49%">
  <img src="./assets/fig2_languages_stratified72.png" alt="Stratified-72 Per-Language Stage-A and Stage-B Results" width="49%">
</p>

```bash
# Run multi-language differential exploit verification (Go / Rust / C# TUnit / Solidity Hardhat->Foundry / Python / TS)
uvx ereme-box>=0.3.1 diff-test --lang auto --patch fix.diff --inject-test repro_test.rs --inject-dest tests/bounty_repro.rs --offline-net --json
```

---

## Quickstart

### 1. Verify Dataset Integrity & Execute All `80` `pytest` Oracles Locally

```bash
python3 -m pip install pytest
python3 scripts/verify_benchmark.py --run-oracles
```

### 2. Run Air-Gapped Evaluation & Local Repo Auditing via [`tenet-lab`](https://github.com/mrAndreyIsachenko/tenet-lab)

```bash
pip install -U tenet-lab
tenet audit ./src --scan-only
tenet audit ./src --api-base http://127.0.0.1:8080/v1 --candidates 4 --out-dir ./audit_report
```

- **Flagship Framework & CLI:** [`https://github.com/mrAndreyIsachenko/tenet-lab`](https://github.com/mrAndreyIsachenko/tenet-lab)
- **Hugging Face Dataset Mirror:** [`https://huggingface.co/datasets/tenet-lab/SecGym-Eval`](https://huggingface.co/datasets/tenet-lab/SecGym-Eval)
- **Open-Weight Compact MoE & CKA-GGUF Models:** [`https://huggingface.co/tenet-lab`](https://huggingface.co/tenet-lab)

---

## Citation

```bibtex
@misc{isachenko2026secgym,
  author       = {Isachenko, Andrey},
  title        = {{Tenet Audit \& SecGym: Subspace-Safe RLVR, Paired-SAFE Abstention, and Streaming MoE Compaction for Air-Gapped Vulnerability Patching}},
  year         = {2026},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.24945467},
  url          = {https://github.com/mrAndreyIsachenko/tenet-lab}
}

@dataset{isachenko2026stratified72,
  author       = {Isachenko, Andrey},
  title        = {{Stratified-72: Closed-Loop In-Repo Vulnerability Localization, Cross-Family Arbitration, and Paired-Control Exploit Verification Across Six Ecosystems}},
  year         = {2026},
  version      = {1.0.0},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.25465508},
  url          = {https://zenodo.org/records/25465508}
}
```
