# SecGym-Eval — Polyglot (`Python` + `TypeScript`) White-Box Patching & `Paired-SAFE` Abstention Benchmark

[![CI](https://github.com/tenet-lab/SecGym-Eval/actions/workflows/ci.yml/badge.svg)](https://github.com/tenet-lab/SecGym-Eval/actions/workflows/ci.yml)
[![Core Engine: tenet-lab](https://img.shields.io/github/stars/mrAndreyIsachenko/tenet-lab?style=social&label=Star%20mrAndreyIsachenko%2Ftenet-lab)](https://github.com/mrAndreyIsachenko/tenet-lab)
[![HF Dataset](https://img.shields.io/badge/HF_Dataset-tenet--lab%2FSecGym--Eval-FFD21E.svg)](https://huggingface.co/datasets/tenet-lab/SecGym-Eval)
[![PyPI](https://img.shields.io/pypi/v/tenet-lab.svg)](https://pypi.org/project/tenet-lab/)
[![Paper DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.24945467-007ec6.svg)](https://doi.org/10.5281/zenodo.24945467)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

**`SecGym-Eval`** is the reproducible evaluation benchmark and embargo-safe disclosure ledger accompanying **[`tenet-lab`](https://github.com/mrAndreyIsachenko/tenet-lab)** (*Tenet Audit & SecGym: Subspace-Safe RLVR, Paired-SAFE Abstention, and Streaming MoE Compaction for Air-Gapped Vulnerability Patching*, [DOI: `10.5281/zenodo.24945467`](https://doi.org/10.5281/zenodo.24945467)).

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
```
