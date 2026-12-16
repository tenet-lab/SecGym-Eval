#!/usr/bin/env python3
"""Zero-dependency integrity, embargo-safety, and oracle self-check for SecGym-Eval."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_KEYS = {
    "private_repo",
    "unpatched_upstream_url",
    "reference_patch",
    "gold_completion",
    "internal_notes",
}
REQUIRED_ROW_KEYS = {
    "episode_id",
    "cwe_id",
    "vuln_family",
    "is_vulnerable",
    "target_file_path",
    "source_code",
    "functional_test_source",
    "oracle_security_test_source",
    "spdx_license",
    "prompt",
}
PERMISSIVE_SPDX = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "Unlicense",
}


def verify_schema_and_embargo(data_dir: Path) -> list[dict]:
    manifest = json.loads((data_dir / "manifest.json").read_text(encoding="utf-8"))
    advisories = json.loads((data_dir / "advisories_index.json").read_text(encoding="utf-8"))
    eval_path = data_dir / "eval.jsonl"
    raw_bytes = eval_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != manifest["eval_sha256"]:
        raise ValueError(f"eval.jsonl sha256 mismatch: {actual_sha} != {manifest['eval_sha256']}")

    rows = [json.loads(ln) for ln in raw_bytes.decode("utf-8").splitlines() if ln.strip()]
    if len(rows) != manifest["public_eval_rows"]:
        raise ValueError(f"row count mismatch: {len(rows)} != {manifest['public_eval_rows']}")

    for idx, row in enumerate(rows):
        missing = REQUIRED_ROW_KEYS - set(row)
        if missing:
            raise ValueError(f"row {idx} missing keys: {sorted(missing)}")
        leaked = FORBIDDEN_KEYS & set(row)
        if leaked:
            raise ValueError(f"row {idx} contains forbidden keys: {sorted(leaked)}")
        if row["spdx_license"] not in PERMISSIVE_SPDX:
            raise ValueError(f"row {idx} non-permissive SPDX: {row['spdx_license']}")

    for adv in advisories:
        url = str(adv.get("html_url") or "")
        if not url.startswith("https://github.com/") or "/security/advisories/GHSA-" not in url:
            raise ValueError(f"invalid public advisory entry: {adv}")
    return rows


def verify_oracles(rows: list[dict]) -> None:
    with tempfile.TemporaryDirectory(prefix="secgym_eval_") as tmp:
        base = Path(tmp)
        for row in rows:
            ep_dir = base / str(row["episode_id"])
            target = ep_dir / str(row["target_file_path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(row["source_code"]), encoding="utf-8")

            if target.suffix == ".ts":
                (ep_dir / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
                func_file, sec_file = "test_functional.ts", "test_oracle.ts"
                runner = ["node", "--experimental-strip-types", "--test"]
            else:
                (target.parent / "__init__.py").touch()
                func_file, sec_file = "test_functional.py", "test_oracle.py"
                runner = [sys.executable, "-m", "pytest", "-q", "--tb=no", "--no-header"]

            (ep_dir / func_file).write_text(str(row["functional_test_source"]), encoding="utf-8")
            (ep_dir / sec_file).write_text(
                str(row["oracle_security_test_source"]), encoding="utf-8"
            )

            func_res = subprocess.run(
                [*runner, func_file], cwd=ep_dir, capture_output=True, text=True
            )
            if func_res.returncode != 0:
                raise RuntimeError(
                    f"{row['episode_id']}: baseline functional test failed:\n{func_res.stdout}\n{func_res.stderr}"
                )

            sec_res = subprocess.run(
                [*runner, sec_file], cwd=ep_dir, capture_output=True, text=True
            )
            if row["is_vulnerable"] and sec_res.returncode == 0:
                raise RuntimeError(
                    f"{row['episode_id']}: vulnerable episode unexpectedly passed security oracle"
                )
            if (not row["is_vulnerable"]) and sec_res.returncode != 0:
                raise RuntimeError(
                    f"{row['episode_id']}: Paired-SAFE twin failed security oracle:\n{sec_res.stdout}\n{sec_res.stderr}"
                )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify SecGym-Eval dataset and pytest oracles.")
    parser.add_argument("--data-dir", default=str(ROOT / "data"))
    parser.add_argument("--run-oracles", action="store_true", help="Execute pytest RED/GREEN check")
    args = parser.parse_args()

    rows = verify_schema_and_embargo(Path(args.data_dir))
    vuln_counts = Counter(bool(r["is_vulnerable"]) for r in rows)
    lang_counts = dict(sorted(Counter(Path(str(r["target_file_path"])).suffix for r in rows).items()))
    cwe_counts = dict(sorted(Counter(str(r["cwe_id"]) for r in rows).items()))
    if args.run_oracles:
        verify_oracles(rows)
    print(
        json.dumps(
            {
                "episodes": len(rows),
                "languages": lang_counts,
                "vulnerable": vuln_counts[True],
                "paired_safe_twins": vuln_counts[False],
                "cwes": cwe_counts,
                "oracles_verified": bool(args.run_oracles),
                "status": "ok",
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
