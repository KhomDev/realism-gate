#!/usr/bin/env python3
"""Mutation recall measured with `realism-gate mutate` (plan Workstream 2).

For every eligible source, `mutate` produces a valid mutant: it parses and the
defect is present as the rule defines it, checked structurally and independently
of the rule's verdict. This script then runs a (frozen) binary on each mutant
and counts the ones where the target rule fires. Validity never depends on the
measured binary, so the number is not the generator measuring itself.

Usage:
  run.py --binary BIN --out results.json --md results.md [--split tuning|held-out|all]
  run.py --binary BIN --out results.json --md results.md --check

`--check` regenerates both files and fails on any difference.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEED = "rg-recall-mutate-2026-12-02"
TUNE_MAX = 49
RULES = ("RG08", "RG09", "RG10", "RG11")
LANGS = ("solidity", "rust", "typescript")
SUFFIX = {"solidity": (".sol",), "rust": (".rs",), "typescript": (".ts",)}


def corpus_dirs(lang: str) -> list[Path]:
    if lang == "solidity":
        bases = [".corpus/defihacklabs/src/test", ".corpus/defivulnlabs/src/test"]
    else:
        bases = [".corpus/solana-poc-v6"]
    out = []
    for base in bases:
        d = ROOT / base
        if d.is_dir():
            out.append(d)
    return out


def sources(lang: str) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for d in corpus_dirs(lang):
        for suffix in SUFFIX[lang]:
            for p in d.rglob(f"*{suffix}"):
                if (
                    "node_modules" in p.parts
                    or "target" in p.parts
                    or "_legacy" in p.parts
                    or p.name.endswith(".d.ts")
                    or p.stat().st_size > 200_000
                ):
                    continue
                out.append((p.relative_to(ROOT).as_posix(), p))
    out.sort()
    return out


def split_of(source_id: str) -> str:
    h = int(hashlib.sha256(f"{SEED}|{source_id}".encode()).hexdigest()[:8], 16) % 100
    return "tuning" if h <= TUNE_MAX else "held-out"


def run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, cwd=ROOT)


def mutants(binary: str, path: Path, rule: str) -> list[dict]:
    try:
        out = subprocess.run(
            [binary, "mutate", str(path), "--rule", rule],
            capture_output=True,
            cwd=ROOT,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        return []
    if out.returncode != 0:
        return []
    try:
        return json.loads(out.stdout).get("mutants", [])
    except json.JSONDecodeError:
        return []


_REPORT_CACHE: dict[tuple[str, str], dict] = {}


def check(binary: str, path: Path) -> dict:
    key = (binary, str(path))
    if key in _REPORT_CACHE:
        return _REPORT_CACHE[key]
    out = run(
        [
            binary,
            "check",
            str(path),
            "--no-declaration",
            "--no-config",
            "--format",
            "json",
            "--fail-on",
            "never",
        ]
    )
    try:
        report = json.loads(out.stdout)
    except json.JSONDecodeError:
        report = {"findings": [], "parse_errors": [out.stderr.decode(errors="replace")[:200]]}
    _REPORT_CACHE[key] = report
    return report


def wilson(k: int, n: int) -> list[float] | None:
    if n == 0:
        return None
    z = 1.959964
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return [max(0.0, centre - half), min(1.0, centre + half)]


def measure(generator: str, binary: str, split: str, tmp: Path, max_files: int) -> dict:
    cells: dict[str, dict[str, dict]] = {}
    for rule in RULES:
        for lang in LANGS:
            detected = valid = 0
            for source_id, path in sources(lang)[:max_files]:
                if split != "all" and split_of(source_id) != split:
                    continue
                for i, mutant in enumerate(mutants(generator, path, rule)):
                    if not mutant.get("valid") or not mutant.get("source"):
                        continue
                    valid += 1
                    out = tmp / f"{rule}-{lang}-{valid}-{i}{path.suffix}"
                    out.write_text(mutant["source"], encoding="utf-8", errors="surrogateescape")
                    report = check(binary, out)
                    if any(f.get("rule") == rule for f in report.get("findings", [])):
                        detected += 1
            cells.setdefault(rule, {})[lang] = {
                "detected": detected,
                "valid": valid,
                "interval": wilson(detected, valid) if valid >= 10 else None,
            }
            print(f"{rule} {lang}: {detected}/{valid}", file=sys.stderr)
    return {"seed": SEED, "split": split, "cells": cells}


def markdown(result: dict) -> str:
    lines = [
        "# Mutation recall (structural mutants)",
        "",
        f"Seed `{result['seed']}`; split **{result['split']}**. Detection / valid; "
        "Wilson 95% where n >= 10, otherwise counts.",
        "",
        "| Rule | Language | Detected / valid | 95% interval |",
        "|---|---|---:|---|",
    ]
    for rule in RULES:
        for lang in LANGS:
            cell = result["cells"].get(rule, {}).get(lang)
            if not cell:
                continue
            interval = cell["interval"]
            shown = (
                f"[{interval[0]:.3f}, {interval[1]:.3f}]"
                if interval
                else f"count ({cell['valid']} < 10)"
            )
            lines.append(
                f"| {rule} | {lang} | {cell['detected']}/{cell['valid']} | {shown} |"
            )
    lines += [
        "",
        "Reproduce with `python eval/recall/run.py --binary <binary> --out ... --md ...`.",
        "The generator is `realism-gate mutate`; validity is structural and does",
        "not consult the rule's verdict. The measured binary is the one passed in.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--generator", help="the build with `mutate` (default: --binary)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--md", required=True)
    ap.add_argument("--split", choices=("tuning", "held-out", "all"), default="all")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--max-files", type=int, default=150)
    args = ap.parse_args()

    import tempfile

    with tempfile.TemporaryDirectory(dir=ROOT / "eval" / "recall") as tmp:
        result = measure(args.generator or args.binary, args.binary, args.split, Path(tmp), args.max_files)
    out = json.dumps(result, indent=2, sort_keys=True) + "\n"
    md = markdown(result)
    if args.check:
        ok = True
        for path, want in ((Path(args.out), out), (Path(args.md), md)):
            if not path.exists() or path.read_text(encoding="utf-8") != want:
                print(f"stale: {path}", file=sys.stderr)
                ok = False
        return 0 if ok else 1
    Path(args.out).write_text(out, encoding="utf-8")
    Path(args.md).write_text(md, encoding="utf-8")
    print(f"wrote {args.out} and {args.md}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
