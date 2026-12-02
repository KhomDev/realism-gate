#!/usr/bin/env python3
"""Generate the hand-read validity sample for `realism-gate mutate`.

The sample is the evidence that the operators produce the defect they claim,
before any recall number is reported (plan Workstream 2, item 5). One line per
mutant: the base's identity, the operator, a unified diff, and a verdict that a
reader sets by hand. This script only generates candidates; it never fills the
verdict.

Usage:
  python eval/recall/generate_sample.py --binary target/debug/realism-gate[.exe] \
      --out eval/recall/sample-2026-12-02.jsonl --per 10
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LANGUAGES = {
    "solidity": [".corpus/defihacklabs/src/test", ".corpus/defivulnlabs/src/test"],
    "rust": [".corpus/solana-poc-v6"],
    "typescript": [".corpus/solana-poc-v6"],
}
SUFFIX = {"solidity": (".sol",), "rust": (".rs",), "typescript": (".ts",)}
RULES = ("RG08", "RG09", "RG10", "RG11")


def sources(lang: str) -> list[Path]:
    out: list[Path] = []
    for base in LANGUAGES[lang]:
        d = ROOT / base
        if not d.is_dir():
            continue
        for suffix in SUFFIX[lang]:
            out.extend(
                p
                for p in d.rglob(f"*{suffix}")
                if "node_modules" not in p.parts
                and "target" not in p.parts
                and "_legacy" not in p.parts
                and not p.name.endswith(".d.ts")
                and p.stat().st_size <= 200_000
            )
    out.sort()
    return out


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def mutate(binary: str, path: Path, rule: str) -> list[dict] | None:
    try:
        out = subprocess.run(
            [binary, "mutate", str(path), "--rule", rule],
            capture_output=True,
            cwd=ROOT,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        return None
    if out.returncode != 0:
        return None
    try:
        return json.loads(out.stdout)["mutants"]
    except (json.JSONDecodeError, KeyError):
        return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--per", type=int, default=10)
    ap.add_argument("--max-files", type=int, default=150)
    ap.add_argument("--rules", default=",".join(RULES))
    ap.add_argument("--langs", default=",".join(LANGUAGES))
    args = ap.parse_args()

    rules = [r for r in args.rules.split(",") if r]
    langs = [l for l in args.langs.split(",") if l]
    rows: list[dict] = []
    for rule in rules:
        for lang in langs:
            got = 0
            for path in sources(lang)[: args.max_files]:
                if got >= args.per:
                    break
                candidates = mutate(args.binary, path, rule)
                if not candidates:
                    continue
                for mutant in candidates:
                    if got >= args.per:
                        break
                    if not mutant.get("valid") or not mutant.get("source"):
                        continue
                    base = path.read_text(encoding="utf-8", errors="surrogateescape")
                    diff = "".join(
                        difflib.unified_diff(
                            base.splitlines(keepends=True),
                            mutant["source"].splitlines(keepends=True),
                            fromfile=f"a/{path.relative_to(ROOT).as_posix()}",
                            tofile=f"b/{path.relative_to(ROOT).as_posix()}",
                            n=3,
                        )
                    )
                    rows.append(
                        {
                            "rule": rule,
                            "operator": mutant["operator"],
                            "language": lang,
                            "source": path.relative_to(ROOT).as_posix(),
                            "base_sha256": sha(base),
                            "mutant_sha256": sha(mutant["source"]),
                            "test": mutant["test"],
                            "line": mutant["line"],
                            "tool_fires": mutant["tool_fires"],
                            "diff": diff,
                            "verdict": None,
                            "note": "",
                        }
                    )
                    got += 1
            print(f"{rule} {lang}: {got}", file=sys.stderr)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )
    print(f"wrote {len(rows)} rows to {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
