# recall-mutation-v1

Mutation-recall harness. Each case is a **sound base** PoC and the same PoC
with exactly one defect injected. Validity = the base raised no finding for the
targeted rule (checked, not assumed); the mutant differs from the base only by
the injected edit.

Run and reproduce:

```bash
cargo +1.95.0-x86_64-pc-windows-gnu build --release --locked
python eval/recall-mutation-v1/run.py target/release/realism-gate.exe \
  eval/recall-mutation-v1/results.json eval/recall-mutation-v1/results.md
python eval/recall-mutation-v1/run.py target/release/realism-gate.exe \
  eval/recall-mutation-v1/results.json eval/recall-mutation-v1/results.md --check
```

`results.json` holds the manifest (case id, rule, language, operator, split,
base validity, detection) and the aggregates. `--check` fails if any of them
differs from the committed file.

## What the numbers are, and are not

- **In-sample.** The cases are synthetic and written for this harness; they
  resemble the fixtures the rules were written against. This is not held-out
  and not precision.
- The split is `int(sha256(seed|case_id)[:8], 16) % 100` (0-49 tuning, 50-99
  held-out). It is reported as assigned, but every case was executed in one
  pass and no rule code changed, so neither half was protected (see the
  pre-registration amendment).
- Only RG01-RG03 and RG04, RG06, RG08, RG09, RG10, RG11 are covered (14 cases),
  in the languages below; the declaration rules RG12-RG20 have no mutant. A
  `1/1` cell has a Wilson interval of `[0.21, 1.0]`: one mutant is not evidence
  of a rate.
- Validity checks the targeted rule only. A base can legitimately carry a
  different finding; that does not make it a bad base.

Numbers: see `results.md`.
