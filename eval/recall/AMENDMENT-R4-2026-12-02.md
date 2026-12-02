# Amendment R4 to the recall pre-registration (2026-12-02)

Amends `PREREGISTRATION.md` (structural mutation recall). Written after the
first run's numbers were reviewed, so it **cannot** claim to be pre-registered
for that review; it is registered before the re-run it governs, and the first
run's numbers stay in the tree (`results.*`, `results-heldout.*`) marked as
superseded. The measured binary is unchanged: the 1.5.7 build of `0fa6faf`
(`FREEZE.md`); the Linux GNU build used here has sha256
`e26a63ee1c6d7d07916070c12537e3aafa94ba53b861fb0af8457ad72400691a`.

## Why: defects in the first run's harness

Found by reading the 12 misses the first run reported (none was in the
hand-read sample, which drew detections only), then re-running.

| # | Defect | Effect on the first numbers |
|---|---|---|
| 1 | The RG09 operator rewrote negated assertions (`assert_ne`, `assertNotEq`, `notEqual`). `x != x` always fails; RG09 is silent on it on purpose. | 3 Rust misses were the rule being right. |
| 2 | The operator destroyed chai chains: on `expect(x, "m").to.equal(true)` it produced `expect(x, x);`, which asserts nothing. | 4 TypeScript misses were invalid mutants. |
| 3 | The validity predicate read only the lowered IR (the tool's own phase and assertion model). | It could not see defects 1 and 2. |
| 4 | The sample drew detections only. | No miss had a verdict before a number was reported. |
| 5 | RG10: the Solidity mutant replaced a read the directional assertion does not read (the name is declared again later). The hand-read marked it invalid; the harness still counted it (0/1). | One wrong denominator entry. |
| 6 | The `_legacy` filter was an exact-name match, so `_legacy_v12_disabled/` (disabled tests) was in the corpus. | 2 Rust misses were disabled tests. |
| 7 | `mutate.rs` module and `checked()` docs said a valid mutant needs the rule to fire. The code (correctly) does not. | Docs only. |
| 8 | RG11 (Solidity): unpinning a fork in a file that calls `vm.rollFork`. RG11 documents "no later `vm.rollFork`". | The one RG11 miss was the rule being right. |
| 9 | The generator edited tests the rules do not read (`check_test` returns `None`): a test that is setup for later tests, or drives no harness. | See below: this was the whole TypeScript "FN lead". |
| 10 | `run.py` wrote mutants with `Path.write_text`, which turns CRLF into CR CR LF on Windows. | `leaky_vault/tests/attack.rs` (CRLF) was missed on Windows and detected on Linux: the "genuine RG08 Rust miss" was this. The tool is silent on a CR CR LF file; that is not a realistic input. |

## What changed

1. RG09 rewrites positive equality only; negated forms, property matchers and
   matchers it cannot locate are refused with a reason. The matcher chain of a
   chai or jest assertion is never edited (`src/mutate.rs`, tests for each form).
2. The RG09 predicate reads the mutated assertion's own text (positive
   equality, equal operands). RG08, RG10 and RG11 predicates still read the
   tool's model for phase and call classification; RG10 additionally requires
   the replaced name to be bound exactly once in the test.
3. The sample draws **every miss** of the measured binary plus ten detections
   per rule and language. `run.py --sample` exits 3 unless every miss has a
   verdict. The sample verdicts are still one reader's (the implementing
   agent's). Rows whose mutant is byte-identical to a row already read in
   `sample-2026-12-02.jsonl` carry that verdict (`"carried": true`).
4. Corpus filter: any path component starting with `_legacy` or containing
   `disabled` is excluded. Source counts are restated in every results file.
5. The generator uses the rules' own gates (`rg_rules::solana::gate`,
   `Ctx::is_exploit`) and reports every test the rules do not read as a
   refusal with operator `scope`; `run.py` counts them.
6. Mutants and results are written byte for byte.

## Results (frozen 1.5.7 binary, generator = this branch)

`results-r4.json/md` (all), `-heldout`, `-tuning`; `--check` reproduces `all`.

| Rule | Language | First run | R4 | R4 Wilson 95% |
|---|---|---:|---:|---|
| RG08 | solidity | 27/27 | 27/27 | [0.875, 1.000] |
| RG08 | rust | 7/8 | 7/7 | count |
| RG08 | typescript | 22/22 | 43/43 | [0.918, 1.000] |
| RG09 | solidity | 2/2 | 2/2 | count |
| RG09 | rust | 40/44 | 34/34 | [0.898, 1.000] |
| RG09 | typescript | 15/22 | 41/41 | [0.914, 1.000] |
| RG10 | solidity | 0/1 | 0/0 | no eligible base |
| RG11 | solidity | 148/149 | 147/147 | [0.975, 1.000] |

Held-out split: RG09 TypeScript 20/20 [0.839, 1.000] (first run 8/11, which
failed the 0.50 bound). Nothing fails the pre-registered bound now.

**Read this next to the ungated run.** `results-r4-ungated.*` is the same
generator without defect 9's fix (the generator edits tests the rules do not
read; every other fix kept). RG09 TypeScript there is **23/43** [0.389, 0.675]:
the 20 silent mutants are all in tests the TypeScript frontend classifies as
setup for later tests (`is_setup_for_later_tests`), so no rule reads them.
Nine have a setup title (`Initialize protocol`, `initializes oapp`);
the other eleven do not say setup and several look like the PoC itself
(`Exploits arithmetic overflow (Insecure)`, `allows unauthorized profile
update in vulnerable program`, `Performs withdrawal (Insecure)`, `Closes
account (Insecure - Data remains)`). The body gate (`body_only_configures`)
treats a test as setup when any call in it has a name containing `init`,
`set`, `update`, `config`, `create`, `deploy` or `fund` and the body names no
attacker, so one `initialize` call that builds the test's own vault is enough.
339 TypeScript tests
in the 150 scanned sources are read only as setup. So the R4 TypeScript 100% is
**conditional on the tool reading the test**; it is not a statement about
exploit tests the gate skips. That gate is the cause, not RG09; see
`eval/recall/R4-FINDINGS.md`.

## What this still does not show

- RG08 (27/27, 43/43, 7/7) and RG11 (147/147) at 100% mean the rules agree
  with the model they sit on. The predicate is still not independent for
  RG08, RG10 and RG11 (it reads the tool's phase and call classes), so a
  model error (an unrecognised assertion helper, a wrong phase) cannot show
  up here. That is plan item D2.
- RG10 has no eligible base; RG01-RG07, RG12-RG20 and Move have no operator.
- One reader sets every verdict; 56 of 61 sample rows carry an earlier
  verdict by identical mutant bytes.
- No compilation (plan item D1).
