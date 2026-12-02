# R4 findings (2026-12-02)

What the review of the first recall run (`results.*`) turned up, in the order the
plan asked for. Numbers are from this tree; everything is conditional on the
tool **reading** the test (see "What the recall number does not say").

## 1. Corrected recall

Frozen 1.5.7 binary, structural mutants, `results-r4.md` (all 708 .rs/.ts corpus
files filtered by the amendment; sources sampled per language):

- RG08: Solidity 27/27, Rust 7/7, TypeScript 43/43. RG09: Solidity 2/2,
  Rust 34/34, TypeScript 41/41. RG11: Solidity 147/147. RG10: 0 valid mutants in
  this sample. Misses: 0. Wilson lower bounds are 0.875 to 0.975 where n >= 10.
- The first run's 12 misses were: 3 negated assertions (rule correct), 4 destroyed
  chai chains (invalid mutants), 2 disabled legacy tests, the RG08 Rust miss
  (a Windows CR CR LF write artifact, section 3), and 2 TypeScript tests the rules
  do not read as PoCs. Full table: `AMENDMENT-R4-2026-12-02.md`.
- The predicates for RG08, RG10 and RG11 still read the tool's own model, so
  "valid" is not independent of the tool there. Only RG09's predicate (source
  text) is. Verdicts in the sample are one reader's.

## 2. Root cause of the TypeScript "FN lead": a gate, not a weak rule

The gate `check_test` applies before any rule runs: a test is skipped when it is
"setup for later tests" or drives no harness. Disclosure run
(`results-r4-ungated.md`, the generator without the gate): RG09 TypeScript is
23/43 (Wilson [0.389, 0.675]) instead of 41/41, and 339 TypeScript tests in the
RG09 scan are read only as setup. So the apparent miss was "the tool is silent
on tests it classifies as setup".

The classifier (`body_only_configures`) called a test setup when ANY call in it
had a configuring name, so a test that runs `initialize` to build its own vault
and then sends the insecure instruction was skipped by every rule.

**C1 (proposal, commit on `r4/c-rule-fixes`)**: read the `program.methods.<ix>()`
instructions the test sends; setup only when all configure. Corpus effect
(708 files, frozen vs this): 319 -> 325 findings in 8 files: RG02 +8, RG03 +1,
RG09 +1, RG08 +1 -5. These findings are **unlabelled**; it changes shipped
behaviour, so it needs labelling and a decision before it can merge.

## 3. C2: the Windows RG08 Rust miss is a harness artifact

`Path.write_text` turns CRLF into CR CR LF on Windows; the tool is silent on a
CR CR LF file. Fixed in the harness (`write_exact`, newline=""). No rule change.
Not a realistic input, so no rule change is proposed.

## 4. C3: RG02 on tool-drawn tests

RG02 now skips a test the frontend drew from a top-level script or unasked
fragment, as RG08 does. Corpus effect: none. One test.

## 5. Blind-spot cases (D2)

`eval/blindspot`: 34 hand-built cases, 17 pairs. Frozen and C1+C3 builds give the
same result: direct 14/17, blind 13/17. Of 14 informative pairs, one blind twin
is missed (`ts-rg02-blind`, wrapper `asAdmin(builder)`); three pairs have a direct
twin the rule does not report (undiagnosed fixture-trigger issue) and carry no
inference. A smoke set, not a recall estimate. See its README.

## 6. Not done

- D1 compile oracle: not run. `forge` is not installed on the box and Rust PoC
  workspaces need their dependencies; recorded so nobody reads the absence as a pass.
- Labels for C1's new findings, and a second reader for the sample verdicts.
- Cross-file helpers (the tool reads one file at a time).

## What the recall number does not say

It says: given a PoC the tool reads, deleting or neutering the named assertion
is found. It does not say the tool finds such defects in PoCs it declines to
read, nor that a clean result means the PoC is valid.
