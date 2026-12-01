# M1 final report

Written 2026-12-01 by the implementing agent. This is the end-of-run report the
brief asks for. It states what was done, what was measured and, plainly, what
was not.

Base: `main` at `a903ab0`. Two PRs merged. Phase 2 was executed **in-sample
only**; no held-out slice was opened, and the pre-registration records that as
an amendment.

## 1. PRs

| PR | Branch | Title | Merged commit | What it fixed | New tests |
|---|---|---|---|---|---|
| [#66](https://github.com/KhomDev/realism-gate/pull/66) | `m1/abis-alias-rg02` | `fix(model): report RG02 for a privileged prank aliased through abi.encode/decode` | `68e907a` (rebase) | A privileged prank reached through `abi.encode`/`abi.decode` did not fire RG02 (D1) | the un-ignored adversarial case; an `rg-model` unit test; the 7-relation `tests/metamorphic.rs` |
| [#67](https://github.com/KhomDev/realism-gate/pull/67) | `m1/reports` | `docs(eval): M1 preregistration and Phase 1 / final reports` | `c4ef4d7` (rebase) | — (docs) | — |
| [#68](https://github.com/KhomDev/realism-gate/pull/68) | `m1/phase2` | `eval(m1): mutation recall, corpus runs and invariance (in-sample)` | `a87d796`, `6763f62` (rebase) | — (eval + reports) | the three harnesses; 14 mutation cases |

All checks passed before each merge. No version bump, tag, release or `v1`
move was made.

## 2. Defects

| # | Class | How found | Status |
|---|---|---|---|
| D1 | (c) false negative | Existing `#[ignore]`d adversarial case | fixed in #66 |
| D2 | (c) false negative | Existing `#[ignore]`d adversarial case | **not fixed** — maintainer decision |

D1: `address who = abi.decode(abi.encode(admin), (address)); vm.prank(who);`
only raised RG08. `rg_model::identity::privileged_depth` now peels
`abi.encode(x)`, `abi.encodePacked(x)` and `abi.decode(x, (T))` before following
the alias; multi-value calls are untouched. Golden manifest byte-identical.

D2: a privileged prank inside a separately deployed helper contract is not
traced, because the trace "must never follow external contracts' code"
(`ARCHITECTURE.md`). See §5.

## 3. Numbers

Every number is **in-sample** unless the row says corpus counts. None is
precision. The binary is the frozen Windows GNU release, sha256
`b0daf17ff6686ed9b3485b8eff1b901c4feb0fcbb8f65c26282bbad300f92a8e`.

### 3.1 Mutation recall (in-sample, synthetic)

14 valid mutants, 14 detected. Pooled **14/14 = 100%**, Wilson 95%
`[0.785, 1.0]`. By split: tuning 4/4 `[0.510, 1.0]`, held-out 10/10
`[0.723, 1.0]` — both **in-sample** because every case was authored and run in
one pass (pre-registration amendment). Rules covered: RG01-RG03, RG04, RG06,
RG08, RG09, RG10, RG11 across Solidity, Rust and TypeScript. One `1/1` cell is
not a rate.

Reproduce: `python eval/recall-mutation-v1/run.py <binary> eval/recall-mutation-v1/results.json eval/recall-mutation-v1/results.md` (`--check` reproduces).

### 3.2 End-to-end corpus runs (counts, not precision)

| Corpus | files | suites | tests | parse errors | findings |
|---|---:|---:|---:|---:|---:|
| DeFiHackLabs in_sample | 891 | 869 | 886 | 2 | 658 |
| DeFiHackLabs later | 944 | 922 | 948 | 2 | 665 |
| DeFiVulnLabs fresh | 57 | 57 | 72 | 0 | 64 |
| solana-poc-v6 (45 sources) | 712 | 410 | 2325 | 1 | 1133 |

Solidity findings are dominated by RG08 (611 / 611 / 55). Solana findings:
RG09 693, RG08 257, RG02 65, RG10 56, RG03 19, RG06 17, RG11 10, RG18 5, RG17 4,
RG04 3, RG01 2, RG05 2. Run time 0.1–29 s per corpus on this host; peak RSS
63.5 MB (in_sample), 68.4 MB (later), 8.1 MB (fresh). No panic and no timeout.
Three Solana sources are report-only judging repos (0 code files); one has a
parse error.

Reproduce: `python eval/e2e-v1/run.py <binary> eval/e2e-v1/results.json eval/e2e-v1/results.md` (`--check` reproduces counts; timings vary).

### 3.3 Corpus-wide invariance (sample)

113 corpus files sampled (30 per corpus, hash-ordered), 120 fetched:
**0 comment-append violations, 0 leading-blank-line violations**. Seven files
were skipped: they are read as fragments when passed explicitly (no top-level
test), so their finding lines are the synthetic wrapper's, not the input's.
This is the `--fragment` feature, not a PoC test; the skip is recorded.

Reproduce: `python eval/invariance-v1/run.py <binary> eval/invariance-v1/results.json eval/invariance-v1/results.md`.

### 3.4 Phase 1 (tests)

| Measure | Value | Command |
|---|---|---|
| `tests/metamorphic.rs` over every bad fixture | 7/7 hold | `cargo test --test metamorphic` |
| Adversarial | 17 passed, 1 ignored (D2) | `cargo test --test adversarial` |
| Golden | 2/2 byte-identical | `cargo test --test golden` |
| Full local matrix | exit 0 | `cargo test --locked` |

## 4. Corpora

Fetched, not vendored (gitignored): the three Solidity corpora from
`eval/corpus.json` and 45 Solana sources from `eval/solana-poc-v6/corpus.json`,
each verified against its pinned commit and `listing_sha256`. `eval/fetch.sh`
and `eval/solana-poc-v6/fetch.sh` fetch them; the Windows host needed the
Python interpreter added to `PATH` for the shell scripts, so the Solana fetch
was run with an equivalent Python driver and verified `ALL OK`.

## 5. Open maintainer decisions

1. **D2, helper-contract RG02.** For: it hides the exploit the same way the ABI
   case did. Against: the trace's architecture boundary forbids following an
   external contract's body.
2. **The recorded 1.5.x decisions were not touched:** RG04's `fund_*` narrowing,
   and RG01/RG03 firing under `tests/f1_binding.rs`.
3. **2.4 go/no-go.** The feasibility probe (private) found 2 exact and 29
   probable ledger-to-PoC links of 124, below the ~30-exact threshold. Do not
   run the outcome study without a source that maps a ledger row to a report id
   or path.

## 6. What was not done or could not be verified

- **No held-out measurement.** The mutation cases are in-sample; both split
  halves were executed together and no rule code changed. No held-out slice was
  opened.
- **Mutation coverage is partial:** RG01-RG03, RG04/06/08/09/10/11 only, one
  case per `(rule, language)` cell (14 cases). Declaration rules RG12-RG20 have
  no mutant.
- **No precision measurement.** The e2e numbers are counts; no flag was
  labelled, so there is no precision or recall-on-real-outcomes number.
- **Peak RSS and run time are host-specific** and vary with psutil sampling.
- **The private outcome study was not run** (feasibility below threshold).
- **The fuzz seed corpus was not extended.**
- The D1 fix is proven on the adversarial fixture and a unit test, not on a
  corpus.
- The binary hash is the host-specific Windows GNU build, not the released
  archive.

## 7. Reproduce commands

```
cargo +1.95.0-x86_64-pc-windows-gnu fmt --all -- --check
cargo +1.95.0-x86_64-pc-windows-gnu clippy --locked --all-targets --all-features -- -D warnings
cargo +1.95.0-x86_64-pc-windows-gnu test --locked --no-fail-fast
python scripts/check_hygiene.py
bash eval/fetch.sh
python eval/recall-mutation-v1/run.py target/release/realism-gate.exe eval/recall-mutation-v1/results.json eval/recall-mutation-v1/results.md --check
python eval/e2e-v1/run.py target/release/realism-gate.exe eval/e2e-v1/results.json eval/e2e-v1/results.md --check
python eval/invariance-v1/run.py target/release/realism-gate.exe eval/invariance-v1/results.json eval/invariance-v1/results.md --check
```
