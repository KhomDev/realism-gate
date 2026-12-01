# M1 final report

Written 2026-12-01 by the implementing agent. This is the end-of-run report the
brief asks for. It states plainly what was done, what was measured and what was
not.

Base: `main` at `a903ab0`; one code PR merged. Phase 2 (measurement) was **not
run**; its pre-registration is committed and no held-out data was opened.

## 1. PRs

| PR | Branch | Title | Merged commit | What it fixed | New tests |
|---|---|---|---|---|---|
| [#66](https://github.com/KhomDev/realism-gate/pull/66) | `m1/abis-alias-rg02` | `fix(model): report RG02 for a privileged prank aliased through abi.encode/decode` | `68e907a` (rebase) | A privileged prank reached through `abi.encode`/`abi.decode` did not fire RG02 (D1) | `privileged_address_round_tripped_through_abi_encode_decode` (was `#[ignore]`d); `abi_wrappers_are_peeled_to_the_identity_they_carry`; the 7-relation `tests/metamorphic.rs` |

All 22 CI checks passed before the merge (`gh pr checks 66`). No version bump,
tag, release or `v1` move was made.

## 2. Defects

| # | Class | How found | Status |
|---|---|---|---|
| D1 | (c) false negative | Existing `#[ignore]`d adversarial case + the brief's adversarial list | fixed in #66 |
| D2 | (c) false negative | Existing `#[ignore]`d adversarial case | **not fixed** — maintainer decision |

D1: `address who = abi.decode(abi.encode(admin), (address)); vm.prank(who);`
only raised RG08. `rg_model::identity::privileged_depth` now peels the ABI
wrapper (`abi.encode(x)`, `abi.encodePacked(x)`, `abi.decode(x, (T))`) before
following the alias; multi-value calls are untouched. Golden manifest
byte-identical.

D2: a privileged prank inside a separately deployed helper contract is not
traced, because the trace "must never follow external contracts' code"
(`ARCHITECTURE.md`). Not fixed; see §5.

## 3. Numbers

Phase 1 produced test counts, not precision/recall. Phase 2 produced no number
because it was not run.

| Measure | Value | Reproduce |
|---|---|---|
| Metamorphic relations over all `tests/fixtures/bad/` sources | 7/7 hold, 0 violations (in-sample; fixtures are part of the tree) | `cargo +1.95.0-x86_64-pc-windows-gnu test --test metamorphic` |
| Adversarial suite | 17 passed, 1 ignored (D2) | `cargo test --test adversarial` |
| Golden manifest | 2/2 cases byte-identical | `cargo test --test golden` |
| `rules` / `phase_identity` / `f1_binding` | 54 / 13 / 19 passed | `cargo test --test rules --test phase_identity --test f1_binding` |
| Local gate (fmt, clippy `-D warnings`, hygiene) | pass | see Phase 1 report §4 |

A Wilson interval does not apply to a test count. None of these is a
precision or recall estimate, and none is labelled.

## 4. Corpora

None added. The frozen pins referenced by the pre-registration are the existing
`eval/corpus.json` (three Solidity corpora) and `eval/solana-poc-v6/corpus.json`
(40 Solana sources). `eval/solidity-poc-v3` is excluded by its own README.

## 5. Open maintainer decisions

1. **D2, helper-contract RG02.** For: it hides the exploit the same way the ABI
   case did. Against: the trace's architecture boundary forbids following an
   external contract's body. The maintainer picks.
2. **The recorded 1.5.x decisions were not touched:** RG04's `fund_*` narrowing,
   and RG01/RG03 firing under the pre-registered `tests/f1_binding.rs`.
3. **2.4 go/no-go.** The feasibility probe (private,
   `_private-tools/rejection-taxonomy/outcome-study/FEASIBILITY.md`) found 2
   exact and 29 probable ledger-to-PoC links out of 124, below the brief's
   threshold of about 30 exact. Recommendation: do not run the outcome study
   without a source that maps a ledger row to a report id or path.

## 6. What was not done or could not be verified

- **Phase 2 was not measured.** No mutation-recall run (§2 of the
  pre-registration), no end-to-end corpus run (§3), no corpus-wide invariance
  sample (§4). `eval/M1_PREREGISTRATION.md` is committed; it is a plan, and
  "opened held-out slices: none" is literal.
- **The full local matrix passes** (`cargo test --locked`, exit 0; the first
  full run was interrupted by the host console at ~4m23s, and the remaining
  suites were then run explicitly). CI's full matrix passed on #66.
- **The private outcome study was not run** (feasibility below threshold).
- **No extended public corpora** were added; no network fetch was performed.
- **The fuzz seed corpus was not extended** with new adversarial shapes
  (`fuzz/corpus/*` is unchanged); the existing seeds and their deterministic
  mutants still run in `tests/fuzz_corpus.rs` and CI.
- The D1 fix is proven on the adversarial fixture and a unit test, not on a
  corpus (no corpus was sampled for the shape).
- The pre-registration's binary hash is the host-specific Windows GNU release
  build, not the released archive.

## 7. Reproduce commands

```
cargo +1.95.0-x86_64-pc-windows-gnu fmt --all -- --check
cargo +1.95.0-x86_64-pc-windows-gnu clippy --locked --all-targets --all-features -- -D warnings
cargo +1.95.0-x86_64-pc-windows-gnu test --locked --no-fail-fast
python scripts/check_hygiene.py
cargo +1.95.0-x86_64-pc-windows-gnu test --test metamorphic
cargo +1.95.0-x86_64-pc-windows-gnu test --test adversarial
cargo +1.95.0-x86_64-pc-windows-gnu test --test golden
```
