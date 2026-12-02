# Mutation recall (structural mutants)

Seed `rg-recall-mutate-2026-12-02`; split **all**. Detection / valid; Wilson 95% where n >= 10, otherwise counts.

| Rule | Language | Detected / valid | 95% interval |
|---|---|---:|---|
| RG08 | solidity | 27/27 | [0.875, 1.000] |
| RG08 | rust | 8/8 | count (8 < 10) |
| RG08 | typescript | 22/22 | [0.851, 1.000] |
| RG09 | solidity | 2/2 | count (2 < 10) |
| RG09 | rust | 34/34 | [0.898, 1.000] |
| RG09 | typescript | 23/43 | [0.389, 0.675] |
| RG10 | solidity | 0/0 | count (0 < 10) |
| RG10 | rust | 0/0 | count (0 < 10) |
| RG10 | typescript | 0/0 | count (0 < 10) |
| RG11 | solidity | 147/147 | [0.975, 1.000] |
| RG11 | rust | 0/0 | count (0 < 10) |
| RG11 | typescript | 0/0 | count (0 < 10) |

Sources (after the R4 corpus filter): solidity 150 scanned of 948 eligible, rust 150 scanned of 464 eligible, typescript 150 scanned of 244 eligible.

Misses recorded: 20.
- RG09 typescript `.corpus/solana-poc-v6/cs-georgeklein--scale-amm/tests/CRITICAL_TESTS_IMPLEMENTED.ts` (held-out) test `Should reduce tracked amount on partial sell` line 964
- RG09 typescript `.corpus/solana-poc-v6/cs-georgeklein--scale-amm/tests/quote-whitelist-audit.ts` (tuning) test `Should allow authority to update whitelist` line 423
- RG09 typescript `.corpus/solana-poc-v6/cs-jmcastellanojimenez--rektoff-capstone-project/tests/meta-lend.ts` (tuning) test `Initialize protocol` line 286
- RG09 typescript `.corpus/solana-poc-v6/cs-justuzair--audits/contests/others/rektoff-metalend/tests/meta-lend.ts` (held-out) test `Initialize protocol` line 287
- RG09 typescript `.corpus/solana-poc-v6/cs-kartikvyas1604--safemask/examples/solana-demo.ts` (held-out) test `Initialize protocol` line 180
- RG09 typescript `.corpus/solana-poc-v6/cs-mm88nl-web--casi-app/tests/casi-escrow.ts` (held-out) test `sends full amount to streamer on approve for a 1 USDC flash` line 359
- RG09 typescript `.corpus/solana-poc-v6/cs-mm88nl-web--casi-app/tests/config-admin-and-delegated-flash.ts` (held-out) test `pause blocks new initialize_escrow but not settling an already-Pending escrow` line 331
- RG09 typescript `.corpus/solana-poc-v6/cs-nathfavour--bytesunchecked/tests/vuln_account_closing.ts` (held-out) test `Closes account (Insecure - Data remains)` line 37
- RG09 typescript `.corpus/solana-poc-v6/cs-nathfavour--bytesunchecked/tests/vuln_arithmetic_overflow.ts` (tuning) test `Exploits arithmetic overflow (Insecure)` line 34
- RG09 typescript `.corpus/solana-poc-v6/cs-nathfavour--bytesunchecked/tests/vuln_hook_reentrancy.ts` (tuning) test `Performs withdrawal (Insecure)` line 32
- RG09 typescript `.corpus/solana-poc-v6/cs-nathfavour--bytesunchecked/tests/vuln_pda_seed_leak.ts` (held-out) test `Initializes insecure PDA with raw sensitive seeds` line 29
- RG09 typescript `.corpus/solana-poc-v6/cs-nathfavour--bytesunchecked/tests/vuln_zero_copy_alignment.ts` (held-out) test `Initializes and updates zero-copy account` line 31
- RG09 typescript `.corpus/solana-poc-v6/cs-nishantcoder108--rust-in-practice/experiment/rektoff/capstone_bootcamp_3_/tests/meta-lend.ts` (held-out) test `Initialize protocol` line 163
- RG09 typescript `.corpus/solana-poc-v6/cs-sadiqsaidu--solana-security-patterns/programs/01_missing_account_validation/tests/exploit.ts` (tuning) test `initializes vault` line 70
- RG09 typescript `.corpus/solana-poc-v6/cs-sadiqsaidu--solana-security-patterns/programs/02_missing_authority_check/tests/exploit.ts` (tuning) test `initializes config with admin` line 59
- RG09 typescript `.corpus/solana-poc-v6/cs-seann2003--lending-audit/tests/meta-lend.ts` (tuning) test `Initialize protocol` line 269
- RG09 typescript `.corpus/solana-poc-v6/cs-tradewithsg--solana-security-examples/tests/missing-account-validation.ts` (tuning) test `❌ allows unauthorized profile update in vulnerable program` line 96
- RG09 typescript `.corpus/solana-poc-v6/cs-zsh28--rektoff/capstone/tests/meta-lend.ts` (held-out) test `Initialize protocol` line 287
- RG09 typescript `.corpus/solana-poc-v6/orderly-code/solana-vault/packages/solana/contracts/tests/01_messaging.test.ts` (tuning) test `lzReceive` line 438
- RG09 typescript `.corpus/solana-poc-v6/orderly-code/solana-vault/packages/solana/contracts/tests/02_configuration.test.ts` (tuning) test `initializes oapp` line 253

Reproduce with `python eval/recall/run.py --binary <binary> --out ... --md ...`.
The generator is `realism-gate mutate`; validity is structural and does
not consult the rule's verdict. The measured binary is the one passed in.
