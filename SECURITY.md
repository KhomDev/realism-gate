# Security policy

realism-gate reads a PoC and a report and writes a verdict. What it executes
depends on the command, so the guarantee is stated per command. The full model
is in [docs/threat-model.md](docs/threat-model.md).

| Command | Runs a Solidity compiler or test runner | Runs other programs | Network |
|---|---|---|---|
| `check` | no | `git` only, read-only: `rev-parse --show-toplevel` in the working directory on every run and in the directory of each checked path (`git_toplevel` in `src/cli.rs`); `rev-parse`, `ls-tree`, `grep` in `--target` with `--target-commit` (`load` in `src/cite.rs`); `rev-parse`, `ls-tree`, `ls-files` and `hash-object --no-filters` in the working directory with `--changed-since` (`src/changed.rs`) | none |
| `init-claims` | no | none | none |
| `explain`, `rules` | no | none | none |
| `verify-fix` | **yes**: `forge test --json` twice, once on an unpatched copy and once on a patched copy (`verify_with_global_config` in `crates/rg-exec/src/lib.rs`) | `git apply` inside the temp copy when `--patch` is used (`git_apply` in the same file); `forge` | forge can reach the network if the PoC or the project asks for it; `FOUNDRY_FFI=false` is set but is not a control (Foundry documents it as an exception to env overrides); there is no network isolation in the tool |
| `trace` | **yes**: `forge test --json -vvvv` once, only inside a container it starts | the container engine (`docker`, or `--engine`): `run`, and `rm -f` on its own container | none in the container (`--network=none`); the image is never pulled |
| MCP `check_poc`, `check_claims`, `dump_program`, `list_rules`, `explain_rule` | no | runs the `realism-gate` binary with `check`, `rules` or `explain` arguments only (`call` in `src/mcp.rs`; `src/bin/realism-gate-mcp.rs`) | none |

The MCP server exposes those five read-only tools (`tools` in `src/mcp.rs`). It
does not expose `verify-fix` or `trace`.

## The policy-file check

`--declaration` and `--config` are the repository's policy only when they live
outside the repository's tree, which is the checkout the command runs in and the
checkout of every path it checks; a checkout must not be able to silence a
finding, lower a severity, or declare its own attacker and victim. The check
canonicalizes both the policy path and the repository root before comparing
them, so a symlink or a Windows junction that points into the checkout, a
`..` segment, and a different letter case on a case-insensitive file system
all resolve to the same file and are refused. Case is ignored only when the
file system holding the checkout is probed to be case-insensitive, not
because the platform is Windows: a case-sensitive APFS volume on macOS behaves
like Linux. A policy path that does not exist is resolved through its deepest
existing ancestor, so the containment answer is about the file the read would
reach; the read then fails rather than applying a policy from inside the tree.

The check and the later read are separate system calls. An operator who can
replace the policy path with a symlink between them (same-user write access to
that path) can change which file is read; that is a local race on the
operator's own file, not a bypass a repository under review controls.

`check` never builds, compiles or runs the PoC. It does run `git` as above, so
a repository under review can influence `git` output. Whether a repository's
own `.git/config` can make `git` execute code was tested. One case was
exploitable under `--changed-since` and is fixed; the rest are not. See
[docs/threat-model.md](docs/threat-model.md) and `tests/security.rs` (PR #21).

`verify-fix` and `trace` are the two commands that run code from the project
under review. `trace` runs it only in a container it starts, with no network, and
has no option to run on the host. See [docs/trace.md](docs/trace.md).
`verify-fix` refuses to run on the host unless the operator passes `--sandbox` or
`--allow-host`, or an environment check passes (`sandbox_attested` in `src/cli.rs`). See
[docs/verify-fix.md](docs/verify-fix.md).

realism-gate makes no network calls of its own. CI checks the dependency graph and the
source for network code.

## What counts

1. **A way to make it reach the network.** The PoCs it reads may be for
   embargoed findings, so "never sends anything anywhere" is a guarantee, not a
   preference. CI checks the dependency graph and the source for network code.
   A way around that is a security issue.
2. **A way to make it write or execute something.** Crafted Solidity or a
   crafted `realism.yaml` that makes it write outside `--output` or run code.
3. **Something published that should not be.** A fixture, doc or example that
   identifies a real, unfixed vulnerability or a private target.

## What does not count

- A wrong verdict. It is a heuristic and will be wrong; file a
  [false positive report](https://github.com/KhomDev/realism-gate/issues/new/choose).
- A crash on malformed input. That is a bug; file it as one.
- A dependency advisory. `cargo audit` and `cargo deny` run in CI.

## Reporting

Open a [private security advisory](https://github.com/KhomDev/realism-gate/security/advisories/new)
on the repository. Do not open a public issue for any of the three categories
above.

Include the version, the input that triggers it (synthetic, please), and what
happens.

## Response

This is a one-person project with no service-level commitment. I will confirm
or dispute a report, fix a confirmed one in a release, and credit the reporter
in the changelog unless asked not to.
