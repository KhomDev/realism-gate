# The TypeScript test model

What realism-gate assumes about the order mocha runs a project's tests in, and
therefore which parts of a test file it attributes to a given test. Every rule
that reads Anchor TypeScript rests on this model: RG08 decides whether a test
asserts anything, the gate decides which tests the rules read at all, and the
identity rules decide who an exploit's signer was supposed to be.

This page states the model the tool implements, cites the mocha behaviour it
rests on, and names the choices that are *ours* rather than mocha's. It does
not describe what the tool does not read; that is
[limitations.md](limitations.md#in-anchor-typescript-tests).

## Tests run serially, in source order, sharing one process

Mocha's default mode runs a file's tests **serially**: "Mocha tests run
serially" ([mocha, *index*](https://mochajs.org/#index)). In that mode all
tests in a file share one Node process and one module scope, so anything a
test mutates at module scope is still mutated when the next test starts.

That is the whole reason an earlier test matters to a later one, and it is the
reason this page has to distinguish **state** from **evidence**.

Two consequences the tool relies on:

- An earlier test's transactions can leave accounts, balances and mints in a
  later test's world. This is what makes a suite like
  `it("deposits")` → `it("Exploits the withdraw check")` readable: the exploit
  test builds on accounts the first test created.
- Parallel mode (`--parallel`) runs files in separate processes with
  non-deterministic file order ([mocha, *parallel tests* / *file order is
  non-deterministic*](https://mochajs.org/#file-order-is-non-deterministic)).
  realism-gate reads one file at a time and never assumes anything about the
  order of *files*, so this limit is not modelled. Ordering **within** a file
  is what the model is about.

## What an earlier `it` contributes to a later one

**State — yes.** Its transactions may stand as setup for the later test,
because they really did run against the same program before the later test
started. An `initialize` in test 1 is a real precondition for test 5.

**Evidence — never.** An earlier `it`'s assertions, its `expect(..)` calls, its
`assert` calls, its `try`/`catch` verdicts and its `expect.fail` are *that
test's* evidence about *that test's* claim. They say nothing about a later
test's claim. A passing `expect(v.amount).to.equal(100)` in
`it("deposits")` is not a statement that the withdrawal in
`it("Exploits the withdraw check")` succeeded, failed, or did anything at all.

This split is the model, and it is the one place where a naive reading of
"tests share a process" goes wrong. Sharing a process means shared *world*
state. It does not mean shared *proof*.

### Why the split is not a matter of taste

Consider a suite with one asserting test followed by one assertion-free
exploit test:

```ts
it("deposits", async () => {
  // ... deposit ...
  expect(acct.amount.toNumber()).to.equal(100);   // test 1's evidence
});

it("Exploits the withdraw check (Insecure)", async () => {
  // ... withdraw as an attacker ...
  console.log("withdrew without owning the vault");  // no assertion at all
});
```

If test 1's `expect` counted as test 2's assertion, then **every** Anchor suite
whose first test asserts anything would silence RG08 for **every**
assertion-free exploit test after it. The rule would be dead in exactly the
files where it matters most — real PoCs, which almost always have a
non-exploit test first. A rule that fires on an assertion-free test only when
it is the first test in its file is not a rule about assertion-free tests.

So: the later test's assertion set is **its own assertions plus those of hooks
that run for it**, and an earlier `it`'s assertions are excluded regardless of
whether that `it` was read or skipped.

## How the ordering primitives behave

Mocha's documented order within a `describe` block is: all `before()` hooks
once, then for each test its `beforeEach()` hooks, the test, and its
`afterEach()` hooks, and finally all `after()` hooks once ([mocha,
*hooks*](https://mochajs.org/#hooks): "all `before()` hooks run (once), then
any `beforeEach()` hooks, tests, any `afterEach()` hooks, and finally `after()`
hooks (once)").

| Primitive | Runs | Contributes to a test's trace |
|---|---|---|
| outer file top level | once, before everything | module scope: setup |
| `describe` body (no hook) | once, when the suite is defined | variables, helpers: setup |
| `before` | once, before the block's first test | transactions: setup. Assertions: setup, not proof (see below) |
| `beforeEach` | before **every** test in the block | transactions: setup. Assertions: setup, not proof (see below) |
| the test's own `it` body | once, for that test | transactions **and** assertions: this test's |
| earlier `it` in the same file | before this test | transactions: setup. Assertions: **excluded** |
| `afterEach` | after each test in the block | not part of any test's exploit window |
| `after` | once, after the block's last test | not part of any test's exploit window |
| `it.skip` / `xit` / `xdescribe` | never | excluded entirely |
| `it.only` / `describe.only` | the only thing that runs | see below |

### `before` and `beforeEach` assertions are setup, not proof

*This is our choice, and the prompt for R6 asked for it to be stated and
defended.*

Mocha runs a `beforeEach` before **every** test in its block, and a `before`
once before the block's first test. Neither hook knows which test it is
preparing, and neither can carry a claim about a particular exploit. A
`beforeEach` that asserts `expect(config.owner).to.equal(admin)` is checking
that the fixture is what the suite thinks it is — a precondition, in the same
sense as an `initialize` transaction.

If hook assertions counted as the test's proof, the result would be the same
collapse as the sibling case, one level up: any suite with an asserting
`beforeEach` would silence RG08 for every assertion-free test in the block. The
same argument that rules out inheriting a sibling's assertions rules out
inheriting a hook's.

The model therefore is:

- a hook's **transactions** are setup — they build the world;
- a hook's **assertions** are setup — they validate the world, not the claim;
- only the test's **own** body supplies the exploit's assertions.

A reader who wants to argue the opposite has a coherent position — "a
`beforeEach` assertion that fails aborts the test, so the test only reports if
the precondition held" — but it does not make the assertion evidence about the
exploit, and it reintroduces the blanket-silence failure. We take the
conservative reading.

### `after` and `afterEach`

`afterEach` runs after each test in the block and `after` once after the last
one ([mocha, *hooks*](https://mochajs.org/#hooks)). Neither runs *before* the
test it follows, so neither can be part of that test's exploit window. They are
not read as evidence for any test. This matters for the common
"assert-then-clean-up" shape, where a `try/finally` in the test body does the
asserting — that assertion is in the test's own body and does count.

### `it.skip`, pending tests and `xit`

A test marked `.skip()`, or declared as `xit` / `xtest` / `xdescribe`, never
runs ([mocha, *inclusive tests*](https://mochajs.org/#inclusive-tests): "you may
tell Mocha to ignore test case(s). Anything skipped will be marked as pending").
Its transactions do not happen, so it contributes no state to a later test, and
it has no assertions to contribute. A `describe.skip` "is equivalent to
appending `.skip()` onto all tests in the suite. Hooks in the suite are also
skipped" — so a skipped suite's `before`/`beforeEach` do not run either.

A test declared with **no callback** is *pending*: "test-cases are those
*without* a callback ... Pending tests will be included in the test results,
and marked as pending. A pending test is not considered a failed test" ([mocha,
*pending tests*](https://mochajs.org/#pending-tests)). A pending test runs
nothing and asserts nothing; it is not a PoC and not evidence. It is also not
a failure, so a file full of pending tests is not a file full of passing
exploits.

`this.skip()` inside a body performs a **runtime** skip ([mocha, *inclusive
tests*](https://mochajs.org/#inclusive-tests)): the test started, so any
transactions before the `this.skip()` call did happen. The model treats a test
whose body contains `this.skip()` as not a PoC for the claim it was making, but
its earlier transactions remain part of the world for later tests.

### `it.only` and `describe.only`

`.only()` restricts the run to the marked suite or test, and can be used more
than once to define a subset ([mocha, *exclusive tests*](https://mochajs.org/#exclusive-tests)).
Two facts follow:

- When any `.only()` is present, the unmarked tests **do not run**, so an
  earlier unmarked `it` contributes no state to the marked one. The tool's
  source-order model over-includes in this case; it keeps the unmarked test's
  transactions as setup when strictly they did not happen. This is a known
  over-approximation, it errs toward *more* setup (which makes rules more
  conservative, not louder), and it is recorded in
  [limitations.md](limitations.md#in-anchor-typescript-tests).
- `.only()` is incompatible with parallel mode ([mocha, *exclusive
  tests*](https://mochajs.org/#exclusive-tests): "WARNING: Exclusive tests are
  incompatible with parallel mode"), which is consistent with the tool reading
  one file at a time.

We do not attempt to reconstruct the exact `.only()` subset. A file that uses
it is unusual in a PoC corpus, and modelling it would buy nothing that
over-approximating setup does not already cover conservatively.

### Nested `describe`

`describe` blocks nest, and a nested block's tests run after the outer block's
earlier tests. A test's setup is the chain from the outermost `describe` down
to its own block: each enclosing body, each enclosing `before`, the earlier
tests in source order, then each enclosing `beforeEach` ([mocha,
*hooks*](https://mochajs.org/#hooks) — hooks run "as appropriate" to the block
they are defined in). A `before` in an outer block runs before the outer
block's first test, and therefore before every test in every nested block.

## What this model is not

- It is not an execution. realism-gate reads the test; it does not run it.
  Everything above is the *documented* ordering, applied to source order.
  Tests generated in a loop or by a helper (`[..].forEach(x => it(..))`,
  `describe.each`) are not found at all.
- It is not a signer model. spl-token's JS helpers send their own
  transactions; the tool sees the calls, not their signers
  ([limitations.md](limitations.md#in-anchor-typescript-tests)).
- It is not exact about `.only()`, as above.
- It does not read `Anchor.toml`, so validator clones and provider clusters are
  invisible.

## The test that pins this page

The ordering described here is pinned by
`mocha_runs_hooks_and_earlier_tests_first` in
`crates/rg-frontend-ts/src/parse_ts.rs`, and the setup/evidence split by the
fixtures added in the R6 sibling round under `eval/recall/fixtures/r6/`.
