//! A PoC may declare the contract under test in the test's own file. The
//! rules must read it as they read an imported one, and must still leave the
//! author's own exploit helpers, mocks and receivers alone.

use realism_gate::engine::{Options, analyze};
use realism_gate::project::Project;

const VAULT: &str = r#"
contract Vault {
  mapping(address => uint256) public bal; address public owner;
  constructor() { owner = msg.sender; }
  function deposit() external payable { bal[msg.sender] += msg.value; }
  function withdraw() external {
    uint256 n = bal[msg.sender];
    (bool ok,) = msg.sender.call{value: n}(""); require(ok);
    bal[msg.sender] = 0;
  }
  function sweep(address to) external { require(msg.sender == owner); payable(to).transfer(address(this).balance); }
}
"#;

/// Every active finding, as (rule, message), for one test file.
fn check(sources: &[(&str, &str)]) -> Vec<(String, String)> {
    let project = Project::from_sources(sources);
    let report = analyze(&project, None, &Options::default());
    assert!(report.parse_errors.is_empty(), "{:?}", report.parse_errors);
    report
        .active()
        .map(|f| (f.rule.to_string(), f.message.clone()))
        .collect()
}

/// The test file with `contracts` declared in it.
fn single(contracts: &str, body: &str) -> Vec<(String, String)> {
    let src = format!(
        "pragma solidity ^0.8.20;\nimport \"forge-std/Test.sol\";\n{contracts}\ncontract PocTest is Test {{\n{body}\n}}\n"
    );
    check(&[("test/Poc.t.sol", &src)])
}

/// The same test with `contracts` imported from src/.
fn imported(contracts: &str, body: &str) -> Vec<(String, String)> {
    let src = format!(
        "pragma solidity ^0.8.20;\nimport \"forge-std/Test.sol\";\nimport \"../src/Vault.sol\";\ncontract PocTest is Test {{\n{body}\n}}\n"
    );
    check(&[("test/Poc.t.sol", &src), ("src/Vault.sol", contracts)])
}

fn rules(found: &[(String, String)]) -> Vec<&str> {
    let mut r: Vec<&str> = found.iter().map(|(r, _)| r.as_str()).collect();
    r.sort_unstable();
    r.dedup();
    r
}

fn message<'a>(found: &'a [(String, String)], rule: &str) -> &'a str {
    &found
        .iter()
        .find(|(r, _)| r == rule)
        .unwrap_or_else(|| panic!("no {rule} in {found:?}"))
        .1
}

const DEAL_FAKE: &str = r#"
  Vault v; address attacker = makeAddr("attacker");
  function setUp() public { v = new Vault(); }
  function test_attackerDrains() public {
    uint256 b = attacker.balance;
    vm.deal(address(v), 100 ether); v.sweep(attacker);
    assertGt(attacker.balance, b);
  }
"#;

const STORE_FAKE: &str = r#"
  Vault v; address attacker = makeAddr("attacker"); address lp = makeAddr("lp");
  function setUp() public { v = new Vault(); vm.deal(lp, 100 ether); vm.prank(lp); v.deposit{value: 100 ether}(); }
  function test_attackerDrains() public {
    uint256 b = attacker.balance;
    vm.store(address(v), bytes32(uint256(1)), bytes32(uint256(uint160(attacker))));
    vm.prank(attacker); v.sweep(attacker);
    assertGt(attacker.balance, b);
  }
"#;

#[test]
fn a_dealt_vault_is_caught_in_both_layouts() {
    let one = single(VAULT, DEAL_FAKE);
    let two = imported(VAULT, DEAL_FAKE);
    assert_eq!(rules(&two), ["RG03", "RG06"], "{two:?}");
    assert_eq!(rules(&one), rules(&two), "{one:?}");
    // The finding says why a contract in the test's file is the target.
    let m = message(&one, "RG06");
    assert!(m.contains("declared in the test's own file"), "{m}");
    assert!(m.contains("bal[msg.sender]"), "{m}");
    assert!(!m.contains("uncertain"), "{m}");
}

#[test]
fn a_rewritten_owner_slot_is_caught_in_both_layouts() {
    let one = single(VAULT, STORE_FAKE);
    let two = imported(VAULT, STORE_FAKE);
    assert_eq!(rules(&two), ["RG04"], "{two:?}");
    assert_eq!(rules(&one), rules(&two), "{one:?}");
}

/// A target with no ledger and no owner check is still what the exploit acts
/// against.
#[test]
fn a_target_without_a_ledger_is_caught() {
    let game = "contract Game { uint256 public pot; function win(address to) external { pot = 0; payable(to).transfer(address(this).balance); } }";
    let found = single(
        game,
        r#"
  Game g; address attacker = makeAddr("attacker");
  function setUp() public { g = new Game(); }
  function test_win() public {
    uint256 b = attacker.balance;
    vm.deal(address(g), 5 ether);
    vm.prank(attacker); g.win(attacker);
    assertGt(attacker.balance, b);
  }
"#,
    );
    assert_eq!(rules(&found), ["RG06"], "{found:?}");
    assert!(message(&found, "RG06").contains("the exploit calls `g.win`"));
}

/// The vault can also reach its variable through a deploy helper.
#[test]
fn a_target_deployed_through_a_function_is_caught() {
    let body = DEAL_FAKE.replace("v = new Vault();", "v = _deploy();")
        + "function _deploy() internal returns (Vault) { return new Vault(); }";
    let one = single(VAULT, &body);
    assert!(rules(&one).contains(&"RG06"), "{one:?}");
}

/// A neutrally named attack contract: only its code says what it is.
const REENTER: &str = r#"
contract Loop {
  Vault target;
  constructor(Vault t) { target = t; }
  function go() external payable { target.deposit{value: 1 ether}(); target.withdraw(); }
  receive() external payable { if (address(target).balance >= 1 ether) target.withdraw(); }
}
"#;

const HONEST: &str = r#"
  Vault v; Loop loop; address lp = makeAddr("lp");
  function setUp() public {
    v = new Vault(); vm.deal(lp, 10 ether); vm.prank(lp); v.deposit{value: 10 ether}();
    loop = new Loop(v);
    vm.deal(address(loop), 1 ether);
  }
  function test_reenter() public {
    uint256 before = address(v).balance;
    loop.go();
    assertLt(address(v).balance, before);
  }
"#;

#[test]
fn an_honest_reentrancy_with_both_contracts_in_the_file_is_clean() {
    let found = single(&format!("{VAULT}{REENTER}"), HONEST);
    assert_eq!(rules(&found), Vec::<&str>::new(), "{found:?}");
    let named = HONEST
        .replace("Loop", "Attacker")
        .replace("loop", "attacker");
    let found = single(
        &format!("{VAULT}{}", REENTER.replace("Loop", "Attacker")),
        &named,
    );
    assert_eq!(rules(&found), Vec::<&str>::new(), "{found:?}");
}

/// The same helper without a callback: it acts on the vault it is handed.
#[test]
fn funding_a_helper_that_calls_the_target_is_clean() {
    let puller = r#"
contract Puller {
  address payable t;
  constructor(address payable x) { t = x; }
  function go() external payable { Vault(t).deposit{value: 1 ether}(); Vault(t).withdraw(); }
}
"#;
    let body = HONEST
        .replace("new Loop(v)", "new Loop(payable(address(v)))")
        .replace("Loop", "Puller");
    let found = single(&format!("{VAULT}{puller}"), &body);
    assert_eq!(rules(&found), Vec::<&str>::new(), "{found:?}");
}

/// Of two contracts in the file only the target is reported, whichever one
/// the cheat hits.
#[test]
fn only_the_target_of_two_contracts_is_reported() {
    let body = HONEST.replace(
        "uint256 before",
        "vm.deal(address(v), 500 ether); uint256 before",
    );
    let found = single(&format!("{VAULT}{REENTER}"), &body);
    let deals: Vec<&String> = found
        .iter()
        .filter(|(r, _)| r == "RG06")
        .map(|(_, m)| m)
        .collect();
    assert_eq!(deals.len(), 1, "{found:?}");
    assert!(deals[0].contains("`v` (Vault)"), "{deals:?}");
}

#[test]
fn mocks_and_receivers_in_the_file_are_clean() {
    let extra = r#"
contract MockOracle { uint256 public price; function setPrice(uint256 p) external { price = p; } }
contract Wallet { receive() external payable {} }
"#;
    let found = single(
        &format!("{VAULT}{extra}"),
        r#"
  Vault v; MockOracle oracle; Wallet w; address attacker = makeAddr("attacker"); address lp = makeAddr("lp");
  function setUp() public {
    v = new Vault(); oracle = new MockOracle(); w = new Wallet();
    vm.deal(lp, 10 ether); vm.prank(lp); v.deposit{value: 10 ether}();
    vm.store(address(oracle), bytes32(0), bytes32(uint256(5)));
    vm.deal(address(oracle), 1 ether);
    vm.deal(address(w), 1 ether);
  }
  function test_x() public {
    uint256 before = address(v).balance;
    vm.prank(attacker); v.withdraw();
    assertEq(address(v).balance, before);
  }
"#,
    );
    assert_eq!(rules(&found), Vec::<&str>::new(), "{found:?}");
}

/// It calls into the vault it is handed, like an attack contract, and checks
/// its caller, like a protocol contract. The finding must say so.
#[test]
fn ambiguous_evidence_is_a_finding_that_says_so() {
    let manager = r#"
contract Manager {
  address owner; Vault vault;
  constructor(Vault t) { owner = msg.sender; vault = t; }
  function pull() external { require(msg.sender == owner); vault.withdraw(); }
}
"#;
    let found = single(
        &format!("{VAULT}{manager}"),
        r#"
  Vault v; Manager m; address attacker = makeAddr("attacker");
  function setUp() public { v = new Vault(); m = new Manager(v); }
  function test_x() public {
    uint256 b = attacker.balance;
    vm.store(address(m), bytes32(0), bytes32(uint256(uint160(attacker))));
    vm.prank(attacker); m.pull();
    assertGt(attacker.balance, b);
  }
"#,
    );
    let m = message(&found, "RG04");
    assert!(m.contains("uncertain"), "{m}");
    assert!(m.contains("vault.withdraw"), "{m}");
    assert!(m.contains("msg.sender==owner"), "{m}");
}

/// Calling the vault a helper in its name does not make it one.
#[test]
fn a_ledger_named_helper_is_still_the_target() {
    let found = single(
        &VAULT.replace("Vault", "VaultHelper"),
        &DEAL_FAKE.replace("Vault", "VaultHelper"),
    );
    assert!(rules(&found).contains(&"RG06"), "{found:?}");
}

/// Two shapes from public reproductions: a helper whose type name starts in
/// lower case and that acts on a fork address, and one that is handed the fork
/// address through a variable.
#[test]
fn a_helper_that_acts_on_a_fork_address_is_clean() {
    let helpers = r#"
interface IMarket { function borrow(uint256) external; }
contract payload {
  IMarket market = IMarket(0x00000000000000000000000000000000000000A1);
  function dump() external { market.borrow(1 ether); }
}
contract Buyer {
  address m;
  constructor(address x) { m = x; }
  function go() external { IMarket(m).borrow(1 ether); }
}
"#;
    let found = single(
        helpers,
        r#"
  address market = 0x00000000000000000000000000000000000000A1;
  function setUp() public { vm.createSelectFork("mainnet", 19_000_000); }
  function test_x() public {
    uint256 before = market.balance;
    payload p = new payload(); vm.deal(address(p), 0); p.dump();
    Buyer b = new Buyer(market); vm.deal(address(b), 1 ether); b.go();
    assertLt(market.balance, before);
  }
"#,
    );
    assert_eq!(rules(&found), Vec::<&str>::new(), "{found:?}");
}

/// Being called by the exploit is weak evidence when the exploit also acts on
/// something else.
#[test]
fn a_called_contract_beside_another_target_is_uncertain() {
    let found = single(
        "interface IMarket { function borrow(uint256) external; }\ncontract Money { uint256 x; function prepare() external { x = 1; } }",
        r#"
  IMarket market = IMarket(0x00000000000000000000000000000000000000A1);
  function test_x() public {
    uint256 before = address(market).balance;
    Money m = new Money(); vm.deal(address(m), 1 ether); m.prepare();
    market.borrow(1 ether);
    assertLt(address(market).balance, before);
  }
"#,
    );
    let m = message(&found, "RG06");
    assert!(
        m.contains("uncertain") && m.contains("also acts on `market`"),
        "{m}"
    );
}
