use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn project(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("test")).unwrap();
    for f in ["RG06_balance_injection.t.sol", "RG11_unpinned_fork.t.sol"] {
        std::fs::copy(
            root().join("tests/fixtures/bad").join(f),
            dir.join("test").join(f),
        )
        .unwrap();
    }
    dir
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_realism-gate"))
        .args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn json(dir: &Path, args: &[&str]) -> Value {
    let mut a = vec!["check", "--format", "json", "--fail-on", "never"];
    a.extend(args);
    let o = run(dir, &a);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn rules(v: &Value) -> Vec<(String, String)> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_string(),
                f["severity"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn pair(r: &str, s: &str) -> (String, String) {
    (r.to_string(), s.to_string())
}

fn shipped(r: &str, raw: &str) -> (String, String) {
    use realism_gate::Severity::{Error, Note, Warn};
    let level = match raw {
        "error" => Error,
        "warn" => Warn,
        _ => Note,
    };
    let s = realism_gate::rules::measured::shipped(r, "solidity", level);
    (r.to_string(), s.as_str().to_string())
}

fn outside_config(name: &str, body: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("rg-policy-{}-{name}.toml", std::process::id()));
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn config_sets_severity_and_turns_rules_off() {
    let dir = project("config");
    // A config inside the repo under review is not policy.
    std::fs::write(dir.join("realism-gate.toml"), "[rules]\nRG06 = \"off\"\n").unwrap();
    let v = json(&dir, &[]);
    assert!(
        rules(&v).iter().any(|r| r.0 == "RG06"),
        "in-tree config must not turn RG06 off: {v}"
    );
    assert!(v["config"].is_null());

    let cfg = outside_config(
        "config",
        "[rules]\nRG11 = \"off\"\nbalance-injection = \"warn\"\n",
    );
    let cfg_s = cfg.to_str().unwrap();
    let v = json(&dir, &["--config", cfg_s]);
    assert_eq!(rules(&v), vec![pair("RG06", "warn")]);
    assert!(v["config"].as_str().unwrap().contains("rg-policy-"));
    // Warn only, so the default threshold passes.
    assert_eq!(
        run(&dir, &["check", "--config", cfg_s]).status.code(),
        Some(0)
    );

    // Flags win: --severity replaces the level, --rules runs an "off" rule.
    let v = json(
        &dir,
        &[
            "--config",
            cfg_s,
            "--severity",
            "RG06=error",
            "--rules",
            "RG06,RG11",
        ],
    );
    assert_eq!(
        rules(&v),
        vec![pair("RG06", "error"), shipped("RG11", "warn")]
    );
    assert_eq!(
        run(
            &dir,
            &["check", "--config", cfg_s, "--severity", "RG06=error"]
        )
        .status
        .code(),
        Some(1)
    );

    // --no-config ignores the file.
    let v = json(&dir, &["--no-config"]);
    assert_eq!(
        rules(&v),
        vec![shipped("RG06", "error"), shipped("RG11", "warn")]
    );
    assert!(v["config"].is_null());
}

#[test]
fn a_bad_config_is_a_usage_error() {
    let dir = project("bad-config");
    // Inside the tree, a broken config is ignored rather than becoming a way
    // to make the gate exit 2.
    std::fs::write(dir.join("realism-gate.toml"), "[rules]\nRG99 = \"off\"\n").unwrap();
    let o = run(&dir, &["check"]);
    assert_ne!(o.status.code(), Some(2));
    let cfg = outside_config("bad", "[rules]\nRG99 = \"off\"\n");
    let o = run(&dir, &["check", "--config", cfg.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("RG99"));
    let o = run(&dir, &["check", "--no-config", "--severity", "RG01=loud"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn exclude_drops_files_from_config_and_flags() {
    let dir = project("exclude");
    let v = json(&dir, &["--exclude", "test/RG06*"]);
    assert_eq!(rules(&v), vec![shipped("RG11", "warn")]);
    assert_eq!(v["summary"]["suites"], 1);
    let cfg = outside_config("exclude", "exclude = [\"test/RG11_unpinned_fork.t.sol\"]\n");
    let cfg_s = cfg.to_str().unwrap();
    let v = json(&dir, &["--config", cfg_s]);
    assert_eq!(rules(&v), vec![shipped("RG06", "error")]);
    // The flag adds to the file. Excluding every suite leaves nothing
    // checked, which is an error, not a pass.
    let o = run(
        &dir,
        &["check", "--config", cfg_s, "--exclude", "test/RG06*"],
    );
    assert_eq!(o.status.code(), Some(2));
}

fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git is installed");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn changed_since_reports_only_changed_files() {
    let dir = project("changed");
    git(&dir, &["init", "-q"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "base"]);
    let rg11 = dir.join("test/RG11_unpinned_fork.t.sol");
    let text = std::fs::read_to_string(&rg11).unwrap();
    std::fs::write(&rg11, format!("{text}\n// touched\n")).unwrap();

    let v = json(&dir, &["--changed-since", "HEAD"]);
    assert_eq!(rules(&v), vec![shipped("RG11", "warn")]);
    assert_eq!(v["changed_since"]["ref"], "HEAD");
    assert_eq!(v["changed_since"]["files"], 1);
    // Everything was still read.
    assert_eq!(v["summary"]["suites"], 2);

    // Nothing changed: nothing reported, and that is a pass.
    git(&dir, &["commit", "-q", "-am", "touch"]);
    let v = json(&dir, &["--changed-since", "HEAD"]);
    assert!(rules(&v).is_empty());
    assert_eq!(
        run(&dir, &["check", "--changed-since", "HEAD"])
            .status
            .code(),
        Some(0)
    );

    // An unknown revision is a usage error, not a clean result.
    let o = run(&dir, &["check", "--changed-since", "no-such-ref"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn markdown_summarises_for_a_pull_request() {
    let dir = project("markdown");
    // The levels are set explicitly: by default both findings ship at the
    // floor (note), and this test is about the FAIL summary.
    let o = run(
        &dir,
        &[
            "check",
            "--format",
            "markdown",
            "--no-config",
            "--severity",
            "RG06=error,RG11=warn",
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    let md = String::from_utf8_lossy(&o.stdout);
    assert!(md.contains(": FAIL"), "{md}");
    assert!(
        md.contains("**1 error · 1 warning · 0 notes · 0 suppressed**"),
        "{md}"
    );
    assert!(md.contains("| error | [RG06]("), "{md}");
    assert!(md.contains("`test/RG06_balance_injection.t.sol:"), "{md}");
    let o = run(
        &dir,
        &["check", "--format", "markdown", "--fail-on", "never"],
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains(": PASS"));
}

#[test]
fn allow_without_parentheses_and_ignored_allows_are_counted() {
    let dir = project("allow");
    let rg11 = dir.join("test/RG11_unpinned_fork.t.sol");
    let text = std::fs::read_to_string(&rg11).unwrap();
    let marked = text.replacen(
        "vm.createSelectFork(",
        "// realism-gate: allow RG11 the block is set in foundry.toml\n        vm.createSelectFork(",
        1,
    );
    assert_ne!(marked, text);
    std::fs::write(&rg11, marked).unwrap();
    let v = json(&dir, &["--trust-inline-allows"]);
    assert_eq!(v["summary"]["suppressed"], 1);
    assert_eq!(v["summary"]["suppressions_ignored"], 0);
    // Without the author switch the comment is not policy.
    let v = json(&dir, &[]);
    assert_eq!(v["summary"]["suppressed"], 0);
    assert!(v["summary"]["suppressions_ignored"].as_u64().unwrap() >= 1);

    let v = json(
        &root(),
        &[
            "tests/fixtures/suppress",
            "--no-declaration",
            "--no-config",
            "--trust-inline-allows",
        ],
    );
    assert_eq!(v["summary"]["suppressed"], 1);
    assert_eq!(v["summary"]["suppressions_ignored"], 1);
}

#[test]
fn text_and_markdown_say_why_an_allow_comment_was_ignored() {
    let untrusted = "allow comments in the repo under review are not policy";
    let no_reason = "the allow comment gives no reason";
    for format in ["text", "markdown"] {
        let shown = |extra: &[&str]| {
            let mut args = vec![
                "check",
                "tests/fixtures/suppress",
                "--no-declaration",
                "--no-config",
                "--fail-on",
                "never",
                "--format",
                format,
            ];
            args.extend(extra);
            String::from_utf8(run(&root(), &args).stdout).unwrap()
        };
        let default = shown(&[]);
        assert!(
            default.contains(untrusted) && !default.contains("gives no reason"),
            "{format}: {default}"
        );
        let trusted = shown(&["--trust-inline-allows"]);
        assert!(
            trusted.contains(no_reason) && !trusted.contains(untrusted),
            "{format}: {trusted}"
        );
    }
}

#[test]
fn markdown_does_not_say_pass_on_a_run_that_exits_non_zero_because_of_a_claim() {
    let dir = project("markdown-claims");
    std::fs::write(
        dir.join("finding.md"),
        "# Any user drains the vault\n\nThe attacker takes everything.\n",
    )
    .unwrap();
    let markdown = |extra: &[&str]| {
        let mut args = vec![
            "check",
            "--fail-on",
            "never",
            "--format",
            "markdown",
            "--report",
            "finding.md",
        ];
        args.extend(extra);
        let o = run(&dir, &args);
        (o.status.code(), String::from_utf8(o.stdout).unwrap())
    };
    let (code, text) = markdown(&[]);
    assert_eq!(code, Some(1));
    assert!(text.lines().next().unwrap().ends_with(": FAIL"), "{text}");
    assert!(text.contains("**Claims:** "), "{text}");
    let (code, text) = markdown(&["--no-fail-on-claims"]);
    assert_eq!(code, Some(0));
    assert!(text.lines().next().unwrap().ends_with(": PASS"), "{text}");
}

#[test]
fn markdown_names_every_file_it_could_not_parse() {
    let dir = project("markdown-unparsed");
    std::fs::write(
        dir.join("test/Broken.t.sol"),
        "contract Broken { function test_x() public { uint256 = ; } }\n",
    )
    .unwrap();
    let o = run(
        &dir,
        &["check", "--format", "markdown", "--fail-on", "never"],
    );
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.contains("1 file could not be fully parsed"), "{text}");
    assert!(text.contains("- `test/Broken.t.sol`: "), "{text}");
}

#[test]
fn policy_from_the_checked_repo_is_refused_when_the_run_starts_somewhere_else() {
    let repo = std::env::temp_dir().join(format!("rg-checked-repo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo);
    std::fs::create_dir_all(repo.join("test")).unwrap();
    let poc = repo.join("test/RG06_balance_injection.t.sol");
    std::fs::copy(
        root().join("tests/fixtures/bad/RG06_balance_injection.t.sol"),
        &poc,
    )
    .unwrap();
    std::fs::write(repo.join("realism-gate.toml"), "[rules]\nRG06 = \"off\"\n").unwrap();
    std::fs::write(
        repo.join("realism.yaml"),
        "version: 1\nattacker:\n  identities: [attacker]\n",
    )
    .unwrap();
    let git = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["init", "-q"])
        .status()
        .unwrap();
    assert!(git.success());

    let elsewhere = project("policy-from-elsewhere");
    for checked in [&repo, &repo.join("test"), &poc] {
        for (flag, file) in [
            ("--config", "realism-gate.toml"),
            ("--declaration", "realism.yaml"),
        ] {
            let policy = repo.join(file);
            let o = run(
                &elsewhere,
                &[
                    "check",
                    checked.to_str().unwrap(),
                    flag,
                    policy.to_str().unwrap(),
                ],
            );
            assert_eq!(o.status.code(), Some(2), "{checked:?} {flag}");
            let e = String::from_utf8_lossy(&o.stderr);
            assert!(e.contains("inside the repo under review"), "{e}");
        }
    }
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn a_line_that_runs_in_set_up_and_in_the_exploit_is_judged_as_the_exploit() {
    let dir = project("shared-line");
    for f in ["RG06_balance_injection.t.sol", "RG11_unpinned_fork.t.sol"] {
        std::fs::remove_file(dir.join("test").join(f)).unwrap();
    }
    let poc = |set_up: &str| {
        format!(
            r#"import {{Vault}} from "src/Vault.sol";
contract T is Test {{
  Vault vault; address attacker = makeAddr("attacker");
  function setUp() public {{ vault = new Vault(address(1)); {set_up} }}
  function _topUp() internal {{ deal(address(vault), 1_000 ether); }}
  function test_drain() public {{
    uint256 before = attacker.balance;
    _topUp();
    vm.prank(attacker);
    vault.withdraw(1 ether);
    assertGt(attacker.balance, before);
  }}
}}"#
        )
    };
    for set_up in ["", "_topUp();"] {
        std::fs::write(dir.join("test/T.t.sol"), poc(set_up)).unwrap();
        let v = json(&dir, &["--no-config"]);
        let f = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == "RG06")
            .unwrap_or_else(|| panic!("{v}"));
        assert!(
            f["message"].as_str().unwrap().contains("in the exploit"),
            "{f}"
        );
        assert_eq!(
            run(&dir, &["check", "--no-config"]).status.code(),
            Some(1),
            "setUp: {set_up:?}"
        );
    }
}

fn copy_with_line_endings(from: &Path, to: &Path, ending: &str) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let source = entry.unwrap().path();
        let target = to.join(source.file_name().unwrap());
        if source.is_dir() {
            copy_with_line_endings(&source, &target, ending);
        } else {
            let text = std::fs::read_to_string(&source).unwrap();
            let text = text.replace("\r\n", "\n").replace('\n', ending);
            std::fs::write(target, text).unwrap();
        }
    }
}

#[test]
fn a_crlf_checkout_gives_the_same_report_as_an_lf_checkout() {
    let report = |name: &str, ending: &str, format: &str| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&dir);
        copy_with_line_endings(&root().join("tests/fixtures"), &dir.join("t"), ending);
        let out = Command::new(env!("CARGO_BIN_EXE_realism-gate"))
            .args(["check", "t", "--no-config", "--no-declaration"])
            .args(["--fail-on", "never", "--format", format])
            .current_dir(&dir)
            .output()
            .expect("binary runs");
        let _ = std::fs::remove_dir_all(&dir);
        String::from_utf8(out.stdout).unwrap()
    };
    for format in ["json", "sarif"] {
        let lf = report("line-endings-lf", "\n", format);
        assert!(lf.contains("RG02"), "{format}: {lf}");
        assert_eq!(lf, report("line-endings-crlf", "\r\n", format), "{format}");
    }
}
