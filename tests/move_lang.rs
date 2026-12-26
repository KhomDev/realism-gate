use realism_gate::Severity::{self, Error, Warn};
use realism_gate::engine::{Options, analyze};
use realism_gate::project::{Project, discover};
use realism_gate::rules::{MoveNotes, RULES};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rules_of(src: &str) -> Vec<&'static str> {
    let project = Project::from_sources(&[("tests/t.move", src)]);
    let report = analyze(&project, None, &Options::default());
    assert!(
        report.parse_errors.is_empty(),
        "{src}: {:?}",
        report.parse_errors
    );
    assert_eq!(report.summary.tests, 1, "{src}");
    report.active().map(|f| f.rule).collect()
}

#[test]
fn move_examples_in_the_rule_pages_are_true() {
    for r in RULES {
        let MoveNotes::Checked { bad, good, .. } = r.move_lang else {
            continue;
        };
        let fired = rules_of(bad);
        assert!(
            fired.contains(&r.id),
            "{}: bad example raised {fired:?}",
            r.id
        );
        let fired = rules_of(good);
        assert!(
            !fired.contains(&r.id),
            "{}: good example raised {fired:?}\n{good}",
            r.id
        );
    }
}

fn floored(rule: &str, file: &str, raw: Severity) -> Severity {
    realism_gate::rules::measured::shipped(
        rule,
        realism_gate::rules::measured::lang_of_path(file),
        raw,
    )
}

fn expect(path: &str, want: &[(&str, Severity, u32)]) {
    let base = root();
    let files = discover(&[base.join(path)]).unwrap();
    let project = Project::load(&files, &base).unwrap();
    let report = analyze(&project, None, &Options::default());
    let got: Vec<(String, Severity, u32)> = report
        .active()
        .map(|f| (f.rule.to_string(), f.severity, f.line))
        .collect();
    let want: Vec<(String, Severity, u32)> = want
        .iter()
        .map(|(r, s, l)| (r.to_string(), floored(r, path, *s), *l))
        .collect();
    assert_eq!(got, want, "{path}");
}

#[test]
fn move_fixtures() {
    expect(
        "tests/fixtures/move/bad/rg01_admin_cap.move",
        &[("RG01", Error, 8)],
    );
    expect(
        "tests/fixtures/move/bad/rg06_mint.move",
        &[("RG06", Warn, 5)],
    );
    expect(
        "tests/fixtures/move/bad/rg08_no_assert.move",
        &[("RG08", Error, 3)],
    );
    expect(
        "tests/fixtures/move/bad/rg10_no_baseline.move",
        &[("RG10", Warn, 7)],
    );
    let base = root();
    let files = discover(&[base.join("tests/fixtures/move/good")]).unwrap();
    let project = Project::load(&files, &base).unwrap();
    let report = analyze(&project, None, &Options::default());
    assert!(report.active().next().is_none(), "{:?}", report.findings);
}

fn attacker_bound_to(address: &str) -> Vec<&'static str> {
    rules_of(&format!(
        "module m::t {{ #[test(attacker = {address})] fun t(attacker: &signer) {{ let b = vault::bal(); vault::take(attacker); assert!(vault::bal() < b, 0); }} }}"
    ))
}

#[test]
fn only_the_zero_and_framework_addresses_are_privileged_not_every_address_that_starts_like_them() {
    let padded_framework = format!("@0x{}1", "0".repeat(63));
    for privileged in [
        "@0x1",
        "@0x0",
        "@0x01",
        "@aptos_framework",
        &padded_framework,
    ] {
        assert!(
            attacker_bound_to(privileged).contains(&"RG01"),
            "{privileged}"
        );
    }
    for ordinary in ["@0x123", "@0x1337", "@0x0abc", "@0x10", "@0xCAFE"] {
        let fired = attacker_bound_to(ordinary);
        assert!(
            !fired.contains(&"RG01") && !fired.contains(&"RG02"),
            "{ordinary}: {fired:?}"
        );
    }
}

#[test]
fn a_move_file_whose_delimiters_do_not_match_is_a_parse_error() {
    let errors = |src: &str| {
        let project = Project::from_sources(&[("tests/poc.move", src)]);
        analyze(&project, None, &Options::default())
            .parse_errors
            .len()
    };
    let whole = r#"
module a::t {
  // a brace in a comment {
  /* and here ( */
  #[test]
  fun test_ok(user: &signer) { let s = b"}"; assert!(balance(user) > 0, 0); }
}
"#;
    assert_eq!(errors(whole), 0);
    for broken in [
        "fun helper(x: u64) { if (x > 1) { x;",
        "fun helper(x: u64 { x }",
        "fun helper(x: u64) { x } }",
        "/* never closed",
    ] {
        let hides_a_test = whole.replace("#[test]", &format!("{broken}\n  #[test]"));
        assert_eq!(errors(&hides_a_test), 1, "{broken}");
    }
}
