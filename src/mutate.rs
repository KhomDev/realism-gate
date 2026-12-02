//! Development-only mutation harness (`realism-gate mutate`).
//!
//! A mutation-recall number is only meaningful when the mutants are valid: the
//! base file is a PoC the tool recognises, it raises no finding for the target
//! rule, the operator removes or injects exactly one documented defect, the
//! mutated file still parses, and the defect is present **as the rule defines
//! it**. A regex over the source cannot promise that; this module reads the
//! tool's own model, so an operator can only touch an assertion, a baseline
//! read, a cheatcall or a step the model actually has.
//!
//! This is a generator, not a rule. The binary exposes it behind a hidden
//! subcommand so a release never advertises it, and the recall evaluation
//! (`eval/recall/`) is the only caller.
//!
//! Operators implemented here:
//!
//! - RG08 `drop-assertion`: delete every assertion in the exploit.
//! - RG09 `same-value-assertion`: compare an assertion's first operand with
//!   itself.
//! - RG10 `drop-baseline`: replace a before-the-attack measurement read with
//!   `0`, leaving only the post-attack read.
//! - RG11 `unpin-fork`: drop the fork's block number (Solidity) or replace a
//!   live-cluster URL with mainnet (Rust, TypeScript).
//!
//! Every mutant is checked twice: the tool must raise the target rule on it,
//! and an independent structural predicate must find the defect. A mutant that
//! fails either check is returned with `valid: false` and a reason, never
//! silently dropped.

use crate::engine::{self, Options};
use crate::ir::{Expr, Lit, Pos};
use crate::project::Project;
use crate::solana;
use crate::trace::{self, CallClass as SolCallClass};
use std::collections::BTreeSet;

/// One generated mutant.
#[derive(Debug, Clone, PartialEq)]
pub struct Mutant {
    pub rule: &'static str,
    pub operator: &'static str,
    /// The test the operator edited.
    pub test: String,
    /// 1-based line the edit starts on, in the base file.
    pub line: u32,
    /// The mutated source, byte for byte.
    pub source: String,
    /// Whether the mutant parses and the defect is present as the rule
    /// defines it. Detection is the caller's measurement, not a condition of
    /// validity: a generator that only emits what the tool already catches
    /// measures itself.
    pub valid: bool,
    /// Whether this build's rule fires on the mutant. Informational; the
    /// recall runner runs its own (frozen) binary.
    pub tool_fires: bool,
    /// Why the mutant was refused, when `valid` is false.
    pub reason: Option<String>,
}

/// What an assertion looks like to the harness, in any language.
#[derive(Debug, Clone)]
struct AssertionFact {
    test: String,
    /// The assertion's name: `assert_eq`, `assertEq`, `strictEqual`, ...
    name: String,
    line: u32,
    pos: Pos,
    /// The exact source text of the assertion call.
    text: String,
    /// The call's arguments, with their positions.
    args: Vec<(String, Pos)>,
    /// Whether the assertion runs in the exploit.
    exploit: bool,
}

/// A measurement read (`get_balance`, `balanceOf`, `.lamports`, ...).
#[derive(Debug, Clone)]
struct ReadFact {
    test: String,
    line: u32,
    /// Same signature for the same read of the same subject.
    signature: String,
    pos: Pos,
    text: String,
    /// Whether the read runs in the exploit.
    exploit: bool,
    /// Whether the value is bound at a declaration (`let before = ..`).
    declared: bool,
    /// The name the declaration binds, when `declared` is true.
    binding: Option<String>,
}

/// A fork selection or a live-cluster client URL.
#[derive(Debug, Clone)]
struct ForkFact {
    test: String,
    line: u32,
    pos: Pos,
    /// The whole call text.
    call: String,
    /// The callee, for a one-argument rewrite.
    callee: String,
    args: Vec<(String, Pos)>,
    /// For Solana: the live URL literal to replace.
    live_url: Option<String>,
}

/// What the model says a file contains.
#[derive(Debug, Default)]
struct Facts {
    asserts: Vec<AssertionFact>,
    reads: Vec<ReadFact>,
    forks: Vec<ForkFact>,
}

/// Every mutant the operators can produce for `rule` in one source.
///
/// `Err` when the base is not eligible: it does not parse, it contains no
/// test the tool recognises, or it already raises `rule`. An empty list means
/// the file is eligible but has no shape the operators know how to mutate.
pub fn mutants(path: &str, source: &str, rule: &'static str) -> Result<Vec<Mutant>, String> {
    let project = Project::from_sources(&[(path, source)]);
    if project.units.is_empty() {
        return Err("the file is not a source this tool reads".to_string());
    }
    if !project.units[0].errors.is_empty() {
        return Err(format!(
            "the base does not parse: {}",
            project.units[0].errors[0]
        ));
    }
    let base = analyze_rule(&project, rule);
    if base.summary.tests == 0 {
        return Err("the base contains no test the tool recognises".to_string());
    }
    if base.findings.iter().any(|f| f.rule == rule) {
        return Err(format!("the base already raises {rule}"));
    }
    let facts = model_facts(&project);
    let mut out = Vec::new();
    match rule {
        "RG08" => drop_assertion(path, source, &facts, &mut out),
        "RG09" => same_value_assertion(path, source, &facts, &mut out),
        "RG10" => drop_baseline(path, source, &facts, &mut out),
        "RG11" => unpin_fork(path, source, &facts, &mut out),
        _ => {
            return Err(format!(
                "{rule} has no mutate operator yet: the documented cheats for it are not modelled"
            ));
        }
    }
    Ok(out)
}

fn analyze_rule(project: &Project, rule: &str) -> crate::engine::Report {
    engine::analyze(
        project,
        None,
        &Options {
            only: BTreeSet::from([rule.to_string()]),
            ..Options::default()
        },
    )
}

/// RG08: delete every assertion in one test's exploit. The rule then fires
/// for that test because the exploit asserts nothing.
fn drop_assertion(path: &str, source: &str, facts: &Facts, out: &mut Vec<Mutant>) {
    let mut tests: Vec<&str> = Vec::new();
    for a in facts.asserts.iter().filter(|a| a.exploit) {
        if !tests.contains(&a.test.as_str()) {
            tests.push(&a.test);
        }
    }
    for test in tests {
        let spans: Vec<(usize, usize)> = facts
            .asserts
            .iter()
            .filter(|a| a.exploit && a.test == test)
            .filter_map(|a| find_span(source, a.pos, &a.text))
            .collect();
        let Some(first) = facts.asserts.iter().find(|a| a.exploit && a.test == test) else {
            continue;
        };
        if spans.len()
            != facts
                .asserts
                .iter()
                .filter(|a| a.exploit && a.test == test)
                .count()
        {
            out.push(refused(
                "RG08",
                "drop-assertion",
                test,
                first.line,
                "an assertion could not be located in the source",
            ));
            continue;
        }
        let mut lines = Vec::with_capacity(spans.len());
        let mut ok = true;
        for span in spans {
            match delete_line(source, span) {
                Some(line) => lines.push(line),
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            out.push(refused(
                "RG08",
                "drop-assertion",
                test,
                first.line,
                "an assertion shares its line with other code",
            ));
            continue;
        }
        lines.sort_unstable();
        lines.dedup();
        let mut mutated = source.to_string();
        for (start, end) in lines.into_iter().rev() {
            mutated.replace_range(start..end, "");
        }
        out.push(checked(
            path,
            "RG08",
            "drop-assertion",
            test,
            first.line,
            mutated,
            |project| {
                let facts = model_facts(project);
                if facts.asserts.iter().any(|a| a.exploit) {
                    return Err("an assertion still runs in the exploit");
                }
                Ok(())
            },
        ));
        if out.iter().any(|m| m.valid) {
            return;
        }
    }
    if out.is_empty() {
        out.push(refused(
            "RG08",
            "drop-assertion",
            "",
            0,
            "the base has no assertion in the exploit to remove",
        ));
    }
}

/// RG09: replace the second operand of an assertion with the first, so the
/// assertion compares a value with itself.
fn same_value_assertion(path: &str, source: &str, facts: &Facts, out: &mut Vec<Mutant>) {
    for a in facts.asserts.iter().filter(|a| a.exploit) {
        if !TWO_VALUE_ASSERTIONS.contains(&a.name.as_str()) {
            continue;
        }
        if a.args.len() < 2 {
            continue;
        }
        // Work in the assertion's exact source text. The IR normalises
        // conversions (`x.toString()` becomes `x`), so an operand taken from
        // it would drop the conversion the author wrote.
        let Some((call_start, call_end)) = find_span(source, a.pos, &a.text) else {
            continue;
        };
        let call = &source[call_start..call_end];
        let Some(open) = call.find('(') else { continue };
        let Some(close) = call.rfind(')') else {
            continue;
        };
        if close <= open {
            continue;
        }
        let inner = &call[open + 1..close];
        let spans = arg_spans(inner);
        if spans.len() < 2 {
            continue;
        }
        let (first, _) = (spans[0], spans[1]);
        let (second, _) = (spans[1], spans[1]);
        // Keep the whitespace around the argument: replace only the value.
        let mut s = second.0;
        let mut e = second.1;
        while s < e && inner.as_bytes()[s].is_ascii_whitespace() {
            s += 1;
        }
        while e > s && inner.as_bytes()[e - 1].is_ascii_whitespace() {
            e -= 1;
        }
        let replacement = inner[first.0..first.1].trim();
        if replacement.is_empty() || replacement == &inner[s..e] {
            continue;
        }
        let mut new_inner = String::with_capacity(inner.len());
        new_inner.push_str(&inner[..s]);
        new_inner.push_str(replacement);
        new_inner.push_str(&inner[e..]);
        let new_call = format!("{}{}{}", &call[..open + 1], new_inner, &call[close..]);
        let mut mutated = String::with_capacity(source.len());
        mutated.push_str(&source[..call_start]);
        mutated.push_str(&new_call);
        mutated.push_str(&source[call_end..]);
        out.push(checked(
            path,
            "RG09",
            "same-value-assertion",
            &a.test,
            a.line,
            mutated,
            |project| {
                let facts = model_facts(project);
                let present = facts.asserts.iter().any(|a| {
                    a.exploit && a.args.len() >= 2 && compact(&a.args[0].0) == compact(&a.args[1].0)
                });
                if present {
                    Ok(())
                } else {
                    Err("the assertion does not compare a value with itself")
                }
            },
        ));
        break;
    }
    if out.is_empty() {
        out.push(refused(
            "RG09",
            "same-value-assertion",
            "",
            0,
            "the base has no two-operand assertion in the exploit",
        ));
    }
}

/// The top-level comma-separated spans of a call's argument list, as byte
/// offsets into `inner`.
fn arg_spans(inner: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_str: Option<char> = None;
    let mut start = 0usize;
    for (i, c) in inner.char_indices() {
        if let Some(q) = in_str {
            if c == '\\' {
                continue;
            }
            if c == q {
                in_str = None;
            }
            continue;
        }
        match c {
            '"' | '\'' | '`' => in_str = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push((start, inner.len()));
    out
}

/// RG10: a measurement is read before the attack and again after it. Replace
/// the earlier read with `0`, leaving the assertion over the later read. The
/// rule fires because the asserted value is read only after the attack.
fn drop_baseline(path: &str, source: &str, facts: &Facts, out: &mut Vec<Mutant>) {
    // The claim assertion may be classified as the measured window's check
    // rather than the exploit, so do not require `exploit` here: what matters
    // is that a directional assertion names the before-value.
    let names_binding = |binding: &str| {
        facts
            .asserts
            .iter()
            .any(|a| is_directional_assertion(&a.text) && a.text.contains(binding))
    };
    if !facts
        .reads
        .iter()
        .any(|r| !r.exploit && r.binding.as_deref().is_some_and(&names_binding))
    {
        out.push(refused(
            "RG10",
            "drop-baseline",
            "",
            0,
            "the base has no directional assertion over a before-value",
        ));
        return;
    }
    for before in facts.reads.iter().filter(|r| !r.exploit && r.declared) {
        if !before.binding.as_deref().is_some_and(&names_binding) {
            continue;
        }
        let after = facts
            .reads
            .iter()
            .any(|r| r.exploit && r.signature == before.signature);
        if !after {
            continue;
        }
        let Some((start, end)) = find_span(source, before.pos, &before.text) else {
            continue;
        };
        let mut mutated = String::with_capacity(source.len());
        mutated.push_str(&source[..start]);
        mutated.push('0');
        mutated.push_str(&source[end..]);
        out.push(checked(
            path,
            "RG10",
            "drop-baseline",
            &before.test,
            before.line,
            mutated,
            |project| {
                let facts = model_facts(project);
                let later = facts
                    .reads
                    .iter()
                    .any(|r| r.exploit && r.signature == before.signature);
                let earlier = facts
                    .reads
                    .iter()
                    .any(|r| !r.exploit && r.signature == before.signature);
                let directional = before.binding.as_deref().is_some_and(|binding| {
                    facts
                        .asserts
                        .iter()
                        .any(|a| is_directional_assertion(&a.text) && a.text.contains(binding))
                });
                if later && !earlier && directional {
                    Ok(())
                } else {
                    Err("the read is still taken before the attack, or no directional assertion remains")
                }
            },
        ));
        break;
    }
    if out.is_empty() {
        out.push(refused(
            "RG10",
            "drop-baseline",
            "",
            0,
            "the base has no before-the-attack measurement with an after-read",
        ));
    }
}

/// RG11: remove the fork's block number (Solidity), or point a live-cluster
/// client at mainnet where it already is (Rust and TypeScript, whose URL text
/// the rule reads).
fn unpin_fork(path: &str, source: &str, facts: &Facts, out: &mut Vec<Mutant>) {
    for fork in &facts.forks {
        let mutated = if let Some(url) = &fork.live_url {
            // Replace only the URL literal inside the call.
            let Some((ls, le)) = find_span(source, fork.pos, url) else {
                continue;
            };
            let mut mutated = source.to_string();
            mutated.replace_range(ls..le, "\"https://api.mainnet-beta.solana.com\"");
            mutated
        } else {
            if fork.args.len() < 2 {
                continue;
            }
            let Some((start, end)) = find_span(source, fork.pos, &fork.call) else {
                continue;
            };
            let callee = fork.call.split('(').next().unwrap_or(&fork.callee).trim();
            let replacement = format!("{callee}({})", fork.args[0].0);
            let mut mutated = String::with_capacity(source.len());
            mutated.push_str(&source[..start]);
            mutated.push_str(&replacement);
            mutated.push_str(&source[end..]);
            mutated
        };
        out.push(checked(
            path,
            "RG11",
            "unpin-fork",
            &fork.test,
            fork.line,
            mutated,
            |project| {
                let facts = model_facts(project);
                let present = facts.forks.iter().any(|f| {
                    f.live_url.as_deref().is_some_and(is_live_url)
                        || (f.args.len() <= 1 && f.call.contains("Fork"))
                });
                if present {
                    Ok(())
                } else {
                    Err("no unpinned fork or live-cluster client is left")
                }
            },
        ));
        if out.iter().any(|m| m.valid) {
            return;
        }
    }
    if out.is_empty() {
        out.push(refused(
            "RG11",
            "unpin-fork",
            "",
            0,
            "the base has no pinned call to unpin",
        ));
    }
}

/// Runs the report and the structural predicate. A mutant is valid only when
/// it parses, the target rule fires, and the predicate agrees the defect is
/// there.
fn checked(
    path: &str,
    rule: &'static str,
    operator: &'static str,
    test: &str,
    line: u32,
    source: String,
    predicate: impl Fn(&Project) -> Result<(), &'static str>,
) -> Mutant {
    let project = Project::from_sources(&[(path, &source)]);
    if project.units.is_empty() {
        return Mutant {
            rule,
            operator,
            test: test.to_string(),
            line,
            source,
            valid: false,
            tool_fires: false,
            reason: Some("the mutant is not a source this tool reads".to_string()),
        };
    }
    if !project.units[0].errors.is_empty() {
        return Mutant {
            rule,
            operator,
            test: test.to_string(),
            line,
            source,
            valid: false,
            tool_fires: false,
            reason: Some(format!(
                "the mutant does not parse: {}",
                project.units[0].errors[0]
            )),
        };
    }
    let report = analyze_rule(&project, rule);
    let tool_fires = report.findings.iter().any(|f| f.rule == rule);
    if let Err(reason) = predicate(&project) {
        return Mutant {
            rule,
            operator,
            test: test.to_string(),
            line,
            source,
            valid: false,
            tool_fires,
            reason: Some(reason.to_string()),
        };
    }
    Mutant {
        rule,
        operator,
        test: test.to_string(),
        line,
        source,
        valid: true,
        tool_fires,
        reason: None,
    }
}

fn refused(
    rule: &'static str,
    operator: &'static str,
    test: &str,
    line: u32,
    reason: &str,
) -> Mutant {
    Mutant {
        rule,
        operator,
        test: test.to_string(),
        line,
        source: String::new(),
        valid: false,
        tool_fires: false,
        reason: Some(reason.to_string()),
    }
}

/// The byte span of `text` at `pos` in `source`. The frontends keep the exact
/// source text of every expression, so the only ambiguity is another copy of
/// the same text on the same line; the column picks the closest one.
fn find_span(source: &str, pos: Pos, text: &str) -> Option<(usize, usize)> {
    if text.is_empty() {
        return None;
    }
    let start = line_start(source, pos.line)?;
    let line_end = source[start..]
        .find('\n')
        .map_or(source.len(), |i| start + i);
    let mut best: Option<(usize, usize, u32)> = None;
    for (offset, _) in source[start..line_end].match_indices(text) {
        let at = start + offset;
        let col = source[start..at].chars().count() as u32 + 1;
        let distance = col.abs_diff(pos.col);
        if best.is_none_or(|(_, _, d)| distance < d) {
            best = Some((at, at + text.len(), distance));
        }
        if distance == 0 {
            break;
        }
    }
    best.map(|(a, b, _)| (a, b))
}

fn line_start(source: &str, line: u32) -> Option<usize> {
    if line == 0 {
        return None;
    }
    let mut offset = 0;
    for (i, part) in source.split_inclusive('\n').enumerate() {
        if i as u32 + 1 == line {
            return Some(offset);
        }
        offset += part.len();
    }
    (line as usize == source.split_inclusive('\n').count() + 1).then_some(source.len())
}

/// The span of the whole line holding `(start, end)`, when the rest of that
/// line is only whitespace and an optional `;`. Otherwise `None`.
fn delete_line(source: &str, (start, end): (usize, usize)) -> Option<(usize, usize)> {
    let line_start = source[..start].rfind('\n').map_or(0, |i| i + 1);
    let line_end = source[end..].find('\n').map_or(source.len(), |i| end + i);
    let before = source[line_start..start].trim();
    let after = source[end..line_end].trim();
    if !before.is_empty() || !(after.is_empty() || after == ";") {
        return None;
    }
    let end = if line_end < source.len() {
        line_end + 1
    } else {
        line_end
    };
    Some((line_start, end))
}

fn compact(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

// --------------------------------------------------------------------- facts

fn model_facts(project: &Project) -> Facts {
    let mut out = Facts::default();
    if let Some(unit) = project.units.first() {
        if unit.solana.is_some() {
            solana_facts(project, &mut out);
        } else if unit.move_file.is_some() {
            move_facts(project, &mut out);
        } else {
            solidity_facts(project, &mut out);
        }
    }
    out
}

fn solana_facts(project: &Project, out: &mut Facts) {
    let scopes = solana::trace::Scopes::new(project);
    let declared = solana::Declared::default();
    for suite in solana::suites(project) {
        for test in &suite.tests {
            // A synthetic test (a top-level script, an auto-detected
            // fragment) is one the tool invented. RG08 is silent on it, and
            // mutating it would produce a "miss" that measures D5, not
            // recall.
            if test.synthetic {
                continue;
            }
            let tr = solana::trace::build(&scopes, suite.unit, test);
            let env = solana::env::Env::new(project, &tr);
            let ctx = solana::rules::Ctx::new(project, &tr, &env, &suite.name, None, &declared);
            for (i, op, call) in tr.calls() {
                let exploit = ctx.model.op_is_exploit(i);
                if call.class == solana::trace::CallClass::Assert {
                    out.asserts.push(AssertionFact {
                        test: test.name.clone(),
                        name: call.name.clone(),
                        line: op.pos.line,
                        pos: op.pos,
                        text: call.expr.text.clone(),
                        args: call.args.iter().map(|a| (a.text.clone(), a.pos)).collect(),
                        exploit,
                    });
                }
                if let Some(sig) = measure_signature(call.expr) {
                    out.reads.push(ReadFact {
                        test: test.name.clone(),
                        line: op.pos.line,
                        signature: sig,
                        pos: op.pos,
                        text: call.expr.text.clone(),
                        exploit,
                        declared: false,
                        binding: None,
                    });
                }
                if let Some(live) = live_url(op.pos, call.expr) {
                    out.forks.push(ForkFact {
                        test: test.name.clone(),
                        line: op.pos.line,
                        pos: op.pos,
                        call: call.expr.text.clone(),
                        callee: String::new(),
                        args: Vec::new(),
                        live_url: Some(live),
                    });
                }
            }
            // Reads bound by a declaration: the before-value shape.
            for (i, op) in tr.ops.iter().enumerate() {
                if let solana::trace::OpKind::Assign {
                    target,
                    value: Some(value),
                    ..
                } = &op.kind
                    && op.decl
                    && let Some(sig) = measure_signature_in(value)
                {
                    out.reads.push(ReadFact {
                        test: test.name.clone(),
                        line: op.pos.line,
                        signature: sig,
                        pos: op.pos,
                        text: value.text.clone(),
                        exploit: ctx.model.op_is_exploit(i),
                        declared: true,
                        binding: Some(target.clone()),
                    });
                }
            }
        }
    }
}

fn solidity_facts(project: &Project, out: &mut Facts) {
    for suite in project.suites() {
        let base = trace::SuiteBase::new(project, &suite);
        for test in &suite.tests {
            let tr = trace::build_with(project, &suite, test, &base);
            for op in &tr.ops {
                let Some(call) = op.call() else { continue };
                let exploit = op.phase.is_exploit();
                if call.class == SolCallClass::Assert {
                    out.asserts.push(AssertionFact {
                        test: test.name.clone(),
                        name: call.method.clone(),
                        line: op.pos.line,
                        pos: op.pos,
                        text: call.expr.text.clone(),
                        args: call.args.iter().map(|a| (a.text.clone(), a.pos)).collect(),
                        exploit,
                    });
                }
                if let Some(sig) = measure_signature(call.expr) {
                    out.reads.push(ReadFact {
                        test: test.name.clone(),
                        line: op.pos.line,
                        signature: sig,
                        pos: op.pos,
                        text: call.expr.text.clone(),
                        exploit,
                        declared: false,
                        binding: None,
                    });
                }
                if matches!(call.method.as_str(), "createSelectFork" | "createFork") {
                    out.forks.push(ForkFact {
                        test: test.name.clone(),
                        line: op.pos.line,
                        pos: op.pos,
                        call: call.expr.text.clone(),
                        callee: call.method.clone(),
                        args: call.args.iter().map(|a| (a.text.clone(), a.pos)).collect(),
                        live_url: None,
                    });
                }
            }
            for op in &tr.ops {
                if let trace::OpKind::Assign {
                    target,
                    ty: Some(_),
                    value: Some(value),
                    ..
                } = &op.kind
                    && let Some(sig) = measure_signature_in(value)
                {
                    out.reads.push(ReadFact {
                        test: test.name.clone(),
                        line: op.pos.line,
                        signature: sig,
                        pos: op.pos,
                        text: value.text.clone(),
                        exploit: op.phase.is_exploit(),
                        declared: true,
                        binding: Some(target.clone()),
                    });
                }
            }
        }
    }
}

fn move_facts(project: &Project, out: &mut Facts) {
    let Some(unit) = project.units.first() else {
        return;
    };
    let Some(file) = &unit.move_file else {
        return;
    };
    for test in &file.tests {
        for call in &test.calls {
            if call.name == "assert" {
                let args = split_top_level(&call.args);
                out.asserts.push(AssertionFact {
                    test: test.name.clone(),
                    name: call.name.clone(),
                    line: call.pos.line,
                    pos: call.pos,
                    text: call.text.clone(),
                    args: args.iter().map(|a| (a.clone(), call.pos)).collect(),
                    exploit: true,
                });
            }
            if measure_name(&call.name) {
                out.reads.push(ReadFact {
                    test: test.name.clone(),
                    line: call.pos.line,
                    signature: compact(&call.text),
                    pos: call.pos,
                    text: call.text.clone(),
                    exploit: true,
                    declared: false,
                    binding: None,
                });
            }
        }
    }
}

/// Assertions whose two operands are values a tautology can compare. A
/// `require(cond, "message")` has a message, not a second value, and an
/// `assert!` carries one condition; replacing either is how a generator
/// produces an invalid mutant.
const TWO_VALUE_ASSERTIONS: &[&str] = &[
    "assert_eq",
    "assert_ne",
    "assertEq",
    "assertNotEq",
    "assertEqual",
    "assertNotEqual",
    "assert.equal",
    "assert.notEqual",
    "assert.deepEqual",
    "assert.strictEqual",
    "strictEqual",
    "deepEqual",
    "equal",
    "notEqual",
];

/// Whether the assertion is a directional claim (`>`, `<`, `>=`, `<=`), which
/// is the shape RG10 reads.
fn is_directional_assertion(text: &str) -> bool {
    let text = compact(text);
    text.contains("assertGt")
        || text.contains("assertGe")
        || text.contains("assertLt")
        || text.contains("assertLe")
        || text.contains(">=")
        || text.contains("<=")
        || text.contains('>')
        || text.contains('<')
        || text.contains(".gt(")
        || text.contains(".lt(")
}

/// Words that name a measurement, as RG10 reads them.
const MEASURE_WORDS: &[&str] = &[
    "balance",
    "balances",
    "lamports",
    "amount",
    "supply",
    "reserve",
    "reserves",
    "shares",
    "debt",
    "collateral",
    "liquidity",
    "tvl",
];

fn measure_name(name: &str) -> bool {
    crate::identity::words(name)
        .iter()
        .any(|w| MEASURE_WORDS.contains(&w.as_str()))
}

/// The text that identifies a measurement read: the callee and every argument
/// that is not a string literal, so `balances(payer, "before")` and
/// `balances(payer, "after")` are the same read taken twice.
fn measure_signature(expr: &Expr) -> Option<String> {
    let crate::ir::ExprKind::Call { callee, args, .. } = &expr.kind else {
        return None;
    };
    let name = match &callee.kind {
        crate::ir::ExprKind::Member(_, m) => m.as_str(),
        crate::ir::ExprKind::Ident(path) => path.rsplit("::").next().unwrap_or(path),
        _ => return None,
    };
    if !measure_name(name) && name != "balanceOf" {
        return None;
    }
    let kept: Vec<String> = args
        .iter()
        .filter(|a| !matches!(a.kind, crate::ir::ExprKind::Lit(Lit::Str(_))))
        .map(|a| compact(&a.text))
        .collect();
    Some(format!("{}({})", name, kept.join(",")))
}

/// The first measurement read anywhere inside `e`. A declaration usually
/// wraps the read (`svm.get_balance(..).unwrap()`, `token.balanceOf(..)`), so
/// the top-level call is `unwrap`, not the measurement.
fn measure_signature_in(e: &Expr) -> Option<String> {
    if let Some(sig) = measure_signature(e) {
        return Some(sig);
    }
    e.children().into_iter().find_map(measure_signature_in)
}

fn live_url(pos: Pos, expr: &Expr) -> Option<String> {
    let crate::ir::ExprKind::Call { callee, args, .. } = &expr.kind else {
        return None;
    };
    // The same three shapes the harness maps to `Event::LiveRpc`: an
    // RpcClient constructor, web3.js's `new Connection`, an anchor-client
    // `Client::new`. Anything else is not something RG11 can fire on.
    let path = match &callee.kind {
        crate::ir::ExprKind::Ident(p) => p.as_str(),
        _ => return None,
    };
    let mut segs = path.rsplit("::");
    let (last, owner) = (segs.next().unwrap_or(""), segs.next().unwrap_or(""));
    let cluster = (owner.ends_with("RpcClient") && last.starts_with("new"))
        || (owner == "Connection" && last == "new")
        || (owner == "Client" && matches!(last, "new" | "new_with_options"));
    if !cluster {
        return None;
    }
    for arg in args {
        if let crate::ir::ExprKind::Lit(Lit::Str(url)) = &arg.kind
            && (url.starts_with("http://") || url.starts_with("https://"))
        {
            let _ = pos;
            return Some(arg.text.clone());
        }
    }
    None
}

/// A URL that names a live cluster rather than a local validator.
fn is_live_url(url: &str) -> bool {
    let text = url.trim_matches('"');
    (text.starts_with("http://") || text.starts_with("https://"))
        && !["localhost", "127.0.0.1", "0.0.0.0", "[::1]"]
            .iter()
            .any(|host| text.contains(host))
}

fn split_top_level(args: &str) -> Vec<String> {
    let inner = args.trim().trim_start_matches('(').trim_end_matches(')');
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_str = None;
    let mut start = 0;
    let bytes: Vec<char> = inner.chars().collect();
    for (i, c) in bytes.iter().enumerate() {
        if let Some(q) = in_str {
            if *c == q {
                in_str = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => in_str = Some(*c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(
                    bytes[start..i]
                        .iter()
                        .collect::<String>()
                        .trim()
                        .to_string(),
                );
                start = i + 1;
            }
            _ => {}
        }
    }
    let last: String = bytes[start..].iter().collect();
    if !last.trim().is_empty() {
        out.push(last.trim().to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Mutant, mutants};

    fn source_of(m: &Mutant) -> &str {
        &m.source
    }

    #[test]
    fn rg08_removes_the_rust_assertion_line() {
        let src = "use solana_program_test::*;\n#[tokio::test]\nasync fn test_drain() {\n    let svm = LiteSVM::new();\n    send(&mut svm, &ix, &[&attacker]);\n    assert_eq!(svm.get_balance(&attacker).unwrap(), 1);\n}\n";
        let got = mutants("tests/exploit.rs", src, "RG08").unwrap();
        let first = got.iter().find(|m| m.valid).expect("a valid mutant");
        assert_eq!(
            source_of(first),
            "use solana_program_test::*;\n#[tokio::test]\nasync fn test_drain() {\n    let svm = LiteSVM::new();\n    send(&mut svm, &ix, &[&attacker]);\n}\n"
        );
    }

    #[test]
    fn rg08_removes_the_typescript_assertion_line() {
        let src = "import * as anchor from \"@coral-xyz/anchor\";\nit(\"drains\", async () => {\n  await program.methods.drain().rpc();\n  assert.equal(await program.account.vault.fetch(vault), 0);\n});\n";
        let got = mutants("tests/exploit.ts", src, "RG08").unwrap();
        let first = got.iter().find(|m| m.valid).expect("a valid mutant");
        assert_eq!(
            source_of(first),
            "import * as anchor from \"@coral-xyz/anchor\";\nit(\"drains\", async () => {\n  await program.methods.drain().rpc();\n});\n"
        );
    }

    #[test]
    fn rg08_removes_the_solidity_assertion_line() {
        let src = "contract VaultDrainTest {\n    function test_drain() public {\n        vm.prank(attacker);\n        vault.drain();\n        assertEq(token.balanceOf(attacker), 1);\n    }\n}\n";
        let got = mutants("test/Vault.t.sol", src, "RG08").unwrap();
        let first = got.iter().find(|m| m.valid).expect("a valid mutant");
        assert!(source_of(first).contains("vault.drain();\n    }\n"));
        assert!(!source_of(first).contains("assertEq"));
    }

    #[test]
    fn rg09_compares_the_first_operand_with_itself() {
        let src = "import * as anchor from \"@coral-xyz/anchor\";\nit(\"drains\", async () => {\n  await program.methods.drain().rpc();\n  assert.equal(after, before);\n});\n";
        let got = mutants("tests/exploit.ts", src, "RG09").unwrap();
        let first = got.iter().find(|m| m.valid).expect("a valid mutant");
        assert!(source_of(first).contains("assert.equal(after, after);"));
    }

    #[test]
    fn rg10_replaces_the_before_read_with_zero() {
        let src = "import * as anchor from \"@coral-xyz/anchor\";\nit(\"drains\", async () => {\n  const before = await svm.getBalance(attacker.publicKey);\n  await program.methods.drain().rpc();\n  const after = await svm.getBalance(attacker.publicKey);\n  assert(after > before);\n});\n";
        let got = mutants("tests/exploit.ts", src, "RG10").unwrap();
        let first = got.iter().find(|m| m.valid).expect("a valid mutant");
        assert!(source_of(first).contains("const before = await 0;"));
    }

    #[test]
    fn rg11_drops_the_solidity_block_number() {
        let src = "contract VaultDrainTest {\n    function test_drain() public {\n        vm.createSelectFork(RPC_URL, 19_000_000);\n        vault.drain();\n    }\n}\n";
        let got = mutants("test/Vault.t.sol", src, "RG11").unwrap();
        let first = got.iter().find(|m| m.valid).expect("a valid mutant");
        assert!(source_of(first).contains("vm.createSelectFork(RPC_URL);"));
    }

    #[test]
    fn a_base_that_already_raises_the_rule_is_refused() {
        let src = "import * as anchor from \"@coral-xyz/anchor\";\nit(\"drains\", async () => {\n  await program.methods.drain().rpc();\n});\n";
        let err = mutants("tests/exploit.ts", src, "RG08").unwrap_err();
        assert!(err.contains("already raises RG08"), "{err}");
    }

    #[test]
    fn an_assertion_on_a_shared_line_is_refused_not_edited() {
        let src = "import * as anchor from \"@coral-xyz/anchor\";\nit(\"drains\", async () => {\n  await program.methods.drain().rpc(); if (x) assert.equal(after, 1);\n});\n";
        let got = mutants("tests/exploit.ts", src, "RG08").unwrap();
        assert!(got.iter().all(|m| !m.valid));
        assert!(got.iter().any(|m| {
            m.reason
                .as_deref()
                .unwrap_or("")
                .contains("shares its line")
        }));
    }

    #[test]
    fn rg11_points_a_local_solana_client_at_mainnet() {
        let src = "import * as anchor from \"@coral-xyz/anchor\";\nimport { Connection } from \"@solana/web3.js\";\nit(\"drains\", async () => {\n  const connection = new Connection(\"http://localhost:8899\", \"confirmed\");\n  await program.methods.drain().rpc();\n  assert.equal(await connection.getBalance(attacker.publicKey), 0);\n});\n";
        let got = mutants("tests/exploit.ts", src, "RG11").unwrap();
        let first = got.iter().find(|m| m.valid).expect("a valid mutant");
        assert!(
            source_of(first).contains("https://api.mainnet-beta.solana.com"),
            "{}",
            source_of(first)
        );
    }

    #[test]
    fn a_rule_with_no_operator_is_an_error_not_a_silent_zero() {
        let src = "import * as anchor from \"@coral-xyz/anchor\";\nit(\"drains\", async () => {\n  await program.methods.drain().rpc();\n  assert.equal(after, 1);\n});\n";
        assert!(mutants("tests/exploit.ts", src, "RG04").is_err());
    }
}
