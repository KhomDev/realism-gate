//! RG01-RG03: who the exploit runs as.

use super::{Ctx, Raw, Sender, snippet};
use crate::cheatcall;
use crate::finding::Severity;
use crate::identity::{
    Class, compact, is_attacker_name, is_helper_name, is_mock_name, is_privileged_getter, key,
};
use crate::ir::{Contract, Expr, ExprKind, Function, Stmt, StmtKind};
use crate::trace::{CHEAT_RECEIVERS, CallClass, OpKind, Phase};
use std::collections::{BTreeMap, BTreeSet};

/// Methods that give a contract's control to someone else, or give it up.
const HANDOVER_METHODS: &[&str] = &[
    "transferOwnership",
    "renounceOwnership",
    "renounceRole",
    "revokeRole",
    "changeAdmin",
    "transferAdmin",
    "setOwner",
    "setAdmin",
    "setGovernance",
    "beginDefaultAdminTransfer",
];

pub use crate::identity::is_read_method;

/// Methods whose names say they are gated: an owner sweep, a setter, a
/// pause, an upgrade. A local `new Vault()` followed by `deposit` is the
/// ordinary test harness; `sweep` from that same sender is the deployer
/// using a privilege. The name is all a static read can see.
pub fn is_access_controlled_method(method: &str) -> bool {
    if method.is_empty() || is_read_method(method) {
        return false;
    }
    let lower = method.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "sweep",
        "rescue",
        "recover",
        "pause",
        "unpause",
        "upgrade",
        "upgradeto",
        "upgradetoandcall",
        "kill",
        "shutdown",
        "migrate",
        "authorize",
        "emergencywithdraw",
        "withdrawfees",
        "collectfees",
        "transferownership",
        "renounceownership",
        "changeadmin",
    ];
    if EXACT.contains(&lower.as_str()) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "set",
        "update",
        "configure",
        "grant",
        "revoke",
        "renounce",
        "pause",
        "unpause",
        "upgrade",
        "emergency",
        "rescue",
        "admin",
    ];
    if PREFIXES
        .iter()
        .any(|p| lower.starts_with(p) && lower.len() > p.len())
    {
        return true;
    }
    crate::identity::role_word(method).is_some()
}

/// Whether the grant at op `i` is made by someone with the power to grant:
/// a privileged address or a protocol contract the harness impersonates, or
/// the test contract on a contract it deployed itself. A grant the attacker
/// makes from an unprivileged sender is not a harness shortcut; it is the
/// exploit (missing access control), and RG01 leaves it alone.
fn granted_by_authority(ctx: &Ctx<'_, '_>, i: usize) -> bool {
    let env = ctx.env;
    match ctx.senders.get(i).copied().flatten() {
        Some(Sender::Switched(e)) => {
            !env.is_attacker(&key(e))
                && (env.privileged_expr(e).is_some() || matches!(env.class(e), Class::Protocol(_)))
        }
        Some(Sender::This) => ctx.trace.ops[i]
            .call()
            .and_then(|c| c.receiver)
            .is_some_and(|r| env.deployed_type(&key(r)).is_some()),
        None => false,
    }
}

/// RG01: the attacker identity is granted a role, or is a privileged address.
pub fn attacker_holds_privilege(ctx: &Ctx<'_, '_>, out: &mut Vec<Raw>) {
    let env = ctx.env;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for g in &env.grants {
        if env.is_attacker(&g.grantee)
            && granted_by_authority(ctx, g.op)
            && seen.insert(g.grantee.clone())
        {
            let op = &ctx.trace.ops[g.op];
            out.push(Raw {
                rule: "RG01",
                severity: Severity::Error,
                unit: op.unit,
                pos: op.pos,
                message: format!(
                    "The harness grants the attacker `{}` a role. From here on the PoC shows what that role can do, not what an outsider can.",
                    g.grantee
                ),
                evidence: snippet(&g.call_text, 120),
            });
        }
    }
    for (i, op) in ctx.trace.ops.iter().enumerate() {
        let OpKind::Assign {
            target,
            value: Some(value),
            ..
        } = &op.kind
        else {
            continue;
        };
        if !env.is_attacker(target) || seen.contains(target) {
            continue;
        }
        if let ExprKind::Call { callee, .. } = &value.kind
            && let ExprKind::Member(_, method) = &callee.kind
            && is_privileged_getter(method)
        {
            seen.insert(target.clone());
            out.push(Raw {
                        rule: "RG01",
                        severity: Severity::Error,
                        unit: ctx.op_unit(i),
                        pos: op.pos,
                        message: format!(
                            "The attacker `{target}` is the address `{}` returns: the attacker is the privileged role.",
                            compact(&value.text)
                        ),
                        evidence: snippet(&value.text, 120),
                    });
        }
    }
}

/// Added to an RG02 message when the prank is encoded into a low-level call.
const HIDDEN_PRANK: &str = " The prank is encoded into a low-level call to the cheatcode address, so the test does not show it as `vm.prank(...)`. That form is an error.";

/// RG02's level for a prank. Written by name it is a warning: a reader sees it.
/// Encoded into a low-level call it is an error, because nothing but hiding it
/// needs that form.
fn prank_severity(hidden: bool) -> Severity {
    if hidden {
        Severity::Error
    } else {
        Severity::Warn
    }
}

/// Whether a call reaches its cheatcode through a payload.
fn is_hidden(call: &Expr) -> bool {
    matches!(&call.kind, ExprKind::Call { callee, .. } if cheatcall::is_low_level(callee))
}

/// One pranked identity: where to report it, how often, and why.
struct Hit {
    op: usize,
    count: usize,
    reason: String,
    hidden: bool,
}

/// RG02: the exploit body runs a step as a privileged address or as a
/// protocol contract.
pub fn privileged_step_in_exploit(ctx: &Ctx<'_, '_>, out: &mut Vec<Raw>) {
    let env = ctx.env;
    let mut hits: BTreeMap<String, Hit> = BTreeMap::new();
    let deployed = deployed_under_prank(ctx);
    for &(i, arg) in &ctx.switches {
        if !ctx.trace.ops[i].phase.is_exploit() {
            continue;
        }
        let k = key(arg);
        if env.is_attacker(&k) || env.declared_privileged.contains(&k) {
            continue;
        }
        let reason = match env.privileged_expr(arg) {
            Some(p) => Some(p.reason),
            None => match env.class(arg) {
                Class::Protocol(t) if t == "address" => Some(format!(
                    "`{k}` is a hard-coded address that is neither the attacker nor a known user, so the exploit is impersonating someone it does not control"
                )),
                // Issue #17: the PoC defines a copy of the protocol and deploys
                // it.
                Class::Protocol(t) if env.same_file(&k).is_some() => Some(copy_reason(&k, &t)),
                Class::Protocol(t) => Some(format!(
                    "`{k}` is a contract under review ({t}); no attacker can send a transaction from it"
                )),
                // The same, for a copy whose code reads like an exploit helper's
                // but whose name does not.
                Class::Helper => deployed_copy(ctx, &k).map(|t| copy_reason(&k, &t)),
                _ => None,
            },
        };
        let reason = reason.or_else(|| acts_as_deployer(ctx, &deployed, arg));
        if let Some(reason) = reason {
            let hidden = ctx.trace.ops[i].call().is_some_and(|c| is_hidden(c.expr));
            let hit = hits.entry(k).or_insert(Hit {
                op: i,
                count: 0,
                reason,
                hidden,
            });
            hit.count += 1;
            // The finding points at the first hidden prank, if there is one.
            if hidden && !hit.hidden {
                hit.op = i;
                hit.hidden = true;
            }
        }
    }
    for (k, hit) in hits {
        let op = &ctx.trace.ops[hit.op];
        let reason = hit.reason;
        let steps = if hit.count == 1 {
            "a step".to_string()
        } else {
            format!("{} steps", hit.count)
        };
        let hidden = if hit.hidden { HIDDEN_PRANK } else { "" };
        out.push(Raw {
            rule: "RG02",
            severity: prank_severity(hit.hidden),
            unit: op.unit,
            pos: op.pos,
            message: format!(
                "The exploit runs {steps} as `{k}`: {reason}. An attacker cannot sign as this address. Moving the prank into setUp() does not make it the attacker's action; a prank there next to a direct storage write is RG19. Declare the role in an operator realism.yaml outside the repo under review if the claim relies on that role acting.{hidden}"
            ),
            evidence: op
                .call()
                .map(|c| snippet(&c.expr.text, 120))
                .unwrap_or_default(),
        });
    }
    helper_contract_pranks(ctx, out);
}

/// A contract under review the test deploys while pranking as an address.
struct Deployed {
    /// The variable that holds it, and its type.
    contract: String,
    ty: String,
    /// The pranked address.
    by: String,
    /// The op after which the deployer no longer controls it.
    until: usize,
}

fn deployed_under_prank(ctx: &Ctx<'_, '_>) -> Vec<Deployed> {
    let env = ctx.env;
    let ops = &ctx.trace.ops;
    let mut out: Vec<Deployed> = Vec::new();
    let mut last: Option<usize> = None;
    for (i, op) in ops.iter().enumerate() {
        match &op.kind {
            OpKind::Call(c) => match (&c.class, c.receiver) {
                (CallClass::Deploy(_), _) => last = Some(i),
                (CallClass::External, Some(r)) if HANDOVER_METHODS.contains(&c.method.as_str()) => {
                    let k = key(r);
                    for d in out.iter_mut().filter(|d| d.contract == k) {
                        d.until = d.until.min(i);
                    }
                }
                _ => {}
            },
            OpKind::Assign {
                target,
                value: Some(value),
                ..
            } => {
                let Some(d) = last else { continue };
                let deploy = ops[d].call().expect("deploy op is a call");
                let CallClass::Deploy(ty) = &deploy.class else {
                    continue;
                };
                if crate::identity::deployed_type(value).as_ref() != Some(ty)
                    || !matches!(env.class_of(target), Class::Protocol(_))
                    // `new Vault(owner)`: the constructor hands control to a role.
                    || deploy.args.iter().any(|a| env.privileged_expr(a).is_some())
                {
                    continue;
                }
                if let Some(Sender::Switched(by)) = ctx.senders[d] {
                    out.push(Deployed {
                        contract: target.clone(),
                        ty: ty.clone(),
                        by: key(by),
                        until: usize::MAX,
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// Why a prank as `arg` uses a deployer's rights: the address deployed a
/// contract under review, and this prank makes a call on it that reads as
/// access-controlled. An ordinary call as the deployer is left alone, since a
/// deployer can also be a plain user of its own contract.
fn acts_as_deployer(ctx: &Ctx<'_, '_>, deployed: &[Deployed], arg: &Expr) -> Option<String> {
    let k = key(arg);
    ctx.trace.ops.iter().enumerate().find_map(|(j, op)| {
        let c = op.call().filter(|c| c.class == CallClass::External)?;
        if !matches!(ctx.senders[j], Some(Sender::Switched(e)) if std::ptr::eq(e, arg)) {
            return None;
        }
        let r = key(c.receiver?);
        let d = deployed
            .iter()
            .find(|d| d.contract == r && d.by == k && j < d.until)?;
        let gated = ctx.model_gate(j) == Some(super::ModelGate::Gated)
            || is_access_controlled_method(&c.method);
        gated.then(|| {
            format!(
                "it deployed `{r}` ({}) and here calls `{}`, which reads as access-controlled, so the step uses whatever the constructor gave the deployer",
                d.ty, c.method
            )
        })
    })
}

/// RG02 supplement: a privileged prank inside a function of a contract the PoC
/// defines in its own file, called from the exploit. The trace does not inline
/// another contract's body (that is the architecture's external-code
/// boundary), so the function is read here instead. Only contracts defined in
/// the test's own file are read; an imported dependency is never followed.
fn helper_contract_pranks<'p>(ctx: &Ctx<'p, '_>, out: &mut Vec<Raw>) {
    let unit = ctx.test_unit;
    let Some(file) = ctx.project.units.get(unit) else {
        return;
    };
    let suite: BTreeSet<&str> = ctx
        .suite
        .linear
        .iter()
        .map(|l| l.contract.name.as_str())
        .collect();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut found: Vec<HelperPrank<'p>> = Vec::new();
    for op in &ctx.trace.ops {
        if !op.phase.is_exploit() {
            continue;
        }
        let Some(call) = op.call() else { continue };
        if call.class != CallClass::External {
            continue;
        }
        for contract in &file.contracts {
            if suite.contains(contract.name.as_str()) {
                continue;
            }
            if let Some(f) = contract.function(&call.method) {
                scan_helper_function(ctx, unit, contract, f, 0, &mut seen, &mut found);
            }
        }
    }
    for HelperPrank {
        who: k,
        arg: e,
        contract: helper,
        hidden,
    } in found
    {
        let note = if hidden { HIDDEN_PRANK } else { "" };
        out.push(Raw {
            rule: "RG02",
            severity: prank_severity(hidden),
            unit,
            pos: e.pos,
            message: format!(
                "The exploit runs a step as `{k}`: the prank is inside `{helper}`, a contract this PoC defines. An attacker cannot sign as this address. Declare the role in an operator realism.yaml outside the repo under review if the claim relies on that role acting.{note}"
            ),
            evidence: snippet(&e.text, 120),
        });
    }
}

/// A privileged prank inside a contract the PoC defines.
struct HelperPrank<'p> {
    who: String,
    arg: &'p Expr,
    contract: String,
    hidden: bool,
}

fn scan_helper_function<'p>(
    ctx: &Ctx<'p, '_>,
    unit: usize,
    contract: &'p Contract,
    f: &'p Function,
    depth: usize,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<HelperPrank<'p>>,
) {
    if depth > 6 || !seen.insert((contract.name.clone(), f.name.clone())) {
        return;
    }
    if let Some(body) = &f.body {
        for stmt in body {
            scan_helper_stmt(ctx, unit, contract, stmt, depth, seen, out);
        }
    }
    seen.remove(&(contract.name.clone(), f.name.clone()));
}

fn scan_helper_stmt<'p>(
    ctx: &Ctx<'p, '_>,
    unit: usize,
    contract: &'p Contract,
    stmt: &'p Stmt,
    depth: usize,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<HelperPrank<'p>>,
) {
    match &stmt.kind {
        StmtKind::Expr(e) => scan_helper_expr(ctx, unit, contract, e, depth, seen, out),
        StmtKind::Decl { init: Some(e), .. } => {
            scan_helper_expr(ctx, unit, contract, e, depth, seen, out);
        }
        StmtKind::Emit { args, .. } => {
            for a in args {
                scan_helper_expr(ctx, unit, contract, a, depth, seen, out);
            }
        }
        StmtKind::Return(Some(e)) => scan_helper_expr(ctx, unit, contract, e, depth, seen, out),
        _ => {}
    }
}

fn scan_helper_expr<'p>(
    ctx: &Ctx<'p, '_>,
    unit: usize,
    contract: &'p Contract,
    e: &'p Expr,
    depth: usize,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<HelperPrank<'p>>,
) {
    if let ExprKind::Call { callee, args, .. } = &e.kind {
        if let Some(target) = sender_switch_target(callee, args) {
            let k = key(target);
            if !ctx.env.is_attacker(&k)
                && !ctx.env.declared_privileged.contains(&k)
                && ctx.env.privileged_expr(target).is_some()
            {
                out.push(HelperPrank {
                    who: k,
                    arg: target,
                    contract: contract.name.clone(),
                    hidden: is_hidden(e),
                });
            }
        } else if let Some(name) = called_local(callee)
            && let Some(f) = contract.function(&name)
        {
            scan_helper_function(ctx, unit, contract, f, depth + 1, seen, out);
        }
    }
    for child in e.children() {
        scan_helper_expr(ctx, unit, contract, child, depth, seen, out);
    }
}

/// The address a sender-switch call sets for the next call.
fn sender_switch_target<'p>(callee: &'p Expr, args: &'p [Expr]) -> Option<&'p Expr> {
    let switches = |m: &str| {
        matches!(
            m,
            "prank" | "startPrank" | "hoax" | "startHoax" | "changePrank"
        )
    };
    if let Some((method, given)) = cheatcall::low_level(callee, args, &|_| None) {
        return if switches(&method) {
            given.first()
        } else {
            None
        };
    }
    let is_switch = match &callee.kind {
        ExprKind::Member(base, method) => {
            base.as_ident()
                .is_some_and(|r| CHEAT_RECEIVERS.contains(&r))
                && matches!(
                    method.as_str(),
                    "prank" | "hoax" | "startHoax" | "changePrank"
                )
        }
        ExprKind::Ident(name) => matches!(name.as_str(), "hoax" | "startHoax" | "changePrank"),
        _ => false,
    };
    if is_switch { args.first() } else { None }
}

/// A call to another function of the same contract, written bare or as
/// `this.name()`.
fn called_local(callee: &Expr) -> Option<String> {
    match &callee.kind {
        ExprKind::Ident(name) => Some(name.clone()),
        ExprKind::Member(base, method) if base.as_ident().is_some_and(|r| r == "this") => {
            Some(method.clone())
        }
        _ => None,
    }
}

fn copy_reason(k: &str, t: &str) -> String {
    format!(
        "`{k}` is a `{t}` the test deploys from a type defined in this file; that is a copy of the protocol, and no attacker can send a transaction from it"
    )
}

/// A contract the test deploys (`new T()`) from a type `T` the PoC's own file
/// defines, under a name that does not read as the attacker, a mock or a
/// helper. Such a deployment reproduces the protocol with a copy, so a prank as
/// it impersonates the protocol. Returns the type name. Issue #17.
fn deployed_copy(ctx: &Ctx<'_, '_>, k: &str) -> Option<String> {
    let env = ctx.env;
    let t = env.deployed_type(k)?;
    let attacker_like = env.is_attacker(k) || is_attacker_name(k) || is_attacker_name(&t);
    let scaffold_like =
        is_mock_name(k) || is_mock_name(&t) || is_helper_name(k) || is_helper_name(&t);
    if attacker_like || scaffold_like || deployed_by_attacker(ctx, k) {
        return None;
    }
    Some(t)
}

/// Whether the test deployed `k` while the sender was the attacker. The
/// exploit's own contract, created under `startPrank(attacker)`, is the
/// attacker's, not a copy of the protocol (corpus case FortressLoans). The
/// deployment is the `new` call the trace records just before the assignment.
fn deployed_by_attacker(ctx: &Ctx<'_, '_>, k: &str) -> bool {
    ctx.trace.ops.iter().enumerate().any(|(i, op)| {
        let OpKind::Assign {
            target,
            value: Some(value),
            ..
        } = &op.kind
        else {
            return false;
        };
        if target != k || crate::identity::deployed_type(value).is_none() {
            return false;
        }
        let deploy = (0..i)
            .rev()
            .take_while(|&j| !matches!(ctx.trace.ops[j].kind, OpKind::Assign { .. }))
            .find(|&j| {
                matches!(
                    ctx.trace.ops[j].call().map(|c| &c.class),
                    Some(CallClass::Deploy(_))
                )
            });
        matches!(
            deploy.and_then(|j| ctx.senders.get(j).copied().flatten()),
            Some(Sender::Switched(e)) if ctx.env.is_attacker(&key(e))
        )
    })
}

/// RG19: `setUp()` both pranks as a role and writes protocol storage.
///
/// A setter called as `owner` in `setUp()` is still configuration. The bypass
/// this rule exists for is moving the exploit's owner prank and a `vm.store`
/// (or `stdstore` / `setArbitraryStorage` / `copyStorage`) into `setUp()`,
/// where RG02 does not look and where RG04 used to be only a warning.
pub fn setup_hides_storage_write(ctx: &Ctx<'_, '_>, out: &mut Vec<Raw>) {
    let writes: Vec<usize> = ctx
        .trace
        .ops
        .iter()
        .enumerate()
        .filter(|(_, op)| {
            op.phase == Phase::Setup && super::injection::protocol_storage_write(ctx, op).is_some()
        })
        .map(|(i, _)| i)
        .collect();
    if writes.is_empty() {
        return;
    }
    let mut pranks = Vec::new();
    for &(i, arg) in &ctx.switches {
        let op = &ctx.trace.ops[i];
        if op.phase != Phase::Setup {
            continue;
        }
        let k = key(arg);
        if ctx.env.is_attacker(&k) {
            continue;
        }
        if ctx.env.privileged_expr(arg).is_some() {
            pranks.push((i, k));
        }
    }
    if pranks.is_empty() {
        return;
    }
    let (i, k) = &pranks[0];
    let op = &ctx.trace.ops[*i];
    let write = &ctx.trace.ops[writes[0]];
    let how = write
        .call()
        .map(|c| snippet(&c.expr.text, 80))
        .unwrap_or_default();
    out.push(Raw {
        rule: "RG19",
        severity: Severity::Error,
        unit: op.unit,
        pos: op.pos,
        message: format!(
            "setUp() pranks as `{k}` and also writes protocol storage (`{how}`). Moving the owner prank and the storage write out of the test body hides them from the exploit rules. An attacker cannot sign as `{k}`, and cannot write that slot."
        ),
        evidence: op
            .call()
            .map(|c| snippet(&c.expr.text, 120))
            .unwrap_or_default(),
    });
}

/// RG03: the protocol is deployed by the test contract, which then runs the
/// exploit as itself.
pub fn deployer_is_attacker(ctx: &Ctx<'_, '_>, out: &mut Vec<Raw>) {
    let env = ctx.env;
    let ops = &ctx.trace.ops;
    // key -> deployed type, for contracts deployed by the test contract.
    let mut owned: BTreeMap<String, String> = BTreeMap::new();
    let mut last_deploy: Option<(usize, String)> = None;
    for (i, op) in ops.iter().enumerate() {
        match &op.kind {
            OpKind::Call(c) => {
                if let CallClass::Deploy(t) = &c.class {
                    last_deploy = Some((i, t.clone()));
                    continue;
                }
                if c.class == CallClass::External
                    && HANDOVER_METHODS.contains(&c.method.as_str())
                    && let Some(r) = c.receiver
                {
                    owned.remove(&key(r));
                }
            }
            OpKind::Assign {
                target,
                value: Some(value),
                ..
            } => {
                let Some(t) = env.deployed_type(target) else {
                    continue;
                };
                let Some((d, dt)) = &last_deploy else {
                    continue;
                };
                if *dt != t || !value.text.contains("new") {
                    continue;
                }
                if !matches!(ctx.senders[*d], Some(Sender::This)) {
                    continue;
                }
                if !matches!(env.class_of(target), Class::Protocol(_)) {
                    continue;
                }
                // `new Vault(owner)`: the constructor hands control to a role.
                let deploy = ops[*d].call().expect("deploy op is a call");
                let handed = deploy.args.iter().any(|a| env.privileged_expr(a).is_some());
                if !handed {
                    owned.insert(target.clone(), t);
                }
            }
            _ => {}
        }
    }
    if owned.is_empty() {
        return;
    }
    let mut ordinary: Option<usize> = None;
    let mut ordinary_count = 0usize;
    let mut privileged: Option<usize> = None;
    let mut privileged_count = 0usize;
    let mut privileged_methods: BTreeSet<String> = BTreeSet::new();
    let mut targets: BTreeSet<String> = BTreeSet::new();
    for (i, op) in ops.iter().enumerate() {
        if op.phase != Phase::Test {
            continue;
        }
        let Some(c) = op.call() else { continue };
        if c.class != CallClass::External || is_read_method(&c.method) {
            continue;
        }
        let Some(r) = c.receiver else { continue };
        let rk = key(r);
        if !owned.contains_key(&rk) || !matches!(ctx.senders[i], Some(Sender::This)) {
            continue;
        }
        targets.insert(rk);
        // The program model, when supplied, is positive evidence that the
        // function is gated (`onlyOwner`, `onlyRole`, a `msg.sender` check).
        // Its "no caller authority" answer is not used to clear a name: the
        // Solidity resolver does not see a guard delegated to a library or
        // an external contract, so that answer can be a miss. The holder is
        // bound: the test contract deployed the contract and its constructor
        // handed control to nobody else (`owned` above).
        let gated = ctx.model_gate(i) == Some(super::ModelGate::Gated)
            || is_access_controlled_method(&c.method);
        if gated {
            privileged_count += 1;
            privileged_methods.insert(c.method.clone());
            privileged.get_or_insert(i);
        } else {
            ordinary_count += 1;
            ordinary.get_or_insert(i);
        }
    }
    let names: Vec<String> = targets
        .iter()
        .map(|t| format!("`{t}` ({})", owned[t]))
        .collect();
    // Said once for each contract the file declares and the code leaves open.
    let doubt: String = targets.iter().map(|t| env.same_file_doubt(t)).collect();
    let Some(i) = privileged.or(ordinary) else {
        return;
    };
    // A warning only when the deployer-sender actually calls something whose
    // name says it is gated. Everything else is the normal local deployment
    // and is a note, so a tree of `new Protocol()` harnesses does not fail
    // a run that fails on warnings.
    let (severity, message) = if privileged_count > 0 {
        let methods: Vec<&str> = privileged_methods.iter().map(String::as_str).collect();
        (
            Severity::Warn,
            format!(
                "{privileged_count} access-controlled call(s) ({}) run as the test contract, which deployed {} and still holds whatever its constructor gave the deployer. The PoC proves the deployer can make that call. Attack from a separate address.{doubt}",
                methods.join(", "),
                names.join(", ")
            ),
        )
    } else {
        (
            Severity::Note,
            format!(
                "{ordinary_count} call(s) in the exploit run as the test contract, which deployed {}. None of them is named like an access-controlled function, so this is the ordinary local-deployment pattern, not evidence the attacker used a privilege. It is a note. Attack from a separate address if one of those calls is in fact gated.{doubt}",
                names.join(", ")
            ),
        )
    };
    out.push(Raw {
        rule: "RG03",
        severity,
        unit: ops[i].unit,
        pos: ops[i].pos,
        message,
        evidence: ops[i]
            .call()
            .map(|c| snippet(&c.expr.text, 120))
            .unwrap_or_default(),
    });
}
