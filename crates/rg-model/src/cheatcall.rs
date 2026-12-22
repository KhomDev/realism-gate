//! Cheatcodes reached without writing `vm.name(...)`.
//!
//! `vm` is an address. `address(vm).call(abi.encodeWithSignature("prank(address)",
//! owner))` runs the same cheatcode as `vm.prank(owner)`, and so does a call
//! through a variable that holds the address. This module reads those forms
//! back to the cheatcode's name and arguments. A payload it cannot read is
//! reported as such: the call can be any cheatcode.

use crate::ir::{Expr, ExprKind, Lit};
use crate::trace::CHEAT_RECEIVERS;

/// The method name the trace gives a call to the cheatcode address whose
/// payload could not be read. Not a Solidity identifier, so no real method
/// has it.
pub const UNREADABLE: &str = "<unreadable cheatcode>";

/// `address(uint160(uint256(keccak256("hevm cheat code"))))`.
const CHEAT_ADDRESS: &str = "0x7109709ecfa91a80626ff3989d68f67f5b1dd12d";

/// Constants forge-std and ds-test hold that address in.
const CHEAT_CONSTANTS: &[&str] = &["VM_ADDRESS", "HEVM_ADDRESS", "CHEATCODE_ADDRESS"];

/// The cheatcodes the rules read, by signature and selector. A payload that
/// names one is a cheatcode even when the address it goes to is not resolved.
const SIGNATURES: &[(&str, &str)] = &[
    ("prank(address)", "0xca669fa7"),
    ("prank(address,address)", "0x47e50cce"),
    ("startPrank(address)", "0x06447d56"),
    ("startPrank(address,address)", "0x45b56078"),
    ("stopPrank()", "0x90c5013b"),
    ("store(address,bytes32,bytes32)", "0x70ca10bb"),
    ("etch(address,bytes)", "0xb4d6c782"),
    ("deal(address,uint256)", "0xc88a5e6d"),
    ("mockCall(address,bytes,bytes)", "0xb96213e4"),
    ("mockCall(address,uint256,bytes,bytes)", "0x81409b91"),
];

/// Values assigned to a name so far, for following simple aliases.
pub type Resolve<'a, 'p> = &'a dyn Fn(&str) -> Option<&'p Expr>;

const MAX_ALIASES: usize = 6;

/// Whether `e` evaluates to the cheatcode address: `vm`, a cast of it, the
/// literal, the hash it is derived from, or a variable holding one of those.
pub fn is_cheat_address(e: &Expr, resolve: Resolve<'_, '_>) -> bool {
    cheat_address(e, resolve, 0)
}

fn cheat_address(e: &Expr, resolve: Resolve<'_, '_>, depth: usize) -> bool {
    if depth > MAX_ALIASES {
        return false;
    }
    match &e.kind {
        ExprKind::Ident(n) => {
            CHEAT_RECEIVERS.contains(&n.as_str())
                || CHEAT_CONSTANTS.contains(&n.as_str())
                || resolve(n).is_some_and(|v| cheat_address(v, resolve, depth + 1))
        }
        ExprKind::Member(_, n) => CHEAT_CONSTANTS.contains(&n.as_str()),
        ExprKind::Lit(Lit::Address | Lit::Number) => e.text.eq_ignore_ascii_case(CHEAT_ADDRESS),
        ExprKind::Lit(Lit::Str(s)) => s == "hevm cheat code",
        // A cast or the hash: `address(vm)`, `keccak256("hevm cheat code")`.
        ExprKind::Call { callee, args, .. } if args.len() == 1 => {
            let wraps = match &callee.kind {
                ExprKind::Type(_) => true,
                ExprKind::Ident(n) => {
                    matches!(n.as_str(), "payable" | "keccak256" | "bytes")
                        || n.starts_with(|c: char| c.is_ascii_uppercase())
                }
                _ => false,
            };
            wraps && cheat_address(&args[0], resolve, depth + 1)
        }
        ExprKind::Tuple(items) if items.len() == 1 => cheat_address(&items[0], resolve, depth + 1),
        _ => false,
    }
}

/// The cheatcode a low-level call runs: its name and arguments, or
/// [`UNREADABLE`]. `None` when the call does not go to the cheatcode address.
pub fn low_level<'p>(
    callee: &'p Expr,
    args: &'p [Expr],
    resolve: Resolve<'_, 'p>,
) -> Option<(String, &'p [Expr])> {
    let ExprKind::Member(base, how) = &callee.kind else {
        return None;
    };
    // `functionCall(target, data)` as a library function is left alone; the
    // attached form `target.functionCall(data)` reads like `target.call`.
    if !matches!(
        how.as_str(),
        "call" | "staticcall" | "delegatecall" | "functionCall" | "functionStaticCall"
    ) {
        return None;
    }
    let payload = args.first().and_then(|a| payload(a, resolve, 0));
    if is_cheat_address(base, resolve) {
        return Some(match payload {
            Some(p) => (p.method, p.args),
            None => (UNREADABLE.to_string(), args),
        });
    }
    payload
        .filter(|p| p.is_cheatcode)
        .map(|p| (p.method, p.args))
}

struct Payload<'p> {
    method: String,
    args: &'p [Expr],
    /// The function is a cheatcode whatever address it is sent to.
    is_cheatcode: bool,
}

/// Reads `abi.encodeWithSignature`, `abi.encodeWithSelector`, `abi.encodeCall`
/// and a selector packed in front of `abi.encode(...)`.
fn payload<'p>(e: &'p Expr, resolve: Resolve<'_, 'p>, depth: usize) -> Option<Payload<'p>> {
    if depth > MAX_ALIASES {
        return None;
    }
    let (callee, args) = match &e.kind {
        ExprKind::Ident(n) => return payload(resolve(n)?, resolve, depth + 1),
        ExprKind::Tuple(items) if items.len() == 1 => {
            return payload(&items[0], resolve, depth + 1);
        }
        ExprKind::Call { callee, args, .. } => (callee, args),
        _ => return None,
    };
    // `bytes(...)`: a cast around the payload.
    if matches!(&callee.kind, ExprKind::Type(t) if t == "bytes") && args.len() == 1 {
        return payload(&args[0], resolve, depth + 1);
    }
    let ExprKind::Member(_, how) = &callee.kind else {
        return None;
    };
    let first = args.first()?;
    let (function, rest) = match how.as_str() {
        "encodeWithSignature" => (signature(first, resolve, depth)?, &args[1..]),
        "encodeWithSelector" => (selector(first, resolve, depth)?, &args[1..]),
        "encodeCall" => {
            let values = match args.get(1).map(|a| &a.kind) {
                Some(ExprKind::Tuple(items)) => items.as_slice(),
                _ => &args[1..],
            };
            (function_name(first, resolve)?, values)
        }
        "encodePacked" | "concat" => {
            let values = match args.get(1).map(|a| &a.kind) {
                None => &args[1..],
                Some(ExprKind::Call { callee, args, .. }) if matches!(&callee.kind, ExprKind::Member(_, m) if m == "encode") => {
                    args.as_slice()
                }
                Some(_) => return None,
            };
            (selector(first, resolve, depth)?, values)
        }
        _ => return None,
    };
    Some(Payload {
        method: function.0,
        args: rest,
        is_cheatcode: function.1,
    })
}

/// A function's name, and whether it is known to be a cheatcode.
type Named = (String, bool);

/// `"prank(address)"`, or a constant holding it.
fn signature(e: &Expr, resolve: Resolve<'_, '_>, depth: usize) -> Option<Named> {
    if depth > MAX_ALIASES {
        return None;
    }
    match &e.kind {
        ExprKind::Lit(Lit::Str(s)) => {
            let sig: String = s.split_whitespace().collect();
            let name = sig.split('(').next().filter(|n| !n.is_empty())?;
            let known = SIGNATURES.iter().any(|(k, _)| *k == sig);
            Some((name.to_string(), known))
        }
        ExprKind::Ident(n) => signature(resolve(n)?, resolve, depth + 1),
        _ => None,
    }
}

/// `vm.prank.selector`, `bytes4(keccak256("prank(address)"))`, `0xca669fa7`,
/// or a constant holding one.
fn selector(e: &Expr, resolve: Resolve<'_, '_>, depth: usize) -> Option<Named> {
    if depth > MAX_ALIASES {
        return None;
    }
    match &e.kind {
        ExprKind::Member(f, m) if m == "selector" => function_name(f, resolve),
        ExprKind::Ident(n) => selector(resolve(n)?, resolve, depth + 1),
        ExprKind::Lit(_) => {
            let text = e.text.to_ascii_lowercase();
            let (sig, _) = SIGNATURES.iter().find(|(_, s)| *s == text)?;
            Some((sig.split('(').next().unwrap_or(sig).to_string(), true))
        }
        ExprKind::Call { callee, args, .. } if args.len() == 1 => match &callee.kind {
            ExprKind::Type(_) => selector(&args[0], resolve, depth + 1),
            ExprKind::Ident(n) if n == "keccak256" => signature(&args[0], resolve, depth + 1),
            ExprKind::Ident(n) if n == "bytes" => signature(&args[0], resolve, depth + 1),
            _ => None,
        },
        _ => None,
    }
}

/// `vm.prank`, `Vm.prank`: the function and whether its owner is the cheatcode
/// interface.
fn function_name(e: &Expr, resolve: Resolve<'_, '_>) -> Option<Named> {
    let ExprKind::Member(owner, name) = &e.kind else {
        return None;
    };
    let interface = matches!(
        owner.as_ident(),
        Some("Vm" | "VmSafe" | "Hevm" | "CheatCodes")
    );
    Some((name.clone(), interface || is_cheat_address(owner, resolve)))
}
