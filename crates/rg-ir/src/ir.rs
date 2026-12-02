//! An owned, parser-independent model of a Solidity source file. The Rust
//! frontend reuses its expressions and statements ([`crate::solana::ir`]).
//!
//! The parser's AST borrows from an arena that lives only as long as a parse
//! session. Rules need to look at several files at once (a test suite and the
//! base contracts it inherits), so each file is lowered into this model once
//! and the arena is dropped. The model keeps only what the rules read: names,
//! call structure, assignments, literals, source text and positions.

/// A position in a source file. Lines are 1-based, columns are 1-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    pub kind: ExprKind,
    /// The expression exactly as written in the source.
    pub text: String,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    Ident(String),
    Member(Box<Expr>, String),
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        /// `{value: 1, gas: 2}` call options, by name.
        options: Vec<(String, Expr)>,
    },
    /// `new T`. Calling it (`new T(args)`) is a `Call` whose callee is `New`.
    New(String),
    Lit(Lit),
    Index(Box<Expr>, Vec<Expr>),
    Binary(Box<Expr>, String, Box<Expr>),
    Unary(String, Box<Expr>),
    Assign(Box<Expr>, Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Tuple(Vec<Expr>),
    Array(Vec<Expr>),
    /// An elementary or user-defined type used as an expression, e.g. the
    /// callee of the cast `address(x)` or the argument of `type(uint256)`.
    Type(String),
    /// Anything the rules have no use for. Sub-expressions are kept so that
    /// calls nested inside it are still visited.
    Other(Vec<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Lit {
    Number,
    Bool(bool),
    Str(String),
    Address,
    Other,
}

impl Expr {
    /// Direct sub-expressions, in evaluation order.
    pub fn children(&self) -> Vec<&Expr> {
        match &self.kind {
            ExprKind::Ident(_) | ExprKind::New(_) | ExprKind::Lit(_) | ExprKind::Type(_) => vec![],
            ExprKind::Member(base, _) => vec![base],
            ExprKind::Call {
                callee,
                args,
                options,
            } => {
                let mut out: Vec<&Expr> = vec![callee];
                out.extend(options.iter().map(|(_, e)| e));
                out.extend(args.iter());
                out
            }
            ExprKind::Index(base, idx) => {
                let mut out: Vec<&Expr> = vec![base];
                out.extend(idx.iter());
                out
            }
            ExprKind::Binary(l, _, r) | ExprKind::Assign(l, r) => vec![l, r],
            ExprKind::Unary(_, e) => vec![e],
            ExprKind::Ternary(c, a, b) => vec![c, a, b],
            ExprKind::Tuple(items) | ExprKind::Array(items) | ExprKind::Other(items) => {
                items.iter().collect()
            }
        }
    }

    /// The identifier, if this expression is a bare identifier.
    pub fn as_ident(&self) -> Option<&str> {
        match &self.kind {
            ExprKind::Ident(name) => Some(name),
            _ => None,
        }
    }

    pub fn is_lit(&self) -> bool {
        matches!(self.kind, ExprKind::Lit(_))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stmt {
    pub kind: StmtKind,
    pub pos: Pos,
}

/// Statements are flattened: the bodies of `if`, `for`, `while`, `try` and
/// nested blocks appear inline, in source order. The rules reason about what a
/// test does, not about which branch runs, so a dynamic branch keeps both
/// sides. Two cases are decided statically: a branch whose condition is a
/// boolean literal is lowered only when it runs, and statements after an
/// unconditional `return` or `revert` are dropped.
#[derive(Debug, Clone, PartialEq)]
pub enum StmtKind {
    Expr(Expr),
    /// A local declaration. `vars` holds `(name, type)`; a tuple declaration
    /// has several entries and one initializer.
    Decl {
        vars: Vec<(String, String)>,
        init: Option<Expr>,
    },
    Emit {
        event: String,
        args: Vec<Expr>,
    },
    Return(Option<Expr>),
    Revert,
    Assembly,
    /// `_;` in a modifier: where the modified function's body runs.
    Placeholder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FnKind {
    Constructor,
    Function,
    Modifier,
    Fallback,
    Receive,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    pub name: String,
    pub kind: FnKind,
    pub visibility: Option<String>,
    pub params: Vec<(String, String)>,
    /// Modifier invocations, in written order (for a constructor this also
    /// holds base-constructor calls).
    pub modifiers: Vec<String>,
    pub body: Option<Vec<Stmt>>,
    pub pos: Pos,
}

impl Function {
    pub fn is_externally_callable(&self) -> bool {
        matches!(
            self.visibility.as_deref(),
            Some("public") | Some("external")
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateVar {
    pub name: String,
    pub ty: String,
    pub constant: bool,
    pub init: Option<Expr>,
    pub pos: Pos,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractKind {
    Contract,
    Abstract,
    Interface,
    Library,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Contract {
    pub name: String,
    pub kind: ContractKind,
    pub bases: Vec<String>,
    pub vars: Vec<StateVar>,
    pub functions: Vec<Function>,
    pub pos: Pos,
}

impl Contract {
    pub fn function(&self, name: &str) -> Option<&Function> {
        self.functions
            .iter()
            .find(|f| f.name == name && f.body.is_some())
    }
}

/// One parsed file: a Solidity file holds contracts, a Rust file holds a
/// [`crate::solana::ir::File`].
#[derive(Debug, Clone)]
pub struct Unit {
    /// The path as it is displayed: relative to the working directory where
    /// possible, always with forward slashes.
    pub path: String,
    pub source: String,
    pub contracts: Vec<Contract>,
    /// The lowered Rust or TypeScript file, for a Solana test.
    pub solana: Option<crate::solana::ir::File>,
    /// A Move test module, for a `.move` source.
    pub move_file: Option<crate::move_lang::File>,
    /// Parser diagnostics. A file with errors may still yield contracts: the
    /// parser recovers, and whatever it recovered is checked.
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::{Contract, ContractKind, Expr, ExprKind, Function, Lit, Pos, StateVar};

    fn expr(kind: ExprKind) -> Expr {
        Expr {
            kind,
            text: String::new(),
            pos: Pos::default(),
        }
    }

    fn ident(name: &str) -> Expr {
        expr(ExprKind::Ident(name.to_string()))
    }

    fn function(name: &str, visibility: Option<&str>, has_body: bool) -> Function {
        Function {
            name: name.to_string(),
            kind: super::FnKind::Function,
            visibility: visibility.map(str::to_string),
            params: Vec::new(),
            modifiers: Vec::new(),
            body: has_body.then(Vec::new),
            pos: Pos::default(),
        }
    }

    #[test]
    fn children_lists_every_direct_sub_expression_in_order() {
        let call = expr(ExprKind::Call {
            callee: Box::new(ident("f")),
            args: vec![ident("a"), ident("b")],
            options: vec![("gas".to_string(), ident("g"))],
        });
        let texts: Vec<String> = call
            .children()
            .iter()
            .map(|c| format!("{:?}", c.kind))
            .collect();
        assert_eq!(
            texts,
            vec![
                "Ident(\"f\")".to_string(),
                "Ident(\"g\")".to_string(),
                "Ident(\"a\")".to_string(),
                "Ident(\"b\")".to_string(),
            ]
        );
        assert_eq!(ident("x").children().len(), 0);
        assert_eq!(
            expr(ExprKind::Member(Box::new(ident("x")), "y".to_string()))
                .children()
                .len(),
            1
        );
        assert_eq!(
            expr(ExprKind::Binary(
                Box::new(ident("x")),
                "+".to_string(),
                Box::new(ident("y"))
            ))
            .children()
            .len(),
            2
        );
        assert_eq!(
            expr(ExprKind::Ternary(
                Box::new(ident("c")),
                Box::new(ident("a")),
                Box::new(ident("b"))
            ))
            .children()
            .len(),
            3
        );
        assert_eq!(
            expr(ExprKind::Tuple(vec![ident("a"), ident("b")]))
                .children()
                .len(),
            2
        );
    }

    #[test]
    fn as_ident_only_matches_a_bare_identifier() {
        assert_eq!(ident("attacker").as_ident(), Some("attacker"));
        assert_eq!(ident("x").as_ident(), Some("x"));
        assert_eq!(
            expr(ExprKind::Member(Box::new(ident("x")), "y".to_string())).as_ident(),
            None
        );
        assert_eq!(expr(ExprKind::Lit(Lit::Bool(true))).as_ident(), None);
    }

    #[test]
    fn is_lit_only_matches_a_literal() {
        assert!(expr(ExprKind::Lit(Lit::Number)).is_lit());
        assert!(expr(ExprKind::Lit(Lit::Bool(false))).is_lit());
        assert!(!ident("x").is_lit());
    }

    #[test]
    fn only_public_and_external_functions_are_externally_callable() {
        assert!(function("f", Some("public"), true).is_externally_callable());
        assert!(function("f", Some("external"), true).is_externally_callable());
        assert!(!function("f", Some("internal"), true).is_externally_callable());
        assert!(!function("f", Some("private"), true).is_externally_callable());
        assert!(!function("f", None, true).is_externally_callable());
    }

    fn contract(functions: Vec<Function>) -> Contract {
        Contract {
            name: "Poc".to_string(),
            kind: ContractKind::Contract,
            bases: Vec::new(),
            vars: Vec::<StateVar>::new(),
            functions,
            pos: Pos::default(),
        }
    }

    #[test]
    fn contract_function_finds_the_named_function_with_a_body() {
        let c = contract(vec![
            function("target", Some("public"), true),
            function("other", Some("public"), true),
        ]);
        assert_eq!(
            c.function("target").map(|f| f.name.as_str()),
            Some("target")
        );
        assert_eq!(c.function("missing"), None);
    }

    #[test]
    fn contract_function_skips_the_named_function_without_a_body() {
        // A declaration in an interface has no body; the implementation is
        // the one a call can reach.
        let c = contract(vec![
            function("target", Some("public"), false),
            function("unrelated", Some("public"), true),
        ]);
        assert_eq!(c.function("target"), None);
    }

    #[test]
    fn an_empty_function_body_is_still_a_body() {
        // `body: Some(vec![])` is a function that does nothing, and the rules
        // treat it as readable.
        let c = contract(vec![function("target", Some("public"), true)]);
        assert!(c.function("target").is_some());
        let stmts: Option<&Vec<super::Stmt>> = c.function("target").and_then(|f| f.body.as_ref());
        assert!(stmts.is_some_and(|b| b.is_empty()));
    }
}
