use std::collections::{BTreeMap, BTreeSet};

use kernel_types::KernelError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Zanzibar permission rewrite AST node (`AD-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "args", rename_all = "snake_case")]
pub enum RewriteExpr {
    This,
    ComputedUserset(String),
    TupleToUserset {
        tupleset_relation: String,
        computed_userset: String,
    },
    Union(Vec<RewriteExpr>),
    Intersection(Vec<RewriteExpr>),
    Exclusion {
        base: Box<RewriteExpr>,
        subtract: Box<RewriteExpr>,
    },
}

/// Compiled namespace definition containing direct relations and computed permissions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceDef {
    /// `relation_name -> allowed subject type specs` (e.g. `["user", "group#member"]`).
    pub relations: BTreeMap<String, Vec<String>>,
    /// `permission_name -> RewriteExpr`.
    pub permissions: BTreeMap<String, RewriteExpr>,
}

/// Compiled cycle-free intermediate representation persisted in `authz.authorization_schemas`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSchemaIr {
    pub namespaces: BTreeMap<String, NamespaceDef>,
    pub dsl_sha256: String,
}

/// Compiles and statically validates a Zanzibar Schema DSL document, rejecting cycles with `422 AUTHZ_SCHEMA_CYCLE`.
pub fn compile_schema_dsl(dsl_source: &str) -> Result<CompiledSchemaIr, KernelError> {
    let trimmed = dsl_source.trim();
    if !(10..=65_536).contains(&trimmed.len()) {
        return Err(KernelError::validation(
            "schema_dsl must be between 10 and 65536 characters",
        ));
    }
    let mut namespaces: BTreeMap<String, NamespaceDef> = BTreeMap::new();
    let mut current_ns: Option<String> = None;

    let normalized = trimmed
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
        .replace('{', "{\n")
        .replace('}', "\n}\n");

    for norm_line in normalized.lines() {
        for stmt in norm_line.split(';') {
            let s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            if let Some(rest) = s.strip_prefix("definition ") {
                if let Some(ns_open) = rest.trim().strip_suffix('{') {
                    let ns_name = validate_dsl_ident(ns_open.trim(), "definition")?;
                    namespaces.entry(ns_name.clone()).or_default();
                    current_ns = Some(ns_name);
                } else {
                    return Err(KernelError::validation("expected '{' after definition"));
                }
            } else if s == "}" {
                current_ns = None;
            } else if let Some(ref ns_name) = current_ns {
                let ns_def = namespaces.entry(ns_name.clone()).or_default();
                parse_member_statement(s, ns_def)?;
            } else {
                return Err(KernelError::validation(format!(
                    "unexpected top-level DSL statement: {s}"
                )));
            }
        }
    }

    if namespaces.is_empty() {
        return Err(KernelError::validation(
            "schema_dsl must define at least one namespace",
        ));
    }

    detect_schema_cycles(&namespaces)?;
    let dsl_sha256 = hex::encode(Sha256::digest(trimmed.as_bytes()));
    Ok(CompiledSchemaIr {
        namespaces,
        dsl_sha256,
    })
}

fn validate_dsl_ident(raw: &str, ctx: &str) -> Result<String, KernelError> {
    let bytes = raw.as_bytes();
    if !(1..=64).contains(&bytes.len())
        || !bytes[0].is_ascii_lowercase()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(KernelError::validation(format!(
            "invalid {ctx} identifier '{raw}'"
        )));
    }
    Ok(raw.to_owned())
}

fn parse_member_statement(stmt: &str, ns_def: &mut NamespaceDef) -> Result<(), KernelError> {
    if let Some(rest) = stmt.strip_prefix("relation ") {
        let Some((name_raw, types_raw)) = rest.split_once(':') else {
            return Err(KernelError::validation(
                "relation expects '<name>: <types>'",
            ));
        };
        let rel_name = validate_dsl_ident(name_raw.trim(), "relation")?;
        let allowed: Vec<String> = types_raw
            .split('|')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if allowed.is_empty() {
            return Err(KernelError::validation(
                "relation requires >= 1 subject type",
            ));
        }
        ns_def.relations.insert(rel_name, allowed);
        return Ok(());
    }
    if let Some(rest) = stmt.strip_prefix("permission ") {
        let Some((name_raw, expr_raw)) = rest.split_once('=') else {
            return Err(KernelError::validation(
                "permission expects '<name> = <expr>'",
            ));
        };
        let perm_name = validate_dsl_ident(name_raw.trim(), "permission")?;
        let expr = parse_rewrite_expr(expr_raw.trim(), ns_def)?;
        ns_def.permissions.insert(perm_name, expr);
        return Ok(());
    }
    Err(KernelError::validation(format!(
        "unsupported namespace statement: {stmt}"
    )))
}

fn parse_rewrite_expr(raw: &str, ns_def: &NamespaceDef) -> Result<RewriteExpr, KernelError> {
    if raw.contains('+') {
        let parts = raw
            .split('+')
            .map(|p| parse_atom_expr(p.trim(), ns_def))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(RewriteExpr::Union(parts));
    }
    if raw.contains('&') {
        let parts = raw
            .split('&')
            .map(|p| parse_atom_expr(p.trim(), ns_def))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(RewriteExpr::Intersection(parts));
    }
    if let Some((base_s, sub_s)) = raw.split_once(" - ") {
        return Ok(RewriteExpr::Exclusion {
            base: Box::new(parse_atom_expr(base_s.trim(), ns_def)?),
            subtract: Box::new(parse_atom_expr(sub_s.trim(), ns_def)?),
        });
    }
    parse_atom_expr(raw, ns_def)
}

fn parse_atom_expr(token: &str, ns_def: &NamespaceDef) -> Result<RewriteExpr, KernelError> {
    if token == "this" {
        return Ok(RewriteExpr::This);
    }
    if let Some((rel, target)) = token.split_once("->") {
        return Ok(RewriteExpr::TupleToUserset {
            tupleset_relation: validate_dsl_ident(rel.trim(), "tupleset")?,
            computed_userset: validate_dsl_ident(target.trim(), "userset")?,
        });
    }
    let ident = validate_dsl_ident(token, "term")?;
    let _ = ns_def;
    Ok(RewriteExpr::ComputedUserset(ident))
}

type SchemaNode = (String, String);
type SchemaGraph = BTreeMap<SchemaNode, Vec<(SchemaNode, bool)>>;

fn detect_schema_cycles(namespaces: &BTreeMap<String, NamespaceDef>) -> Result<(), KernelError> {
    // Directed edges between `(namespace, member)` nodes; `bool` = true when same-instance (0 tuple hop).
    let mut edges: SchemaGraph = BTreeMap::new();
    for (ns, def) in namespaces {
        for (rel, allowed) in &def.relations {
            for spec in allowed {
                if let Some((target_ns, target_rel)) = spec.split_once('#') {
                    edges.entry((ns.clone(), rel.clone())).or_default().push((
                        (target_ns.trim().to_owned(), target_rel.trim().to_owned()),
                        false,
                    ));
                }
            }
        }
        for (perm, expr) in &def.permissions {
            collect_expr_edges(ns, perm, expr, def, &mut edges);
        }
    }

    let all_nodes: BTreeSet<SchemaNode> = edges.keys().cloned().collect();
    for start in &all_nodes {
        let mut stack: Vec<(SchemaNode, Vec<SchemaNode>, bool)> =
            vec![(start.clone(), vec![start.clone()], true)];
        while let Some((curr, path, all_same_instance)) = stack.pop() {
            if let Some(neighbors) = edges.get(&curr) {
                for (next, is_same_instance) in neighbors {
                    let next_same_inst = all_same_instance && *is_same_instance;
                    if next == start {
                        // A 1-node tuple-hop self-hierarchy (e.g. folder->parent->viewer or group#member)
                        // is acyclic across distinct object instances; multi-node or 0-hop self loops are cycles!
                        if path.len() >= 2 || next_same_inst {
                            return Err(KernelError::unprocessable_code(
                                "AUTHZ_SCHEMA_CYCLE",
                                format!(
                                    "cyclic authorization schema detected at {}#{}",
                                    start.0, start.1
                                ),
                                None,
                            ));
                        }
                    } else if !path.contains(next) {
                        let mut next_path = path.clone();
                        next_path.push(next.clone());
                        stack.push((next.clone(), next_path, next_same_inst));
                    }
                }
            }
        }
    }
    Ok(())
}

fn collect_expr_edges(
    ns: &str,
    perm: &str,
    expr: &RewriteExpr,
    def: &NamespaceDef,
    edges: &mut SchemaGraph,
) {
    match expr {
        RewriteExpr::This => {}
        RewriteExpr::ComputedUserset(target) => {
            edges
                .entry((ns.to_owned(), perm.to_owned()))
                .or_default()
                .push(((ns.to_owned(), target.clone()), true));
        }
        RewriteExpr::TupleToUserset {
            tupleset_relation,
            computed_userset,
        } => {
            if let Some(allowed) = def.relations.get(tupleset_relation) {
                for spec in allowed {
                    let target_ns = spec.split('#').next().unwrap_or(spec).trim();
                    edges
                        .entry((ns.to_owned(), perm.to_owned()))
                        .or_default()
                        .push(((target_ns.to_owned(), computed_userset.clone()), false));
                }
            }
        }
        RewriteExpr::Union(list) | RewriteExpr::Intersection(list) => {
            for child in list {
                collect_expr_edges(ns, perm, child, def, edges);
            }
        }
        RewriteExpr::Exclusion { base, subtract } => {
            collect_expr_edges(ns, perm, base, def, edges);
            collect_expr_edges(ns, perm, subtract, def, edges);
        }
    }
}
