use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use kernel_types::{KernelError, TenantId};

use crate::domain::caveats::evaluate_caveat;
use crate::domain::models::{CaveatEvalContext, ObjectRef, SubjectRef, UsersetTreeNode};
use crate::domain::ports::AuthzRepository;
use crate::domain::schema_dsl::{CompiledSchemaIr, RewriteExpr};

pub const MAX_BFS_DEPTH: u32 = 10;
pub const MAX_FANOUT_VISITED: u32 = 2_048;

pub(crate) struct GraphWalkSession<'a> {
    pub repo: &'a dyn AuthzRepository,
    pub tenant_id: TenantId,
    pub schema: Option<&'a CompiledSchemaIr>,
    pub ctx: &'a CaveatEvalContext,
    pub now: DateTime<Utc>,
    pub visited_nodes: u32,
    pub max_hops_seen: u32,
    pub caveat_denied: bool,
    pub max_depth_exceeded: bool,
    pub active_stack: HashSet<(ObjectRef, String)>,
    pub memo: HashMap<(ObjectRef, String, SubjectRef), bool>,
}

impl<'a> GraphWalkSession<'a> {
    pub fn new(
        repo: &'a dyn AuthzRepository,
        tenant_id: TenantId,
        schema: Option<&'a CompiledSchemaIr>,
        ctx: &'a CaveatEvalContext,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            repo,
            tenant_id,
            schema,
            ctx,
            now,
            visited_nodes: 0,
            max_hops_seen: 0,
            caveat_denied: false,
            max_depth_exceeded: false,
            active_stack: HashSet::new(),
            memo: HashMap::new(),
        }
    }

    pub fn eval_boxed<'b>(
        &'b mut self,
        object: &'b ObjectRef,
        relation: &'b str,
        subject: &'b SubjectRef,
        depth: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, KernelError>> + Send + 'b>>
    {
        Box::pin(self.eval_node(object, relation, subject, depth))
    }

    async fn eval_node(
        &mut self,
        object: &ObjectRef,
        relation: &str,
        subject: &SubjectRef,
        depth: u32,
    ) -> Result<bool, KernelError> {
        if depth > MAX_BFS_DEPTH || self.visited_nodes >= MAX_FANOUT_VISITED {
            self.max_depth_exceeded = true;
            return Ok(false);
        }
        self.visited_nodes = self.visited_nodes.saturating_add(1);
        self.max_hops_seen = self.max_hops_seen.max(depth.max(1));

        let memo_key = (object.clone(), relation.to_owned(), subject.clone());
        if let Some(&cached) = self.memo.get(&memo_key) {
            return Ok(cached);
        }
        let stack_key = (object.clone(), relation.to_owned());
        if !self.active_stack.insert(stack_key.clone()) {
            return Ok(false);
        }

        let perm_expr = self
            .schema
            .and_then(|s| s.namespaces.get(&object.object_type))
            .and_then(|ns| ns.permissions.get(relation))
            .cloned();

        let result = if let Some(expr) = perm_expr {
            self.eval_expr(object, &expr, subject, depth).await
        } else {
            self.eval_direct_and_userset_tuples(object, relation, subject, depth)
                .await
        };

        self.active_stack.remove(&stack_key);
        if let Ok(allowed) = result
            && !self.max_depth_exceeded
        {
            self.memo.insert(memo_key, allowed);
        }
        result
    }

    fn eval_expr<'b>(
        &'b mut self,
        object: &'b ObjectRef,
        expr: &'b RewriteExpr,
        subject: &'b SubjectRef,
        depth: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, KernelError>> + Send + 'b>>
    {
        Box::pin(async move {
            match expr {
                RewriteExpr::This => Ok(false),
                RewriteExpr::ComputedUserset(target_rel) => {
                    let is_perm = self
                        .schema
                        .and_then(|s| s.namespaces.get(&object.object_type))
                        .is_some_and(|ns| ns.permissions.contains_key(target_rel));
                    if is_perm {
                        self.eval_boxed(object, target_rel, subject, depth.saturating_add(1))
                            .await
                    } else {
                        self.eval_direct_and_userset_tuples(object, target_rel, subject, depth)
                            .await
                    }
                }
                RewriteExpr::TupleToUserset {
                    tupleset_relation,
                    computed_userset,
                } => {
                    let tuples = self
                        .repo
                        .list_tuples_for_object_relation(
                            self.tenant_id,
                            object,
                            tupleset_relation,
                            self.now,
                        )
                        .await?;
                    for t in tuples {
                        if let Some(ref cav) = t.caveat
                            && !evaluate_caveat(cav, self.ctx)
                        {
                            self.caveat_denied = true;
                            continue;
                        }
                        let parent_obj = ObjectRef {
                            object_type: t.subject.subject_type,
                            object_id: t.subject.subject_id,
                        };
                        if self
                            .eval_boxed(
                                &parent_obj,
                                computed_userset,
                                subject,
                                depth.saturating_add(1),
                            )
                            .await?
                        {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                RewriteExpr::Union(branches) => {
                    for b in branches {
                        if self.eval_expr(object, b, subject, depth).await? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                RewriteExpr::Intersection(branches) => {
                    for b in branches {
                        if !self.eval_expr(object, b, subject, depth).await? {
                            return Ok(false);
                        }
                    }
                    Ok(!branches.is_empty())
                }
                RewriteExpr::Exclusion { base, subtract } => {
                    if !self.eval_expr(object, base, subject, depth).await? {
                        return Ok(false);
                    }
                    let excluded = self.eval_expr(object, subtract, subject, depth).await?;
                    Ok(!excluded)
                }
            }
        })
    }

    async fn eval_direct_and_userset_tuples(
        &mut self,
        object: &ObjectRef,
        relation: &str,
        subject: &SubjectRef,
        depth: u32,
    ) -> Result<bool, KernelError> {
        let tuples = self
            .repo
            .list_tuples_for_object_relation(self.tenant_id, object, relation, self.now)
            .await?;
        for t in tuples {
            if t.subject == *subject {
                if let Some(ref cav) = t.caveat {
                    if evaluate_caveat(cav, self.ctx) {
                        return Ok(true);
                    }
                    self.caveat_denied = true;
                } else {
                    return Ok(true);
                }
            } else if !t.subject.subject_relation.is_empty() {
                if let Some(ref cav) = t.caveat
                    && !evaluate_caveat(cav, self.ctx)
                {
                    self.caveat_denied = true;
                    continue;
                }
                let userset_obj = ObjectRef {
                    object_type: t.subject.subject_type,
                    object_id: t.subject.subject_id,
                };
                if self
                    .eval_boxed(
                        &userset_obj,
                        &t.subject.subject_relation,
                        subject,
                        depth.saturating_add(1),
                    )
                    .await?
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

pub(crate) async fn expand_userset_tree(
    repo: &dyn AuthzRepository,
    tenant_id: TenantId,
    object: &ObjectRef,
    relation: &str,
    now: DateTime<Utc>,
    depth: u32,
) -> Result<UsersetTreeNode, KernelError> {
    if depth > 4 {
        return Ok(UsersetTreeNode {
            node_kind: "truncated".to_owned(),
            label: format!("{}#{}", object.format_canonical(), relation),
            direct_subjects: vec![],
            children: vec![],
        });
    }
    let tuples = repo
        .list_tuples_for_object_relation(tenant_id, object, relation, now)
        .await?;
    let mut direct_subjects = Vec::new();
    let mut children = Vec::new();
    for t in tuples {
        if t.subject.is_direct() {
            direct_subjects.push(t.subject.format_canonical());
        } else {
            let sub_obj = ObjectRef {
                object_type: t.subject.subject_type.clone(),
                object_id: t.subject.subject_id.clone(),
            };
            let child = Box::pin(expand_userset_tree(
                repo,
                tenant_id,
                &sub_obj,
                &t.subject.subject_relation,
                now,
                depth + 1,
            ))
            .await?;
            children.push(child);
        }
    }
    Ok(UsersetTreeNode {
        node_kind: if children.is_empty() { "leaf" } else { "union" }.to_owned(),
        label: format!("{}#{}", object.format_canonical(), relation),
        direct_subjects,
        children,
    })
}
