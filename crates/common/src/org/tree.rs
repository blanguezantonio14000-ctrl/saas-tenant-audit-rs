//! 组织单元树（OU tree，对标 AWS Organizations OU / 阿里云资源目录）。
//!
//! 邻接表（parent_org_id）+ 物化路径（path）+ 深度（depth）。
//! 所有操作为纯函数；环 / 断链 / 跨组织引用通过 `validate_tree` 与 `detect_cycle` 拒绝。

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 组织节点类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum OrgNodeType {
    /// 组织根。
    Root,
    /// 组织单元。
    Ou,
    /// 账号（对应 sta_tenant）。
    Account,
}

/// 组织节点。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgNode {
    pub org_id: String,
    /// 所属组织根（跨组织引用校验用）。
    pub organization_id: String,
    pub parent_org_id: Option<String>,
    pub node_type: OrgNodeType,
    pub name: String,
    /// 物化路径，如 `/root-org/ou-a/ou-b`；由 materialize_path 计算。
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub depth: i32,
}

/// 组织树索引（id → 节点，parent → 子节点列表）。
#[derive(Debug, Clone)]
pub struct TreeIndex {
    pub nodes: BTreeMap<String, OrgNode>,
    children: BTreeMap<String, Vec<String>>,
}

/// 从节点列表构造索引（纯函数）。
pub fn build_index(nodes: &[OrgNode]) -> TreeIndex {
    let mut map = BTreeMap::new();
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in nodes {
        map.insert(n.org_id.clone(), n.clone());
        if let Some(p) = &n.parent_org_id {
            children.entry(p.clone()).or_default().push(n.org_id.clone());
        }
    }
    for v in children.values_mut() {
        v.sort();
    }
    TreeIndex { nodes: map, children }
}

impl TreeIndex {
    fn children_of(&self, id: &str) -> &[String] {
        self.children.get(id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// 根节点（parent 为空，或 parent 不在集合中视为根）。
    pub fn roots(&self) -> Vec<&OrgNode> {
        self.nodes
            .values()
            .filter(|n| {
                n.parent_org_id
                    .as_ref()
                    .map(|p| !self.nodes.contains_key(p))
                    .unwrap_or(true)
            })
            .collect()
    }
}

/// 环检测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CycleCheck {
    Acyclic,
    Cycle(Vec<String>),
    MissingParent(String),
    CrossOrganization(String),
}

/// 检测环 / 断链 / 跨组织引用（创建或移动前调用）。
pub fn detect_cycle(index: &TreeIndex) -> CycleCheck {
    // 先查断链与跨组织
    for node in index.nodes.values() {
        if let Some(p) = &node.parent_org_id {
            let Some(parent) = index.nodes.get(p) else {
                return CycleCheck::MissingParent(p.clone());
            };
            if parent.organization_id != node.organization_id {
                return CycleCheck::CrossOrganization(node.org_id.clone());
            }
        }
    }
    // 三色标记 DFS
    #[derive(Clone, Copy, PartialEq)]
    enum Color {
        White,
        Gray,
        Black,
    }
    let mut color: BTreeMap<&str, Color> = index.nodes.keys().map(|k| (k.as_str(), Color::White)).collect();
    let mut stack: Vec<String> = Vec::new();

    fn dfs<'a>(
        id: &'a str,
        index: &'a TreeIndex,
        color: &mut BTreeMap<&'a str, Color>,
        stack: &mut Vec<String>,
    ) -> Option<Vec<String>> {
        color.insert(id, Color::Gray);
        stack.push(id.to_owned());
        for child in index.children_of(id) {
            match color.get(child.as_str()).copied() {
                Some(Color::Gray) => {
                    if let Some(pos) = stack.iter().position(|x| x == child) {
                        let mut cycle = stack[pos..].to_vec();
                        cycle.push(child.clone());
                        return Some(cycle);
                    }
                }
                Some(Color::White) => {
                    if let Some(c) = dfs(child, index, color, stack) {
                        return Some(c);
                    }
                }
                _ => {}
            }
        }
        stack.pop();
        color.insert(id, Color::Black);
        None
    }

    for id in index.nodes.keys() {
        if color.get(id.as_str()).copied() == Some(Color::White) {
            if let Some(cycle) = dfs(id, index, &mut color, &mut stack) {
                return CycleCheck::Cycle(cycle);
            }
        }
    }
    CycleCheck::Acyclic
}

/// 计算某节点的物化路径与深度（父链必须无环，调用前应先 detect_cycle）。
pub fn materialize_path(index: &TreeIndex, org_id: &str) -> Option<(String, i32)> {
    let mut parts: Vec<String> = Vec::new();
    let mut current = org_id.to_owned();
    let mut guard = 0usize;
    loop {
        let node = index.nodes.get(&current)?;
        parts.push(node.org_id.clone());
        match &node.parent_org_id {
            None => break,
            Some(p) => current = p.clone(),
        }
        guard += 1;
        if guard > index.nodes.len() {
            return None; // 防御性：环
        }
    }
    parts.reverse();
    let depth = (parts.len() - 1) as i32;
    let path = format!("/{}", parts.join("/"));
    Some((path, depth))
}

/// 祖先链（不含自身，根在前）。
pub fn ancestors<'a>(index: &'a TreeIndex, org_id: &str) -> Vec<&'a OrgNode> {
    let mut out = Vec::new();
    let mut current = org_id.to_owned();
    let mut guard = 0usize;
    while let Some(node) = index.nodes.get(&current) {
        if let Some(p) = &node.parent_org_id {
            if let Some(parent) = index.nodes.get(p) {
                out.push(parent);
                current = p.clone();
                guard += 1;
                if guard > index.nodes.len() {
                    break;
                }
                continue;
            }
        }
        break;
    }
    out.reverse();
    out
}

/// 后代集合（含自身，BFS）。
pub fn descendants(index: &TreeIndex, org_id: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if !index.nodes.contains_key(org_id) {
        return out;
    }
    out.insert(org_id.to_owned());
    let mut queue = vec![org_id.to_owned()];
    while let Some(id) = queue.pop() {
        for child in index.children_of(&id) {
            if out.insert(child.clone()) {
                queue.push(child.clone());
            }
        }
    }
    out
}

/// 判断 target 是否位于 scope OU 内（含自身与所有后代）。
/// scope 为空或 target 不在树中 → false（fail-closed）。
pub fn is_within_scope(index: &TreeIndex, scope_org_id: Option<&str>, target_org_id: &str) -> bool {
    let Some(scope) = scope_org_id else {
        return false;
    };
    descendants(index, scope).contains(target_org_id)
}

/// 整树校验：无环 / 无断链 / 路径与深度一致。
pub fn validate_tree(nodes: &[OrgNode]) -> Result<TreeIndex, String> {
    let index = build_index(nodes);
    match detect_cycle(&index) {
        CycleCheck::Acyclic => {}
        CycleCheck::Cycle(c) => return Err(format!("组织树存在环: {}", c.join(" -> "))),
        CycleCheck::MissingParent(p) => return Err(format!("父节点不存在: {}", p)),
        CycleCheck::CrossOrganization(id) => return Err(format!("节点 {} 跨组织引用", id)),
    }
    for node in nodes {
        if let Some((computed_path, computed_depth)) = materialize_path(&index, &node.org_id) {
            if computed_depth != node.depth {
                return Err(format!("节点 {} depth 不一致", node.org_id));
            }
            if !node.path.is_empty() && computed_path != node.path {
                return Err(format!("节点 {} path 不一致", node.org_id));
            }
        } else {
            return Err(format!("节点 {} 无法计算路径", node.org_id));
        }
    }
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, parent: Option<&str>, t: OrgNodeType) -> OrgNode {
        OrgNode {
            org_id: id.into(),
            organization_id: "org-1".into(),
            parent_org_id: parent.map(str::to_owned),
            node_type: t,
            name: id.into(),
            path: String::new(),
            depth: 0,
        }
    }

    fn sample_tree() -> Vec<OrgNode> {
        vec![
            node("root", None, OrgNodeType::Root),
            node("ou_a", Some("root"), OrgNodeType::Ou),
            node("ou_b", Some("ou_a"), OrgNodeType::Ou),
            node("acct_1", Some("ou_b"), OrgNodeType::Account),
            node("acct_2", Some("ou_a"), OrgNodeType::Account),
        ]
    }

    #[test]
    fn build_index_and_roots() {
        let idx = build_index(&sample_tree());
        assert_eq!(idx.roots().len(), 1);
        assert_eq!(idx.roots()[0].org_id, "root");
    }

    #[test]
    fn acyclic_tree_passes() {
        assert_eq!(detect_cycle(&build_index(&sample_tree())), CycleCheck::Acyclic);
    }

    #[test]
    fn detects_cycle() {
        let mut nodes = sample_tree();
        // 让 root 的 parent 指向 acct_1，形成 root->ou_a->ou_b->acct_1->root
        nodes[0].parent_org_id = Some("acct_1".into());
        match detect_cycle(&build_index(&nodes)) {
            CycleCheck::Cycle(_) => {}
            other => panic!("expected cycle, got {:?}", other),
        }
    }

    #[test]
    fn detects_missing_parent() {
        let mut nodes = sample_tree();
        nodes[2].parent_org_id = Some("ghost".into());
        assert_eq!(
            detect_cycle(&build_index(&nodes)),
            CycleCheck::MissingParent("ghost".into())
        );
    }

    #[test]
    fn detects_cross_organization() {
        let mut nodes = sample_tree();
        // 把整个 ou_a 子树移到 org-2，仅 ou_a 自身跨组织引用
        nodes[1].organization_id = "org-2".into();
        nodes[3].organization_id = "org-2".into();
        nodes[4].organization_id = "org-2".into();
        assert!(matches!(
            detect_cycle(&build_index(&nodes)),
            CycleCheck::CrossOrganization(_)
        ));
    }

    #[test]
    fn materialize_path_and_depth() {
        let idx = build_index(&sample_tree());
        assert_eq!(
            materialize_path(&idx, "acct_1"),
            Some(("/root/ou_a/ou_b/acct_1".into(), 3))
        );
    }

    #[test]
    fn ancestors_and_descendants() {
        let idx = build_index(&sample_tree());
        let anc: Vec<&str> = ancestors(&idx, "acct_1")
            .iter()
            .map(|n| n.org_id.as_str())
            .collect();
        assert_eq!(anc, vec!["root", "ou_a", "ou_b"]);
        let desc = descendants(&idx, "ou_a");
        assert!(desc.contains("ou_b") && desc.contains("acct_1") && desc.contains("acct_2"));
        assert!(!desc.contains("root"));
    }

    #[test]
    fn scope_inclusion_includes_self_and_descendants() {
        let idx = build_index(&sample_tree());
        assert!(is_within_scope(&idx, Some("ou_a"), "ou_a"));
        assert!(is_within_scope(&idx, Some("ou_a"), "acct_1"));
        assert!(!is_within_scope(&idx, Some("ou_a"), "root"));
        assert!(!is_within_scope(&idx, None, "acct_1"));
        assert!(!is_within_scope(&idx, Some("ou_b"), "acct_2"));
    }

    #[test]
    fn validate_tree_checks_materialized_fields() {
        let mut nodes = sample_tree();
        nodes[3].depth = 99;
        assert!(validate_tree(&nodes).is_err());
    }

    #[test]
    fn validate_tree_accepts_materialized_fields() {
        // 正确物化 path/depth 后应通过校验
        let mut nodes = sample_tree();
        let expected = [
            ("root", "/root", 0),
            ("ou_a", "/root/ou_a", 1),
            ("ou_b", "/root/ou_a/ou_b", 2),
            ("acct_1", "/root/ou_a/ou_b/acct_1", 3),
            ("acct_2", "/root/ou_a/acct_2", 2),
        ];
        for n in &mut nodes {
            if let Some((_, p, d)) = expected.iter().find(|(id, _, _)| *id == n.org_id) {
                n.path = (*p).into();
                n.depth = *d;
            }
        }
        assert!(validate_tree(&nodes).is_ok());
    }
}
