use anyhow::{Context, Result};

use crate::db;
use crate::paths::Paths;
use crate::{paths, recipe};

pub(crate) struct DependencyGraph {
    pub(crate) edges: std::collections::BTreeMap<String, Vec<String>>,
    pub(crate) unreadable: Vec<String>,
}

pub(crate) fn dependency_graph(paths: &Paths, db: &db::Db) -> Result<DependencyGraph> {
    let mut graph = std::collections::BTreeMap::new();
    let mut unreadable = Vec::new();
    match std::fs::read_dir(paths.recipes()) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.with_context(|| {
                    format!("reading an entry of {}", paths.recipes().display())
                })?;
                if !paths::is_recipe(&entry.path()) {
                    continue;
                }
                match recipe::Recipe::load(&entry.path()) {
                    Ok(recipe) => {
                        graph.insert(recipe.package.name.clone(), recipe.package.depends.clone());
                    }
                    Err(_) => unreadable.push(entry.file_name().to_string_lossy().into_owned()),
                }
            }
        }
        // a fresh system has no recipe directory yet, and an import does not need one
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", paths.recipes().display()));
        }
    }
    for pkg in db.packages()? {
        if !graph.contains_key(&pkg.name) {
            graph.insert(pkg.name.clone(), db.depends_of(&pkg.name)?);
        }
    }
    Ok(DependencyGraph {
        edges: graph,
        unreadable,
    })
}

pub(crate) fn find_cycle(
    graph: &std::collections::BTreeMap<String, Vec<String>>,
    start: &str,
) -> Option<Vec<String>> {
    fn walk(
        graph: &std::collections::BTreeMap<String, Vec<String>>,
        node: &str,
        stack: &mut Vec<String>,
        seen: &mut std::collections::HashSet<String>,
    ) -> Option<Vec<String>> {
        stack.push(node.to_string());
        for dep in graph.get(node).cloned().unwrap_or_default() {
            if let Some(position) = stack.iter().position(|entry| entry == &dep) {
                let mut cycle = stack[position..].to_vec();
                cycle.push(dep);
                return Some(cycle);
            }
            if seen.contains(&dep) {
                continue;
            }
            if let Some(found) = walk(graph, &dep, stack, seen) {
                return Some(found);
            }
        }
        stack.pop();
        seen.insert(node.to_string());
        None
    }
    walk(
        graph,
        start,
        &mut Vec::new(),
        &mut std::collections::HashSet::new(),
    )
}
