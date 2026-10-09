//! `depends_on`: which services start before which.

use anyhow::{Result, bail};

use crate::yaml::{Map, Node, py_repr_str};

const STARTED: &str = "service_started";
const HEALTHY: &str = "service_healthy";
const COMPLETED: &str = "service_completed_successfully";

/// Normalise each `depends_on` to its long form, `{service: {condition}}`, and check what it names.
///
/// # Errors
/// An unknown service or condition, `service_completed_successfully`, or
/// `service_healthy` on a service without a healthcheck.
pub fn normalize_depends_on(services: &mut Map) -> Result<()> {
    let has_healthcheck: Vec<(Node, bool)> = services
        .iter()
        .map(|(vm, svc)| {
            (
                vm.clone(),
                svc.as_map().is_some_and(|svc| svc.contains("healthcheck")),
            )
        })
        .collect();
    for (vm, svc) in services.iter_mut() {
        let vm = vm.py_str();
        let Some(deps) = svc.as_map_mut().and_then(|svc| svc.get_mut("depends_on")) else {
            continue;
        };
        if deps.is_null() {
            continue;
        }
        if let Node::Seq(names) = deps {
            let mut long = Map::new();
            for name in names.iter() {
                let mut cfg = Map::new();
                cfg.set("condition", Node::string(STARTED));
                long.insert(name.clone(), Node::Map(cfg));
            }
            *deps = Node::Map(long);
        }
        let Some(deps) = deps.as_map_mut() else {
            bail!(
                "{vm}: depends_on must be a list of services or a mapping, got {}",
                deps.py_repr()
            );
        };
        for (dep, dep_cfg) in deps.iter_mut() {
            let Some((_, dep_healthcheck)) =
                has_healthcheck.iter().find(|(name, _)| name.same_key(dep))
            else {
                bail!(
                    "{vm}: depends_on references unknown service {}",
                    dep.py_repr()
                );
            };
            if dep_cfg.is_null() {
                *dep_cfg = Node::Map(Map::new());
            }
            let Some(dep_cfg) = dep_cfg.as_map_mut() else {
                bail!(
                    "{vm}: depends_on {} must be a mapping, got {}",
                    dep.py_repr(),
                    dep_cfg.py_repr()
                );
            };
            let condition = match dep_cfg.get("condition") {
                None => STARTED.to_owned(),
                Some(condition) => condition.py_str(),
            };
            match condition.as_str() {
                HEALTHY if !dep_healthcheck => bail!(
                    "{vm}: depends_on {dep} with condition '{HEALTHY}' but {dep} has no healthcheck",
                    dep = dep.py_repr()
                ),
                STARTED | HEALTHY => {}
                COMPLETED => {
                    bail!("{vm}: condition '{COMPLETED}' not supported (VMs are long-running)")
                }
                other => bail!(
                    "{vm}: depends_on {} has unknown condition {}: use {STARTED} or {HEALTHY}",
                    dep.py_repr(),
                    py_repr_str(other)
                ),
            }
            dep_cfg.set("condition", Node::string(condition));
        }
    }
    Ok(())
}

/// Services in tiers by `depends_on`: each tier depends only on earlier ones, so a tier's VMs may launch together.
///
/// # Errors
/// A dependency cycle, named by its path.
pub fn resolve_launch_order(services: &Map) -> Result<Vec<Vec<String>>> {
    let names: Vec<&str> = services.str_keys().collect();
    let deps: Vec<Vec<usize>> = services
        .iter()
        .filter(|(vm, _)| vm.as_str().is_some())
        .map(|(_, svc)| {
            svc.as_map()
                .and_then(|svc| svc.get("depends_on"))
                .and_then(Node::as_map)
                .into_iter()
                .flat_map(Map::str_keys)
                .filter_map(|dep| names.iter().position(|name| *name == dep))
                .collect()
        })
        .collect();

    let mut marks = vec![Mark::Unvisited; names.len()];
    for vm in 0..names.len() {
        if marks[vm] == Mark::Unvisited {
            visit(vm, &deps, &mut marks, &mut Vec::new(), &names)?;
        }
    }

    // Acyclic now, so every tier resolves.
    let mut tiers: Vec<Option<usize>> = vec![None; names.len()];
    for vm in 0..names.len() {
        tier_of(vm, &deps, &mut tiers);
    }
    let depth = tiers
        .iter()
        .flatten()
        .max()
        .map_or(0, |deepest| deepest + 1);
    Ok((0..depth)
        .map(|tier| {
            names
                .iter()
                .zip(&tiers)
                .filter(|(_, t)| **t == Some(tier))
                .map(|(name, _)| (*name).to_owned())
                .collect()
        })
        .filter(|tier: &Vec<String>| !tier.is_empty())
        .collect())
}

/// Depth-first search state of a service while looking for cycles.
#[derive(Clone, Copy, PartialEq)]
enum Mark {
    Unvisited,
    InProgress,
    Done,
}

/// Visit `vm` and what it depends on, failing on the first cycle found.
fn visit(
    vm: usize,
    deps: &[Vec<usize>],
    marks: &mut [Mark],
    path: &mut Vec<usize>,
    names: &[&str],
) -> Result<()> {
    marks[vm] = Mark::InProgress;
    path.push(vm);
    for &dep in &deps[vm] {
        match marks[dep] {
            Mark::InProgress => {
                let start = path.iter().position(|&p| p == dep).unwrap_or(0);
                let cycle: Vec<&str> = path[start..]
                    .iter()
                    .chain([&dep])
                    .map(|&i| names[i])
                    .collect();
                bail!("circular dependency: {}", cycle.join(" -> "));
            }
            Mark::Unvisited => visit(dep, deps, marks, path, names)?,
            Mark::Done => {}
        }
    }
    path.pop();
    marks[vm] = Mark::Done;
    Ok(())
}

/// A service's tier: one past the deepest tier among its dependencies.
fn tier_of(vm: usize, deps: &[Vec<usize>], tiers: &mut [Option<usize>]) -> usize {
    if let Some(tier) = tiers[vm] {
        return tier;
    }
    let tier = deps[vm]
        .iter()
        .map(|&dep| tier_of(dep, deps, tiers) + 1)
        .max()
        .unwrap_or(0);
    tiers[vm] = Some(tier);
    tier
}
