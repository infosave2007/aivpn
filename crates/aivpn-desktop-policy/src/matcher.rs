use crate::{Policy, ProcessIdentity, Selector};
use std::net::IpAddr;

fn network_matches(policy: &Policy, index: usize, destination: IpAddr) -> bool {
    policy.networks[index]
        .as_ref()
        .is_none_or(|network| network.contains(destination))
}

fn application_matches(selector: &Selector, process: &ProcessIdentity) -> bool {
    match selector {
        Selector::Any => false,
        Selector::Executable { path } => path == &process.canonical_executable,
        Selector::WindowsPackage { sid } => process.package_sid.as_ref() == Some(sid),
    }
}

pub(crate) fn unresolved_identity(
    policy: &Policy,
    process: &ProcessIdentity,
    destination: IpAddr,
) -> bool {
    if !process.canonical_executable.is_empty() || process.package_sid.is_some() {
        return false;
    }
    policy
        .document
        .rules
        .iter()
        .enumerate()
        .any(|(index, rule)| {
            rule.application != Selector::Any && network_matches(policy, index, destination)
        })
}

fn origin_matches(
    policy: &Policy,
    origin: &ProcessIdentity,
    depth: usize,
    destination: IpAddr,
) -> bool {
    policy
        .document
        .rules
        .iter()
        .enumerate()
        .any(|(index, rule)| {
            (depth == 0 || rule.inherit_children)
                && application_matches(&rule.application, origin)
                && network_matches(policy, index, destination)
        })
}

fn nearest_origin<'a>(
    policy: &Policy,
    process: &'a ProcessIdentity,
    ancestors: &'a [ProcessIdentity],
    destination: IpAddr,
) -> Option<(usize, &'a ProcessIdentity)> {
    std::iter::once(process)
        .chain(
            ancestors
                .iter()
                .take_while(|parent| parent.owner == process.owner),
        )
        .enumerate()
        .find(|(depth, origin)| origin_matches(policy, origin, *depth, destination))
}

pub(crate) fn select(
    policy: &Policy,
    process: &ProcessIdentity,
    ancestors: &[ProcessIdentity],
    destination: IpAddr,
) -> Option<(usize, usize)> {
    let origin = nearest_origin(policy, process, ancestors, destination);
    policy
        .document
        .rules
        .iter()
        .enumerate()
        .find_map(|(index, rule)| {
            if !network_matches(policy, index, destination) {
                return None;
            }
            match (&rule.application, origin) {
                (Selector::Any, _) => Some((index, 0)),
                (_, Some((depth, origin)))
                    if (depth == 0 || rule.inherit_children)
                        && application_matches(&rule.application, origin) =>
                {
                    Some((index, depth))
                }
                _ => None,
            }
        })
}
