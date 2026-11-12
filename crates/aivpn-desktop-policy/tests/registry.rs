use aivpn_desktop_policy::*;

fn draft(uid: u32, generation: u64) -> PolicyDocument {
    PolicyDocument {
        version: 1,
        id: format!("user-{uid}"),
        generation,
        platform: Platform::Linux,
        owner: Owner::LinuxUser { uid },
        default_action: Action::System,
        dns: DnsPolicy::SharedVpn {
            profile: "personal".into(),
            acknowledge_outage: true,
        },
        rules: Vec::new(),
    }
}

fn auth(uid: u32) -> Authority {
    Authority {
        user: Owner::LinuxUser { uid },
        machine_admin: false,
    }
}

#[test]
fn update_is_not_visible_until_committed() {
    let mut registry = PolicyRegistry::new(Platform::Linux);
    let update = registry.prepare(draft(1000, 1), &auth(1000), None).unwrap();
    assert!(registry.get(&auth(1000).user).is_none());
    assert_eq!(update.policy().document().generation, 1);
    registry.commit(update).unwrap();
    assert_eq!(
        registry
            .get(&auth(1000).user)
            .unwrap()
            .document()
            .generation,
        1
    );
}

#[test]
fn competing_updates_cannot_overwrite_each_other() {
    let mut registry = PolicyRegistry::new(Platform::Linux);
    let first = registry.prepare(draft(1000, 1), &auth(1000), None).unwrap();
    let second = registry.prepare(draft(1000, 1), &auth(1000), None).unwrap();
    registry.commit(first).unwrap();
    assert!(registry.commit(second).is_err());
    assert!(registry.prepare(draft(1000, 2), &auth(1000), None).is_err());
    assert!(registry
        .prepare(draft(1000, 3), &auth(1000), Some(1))
        .is_err());
    assert!(registry
        .prepare(draft(1000, 2), &auth(1000), Some(1))
        .is_ok());
}

#[test]
fn old_flow_snapshot_keeps_its_policy_generation() {
    let mut registry = PolicyRegistry::new(Platform::Linux);
    let first = registry.prepare(draft(1000, 1), &auth(1000), None).unwrap();
    registry.commit(first).unwrap();
    let old = registry.get(&auth(1000).user).unwrap();
    let mut next = draft(1000, 2);
    next.default_action = Action::Block;
    let update = registry.prepare(next, &auth(1000), Some(1)).unwrap();
    registry.commit(update).unwrap();
    let new = registry.get(&auth(1000).user).unwrap();
    let app = ProcessIdentity {
        owner: auth(1000).user,
        canonical_executable: "/usr/bin/example".into(),
        package_sid: None,
    };
    let ip = "203.0.113.8".parse().unwrap();
    assert_eq!(old.decide(&app, ip, |_, _| false).effective, Action::System);
    assert_eq!(new.decide(&app, ip, |_, _| false).effective, Action::Block);
    assert_eq!(old.document().generation, 1);
    assert_eq!(new.document().generation, 2);
}

#[test]
fn machine_and_user_policies_cannot_overlap_implicitly() {
    let mut registry = PolicyRegistry::new(Platform::Linux);
    let mut machine = draft(1000, 1);
    machine.owner = Owner::Machine;
    let admin = Authority {
        machine_admin: true,
        ..auth(1000)
    };
    let machine_update = registry.prepare(machine, &admin, None).unwrap();
    let user_update = registry.prepare(draft(1000, 1), &auth(1000), None).unwrap();
    registry.commit(user_update).unwrap();
    assert!(registry.commit(machine_update).is_err());
}

#[test]
fn registry_rejects_wrong_platform_and_unexpected_initial_generation() {
    let registry = PolicyRegistry::new(Platform::Windows);
    assert!(registry.prepare(draft(1000, 1), &auth(1000), None).is_err());
    let registry = PolicyRegistry::new(Platform::Linux);
    assert!(registry.prepare(draft(1000, 2), &auth(1000), None).is_err());
}

#[test]
fn capacity_is_rechecked_after_preparation() {
    let mut registry = PolicyRegistry::new(Platform::Linux);
    for uid in 1..256 {
        let update = registry.prepare(draft(uid, 1), &auth(uid), None).unwrap();
        registry.commit(update).unwrap();
    }
    let first = registry.prepare(draft(256, 1), &auth(256), None).unwrap();
    let second = registry.prepare(draft(257, 1), &auth(257), None).unwrap();
    registry.commit(first).unwrap();
    assert!(registry.commit(second).is_err());
    assert!(registry.prepare(draft(257, 1), &auth(257), None).is_err());
}

#[test]
fn prepared_update_cannot_be_committed_to_another_registry() {
    let first = PolicyRegistry::new(Platform::Linux);
    let mut second = PolicyRegistry::new(Platform::Linux);
    let update = first.prepare(draft(1000, 1), &auth(1000), None).unwrap();
    assert!(second.commit(update).is_err());
    assert!(second.get(&auth(1000).user).is_none());
}

#[test]
fn conflicting_shared_dns_profiles_are_rejected() {
    let mut registry = PolicyRegistry::new(Platform::Linux);
    let first = registry.prepare(draft(1000, 1), &auth(1000), None).unwrap();
    let mut second = draft(1001, 1);
    second.dns = DnsPolicy::SharedVpn {
        profile: "different-dns".into(),
        acknowledge_outage: true,
    };
    let pending = registry.prepare(second.clone(), &auth(1001), None).unwrap();
    registry.commit(first).unwrap();
    assert!(registry.commit(pending).is_err());
    assert!(registry.prepare(second, &auth(1001), None).is_err());
    assert!(registry.get(&auth(1001).user).is_none());
}
