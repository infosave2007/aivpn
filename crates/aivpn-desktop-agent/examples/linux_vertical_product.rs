//! Изолированная сборка настоящего Control, backend и координатора.
use aivpn_desktop_agent::{
    control::Control,
    linux::{LinuxCoordinator, LinuxRoutingBackend, WorkerConfiguration, WorkerProgress},
    protocol::{Command, Outcome, Reply, Request},
    state::StateDirectory,
};
use aivpn_desktop_policy::*;
use std::{
    fs,
    io::{self, Write},
    num::NonZeroU64,
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::{Duration, Instant},
};
const ROOT: &str = "/lab/product-state";
const NS: [u8; 16] = [0x76; 16];
fn main() -> io::Result<()> {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert!(fs::read_to_string("/proc/cmdline")?
        .split_whitespace()
        .any(|word| word == "aivpn.vertical-path=1"));
    assert_eq!(
        fs::read_to_string("/lab/.app-routing-guest")?,
        "aivpn-offline-routing-lab\n"
    );
    for path in [
        ROOT,
        &format!("{ROOT}/control"),
        &format!("{ROOT}/slots"),
        &format!("{ROOT}/bindings"),
        &format!("{ROOT}/network"),
    ] {
        if !Path::new(path).exists() {
            fs::DirBuilder::new().mode(0o700).create(path)?;
        }
    }
    let store = |part: &str| StateDirectory::open(Path::new(&format!("{ROOT}/{part}")));
    let backend =
        LinuxRoutingBackend::open(NS, store("slots")?, store("bindings")?, store("network")?)?;
    let control = Control::open(Platform::Linux, NS, store("control")?, backend)?;
    let authority = Authority {
        user: Owner::LinuxUser { uid: 0 },
        machine_admin: true,
    };
    let mut coordinator = LinuxCoordinator::new(control);
    let mut apply = |command| {
        let result = coordinator.handle(&authority, Request::new(NonZeroU64::MIN, command));
        match result.result() {
            Outcome::Ok { reply } => Ok(serde_json::to_value(reply).unwrap()),
            other => Err(io::Error::other(format!("Control отказал: {other:?}"))),
        }
    };
    let response = apply(Command::RegisterProfile {
        owner: Owner::Machine {},
        registration_key: "vertical".into(),
        consumers: vec![
            Owner::LinuxUser { uid: 1000 },
            Owner::LinuxUser { uid: 65532 },
        ],
    })?;
    let profile = response["profile"].as_str().unwrap().to_owned();
    apply(Command::SetGlobalDns {
        profile: profile.clone(),
        acknowledge_outage: true,
    })?;
    for uid in [1000, 65532] {
        let previous = apply(Command::GetPolicy {
            owner: Owner::LinuxUser { uid },
        })?;
        if !previous["document"].is_null() {
            continue;
        }
        let rules = if uid == 1000 {
            vec![
                RuleDocument {
                    id: "selected-vpn".into(),
                    application: Selector::Executable {
                        path: "/usr/bin/binding-a".into(),
                    },
                    destination: Some("198.18.0.53/32".into()),
                    inherit_children: true,
                    action: Action::Vpn {
                        profile: profile.clone(),
                    },
                },
                RuleDocument {
                    id: "same-peer".into(),
                    application: Selector::Executable {
                        path: "/usr/bin/binding-a".into(),
                    },
                    destination: Some("192.0.2.1/32".into()),
                    inherit_children: true,
                    action: Action::Block {},
                },
            ]
        } else {
            vec![]
        };
        apply(Command::ApplyPolicy {
            document: PolicyDocument {
                version: 1,
                id: format!("vertical-{uid}"),
                generation: 1,
                platform: Platform::Linux,
                owner: Owner::LinuxUser { uid },
                default_action: if uid == 65532 {
                    Action::Block {}
                } else {
                    Action::System {}
                },
                dns: DnsPolicy::SharedVpn {
                    profile: profile.clone(),
                    acknowledge_outage: true,
                },
                rules,
            },
            expected_generation: None,
        })?;
    }
    drop(apply);
    println!(
        "PRODUCT_CONTROL {}",
        serde_json::json!({"status":coordinator.backend_state(),"publication":coordinator.publication(),"public_active":false})
    );
    io::stdout().flush()?;
    if std::env::var_os("VERTICAL_FAIL_SPAWN").is_some() {
        let path = Path::new("/usr/libexec/aivpn-packet-worker");
        let saved = path.with_extension("held");
        fs::rename(path, &saved)?;
        fs::write(path, b"invalid executable image")?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        let rejected = coordinator.start_profile(
            &profile,
            &authority,
            WorkerConfiguration::open(Path::new("/run/vertical-connection.json"))?,
        );
        fs::remove_file(path)?;
        fs::rename(&saved, path)?;
        assert!(rejected.is_err());
        let response = coordinator.handle(
            &authority,
            Request::new(NonZeroU64::MIN, Command::ListProfiles {}),
        );
        let Outcome::Ok {
            reply: Reply::Profiles { profiles },
        } = response.result()
        else {
            panic!("Нет статуса профиля после отказа spawn")
        };
        assert!(profiles
            .iter()
            .all(|p| !p.session_active && !p.ready_ipv4 && !p.ready_ipv6));
        let prefix = format!("aivpn-worker-{}-", std::process::id());
        assert!(!fs::read_dir("/run")?.any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(&prefix)));
        println!("PRODUCT_SPAWN_REJECTED {{\"session_active\":false,\"ready_ipv4\":false,\"worker_homes\":0}}");
        io::stdout().flush()?;
    }
    let pid = coordinator.start_profile(
        &profile,
        &authority,
        WorkerConfiguration::open(Path::new("/run/vertical-connection.json"))?,
    )?;
    println!(
        "PRODUCT_RESTRICTED {}",
        serde_json::json!({"pid":pid,"parent":std::process::id(),"creds_are_child_proof":false})
    );
    io::stdout().flush()?;
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        match coordinator.step(Duration::from_millis(100))? {
            WorkerProgress::TransportRegistered { cookie } => println!(
                "PRODUCT_TRANSPORT {}",
                serde_json::json!({"cookie":cookie,"kernel_registered":true,"before_send":true})
            ),
            WorkerProgress::Assigned { generation } => println!(
                "PRODUCT_READY {}",
                serde_json::json!({"generation":generation,"status":coordinator.backend_state(),"publication":coordinator.publication(),"public_active":false})
            ),
            WorkerProgress::Disconnected | WorkerProgress::Exited => {
                println!("PRODUCT_STOPPED");
                break;
            }
            WorkerProgress::Idle => {}
            WorkerProgress::Reconnecting => println!("PRODUCT_RECONNECTING"),
        }
        io::stdout().flush()?;
    }
    coordinator.stop_profile()?;
    Ok(())
}
