use aivpn_desktop_agent::protocol::*;
use aivpn_desktop_policy::{Owner, Platform, ProfileStatus};
use std::num::NonZeroU64;

#[test]
fn request_roundtrip_has_a_single_version_and_nonzero_id() {
    let request = Request::new(NonZeroU64::new(42).unwrap(), Command::ListProfiles {});
    let bytes = request.to_json().unwrap();
    let parsed = Request::from_json(&bytes).unwrap();
    assert_eq!(parsed.id(), request.id());
    assert!(matches!(parsed.command(), Command::ListProfiles {}));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["version"],
        1
    );
}

#[test]
fn request_boundary_rejects_authority_injection_and_ambiguous_messages() {
    for value in [
        r#"{"version":2,"id":1,"command":{"method":"status"}}"#,
        r#"{"version":1,"id":0,"command":{"method":"status"}}"#,
        r#"{"version":1,"id":-1,"command":{"method":"status"}}"#,
        r#"{"version":1,"id":1,"id":2,"command":{"method":"status"}}"#,
        r#"{"version":1,"id":1,"authority":{"machine_admin":true},"command":{"method":"status"}}"#,
        r#"{"version":1,"id":1,"command":{"method":"status","uid":0}}"#,
        r#"{"version":1,"id":1,"command":{"method":"list_profiles","uid":0}}"#,
        r#"{"version":1,"id":1,"command":{"method":"clear_global_dns","uid":0}}"#,
        r#"{"version":1,"id":1,"command":{"method":"shell","command":"id"}}"#,
        r#"{"version":1,"id":1,"command":{"method":"delete_profile","profile":"x","pid":1}}"#,
        r#"{"version":1,"id":1,"command":{"method":"status"}}{}"#,
    ] {
        assert!(Request::from_json(value.as_bytes()).is_err(), "{value}");
    }
    assert!(Request::from_json(&vec![b' '; aivpn_desktop_agent::MAX_FRAME_BYTES + 1]).is_err());
}

#[test]
fn responses_are_correlated_and_reject_unknown_fields() {
    let id = NonZeroU64::new(u64::MAX).unwrap();
    let response = Response::success(
        id,
        Reply::Status {
            platform: Platform::Linux,
            backend: BackendState::Unavailable,
            revision: 0,
            global_dns_profile: None,
        },
    );
    let bytes = response.to_json().unwrap();
    assert_eq!(Response::from_json(&bytes).unwrap().id(), id);
    let response = Response::failure(id, ErrorCode::AccessDenied);
    let mut value: serde_json::Value =
        serde_json::from_slice(&response.to_json().unwrap()).unwrap();
    assert_eq!(value["result"]["code"], "access_denied");
    value["result"]["authority"] = serde_json::json!({"machine_admin":true});
    assert!(Response::from_json(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn serialization_obeys_transport_limits_in_both_directions() {
    let id = NonZeroU64::MIN;
    let large = "x".repeat(aivpn_desktop_agent::MAX_FRAME_BYTES);
    let request = Request::new(
        id,
        Command::DeleteProfile {
            profile: large.clone(),
        },
    );
    assert!(request.to_json().is_err());
    let response = Response::success(id, Reply::Registered { profile: large });
    assert!(response.to_json().is_err());
    assert!(Response::from_json(&vec![b' '; aivpn_desktop_agent::MAX_FRAME_BYTES + 1]).is_err());
    assert!(Response::from_json(
        br#"{"version":3,"id":1,"result":{"outcome":"error","code":"invalid_request"}}"#
    )
    .is_err());
}

#[test]
fn control_messages_do_not_need_process_ids_or_secret_configuration() {
    let request = Request::new(
        NonZeroU64::MIN,
        Command::RegisterProfile {
            owner: Owner::LinuxUser { uid: 1000 },
            consumers: vec![],
        },
    );
    let parsed = Request::from_json(&request.to_json().unwrap()).unwrap();
    assert!(matches!(parsed.command(), Command::RegisterProfile { .. }));
}

#[test]
fn profile_readiness_is_returned_without_worker_authority_or_secrets() {
    let profile = ProfileStatus {
        id: "profile".into(),
        owner: Owner::LinuxUser { uid: 1000 },
        control_allowed: false,
        session_active: true,
        ready_ipv4: true,
        ready_ipv6: false,
        assignment_generation: 7,
    };
    let response = Response::success(
        NonZeroU64::MIN,
        Reply::Profiles {
            profiles: vec![profile.clone()],
        },
    );
    let parsed = Response::from_json(&response.to_json().unwrap()).unwrap();
    assert!(
        matches!(parsed.result(), Outcome::Ok { reply: Reply::Profiles { profiles } } if profiles == &[profile])
    );
    assert!(Response::from_json(
        br#"{"version":1,"id":1,"result":{"outcome":"ok","reply":{"kind":"done","uid":0}}}"#
    )
    .is_err());
}
