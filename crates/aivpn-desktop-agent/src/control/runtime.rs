use super::{profile_error, Control, ControlStore, RoutingBackend};
use crate::protocol::ErrorCode;
use aivpn_desktop_policy::{Authority, PreparedAssignment, ProfileAssignment, ProfileLease};

impl<S: ControlStore, B: RoutingBackend<S>> Control<S, B> {
    /// Вызывается доверенным обработчиком работника после проверки его роли и владельца профиля.
    pub fn begin_profile_session(
        &mut self,
        profile: &str,
        authority: &Authority,
    ) -> Result<ProfileLease, ErrorCode> {
        self.require_active_backend()?;
        self.state
            .profiles
            .validate_authority(authority)
            .map_err(profile_error)?;
        let lease = self
            .state
            .profiles
            .begin_session(profile, authority)
            .map_err(profile_error)?;
        self.install_runtime()?;
        Ok(lease)
    }

    /// Backend обязан проверить собственный интерфейс до публикации готовности.
    pub fn assign_profile(
        &mut self,
        lease: &ProfileLease,
        assignment: ProfileAssignment,
    ) -> Result<u64, ErrorCode> {
        self.require_active_backend()?;
        let current = self
            .state
            .profiles
            .session_profile(lease)
            .map_err(profile_error)?;
        if current.ready_ipv4 && current.assignment == Some(assignment) {
            self.install_runtime()?;
            return Ok(current.assignment_generation);
        }
        let prepared = self.state.profiles.prepare_assignment(lease, assignment);
        self.install_runtime()?;
        self.publish_assignment(prepared.map_err(profile_error)?)
    }

    fn publish_assignment(&mut self, prepared: PreparedAssignment) -> Result<u64, ErrorCode> {
        let generation = prepared.generation();
        let candidate = self.state.with_assignment(&prepared)?;
        let bytes = self.stage(&candidate)?;
        self.install_staged(&candidate, &bytes)?;
        self.state.serial = candidate.serial;
        self.state.profiles.commit_ready(prepared).map_err(|_| {
            self.fail_closed();
            ErrorCode::RecoveryRequired
        })?;
        self.install_runtime()?;
        Ok(generation)
    }

    pub fn disconnect_profile_session(&mut self, lease: &ProfileLease) -> Result<(), ErrorCode> {
        self.require_active_backend()?;
        self.state
            .profiles
            .disconnect(lease)
            .map_err(profile_error)?;
        self.install_runtime()
    }

    fn install_runtime(&mut self) -> Result<(), ErrorCode> {
        if self
            .backend
            .install(&self.store, &self.state, &self.state.profiles)
            .is_err()
        {
            self.fail_closed();
            return Err(ErrorCode::BackendUnavailable);
        }
        self.backend_state = self.backend.installed_state().into();
        Ok(())
    }
}
