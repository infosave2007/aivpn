use crate::{Authority, Owner, Platform, Policy, PolicyDocument, PolicyError};
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;

const MAX_POLICIES: usize = 256;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("Политика предназначена для другой платформы")]
    PlatformMismatch,
    #[error("Поколение политики изменилось")]
    StaleGeneration,
    #[error("Нужно следующее последовательное поколение политики")]
    InvalidGeneration,
    #[error("Нельзя неявно совместить машинную и пользовательскую политику")]
    OwnerConflict,
    #[error("Достигнут предел числа политик")]
    Capacity,
    #[error("Подготовка принадлежит другому экземпляру реестра")]
    ForeignRegistry,
    #[error("Общий DNS уже использует другой профиль VPN")]
    DnsProfileConflict,
}

#[derive(Debug)]
struct RegistryIdentity;

/// Подготовка не меняет действующий снимок. Объекты ядра проверяет вызывающий backend.
#[derive(Debug)]
pub struct PreparedPolicy {
    policy: Arc<Policy>,
    expected_generation: Option<u64>,
    registry: Arc<RegistryIdentity>,
}

impl PreparedPolicy {
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

/// Реестр имеет одного владельца записи в службе. Выданные снимки не меняются.
#[derive(Debug)]
pub struct PolicyRegistry {
    platform: Platform,
    policies: HashMap<Owner, Arc<Policy>>,
    identity: Arc<RegistryIdentity>,
}

impl PolicyRegistry {
    pub fn new(platform: Platform) -> Self {
        Self {
            platform,
            policies: HashMap::new(),
            identity: Arc::new(RegistryIdentity),
        }
    }

    pub fn get(&self, owner: &Owner) -> Option<Arc<Policy>> {
        self.policies.get(owner).cloned()
    }

    pub fn prepare(
        &self,
        document: PolicyDocument,
        authority: &Authority,
        expected_generation: Option<u64>,
    ) -> Result<PreparedPolicy, RegistryError> {
        let policy = Arc::new(Policy::validate(document, authority)?);
        self.check_slot(policy.document(), expected_generation)?;
        Ok(PreparedPolicy {
            policy,
            expected_generation,
            registry: self.identity.clone(),
        })
    }

    /// Backend вызывает commit после установки и проверки нового поколения защиты.
    /// При ошибке commit он обязан откатить собственную транзакцию объектов ОС.
    pub fn commit(&mut self, update: PreparedPolicy) -> Result<(), RegistryError> {
        if !Arc::ptr_eq(&self.identity, &update.registry) {
            return Err(RegistryError::ForeignRegistry);
        }
        self.check_slot(update.policy.document(), update.expected_generation)?;
        self.policies
            .insert(update.policy.document().owner.clone(), update.policy);
        Ok(())
    }

    fn check_slot(&self, doc: &PolicyDocument, expected: Option<u64>) -> Result<(), RegistryError> {
        if doc.platform != self.platform {
            return Err(RegistryError::PlatformMismatch);
        }
        let current = self
            .policies
            .get(&doc.owner)
            .map(|policy| policy.document().generation);
        if current != expected {
            return Err(RegistryError::StaleGeneration);
        }
        check_next_generation(doc.generation, expected)?;
        self.check_owner_capacity(&doc.owner)?;
        if self.policies.iter().any(|(owner, policy)| {
            owner != &doc.owner && policy.document().dns.profile() != doc.dns.profile()
        }) {
            return Err(RegistryError::DnsProfileConflict);
        }
        Ok(())
    }

    fn check_owner_capacity(&self, owner: &Owner) -> Result<(), RegistryError> {
        let machine_conflict = match owner {
            Owner::Machine => self.policies.keys().any(|owner| owner != &Owner::Machine),
            _ => self.policies.contains_key(&Owner::Machine),
        };
        if machine_conflict {
            return Err(RegistryError::OwnerConflict);
        }
        if !self.policies.contains_key(owner) && self.policies.len() >= MAX_POLICIES {
            return Err(RegistryError::Capacity);
        }
        Ok(())
    }
}

fn check_next_generation(generation: u64, expected: Option<u64>) -> Result<(), RegistryError> {
    let next = match expected {
        Some(current) => current
            .checked_add(1)
            .ok_or(RegistryError::InvalidGeneration)?,
        None => 1,
    };
    if generation != next {
        return Err(RegistryError::InvalidGeneration);
    }
    Ok(())
}
