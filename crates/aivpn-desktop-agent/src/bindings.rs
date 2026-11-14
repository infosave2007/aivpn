//! Подготовка номеров перед установкой политик. Файлы и объекты ОС проверяет backend.

use crate::control::ControlStore;
use crate::slots::{KernelSlotStore, SlotKey, SlotKind};
use aivpn_desktop_policy::{
    Authority, KernelBindings, KernelPolicy, Owner, Policy, PolicyRegistry, ProfileCatalog,
    Selector,
};
use std::collections::BTreeSet;
use std::io;

pub struct BindingPlan {
    bindings: KernelBindings,
    policies: Vec<KernelPolicy>,
}

impl BindingPlan {
    pub fn prepare<S: ControlStore>(
        registry: &PolicyRegistry,
        catalog: &ProfileCatalog,
        authority: &Authority,
        slots: &mut KernelSlotStore<S>,
    ) -> io::Result<Self> {
        if slots.namespace() != catalog.namespace() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Нумерация относится к другому каталогу профилей",
            ));
        }
        let required = required_keys(registry, catalog, authority)?;
        // Номера сохраняются до передачи backend; ошибка не публикует частичный план.
        let bindings = kernel_bindings(slots.synchronize(&required)?);
        let mut policies = registry
            .policies()
            .map(|policy| {
                KernelPolicy::compile_registered(
                    registry,
                    &policy.document().owner,
                    catalog,
                    authority,
                    &bindings,
                )
                .map_err(io::Error::other)
            })
            .collect::<io::Result<Vec<_>>>()?;
        policies.sort_by_cached_key(KernelPolicy::to_native_bytes);
        Ok(Self { bindings, policies })
    }

    pub fn bindings(&self) -> &KernelBindings {
        &self.bindings
    }

    pub fn policies(&self) -> &[KernelPolicy] {
        &self.policies
    }
}

fn required_keys(
    registry: &PolicyRegistry,
    catalog: &ProfileCatalog,
    authority: &Authority,
) -> io::Result<BTreeSet<SlotKey>> {
    let mut keys = catalog
        .runtime_profiles(authority)
        .map_err(io::Error::other)?
        .into_iter()
        .map(|profile| SlotKey::new(SlotKind::Profile, profile.id))
        .collect::<io::Result<BTreeSet<_>>>()?;
    for policy in registry.policies() {
        catalog
            .authorize_policy(policy, authority)
            .map_err(io::Error::other)?;
        keys.extend(policy_keys(policy)?);
    }
    Ok(keys)
}

fn policy_keys(policy: &Policy) -> io::Result<BTreeSet<SlotKey>> {
    let mut keys = BTreeSet::new();
    if let Owner::WindowsUser { sid } = &policy.document().owner {
        keys.insert(SlotKey::new(SlotKind::Owner, sid.clone())?);
    }
    for rule in &policy.document().rules {
        if let Some(key) = selector_key(&rule.application)? {
            keys.insert(key);
        }
    }
    Ok(keys)
}

fn selector_key(selector: &Selector) -> io::Result<Option<SlotKey>> {
    match selector {
        Selector::Any {} => Ok(None),
        Selector::Executable { path } => SlotKey::new(SlotKind::Executable, path.clone()).map(Some),
        Selector::WindowsPackage { sid } => SlotKey::new(SlotKind::Package, sid.clone()).map(Some),
    }
}

fn kernel_bindings(
    slots: std::collections::BTreeMap<SlotKey, std::num::NonZeroU32>,
) -> KernelBindings {
    let mut bindings = KernelBindings::default();
    for (key, number) in slots {
        let target = match key.kind {
            SlotKind::Profile => &mut bindings.profiles,
            SlotKind::Executable => &mut bindings.executables,
            SlotKind::Package => &mut bindings.packages,
            SlotKind::Owner => &mut bindings.windows_owners,
        };
        target.insert(key.name, number);
    }
    bindings
}
