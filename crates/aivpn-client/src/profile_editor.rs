//! Дополнительные параметры выбранного профиля. Обычная сборка оставляет редактор пустым.
use aivpn_common::transport::{SharedGuard, TransportConfig, TransportFactory};
use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

#[derive(Default, Clone)]
pub struct Settings {
    pub mode: usize,
    pub attempts: u8,
    pub updates: bool,
    pub external: bool,
    pub generation: u64,
}
pub struct Launch {
    pub factory: Arc<dyn TransportFactory>,
    pub guard: SharedGuard,
    pub config: TransportConfig,
}

pub trait Editor: Send + Sync {
    fn title(&self) -> &'static str;
    fn modes(&self) -> &'static [&'static str];
    fn attempts_label(&self) -> &'static str;
    fn updates_label(&self) -> &'static str;
    fn import(&self, path: &Path) -> Result<String, String>;
    fn load(&self, key: &str) -> Result<Option<Settings>, String>;
    fn save(
        &self,
        key: &str,
        settings: &Settings,
        bundle: Option<&Path>,
        update: Option<&Path>,
    ) -> Result<Settings, String>;
    fn launch(&self, key: &str) -> Result<Launch, String>;
}

static EDITOR: OnceLock<&'static dyn Editor> = OnceLock::new();
pub fn install(editor: &'static dyn Editor) {
    assert!(EDITOR.set(editor).is_ok());
}
pub fn installed() -> Option<&'static dyn Editor> {
    EDITOR.get().copied()
}

pub fn selected(key: &str) -> Result<Option<TransportConfig>, String> {
    let Some(editor) = installed() else {
        return Ok(None);
    };
    Ok(editor
        .load(key)?
        .map(|_| TransportConfig::new("saved-profile", Vec::new())))
}

pub fn check_managed(key: &str) -> Result<(), String> {
    let Some(editor) = installed() else {
        return Ok(());
    };
    compatible(editor.load(key)?)
}

fn compatible(settings: Option<Settings>) -> Result<(), String> {
    if settings.is_some_and(|s| s.mode != 0) {
        return Err("Для этого профиля задан дополнительный транспорт. Он несовместим с действующими правилами приложений.".into());
    }
    Ok(())
}

pub struct Draft {
    key: String,
    pub settings: Settings,
    pub notice: String,
}
impl Draft {
    pub fn open(editor: &dyn Editor, key: &str) -> Self {
        let mut settings = Settings {
            attempts: 2,
            ..Default::default()
        };
        let notice = match editor.load(key) {
            Ok(None) => "Выберите комплект для текущего ключа".into(),
            Ok(Some(s)) => {
                settings = s;
                format!("Поколение каталога {}", settings.generation)
            }
            Err(e) => e,
        };
        Self {
            key: key.to_string(),
            settings,
            notice,
        }
    }
    pub fn matches(&self, key: &str) -> bool {
        self.key == key
    }
    pub fn apply(&mut self, editor: &dyn Editor, attachment: Option<(&Path, bool)>) {
        let (bundle, update) = match attachment {
            Some((path, false)) => (Some(path), None),
            Some((path, true)) => (None, Some(path)),
            None => (None, None),
        };
        self.notice = match editor.save(&self.key, &self.settings, bundle, update) {
            Ok(s) => {
                self.settings = s;
                format!(
                    "Сохранено. Поколение {}. Режим изменится при подключении.",
                    self.settings.generation
                )
            }
            Err(error) => format!("Настройки не сохранены. {error}"),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_route_never_silently_substitutes_another_transport() {
        assert!(compatible(None).is_ok());
        assert!(compatible(Some(Settings::default())).is_ok());
        for mode in [1, 2, usize::MAX] {
            assert!(compatible(Some(Settings {
                mode,
                ..Default::default()
            }))
            .is_err());
        }
    }
}
