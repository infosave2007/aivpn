use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// On-disk format — wraps keys + selected index.
/// Loading falls back to the legacy bare-array format for compatibility.
#[derive(Debug, Serialize, Deserialize)]
struct StoredData {
    keys: Vec<ConnectionKey>,
    #[serde(default)]
    selected: Option<usize>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ExtensionSettings {
    pub id: String,
    pub fields: Vec<(String, aivpn_common::ui_ext::FieldValue)>,
}

impl std::fmt::Debug for ExtensionSettings {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("ExtensionSettings")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionKey {
    pub name: String,
    pub key: String,
    pub server_addr: String,
    pub vpn_ip: String,
    pub full_tunnel: bool,
    pub proxy_listen: Option<String>,
    /// Path to a client mTLS certificate file (raw binary or base64-encoded).
    /// Passed to the client subprocess via --mtls-cert PATH.
    #[serde(default)]
    pub mtls_cert: Option<String>,
    pub exclude_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension: Option<ExtensionSettings>,
}

impl ConnectionKey {
    pub fn from_key_string(
        name: impl Into<String>,
        key: impl Into<String>,
    ) -> Result<Self, String> {
        let key = key.into().trim().to_owned();
        let stripped = key.strip_prefix("aivpn://").unwrap_or(&key);
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(stripped)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(stripped))
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(stripped))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(stripped))
            .map_err(|e| format!("Base64 decode error: {e}"))?;
        let json: serde_json::Value =
            serde_json::from_slice(&decoded).map_err(|e| format!("JSON parse error: {e}"))?;
        // json["s"] is stored verbatim — no port splitting — so IPv6 addresses
        // like "[::1]:443" are preserved correctly.
        let server_addr = json
            .get("s")
            .and_then(|v| v.as_str())
            .filter(|value| !value.trim().is_empty() && !value.chars().any(char::is_control))
            .ok_or_else(|| "Не указан корректный адрес сервера".to_string())?
            .to_string();
        let vpn_ip = aivpn_common::network_config::ClientNetworkConfig::from_profile(&json)
            .map_err(|error| error.to_string())?
            .map(|config| config.client_ip.to_string())
            .unwrap_or_default();
        Ok(ConnectionKey {
            name: name.into(),
            key,
            server_addr,
            vpn_ip,
            full_tunnel: false,
            proxy_listen: None,
            mtls_cert: None,
            exclude_routes: Vec::new(),
            extension: None,
        })
    }
}

#[derive(Debug, Default, Clone)]
pub struct KeyStorage {
    pub keys: Vec<ConnectionKey>,
    pub selected: Option<usize>,
    path: PathBuf,
}

impl KeyStorage {
    pub fn load() -> Self {
        let path = storage_path();
        let (keys, selected) = if path.exists() {
            let parsed = std::fs::read_to_string(&path).ok().and_then(|s| {
                // Try new envelope format first; fall back to legacy bare array.
                serde_json::from_str::<StoredData>(&s)
                    .map(|d| {
                        // Validate saved selected index.
                        let sel = d.selected.filter(|&i| i < d.keys.len());
                        (d.keys, sel)
                    })
                    .or_else(|_| {
                        serde_json::from_str::<Vec<ConnectionKey>>(&s).map(|keys| {
                            let sel = if keys.is_empty() { None } else { Some(0) };
                            (keys, sel)
                        })
                    })
                    .ok()
            });
            parsed.unwrap_or_else(|| {
                crate::private_json::set_aside_unreadable(&path);
                (Vec::new(), None)
            })
        } else {
            (Vec::new(), None)
        };
        KeyStorage {
            keys,
            selected,
            path,
        }
    }

    fn save(&self) -> Result<(), String> {
        let data = StoredData {
            keys: self.keys.clone(),
            selected: self.selected,
        };
        crate::private_json::save(&self.path, &data)
            .map_err(|e| format!("Не удалось сохранить профили: {e}"))
    }

    fn change(&mut self, edit: impl FnOnce(&mut Self)) -> Result<(), String> {
        let mut next = self.clone();
        edit(&mut next);
        next.save()?;
        *self = next;
        Ok(())
    }

    pub fn add(&mut self, key: ConnectionKey) -> Result<(), String> {
        if self.keys.iter().any(|k| k.key == key.key) {
            return Err("Key already exists".into());
        }
        self.change(|next| {
            next.keys.push(key);
            if next.keys.len() == 1 {
                next.selected = Some(0);
            }
        })
    }

    pub fn select(&mut self, idx: usize) -> Result<(), String> {
        if idx >= self.keys.len() {
            return Err("Профиль не найден".into());
        }
        self.change(|next| next.selected = Some(idx))
    }

    pub fn remove(&mut self, idx: usize) -> Result<(), String> {
        if idx >= self.keys.len() {
            return Err("Профиль не найден".into());
        }
        self.change(|next| {
            next.keys.remove(idx);
            next.selected = match next.selected {
                Some(s) if s > idx => Some(s - 1),
                Some(s) if s == idx => next.keys.len().checked_sub(1).map(|last| s.min(last)),
                keep => keep,
            };
        })
    }

    pub fn update(&mut self, idx: usize, key: ConnectionKey) -> Result<(), String> {
        if idx >= self.keys.len() {
            return Err("Профиль не найден".into());
        }
        self.change(|next| next.keys[idx] = key)
    }

    pub fn selected_key(&self) -> Option<&ConnectionKey> {
        self.selected.and_then(|i| self.keys.get(i))
    }
}

fn storage_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("aivpn")
        .join("keys.json")
}

#[cfg(test)]
mod import_validation_tests {
    use super::*;
    #[test]
    fn failed_writes_leave_profile_selection_and_contents_intact() {
        let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(aivpn_common::crypto::random_bytes(16));
        let dir = std::env::temp_dir().join(format!("aivpn-profile-{nonce}"));
        std::fs::create_dir(&dir).unwrap();
        let blocked = dir.join("file");
        std::fs::write(&blocked, b"existing file").unwrap();
        let original = ConnectionKey {
            name: "one".into(),
            key: "one".into(),
            ..Default::default()
        };
        let second = ConnectionKey {
            name: "two".into(),
            key: "two".into(),
            ..Default::default()
        };
        let mut storage = KeyStorage {
            path: blocked.join("keys.json"),
            keys: vec![original.clone(), second],
            selected: Some(0),
        };
        let extra = ConnectionKey {
            name: "three".into(),
            key: "three".into(),
            ..Default::default()
        };
        assert!(storage.add(extra.clone()).is_err());
        assert!(storage.update(0, extra).is_err());
        assert!(storage.select(1).is_err());
        assert!(storage.remove(0).is_err());
        assert_eq!(storage.keys.len(), 2);
        assert_eq!(storage.selected_key().unwrap().name, original.name);
        assert_eq!(std::fs::read(&blocked).unwrap(), b"existing file");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn imports_explicit_profile_address_instead_of_legacy_ip() {
        let json = r#"{"s":"vpn.test:443","i":"10.0.0.2","n":{"client_ip":"10.7.3.9","server_vpn_ip":"10.7.0.1","prefix_len":20}}"#;
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(json);
        assert_eq!(
            ConnectionKey::from_key_string("profile", &encoded)
                .unwrap()
                .vpn_ip,
            "10.7.3.9"
        );
    }

    #[test]
    fn rejects_empty_profiles_and_trims_pasted_keys() {
        for value in ["null", "[]", "{}", r#"{"s":""}"#, r#"{"s":"   "}"#] {
            let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value);
            assert!(
                ConnectionKey::from_key_string("bad", key).is_err(),
                "{value}"
            );
        }
        let encoded =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"s":"vpn.test:443"}"#);
        let profile =
            ConnectionKey::from_key_string("valid", format!(" \naivpn://{encoded}\n ")).unwrap();
        assert_eq!(profile.key, format!("aivpn://{encoded}"));
    }
}
