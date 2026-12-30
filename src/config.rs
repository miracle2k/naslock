use crate::truenas::{RestSchema, TransportProtocol};
use anyhow::{Context, Result, bail, ensure};
use directories::BaseDirs;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(try_from = "ConfigFile")]
pub struct Config {
    pub keepass: KeepassConfig,
    pub nas: HashMap<String, NasConfig>,
    pub targets: BTreeMap<String, Target>,
}

// Allow adding new targets to an existing file without renaming its volumes.
#[derive(Deserialize)]
struct ConfigFile {
    keepass: KeepassConfig,
    nas: HashMap<String, NasConfig>,
    #[serde(default)]
    target: BTreeMap<String, TargetFile>,
    #[serde(default, alias = "volumes")]
    volume: BTreeMap<String, TargetFile>,
}

#[derive(Deserialize)]
struct TargetFile {
    nas: String,
    #[serde(flatten)]
    options: toml::Table,
}

impl TryFrom<ConfigFile> for Config {
    type Error = anyhow::Error;

    fn try_from(file: ConfigFile) -> Result<Self> {
        let mut targets = BTreeMap::new();
        for (name, raw) in file.target.into_iter().chain(file.volume) {
            ensure!(
                !targets.contains_key(&name),
                "duplicate target '{name}' in target and volume"
            );
            let nas = file
                .nas
                .get(&raw.nas)
                .with_context(|| format!("unknown NAS '{}' for target '{name}'", raw.nas))?;
            let kind = TargetKind::parse(nas.backend, raw.options)
                .map_err(|error| anyhow::anyhow!("invalid target '{name}': {error:#}"))?;
            nas.validate()?;
            targets.insert(name, Target { nas: raw.nas, kind });
        }
        ensure!(
            !targets.is_empty(),
            "configure at least one [target.name] entry"
        );
        Ok(Self {
            keepass: file.keepass,
            nas: file.nas,
            targets,
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct KeepassConfig {
    pub path: PathBuf,
    #[serde(default)]
    pub key_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Basic,
    #[serde(alias = "api-key")]
    ApiKey,
}

#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    #[default]
    TrueNas,
    Synology,
}

#[derive(Debug, Deserialize)]
pub struct NasConfig {
    #[serde(default)]
    pub backend: Backend,
    #[serde(default)]
    pub prompt_otp: bool,
    pub host: String,
    #[serde(default)]
    pub protocol: TransportProtocol,
    #[serde(default)]
    pub rest_schema: RestSchema,
    #[serde(
        default = "default_websocket_api_version",
        alias = "api_version",
        alias = "websocket_version"
    )]
    pub websocket_api_version: String,
    pub auth_entry: String,
    #[serde(default = "default_auth_method")]
    pub auth_method: AuthMethod,
    #[serde(default = "default_username_field")]
    pub username_field: String,
    #[serde(default = "default_password_field")]
    pub password_field: String,
    #[serde(default)]
    pub skip_tls_verify: bool,
}

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum DatasetUnlockMode {
    Passphrase,
    #[serde(alias = "key-file")]
    Key,
}

#[derive(Debug)]
pub struct Target {
    pub nas: String,
    pub kind: TargetKind,
}

#[derive(Debug)]
pub enum TargetKind {
    Dataset(DatasetConfig),
    SharedFolder(SharedFolder),
    Volume(SynologyVolume),
}

impl TargetKind {
    // Select by resource field before deserializing so invalid options cannot
    // silently select another backend or mask a missing field.
    fn parse(backend: Backend, options: toml::Table) -> Result<Self> {
        let selectors: Vec<_> = ["dataset", "shared_folder", "volume_path"]
            .into_iter()
            .filter(|key| options.contains_key(*key))
            .collect();
        match (backend, selectors.as_slice()) {
            (Backend::TrueNas, ["dataset"]) => Ok(Self::Dataset(options.try_into()?)),
            (Backend::Synology, ["shared_folder"]) => {
                let folder: SharedFolder = options.try_into()?;
                folder.validate()?;
                Ok(Self::SharedFolder(folder))
            }
            (Backend::Synology, ["volume_path"]) => {
                let volume: SynologyVolume = options.try_into()?;
                volume.validate()?;
                Ok(Self::Volume(volume))
            }
            (Backend::TrueNas, ["shared_folder"] | ["volume_path"]) => {
                bail!("shared_folder and volume_path require backend = \"synology\" on the NAS")
            }
            (Backend::Synology, ["dataset"]) => {
                bail!("Synology requires shared_folder or volume_path instead of dataset")
            }
            _ => bail!("set exactly one of dataset, shared_folder or volume_path"),
        }
    }

    pub fn description(&self) -> (&'static str, &str) {
        match self {
            Self::Dataset(d) => ("TrueNAS dataset", &d.dataset),
            Self::SharedFolder(f) => ("Synology shared folder", &f.shared_folder),
            Self::Volume(v) => ("Synology volume", &v.volume_path),
        }
    }

    pub fn supports_lock(&self) -> bool {
        match self {
            Self::Dataset(_) | Self::SharedFolder(_) => true,
            Self::Volume(_) => false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedFolder {
    pub shared_folder: String,
    pub unlock_entry: String,
    #[serde(default = "default_password_field")]
    pub unlock_field: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SynologyVolume {
    pub volume_path: String,
    pub unlock_mode: SynologyVolumeMode,
    pub unlock_entry: Option<String>,
    #[serde(default = "default_password_field")]
    pub unlock_field: String,
    pub vault_entry: Option<String>,
    #[serde(default = "default_password_field")]
    pub vault_field: String,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SynologyVolumeMode {
    Vault,
    RecoveryKey,
    VaultPassword,
}

impl NasConfig {
    fn validate(&self) -> Result<()> {
        if self.backend == Backend::TrueNas {
            ensure!(
                !self.prompt_otp,
                "prompt_otp is only supported for Synology"
            );
            return Ok(());
        }
        ensure!(
            matches!(self.auth_method, AuthMethod::Basic),
            "Synology requires basic auth with a DSM account"
        );
        ensure!(
            self.protocol == TransportProtocol::Auto
                && self.rest_schema == RestSchema::Auto
                && self.websocket_api_version == "current",
            "TrueNAS transport options do not apply to Synology"
        );
        Ok(())
    }
}

impl SharedFolder {
    fn validate(&self) -> Result<()> {
        let name = &self.shared_folder;
        ensure!(
            !name.trim().is_empty()
                && !name.contains(['/', '\\'])
                && !name.chars().any(char::is_control)
                && name != "."
                && name != "..",
            "shared_folder must be the name shown in DSM Control Panel, without a path"
        );
        ensure!(
            !self.unlock_entry.trim().is_empty() && !self.unlock_field.trim().is_empty(),
            "shared_folder requires a non-empty unlock_entry and unlock_field"
        );
        Ok(())
    }
}

impl SynologyVolume {
    fn validate(&self) -> Result<()> {
        let number = self.volume_path.strip_prefix("/volume").unwrap_or_default();
        ensure!(
            !number.is_empty()
                && !number.starts_with('0')
                && number.bytes().all(|b| b.is_ascii_digit()),
            "expected a Synology volume_path such as /volume1"
        );
        if self.unlock_mode == SynologyVolumeMode::Vault {
            ensure!(
                self.unlock_entry.is_none() && self.vault_entry.is_none(),
                "vault mode uses the connected DSM key vault and takes no unlock_entry or vault_entry"
            );
        } else {
            ensure!(
                self.unlock_entry.is_some(),
                "Synology recovery_key and vault_password require unlock_entry"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
pub struct DatasetConfig {
    pub dataset: String,
    pub unlock_entry: String,
    #[serde(default = "default_password_field")]
    pub unlock_field: String,
    #[serde(default = "default_unlock_mode")]
    pub unlock_mode: DatasetUnlockMode,
    #[serde(default = "default_recursive")]
    pub recursive: bool,
    #[serde(default)]
    pub force: bool,
    #[serde(default, alias = "force_umount", alias = "lock_force")]
    pub lock_force_umount: bool,
    #[serde(default = "default_toggle_attachments")]
    pub toggle_attachments: bool,
}

pub fn default_config_path() -> Result<PathBuf> {
    let base = BaseDirs::new().context("unable to determine home directory")?;
    Ok(base.config_dir().join("naslock").join("config.toml"))
}

pub fn expand_path(path: &Path, base_dir: Option<&Path>) -> PathBuf {
    let expanded = expand_tilde(path);
    if expanded.is_relative() {
        if let Some(base) = base_dir {
            return base.join(expanded);
        }
    }
    expanded
}

fn expand_tilde(path: &Path) -> PathBuf {
    let path_str = match path.to_str() {
        Some(s) => s,
        None => return path.to_path_buf(),
    };
    if path_str == "~" || path_str.starts_with("~/") {
        if let Some(base) = BaseDirs::new() {
            let mut home = base.home_dir().to_path_buf();
            if path_str.len() > 2 {
                home.push(&path_str[2..]);
            }
            return home;
        }
    }
    path.to_path_buf()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&content)
            .with_context(|| format!("failed to parse config file {}", path.display()))?;
        let base_dir = path.parent();
        cfg.keepass.path = expand_path(&cfg.keepass.path, base_dir);
        if let Some(ref mut key_file) = cfg.keepass.key_file {
            *key_file = expand_path(key_file, base_dir);
        }
        Ok(cfg)
    }
}

fn default_websocket_api_version() -> String {
    "current".to_string()
}

fn default_auth_method() -> AuthMethod {
    AuthMethod::Basic
}

fn default_unlock_mode() -> DatasetUnlockMode {
    DatasetUnlockMode::Passphrase
}

fn default_username_field() -> String {
    "UserName".to_string()
}

fn default_password_field() -> String {
    "Password".to_string()
}

fn default_recursive() -> bool {
    true
}

fn default_toggle_attachments() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nas_transport_defaults_to_capability_detection() {
        let nas: NasConfig = toml::from_str(
            r#"
            host = "https://truenas.example"
            auth_entry = "NAS Login"
            "#,
        )
        .unwrap();

        assert_eq!(nas.protocol, TransportProtocol::Auto);
        assert_eq!(nas.rest_schema, RestSchema::Auto);
        assert_eq!(nas.websocket_api_version, "current");
    }

    #[test]
    fn nas_transport_accepts_explicit_overrides() {
        let nas: NasConfig = toml::from_str(
            r#"
            host = "https://truenas.example"
            auth_entry = "NAS Login"
            protocol = "websocket"
            rest_schema = "legacy"
            api_version = "v26.0"
            "#,
        )
        .unwrap();

        assert_eq!(nas.protocol, TransportProtocol::Websocket);
        assert_eq!(nas.rest_schema, RestSchema::Legacy);
        assert_eq!(nas.websocket_api_version, "v26.0");
    }

    const FOLDER_CONFIG: &str = r#"
        [keepass]
        path = "unused.kdbx"
        [nas.dsm]
        backend = "synology"
        host = "https://nas.example:5001"
        auth_entry = "DSM Login"
        [target.photos]
        nas = "dsm"
        shared_folder = "Family Photos"
        unlock_entry = "Photos key"
    "#;

    #[test]
    fn new_targets_and_legacy_volumes_share_one_namespace() {
        for legacy in ["volume", "volumes"] {
            let contents = format!(
                r#"{FOLDER_CONFIG}
                [nas.zfs]
                host = "https://zfs.example"
                auth_entry = "TrueNAS Login"
                [{legacy}.media]
                nas = "zfs"
                dataset = "tank/media"
                unlock_entry = "ZFS Key"
                [{legacy}.archive]
                nas = "dsm"
                volume_path = "/volume2"
                unlock_mode = "vault"
            "#
            );
            let cfg: Config = toml::from_str(&contents).unwrap();
            assert_eq!(
                cfg.targets.keys().collect::<Vec<_>>(),
                ["archive", "media", "photos"]
            );
            assert_eq!(cfg.nas["zfs"].backend, Backend::TrueNas);
            assert!(!cfg.targets["archive"].kind.supports_lock());
            assert!(cfg.targets["media"].kind.supports_lock());
            assert!(cfg.targets["photos"].kind.supports_lock());
            let TargetKind::SharedFolder(ref folder) = cfg.targets["photos"].kind else {
                panic!("expected encrypted shared folder");
            };
            assert_eq!(folder.shared_folder, "Family Photos");
            assert_eq!(folder.unlock_field, "Password");
            let duplicate = contents.replace(".media]", ".photos]");
            assert!(
                toml::from_str::<Config>(&duplicate)
                    .unwrap_err()
                    .to_string()
                    .contains("duplicate target")
            );
        }
    }

    #[test]
    fn shared_folder_is_a_name_and_has_folder_specific_options() {
        for name in [
            "",
            "  ",
            "/volume2/photos",
            "photos/subdir",
            "..",
            "photos\\\\subdir",
        ] {
            let contents = FOLDER_CONFIG.replace("Family Photos", name);
            let error = toml::from_str::<Config>(&contents).unwrap_err();
            assert!(
                error.to_string().contains("shared_folder must be"),
                "{error}"
            );
        }
        for extra in [
            "dataset = 'tank/photos'",
            "volume_path = '/volume2'",
            "unlock_mode = 'recovery_key'",
            "vault_entry = 'Vault'",
            "recursive = true",
        ] {
            let contents = format!("{FOLDER_CONFIG}\n{extra}");
            let error = toml::from_str::<Config>(&contents).unwrap_err();
            assert!(
                error.to_string().contains("invalid target 'photos'"),
                "{error}"
            );
        }
        for contents in [
            FOLDER_CONFIG.replace("Photos key", " "),
            format!("{FOLDER_CONFIG}\nunlock_field = ''"),
            FOLDER_CONFIG.replace("unlock_entry", "wrong_field"),
        ] {
            assert!(toml::from_str::<Config>(&contents).is_err());
        }
        let truenas = FOLDER_CONFIG.replace("synology", "truenas");
        assert!(
            toml::from_str::<Config>(&truenas)
                .unwrap_err()
                .to_string()
                .contains("backend")
        );
    }
}
