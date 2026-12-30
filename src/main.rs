mod config;
mod keepass_store;
mod synology;
mod truenas;

#[cfg(test)]
mod test_http;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use config::{SynologyVolumeMode, TargetKind};
use keepass_store::{KeePassStore, ensure_non_empty, require_entry, required_field};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "naslock",
    version,
    about = "Manage encrypted TrueNAS and Synology storage with KeePass"
)]
struct Cli {
    #[arg(short, long, env = "NASLOCK_CONFIG")]
    config: Option<PathBuf>,
    #[arg(short, long)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List configured targets.
    List {
        /// Show the NAS, resource and supported actions for each target.
        #[arg(long)]
        details: bool,
    },
    /// Unlock a TrueNAS dataset, Synology shared folder or Synology volume.
    Unlock { target: String },
    /// Lock a TrueNAS dataset or Synology shared folder.
    Lock { target: String },
}

enum StoredAuth {
    Basic {
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
    ApiKey {
        key: Zeroizing<String>,
    },
}

impl StoredAuth {
    fn as_auth(&self) -> truenas::Auth<'_> {
        match self {
            StoredAuth::Basic { username, password } => truenas::Auth::Basic {
                username: username.as_str(),
                password: password.as_str(),
            },
            StoredAuth::ApiKey { key } => truenas::Auth::ApiKey { key: key.as_str() },
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config_path = resolve_config_path(cli.config)?;
    if cli.verbose {
        eprintln!("loading config {}", config_path.display());
    }
    let cfg = config::Config::load(&config_path)?;

    match cli.command {
        Command::List { details } => list_targets(&cfg, details, io::stdout().lock()),
        Command::Unlock { target } => run_target(&cfg, &target, Action::Unlock),
        Command::Lock { target } => run_target(&cfg, &target, Action::Lock),
    }
}

fn resolve_config_path(cli_path: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = cli_path {
        return Ok(config::expand_path(&path, None));
    }
    if let Ok(cwd) = std::env::current_dir() {
        let local = cwd.join(".naslock.conf");
        if local.is_file() {
            return Ok(local);
        }
    }
    config::default_config_path()
}

fn list_targets(cfg: &config::Config, details: bool, mut out: impl Write) -> Result<()> {
    if !details {
        for name in cfg.targets.keys() {
            writeln!(out, "{name}")?;
        }
        return Ok(());
    }
    let mut rows = vec![["TARGET", "NAS", "TYPE", "RESOURCE", "ACTIONS"]];
    for (name, target) in &cfg.targets {
        let (kind, resource) = target.kind.description();
        let actions = if target.kind.supports_lock() {
            "lock, unlock"
        } else {
            "unlock only"
        };
        rows.push([name, &target.nas, kind, resource, actions]);
    }
    let widths = [0, 1, 2, 3].map(|col| {
        rows.iter()
            .map(|row| row[col].chars().count())
            .max()
            .unwrap_or(0)
    });
    for row in rows {
        for (value, width) in row.iter().zip(widths) {
            write!(out, "{value:width$}  ")?;
        }
        writeln!(out, "{}", row[4])?;
    }
    Ok(())
}

enum Action {
    Unlock,
    Lock,
}

fn run_target(cfg: &config::Config, name: &str, action: Action) -> Result<()> {
    let target = cfg
        .targets
        .get(name)
        .with_context(|| format!("unknown target '{name}'"))?;
    let nas = &cfg.nas[&target.nas];
    ensure!(
        !matches!(action, Action::Lock) || target.kind.supports_lock(),
        "naslock does not support locking a whole Synology volume. To lock an encrypted shared folder, configure shared_folder."
    );

    match &target.kind {
        TargetKind::Dataset(dataset) => {
            let store = open_store(cfg)?;
            let auth = load_auth(&store, nas)?;
            match action {
                Action::Unlock => unlock_dataset(dataset, nas, &store, &auth),
                Action::Lock => lock_dataset(dataset, nas, &auth),
            }
        }
        TargetKind::SharedFolder(folder) => with_dsm(cfg, nas, |dsm, login, store| {
            let name = &folder.shared_folder;
            match action {
                Action::Unlock => {
                    let key = read_secret(store, &folder.unlock_entry, &folder.unlock_field)?;
                    dsm.mount_folder(login, name, &key)?;
                    println!("unlocked Synology shared folder {name}");
                }
                Action::Lock => {
                    dsm.unmount_folder(login, name, || confirm_service_pause(name))?;
                    println!("locked Synology shared folder {name}");
                }
            }
            Ok(())
        }),
        TargetKind::Volume(volume) => with_dsm(cfg, nas, |dsm, login, store| {
            unlock_synology_volume(dsm, login, store, volume)
        }),
    }
}

fn confirm_service_pause(name: &str) -> Result<()> {
    ensure!(
        io::stdin().is_terminal(),
        "DSM would pause services. Run interactively to confirm."
    );
    eprint!("DSM may pause services that use {name}. Continue locking the folder? [y/N] ");
    io::stderr().flush()?;
    let mut reply = String::new();
    io::stdin().read_line(&mut reply)?;
    ensure!(
        matches!(reply.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
        "lock cancelled"
    );
    Ok(())
}

fn open_store(cfg: &config::Config) -> Result<KeePassStore> {
    let master_password = Zeroizing::new(rpassword::prompt_password("KeePass password: ")?);
    KeePassStore::open(
        &cfg.keepass.path,
        cfg.keepass.key_file.as_deref(),
        master_password.as_str(),
    )
}

fn with_dsm(
    cfg: &config::Config,
    nas: &config::NasConfig,
    run: impl FnOnce(&synology::Dsm, synology::Login<'_>, &KeePassStore) -> Result<()>,
) -> Result<()> {
    let dsm = synology::Dsm::new(&nas.host, nas.skip_tls_verify)?;
    let store = open_store(cfg)?;
    let StoredAuth::Basic { username, password } = load_auth(&store, nas)? else {
        bail!("Synology requires basic auth with a DSM account");
    };
    let otp = if nas.prompt_otp {
        let code = Zeroizing::new(rpassword::prompt_password("DSM one-time code: ")?);
        ensure_non_empty(&code, "DSM one-time code")?;
        Some(code)
    } else {
        None
    };
    let login = synology::Login {
        username: &username,
        password: &password,
        otp: otp.as_ref().map(|code| code.as_str()),
    };
    run(&dsm, login, &store)
}

fn read_secret(store: &KeePassStore, entry: &str, field: &str) -> Result<Zeroizing<String>> {
    let value = required_field(require_entry(store, entry)?, field, entry)?;
    ensure_non_empty(&value, "unlock secret")?;
    Ok(value)
}

fn unlock_synology_volume(
    dsm: &synology::Dsm,
    login: synology::Login<'_>,
    store: &KeePassStore,
    volume: &config::SynologyVolume,
) -> Result<()> {
    let key = volume
        .unlock_entry
        .as_deref()
        .map(|entry| read_secret(store, entry, &volume.unlock_field))
        .transpose()?;
    let vault_password = volume
        .vault_entry
        .as_deref()
        .map(|entry| read_secret(store, entry, &volume.vault_field))
        .transpose()?;
    let method = match volume.unlock_mode {
        SynologyVolumeMode::Vault => synology::VolumeUnlock::Vault,
        SynologyVolumeMode::RecoveryKey => {
            synology::VolumeUnlock::RecoveryKey(key.as_ref().context("missing recovery key")?)
        }
        SynologyVolumeMode::VaultPassword => {
            synology::VolumeUnlock::VaultPassword(key.as_ref().context("missing vault password")?)
        }
    };
    dsm.unlock_volume(
        login,
        &volume.volume_path,
        method,
        vault_password.as_ref().map(|p| p.as_str()),
    )?;
    println!(
        "unlock request accepted for Synology volume {}",
        volume.volume_path
    );
    Ok(())
}

fn unlock_dataset(
    dataset: &config::DatasetConfig,
    nas: &config::NasConfig,
    store: &KeePassStore,
    stored_auth: &StoredAuth,
) -> Result<()> {
    let unlock_secret_value = read_secret(store, &dataset.unlock_entry, &dataset.unlock_field)?;
    let unlock_secret = match dataset.unlock_mode {
        config::DatasetUnlockMode::Passphrase => {
            truenas::UnlockSecret::Passphrase(unlock_secret_value.as_str())
        }
        config::DatasetUnlockMode::Key => truenas::UnlockSecret::Key(unlock_secret_value.as_str()),
    };

    let client = truenas::build_client(nas.skip_tls_verify)?;
    let base_url = truenas::parse_base_url(&nas.host)?;

    let options = truenas::UnlockOptions {
        recursive: dataset.recursive,
        force: dataset.force,
        toggle_attachments: dataset.toggle_attachments,
    };

    let result = truenas::unlock_dataset(
        &client,
        &base_url,
        stored_auth.as_auth(),
        &dataset.dataset,
        unlock_secret,
        options,
        transport_config(nas),
    )?;

    if !result.failed.is_empty() {
        for (name, reason) in &result.failed {
            eprintln!("failed to unlock {}: {}", name, reason);
        }
        bail!("unlock failed");
    }

    if let Some(job_id) = result.job_id {
        if result.wait_for_job {
            let job = truenas::wait_for_job(&client, &base_url, stored_auth.as_auth(), job_id)?;
            println!("unlock complete (job id: {})", job.id);
        } else {
            println!("unlock request accepted (job id: {})", job_id);
        }
        return Ok(());
    }

    if !result.unlocked.is_empty() {
        println!("unlocked datasets: {}", result.unlocked.join(", "));
        return Ok(());
    }

    if let Some(message) = result.message {
        println!("{}", message);
        return Ok(());
    }

    println!("unlock request accepted");
    Ok(())
}

fn lock_dataset(
    dataset: &config::DatasetConfig,
    nas: &config::NasConfig,
    stored_auth: &StoredAuth,
) -> Result<()> {
    let client = truenas::build_client(nas.skip_tls_verify)?;
    let base_url = truenas::parse_base_url(&nas.host)?;

    let result = truenas::lock_dataset(
        &client,
        &base_url,
        stored_auth.as_auth(),
        &dataset.dataset,
        dataset.lock_force_umount,
        transport_config(nas),
    )?;

    if let Some(job_id) = result.job_id {
        if result.wait_for_job {
            let job = truenas::wait_for_job(&client, &base_url, stored_auth.as_auth(), job_id)?;
            println!("lock complete (job id: {})", job.id);
        } else {
            println!("lock request accepted (job id: {})", job_id);
        }
        return Ok(());
    }

    if result.locked {
        println!("locked dataset: {}", dataset.dataset);
        return Ok(());
    }

    if let Some(message) = result.message {
        println!("{}", message);
        return Ok(());
    }

    println!("lock request accepted");
    Ok(())
}

fn transport_config(nas: &config::NasConfig) -> truenas::TransportConfig<'_> {
    truenas::TransportConfig {
        protocol: nas.protocol,
        rest_schema: nas.rest_schema,
        websocket_api_version: nas.websocket_api_version.as_str(),
        skip_tls_verify: nas.skip_tls_verify,
    }
}

fn load_auth(store: &KeePassStore, nas: &config::NasConfig) -> Result<StoredAuth> {
    let auth_entry = require_entry(store, &nas.auth_entry)?;

    let stored_auth = match nas.auth_method {
        config::AuthMethod::Basic => {
            let username = required_field(auth_entry, &nas.username_field, &nas.auth_entry)?;
            let password = required_field(auth_entry, &nas.password_field, &nas.auth_entry)?;
            ensure_non_empty(username.as_str(), "NAS username")?;
            ensure_non_empty(password.as_str(), "NAS password")?;
            StoredAuth::Basic { username, password }
        }
        config::AuthMethod::ApiKey => {
            let key = required_field(auth_entry, &nas.password_field, &nas.auth_entry)?;
            ensure_non_empty(key.as_str(), "API key")?;
            StoredAuth::ApiKey { key }
        }
    };

    Ok(stored_auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_preserves_names_and_shows_supported_actions_on_request() {
        let cfg: config::Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        let mut out = Vec::new();
        list_targets(&cfg, false, &mut out).unwrap();
        assert_eq!(out, b"archive\nphotos\ntank-media\n");
        out.clear();
        list_targets(&cfg, true, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let rows: Vec<_> = text
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(
            rows,
            [
                "TARGET NAS TYPE RESOURCE ACTIONS",
                "archive diskstation Synology volume /volume2 unlock only",
                "photos diskstation Synology shared folder Family Photos lock, unlock",
                "tank-media home TrueNAS dataset tank/media lock, unlock",
            ]
        );
    }

    #[test]
    fn mixed_config_keeps_truenas_defaults_and_rejects_volume_lock_before_keepass() {
        let cfg: config::Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        assert_eq!(cfg.nas["home"].backend, config::Backend::TrueNas);
        assert!(matches!(
            cfg.targets["tank-media"].kind,
            TargetKind::Dataset(_)
        ));
        let TargetKind::Volume(ref volume) = cfg.targets["archive"].kind else {
            panic!("expected Synology volume");
        };
        assert_eq!(volume.unlock_field, "Password");
        let error = run_target(&cfg, "archive", Action::Lock).unwrap_err();
        assert!(error.to_string().contains("does not support locking"));
    }

    #[test]
    fn invalid_synology_targets_fail_before_keepass() {
        let config = r#"
            [keepass]
            path = "unused.kdbx"
            [nas.dsm]
            backend = "synology"
            host = "https://nas.example:5001"
            auth_entry = "DSM Login"
            [volume.archive]
            nas = "dsm"
            volume_path = "/volume1"
            unlock_mode = "vault"
        "#;
        for (from, to, expected) in [
            ("/volume1", "/volume1/share", "volume_path"),
            ("vault", "recovery_key", "unlock_entry"),
            ("vault", "vault_password", "unlock_entry"),
            ("synology", "truenas", "backend"),
            (
                "[nas.dsm]",
                "[nas.dsm]\nauth_method = \"api_key\"",
                "basic auth",
            ),
            ("[nas.dsm]", "[nas.dsm]\nprotocol = \"rest\"", "transport"),
            (
                "[volume.archive]",
                "[volume.archive]\nunlock_entry = \"key\"",
                "vault mode",
            ),
        ] {
            let error = toml::from_str::<config::Config>(&config.replace(from, to)).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
