mod config;
mod keepass_store;
mod synology;
mod truenas;

#[cfg(test)]
mod test_http;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use config::{Backend, SynologyMode, VolumeTarget};
use keepass_store::{ensure_non_empty, require_entry, required_field};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "naslock",
    version,
    about = "Unlock Synology volumes or unlock and lock TrueNAS datasets using KeePass"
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
    /// List configured volumes.
    List,
    /// Unlock a TrueNAS dataset or Synology encrypted volume.
    Unlock { volume: String },
    /// Lock a TrueNAS dataset.
    Lock { volume: String },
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
        Command::List => list_volumes(&cfg),
        Command::Unlock { volume } => run_volume(&cfg, &volume, Action::Unlock),
        Command::Lock { volume } => run_volume(&cfg, &volume, Action::Lock),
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

fn list_volumes(cfg: &config::Config) -> Result<()> {
    let mut names: Vec<_> = cfg.volume.keys().collect();
    names.sort_unstable();

    for name in names {
        println!("{}", name);
    }

    Ok(())
}

enum Action {
    Unlock,
    Lock,
}

fn run_volume(cfg: &config::Config, volume_name: &str, action: Action) -> Result<()> {
    let volume = cfg
        .volume
        .get(volume_name)
        .with_context(|| format!("unknown volume '{}'", volume_name))?;
    let nas = cfg
        .nas
        .get(&volume.nas)
        .with_context(|| format!("unknown NAS '{}'", volume.nas))?;

    match (nas.backend, &volume.target) {
        (Backend::TrueNas, VolumeTarget::TrueNas(dataset)) => {
            ensure!(!nas.prompt_otp, "prompt_otp is only supported for Synology");
            let store = open_store(cfg)?;
            let auth = load_auth(&store, nas)?;
            match action {
                Action::Unlock => unlock_dataset(dataset, nas, &store, &auth),
                Action::Lock => lock_dataset(dataset, nas, &auth),
            }
        }
        (Backend::Synology, VolumeTarget::Synology(volume)) => match action {
            Action::Unlock => unlock_synology(cfg, volume, nas),
            Action::Lock => {
                bail!("Synology DSM does not support locking an encrypted volume on demand")
            }
        },
        (Backend::Synology, _) => bail!("expected volume_path for a Synology NAS"),
        (Backend::TrueNas, _) => bail!("volume_path requires backend = \"synology\" on the NAS"),
    }
}

fn open_store(cfg: &config::Config) -> Result<keepass_store::KeePassStore> {
    let master_password = Zeroizing::new(rpassword::prompt_password("KeePass password: ")?);
    keepass_store::KeePassStore::open(
        &cfg.keepass.path,
        cfg.keepass.key_file.as_deref(),
        master_password.as_str(),
    )
}

fn unlock_synology(
    cfg: &config::Config,
    volume: &config::SynologyVolume,
    nas: &config::NasConfig,
) -> Result<()> {
    volume.validate(nas)?;
    let dsm = synology::Dsm::new(&nas.host, nas.skip_tls_verify)?;
    let store = open_store(cfg)?;
    let StoredAuth::Basic { username, password } = load_auth(&store, nas)? else {
        bail!("Synology requires basic auth with a DSM account");
    };
    let read_secret = |entry: &str, field: &str| -> Result<Zeroizing<String>> {
        let value = required_field(require_entry(&store, entry)?, field, entry)?;
        ensure_non_empty(value.as_str(), "DSM volume secret")?;
        Ok(value)
    };
    let key = volume
        .unlock_entry
        .as_deref()
        .map(|entry| read_secret(entry, &volume.unlock_field))
        .transpose()?;
    let vault_password = volume
        .vault_entry
        .as_deref()
        .map(|entry| read_secret(entry, &volume.vault_field))
        .transpose()?;
    let method = match volume.unlock_mode {
        SynologyMode::Vault => synology::Unlock::Vault,
        SynologyMode::RecoveryKey => {
            synology::Unlock::RecoveryKey(key.as_ref().context("missing recovery key")?)
        }
        SynologyMode::VaultPassword => {
            synology::Unlock::VaultPassword(key.as_ref().context("missing vault password")?)
        }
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
    dsm.unlock(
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
    volume: &config::DatasetConfig,
    nas: &config::NasConfig,
    store: &keepass_store::KeePassStore,
    stored_auth: &StoredAuth,
) -> Result<()> {
    let unlock_entry = require_entry(store, &volume.unlock_entry)?;

    let unlock_secret_value =
        required_field(unlock_entry, &volume.unlock_field, &volume.unlock_entry)?;
    ensure_non_empty(unlock_secret_value.as_str(), "unlock secret")?;

    let unlock_secret = match volume.unlock_mode {
        config::UnlockMode::Passphrase => {
            truenas::UnlockSecret::Passphrase(unlock_secret_value.as_str())
        }
        config::UnlockMode::Key => truenas::UnlockSecret::Key(unlock_secret_value.as_str()),
    };

    let client = truenas::build_client(nas.skip_tls_verify)?;
    let base_url = truenas::parse_base_url(&nas.host)?;

    let options = truenas::UnlockOptions {
        recursive: volume.recursive,
        force: volume.force,
        toggle_attachments: volume.toggle_attachments,
    };

    let result = truenas::unlock_dataset(
        &client,
        &base_url,
        stored_auth.as_auth(),
        &volume.dataset,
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
    volume: &config::DatasetConfig,
    nas: &config::NasConfig,
    stored_auth: &StoredAuth,
) -> Result<()> {
    let client = truenas::build_client(nas.skip_tls_verify)?;
    let base_url = truenas::parse_base_url(&nas.host)?;

    let result = truenas::lock_dataset(
        &client,
        &base_url,
        stored_auth.as_auth(),
        &volume.dataset,
        volume.lock_force_umount,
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
        println!("locked dataset: {}", volume.dataset);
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

fn load_auth(store: &keepass_store::KeePassStore, nas: &config::NasConfig) -> Result<StoredAuth> {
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
    fn mixed_config_keeps_truenas_defaults_and_rejects_dsm_lock_before_keepass() {
        let cfg: config::Config = toml::from_str(include_str!("../config.example.toml")).unwrap();
        assert_eq!(cfg.nas["home"].backend, Backend::TrueNas);
        assert!(matches!(
            cfg.volume["tank-media"].target,
            VolumeTarget::TrueNas(_)
        ));
        let VolumeTarget::Synology(ref volume) = cfg.volume["archive"].target else {
            panic!("expected Synology volume");
        };
        volume.validate(&cfg.nas["diskstation"]).unwrap();
        assert_eq!(volume.unlock_field, "Password");
        let error = run_volume(&cfg, "archive", Action::Lock).unwrap_err();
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
            let cfg: config::Config = toml::from_str(&config.replace(from, to)).unwrap();
            let error = run_volume(&cfg, "archive", Action::Unlock).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
