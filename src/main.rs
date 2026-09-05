mod config;
mod keepass_store;
mod truenas;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use keepass_store::{ensure_non_empty, require_entry, required_field};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "naslock",
    version,
    about = "Unlock or lock TrueNAS datasets using KeePass"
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
    Unlock {
        volume: String,
    },
    Lock {
        volume: String,
    },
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
        Command::Unlock { volume } => unlock_volume(&cfg, &volume),
        Command::Lock { volume } => lock_volume(&cfg, &volume),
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

fn unlock_volume(cfg: &config::Config, volume_name: &str) -> Result<()> {
    let volume = cfg
        .volume
        .get(volume_name)
        .with_context(|| format!("unknown volume '{}'", volume_name))?;
    let nas = cfg
        .nas
        .get(&volume.nas)
        .with_context(|| format!("unknown NAS '{}'", volume.nas))?;

    let master_password = Zeroizing::new(rpassword::prompt_password("KeePass password: ")?);

    let store = keepass_store::KeePassStore::open(
        &cfg.keepass.path,
        cfg.keepass.key_file.as_deref(),
        master_password.as_str(),
    )?;

    let stored_auth = load_auth(&store, nas)?;
    let unlock_entry = require_entry(&store, &volume.unlock_entry)?;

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

fn lock_volume(cfg: &config::Config, volume_name: &str) -> Result<()> {
    let volume = cfg
        .volume
        .get(volume_name)
        .with_context(|| format!("unknown volume '{}'", volume_name))?;
    let nas = cfg
        .nas
        .get(&volume.nas)
        .with_context(|| format!("unknown NAS '{}'", volume.nas))?;

    let master_password = Zeroizing::new(rpassword::prompt_password("KeePass password: ")?);

    let store = keepass_store::KeePassStore::open(
        &cfg.keepass.path,
        cfg.keepass.key_file.as_deref(),
        master_password.as_str(),
    )?;

    let stored_auth = load_auth(&store, nas)?;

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
