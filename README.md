# naslock

Use KeePass to unlock Synology DSM encrypted volumes and to unlock or lock
TrueNAS/FreeNAS encrypted datasets.

`naslock list` shows the volumes in your configuration. For an unlock or lock,
`naslock` prompts for your KeePass master password, reads the credentials for
the selected NAS, and sends the request to that NAS.

## Config

Default config location:

- macOS: `~/Library/Application Support/naslock/config.toml`
- Linux: `~/.config/naslock/config.toml`
- Windows: `%APPDATA%\\naslock\\config.toml`

Override with `NASLOCK_CONFIG` or `--config`. If `.naslock.conf` exists in the current directory, it takes precedence.

Use `-v` / `--verbose` to print the selected config path while it is loaded.

See [config.example.toml](config.example.toml) for a configuration with both
NAS types. Existing entries default to `backend = "truenas"`.

### Synology encrypted volumes

Use a [model that supports volume encryption](https://kb.synology.com/en-us/DSM/tutorial/Which_models_support_encrypted_volumes)
with DSM 7.2 or later. Add the NAS and volume to your naslock configuration.

```toml
[nas.diskstation]
backend = "synology"
host = "https://nas.example:5001"
auth_entry = "DSM Login"
# prompt_otp = true

[volume.archive]
nas = "diskstation"
volume_path = "/volume2"
unlock_mode = "recovery_key"
unlock_entry = "Volume 2 recovery key"
# vault_entry = "Current DSM vault"
```

Run `naslock unlock archive`. Use a DSM account with permission to unlock the
volume in Storage Manager. The login entry supplies `UserName` and `Password`.
Set `prompt_otp = true` to enter a one-time code at login. Keep TLS verification
enabled and specify the HTTPS port used by DSM.

Use a whole volume path such as `/volume2`. Encrypted shared folders use a
different interface. Keep all secrets in KeePass. The `auth_entry`,
`unlock_entry`, and `vault_entry` settings contain only entry titles or UUIDs.

| `unlock_mode` | What to put in KeePass |
| --- | --- |
| `recovery_key` | In the entry named by `unlock_entry`, store the text of the downloaded `.rkey` file. Leave it encoded. naslock uploads it from memory. |
| `vault_password` | Store the volume's original vault password in the entry named by `unlock_entry`. This requires [DSM 7.3 or later and a compatible key vault](https://kb.synology.com/en-us/DSM/tutorial/How_to_upgrade_encryption_key_vault). |
| `vault` | Omit `unlock_entry` and `vault_entry`. Ask DSM to use its connected key vault, for example after a remote vault becomes reachable again. |

If Storage Manager also asks for the **current DSM vault password** to repair
the vault, set `vault_entry` for that password. It can differ from the original
password. If both are the same, set both entries to the same selector.
`unlock_field` and `vault_field` each default to `Password`. See Synology's
[manual unlock procedure](https://kb.synology.com/en-us/DSM/help/DSM/StorageManager/volume_create_volume?version=7).

**Limitations.** DSM Storage Manager has no corresponding on-demand volume lock.
`naslock lock archive` exits before prompting or connecting. The DSM backend
uses the [DSM login API](https://kb.synology.com/en-us/DG/DSM_Login_Web_API_Guide/3)
and Storage Manager's internal `SYNO.Storage.CGI.Volume` v1 interface. The
latter can change with DSM updates. An accepted request may still be in progress.
Check the volume in Storage Manager after an unlock or a connection failure.
naslock never retries an unlock with another method.

### TrueNAS transport selection

Choose the API transport in each TrueNAS `[nas]` entry.

```toml
# Defaults shown
protocol = "auto"                 # auto | websocket | rest
rest_schema = "auto"              # auto | current | legacy (REST only)
websocket_api_version = "current" # or an endpoint pin such as "v26.0"
```

`protocol = "auto"` is the default. It probes the versioned JSON-RPC WebSocket
endpoint at `/api/current` first and negotiates TrueNAS's current WebSocket
job mode with `core.set_options`. If the WebSocket connection cannot be
established, it safely falls back to REST before any unlock or lock request is
sent. It never retries a mutating operation across transports after a socket
has connected, except for an explicit JSON-RPC `-32602 Invalid params`
validation rejection, which occurs before a job is created. A timeout or
connection failure can leave the job running and is never retried.

Use `protocol = "websocket"` to require JSON-RPC over WebSocket, or
`protocol = "rest"` for a legacy appliance. `rest_schema = "auto"` tries the
new REST wrapper first and falls back only after an explicit validation error;
use `current` or `legacy` to pin that behavior for a known appliance.

`websocket_api_version` pins only the WebSocket endpoint path. Keep `current`
for seamless upgrades; a version pin is an advanced escape hatch, not the
normal way to select a transport.

### KeePass entry selectors

Entries are referenced by **title** or **UUID**:

- Title (default): `NAS Login`
- UUID: `uuid:3d6f0b0c-6f7a-4c72-9d1b-badbeefcafe0`
- Force title: `title:NAS Login`

## Usage

```bash
naslock list
naslock unlock archive
naslock -v unlock tank-media
naslock lock tank-media
```

## Install

### macOS / Linux

```bash
curl -fsSL https://raw.githubusercontent.com/miracle2k/naslock/main/install.sh | sh
```

### Windows (PowerShell)

```powershell
iwr https://raw.githubusercontent.com/miracle2k/naslock/main/install.ps1 -useb | iex
```

### Manual

Download the latest release asset for your platform and verify its `.sha256` checksum.

## TrueNAS API compatibility

naslock supports both API generations:

- **Legacy REST v2**: `POST /api/v2.0/pool/dataset/{unlock,lock}`. Newer REST
  schemas use `options`; older schemas use `unlock_options` / `lock_options`.
- **Versioned JSON-RPC WebSocket**: `/api/current`, using
  `pool.dataset.unlock` and `pool.dataset.lock`. This is the required transport
  in TrueNAS 26, where REST was removed.

TrueNAS introduced the versioned WebSocket API and deprecated REST in 25.04;
REST was removed in 26. In auto mode, capability detection—not a brittle server
version comparison—selects the transport, so an appliance can move from 25.x
to 26 without changing its naslock configuration.

Basic authentication uses `auth.login_ex` on the WebSocket API, with a legacy
password-auth fallback for transitional servers. API-key authentication uses
`auth.login_with_api_key`, which remains compatible through TrueNAS 26 (it is
deprecated upstream for a later release). Use HTTPS/WSS for credentials;
`skip_tls_verify` applies to both transports and should be used only for
deliberately trusted self-signed systems.

References: [TrueNAS JSON-RPC API](https://api.truenas.com/v26.0/jsonrpc.html),
[pool.dataset.unlock](https://api.truenas.com/v26.0/api_methods_pool.dataset.unlock.html),
and [TrueNAS REST deprecation](https://www.truenas.com/docs/scale/26/gettingstarted/deprecations/).

## Build

```bash
cargo build --release
```

The resulting binary will be at `target/release/naslock`.
