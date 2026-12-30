# naslock

Use KeePass to lock and unlock TrueNAS datasets and Synology encrypted shared
folders. You can also unlock a whole Synology encrypted volume.

## Choose a target

A **NAS** defines the connection and login. A **target** names the storage
resource that a command acts on. Choose exactly one resource per target.

| Resource | Setting | `unlock` | `lock` |
| --- | --- | --- | --- |
| TrueNAS / FreeNAS dataset | `dataset = "tank/media"` | Unlock the ZFS dataset | Lock the dataset |
| Synology encrypted shared folder | `shared_folder = "Family Photos"` | Mount the folder | Unmount the folder |
| Synology encrypted volume | `volume_path = "/volume2"` | Ask Storage Manager to unlock the volume | Unavailable |

On TrueNAS, specify the dataset behind the share. Locking it affects all
shares that use that dataset. On Synology, choose **shared folder** to control
one encrypted folder while the rest of its volume stays available. A volume
can contain multiple shared folders and packages.

```bash
naslock list
naslock list --details
naslock unlock photos
naslock lock photos
```

`list` prints one target name per line. Add `--details` to see each NAS,
resource and supported actions. Both forms work offline without opening KeePass.

## Config

Default config location:

- macOS: `~/Library/Application Support/naslock/config.toml`
- Linux: `~/.config/naslock/config.toml`
- Windows: `%APPDATA%\\naslock\\config.toml`

naslock looks for a configuration in this order. It uses the first match.

1. The path supplied with `--config`
2. The path in `NASLOCK_CONFIG`
3. `.naslock.conf` in the current directory
4. The default location for your operating system

Use `-v` / `--verbose` to print the selected config path while it is loaded.

### Example with a Synology shared folder

```toml
[keepass]
path = "/path/to/passwords.kdbx"

[nas.diskstation]
backend = "synology"
host = "https://nas.example:5001"
auth_entry = "DSM Login"
# prompt_otp = true

[target.photos]
nas = "diskstation"
shared_folder = "Family Photos"
unlock_entry = "Photos key"
# unlock_field = "Password"
```

Use the name after `target.` on the command line. In this example,
`naslock unlock photos` mounts **Family Photos**. Copy the exact folder name
from **Control Panel → Shared Folder**, without a volume path or subdirectory.

- Store the DSM account in the `UserName` and `Password` fields of **DSM Login**.
  The account needs permission to manage the folder. Enable `prompt_otp` for
  a one-time code. Use HTTPS with certificate verification enabled.
- Store the folder's **encryption passphrase** in the `Password` field of
  **Photos key**. Use `unlock_field` for a custom field. Keep the secrets
  in KeePass and put only entry titles or UUIDs in the configuration.
- `naslock lock photos` needs only the DSM login. It checks whether DSM can
  unmount the folder and asks for confirmation if services may pause.
  If DSM blocks the operation or requires further review, check Control Panel.

naslock checks the folder's encryption and mount state before and after a
change. It skips a request if the folder is already in the requested state.
It does not enable or remove encryption. See Synology's
[guide to encrypted shared folders](https://kb.synology.com/en-global/DSM/help/DSM/AdminCenter/file_share_key_manager).

See [config.example.toml](config.example.toml) for all three target types.
Existing `[volume.name]` and `[volumes.name]` entries still work alongside
`[target.name]`. Use unique names across sections. A NAS without a `backend`
setting defaults to `truenas`.

### Synology encrypted volumes

For a [model that supports volume encryption](https://kb.synology.com/en-us/DSM/tutorial/Which_models_support_encrypted_volumes)
running DSM 7.2 or later, add a separate target to the same configuration.
The DSM account needs permission to unlock the volume in Storage Manager.

```toml
[target.archive]
nas = "diskstation"
volume_path = "/volume2"
unlock_mode = "recovery_key"
unlock_entry = "Volume 2 recovery key"
# vault_entry = "Current DSM vault"
```

Run `naslock unlock archive` with one of the following methods.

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

DSM normally unlocks encrypted volumes at startup when the key vault is
available. [DSM can start with a locked volume](https://global.download.synology.com/download/Document/Software/WhitePaper/Package/StorageManager/All/enu/Synology_Volume_Encryption_White_Paper_enu.pdf#page=9).
Files and packages on that volume stay unavailable until you unlock it.

Storage Manager has no corresponding on-demand volume lock.
`naslock lock archive` exits before prompting or connecting. A volume unlock
may still be in progress when DSM accepts it. Check Storage Manager after
an unlock or a connection failure.

Both Synology target types use the [DSM login API](https://kb.synology.com/en-us/DG/DSM_Login_Web_API_Guide/3).
The internal folder (`SYNO.Core.Share`, `SYNO.Core.Share.Crypto`) and volume
(`SYNO.Storage.CGI.Volume`) interfaces can change with DSM updates. naslock
does not retry a failed DSM operation automatically.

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
