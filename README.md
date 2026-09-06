# naslock

Unlock and lock TrueNAS/FreeNAS encrypted datasets using secrets stored in a KeePass database.

## Overview

`naslock` is a small CLI that:

1. Prompts for your KeePass master password.
2. Opens the KeePass database and reads:
   - NAS auth credentials (username/password or API key).
   - Dataset unlock secret (passphrase or key).
3. Calls the appropriate TrueNAS API transport to unlock or lock a dataset.

## Config

Default config location:

- macOS: `~/Library/Application Support/naslock/config.toml`
- Linux: `~/.config/naslock/config.toml`
- Windows: `%APPDATA%\\naslock\\config.toml`

Override with `NASLOCK_CONFIG` or `--config`. If `.naslock.conf` exists in the current directory, it takes precedence.

Use `-v` / `--verbose` to print the selected config path while it is loaded.

See `config.example.toml` for a full example.

### Transport selection

Each `[nas]` entry can choose its API transport:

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
