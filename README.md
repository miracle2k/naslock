# naslock

Unlock and lock TrueNAS/FreeNAS encrypted datasets using secrets stored in a KeePass database.

## Overview

`naslock` is a small CLI that:

1. Prompts for your KeePass master password.
2. Opens the KeePass database and reads:
   - NAS auth credentials (username/password or API key).
   - Dataset unlock secret (passphrase or key).
3. Calls the TrueNAS REST API to unlock or lock a dataset.

## Config

Default config location:

- macOS: `~/Library/Application Support/naslock/config.toml`
- Linux: `~/.config/naslock/config.toml`
- Windows: `%APPDATA%\\naslock\\config.toml`

Override with `NASLOCK_CONFIG` or `--config`. If `.naslock.conf` exists in the current directory, it takes precedence.

Use `-v` / `--verbose` to print the selected config path while it is loaded.

See `config.example.toml` for a full example.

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

## TrueNAS API notes

This uses the REST v2.0 endpoints:

```
POST /api/v2.0/pool/dataset/unlock
POST /api/v2.0/pool/dataset/lock
```

Newer TrueNAS REST schemas, including the 25.10 API, use `options` instead of
the legacy `unlock_options` / `lock_options` wrapper names. naslock sends the
current schema first and makes one safe fallback to the legacy schema only when the
server rejects `options` as an unexpected attribute (HTTP 400). A validation
rejection occurs before the unlock or lock job is accepted, so this does not
blindly retry a potentially running job.

The REST API was deprecated in TrueNAS 25.04 and removed in TrueNAS 26. This
compatibility layer supports legacy and current REST schemas through 25.10; a
future WebSocket JSON-RPC transport is required for TrueNAS 26 and later.

## Build

```bash
cargo build --release
```

The resulting binary will be at `target/release/naslock`.
