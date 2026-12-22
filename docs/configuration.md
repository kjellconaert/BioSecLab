# Configuration and Operations

This guide covers runtime settings, database migrations, and backup and restore. For packaging details across platforms, see [Packaging and local operations](packaging.md).

## Configuration

Settings load from environment variables prefixed with `BIOSECLAB_` and an optional `.env` file. See [`.env.example`](../.env.example) for all non-secret values. Key options:

| Variable | Default | Purpose |
|---|---|---|
| `BIOSECLAB_API_HOST` | `127.0.0.1` | Loopback bind address. Non-loopback values are rejected in v0.1. |
| `BIOSECLAB_API_PORT` | `8000` | Bind port. |
| `BIOSECLAB_DATABASE_URL` | `sqlite:///./data/bioseclab.sqlite3` | SQLAlchemy database URL. |
| `BIOSECLAB_DATA_DIR` | `./data` | Local data directory. |
| `BIOSECLAB_AUTO_MIGRATE` | `true` | Apply database migrations on startup. |
| `BIOSECLAB_EXECUTION_MODE` | `local` | `local` (weak isolation) or `podman` (rootless containers). |
| `BIOSECLAB_EXECUTION_ALLOWED_EXECUTABLES` | empty | Comma-separated executables allowed for the local backend. |
| `BIOSECLAB_EXECUTION_ALLOWED_IMAGES` | empty | Comma-separated digest-pinned images allowed for the Podman backend. |
| `BIOSECLAB_INTAKE_MAX_BYTES` | `104857600` | Maximum artifact intake size. |
| `BIOSECLAB_GATE_POLICY_DIR` | empty | Directory of local versioned JSON policies. |
| `BIOSECLAB_GATE_SIGNING_CERTIFICATE_PATH` | empty | Signer certificate path. |
| `BIOSECLAB_GATE_SIGNING_PRIVATE_KEY_PATH` | empty | Signer private key path (kept outside the database). |

Do not store secrets or private keys in `.env`, logs, reports, the database, exports, or evidence. `.env` and local data files are gitignored.

External validators and signing tools are optional. On Windows, OpenSSL is found in standard install locations; elsewhere set `BIOSECLAB_GATE_SIGNING_EXECUTABLE` to the full path of the OpenSSL executable when it is not on `PATH`. See [Airgap Scientific Gate](gate.md) for trust-root settings.

## Database and migrations

```bash
uv run bioseclab db upgrade
# or: uv run alembic upgrade head
```

Alembic scripts live in `migrations/` and are also bundled in the built wheel.

## Backup and restore

```bash
uv run bioseclab admin backup --output /path/to/bioseclab-backup.tar.gz
uv run bioseclab admin restore /path/to/bioseclab-backup.tar.gz --target-data-dir ./data-restored
```

Backups include a transactional SQLite snapshot, the data directory, and a SHA-256 manifest. Operations on the built-in per-user data directories are described in `README-WINDOWS.txt` (Windows), `packaging/macos/README-MACOS.txt` (macOS), and [Packaging and local operations](packaging.md).
