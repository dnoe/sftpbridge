# sftpbridge

Zero-CGO MIT-licensed CLI and container agent that polls SFTP servers on your own network or cron schedule and forwards new files over HTTPS (with strict SSH `known_hosts` verification, atomic `0600` watermarks, and zero CLI secret flags).

Designed for pipelines feeding document intake APIs such as [record88.dev](https://record88.dev), [x12hook.dev](https://x12hook.dev), [zughook.dev](https://zughook.dev), or any custom HTTPS webhook/parse endpoint—while keeping private SSH keys, passwords, and legacy SHA-1 `ssh-rsa` bank connections completely inside your own VPC or host.

## Security Model

- **Strict SSH host-key verification:** `--known-hosts` is required; there is no `--insecure` bypass flag.
- **No secret CLI flags:** `--password` and `--api-key` CLI flags are explicitly rejected so credentials cannot leak via `/proc/<pid>/cmdline` or `ps aux`. Pass secrets exclusively via environment variables (`SFTPBRIDGE_API_KEY`, `SFTPBRIDGE_PASSWORD`), `*_FILE` paths (`SFTPBRIDGE_API_KEY_FILE`, `SFTPBRIDGE_PASSWORD_FILE`), or an SSH private key file (`--key-file`).
- **Crash-safe watermarks:** Processed `(path, size, mod_time_unix, sha256)` entries are written to `--watermark-file` using `0600` permissions via atomic `temp-file + fsync + rename`.
- **Hostile-server guards:** Single-segment filenames are sanitized (rejecting empty names, `>255` UTF-8 bytes, invalid UTF-8, `/`, `\`, control characters, Unicode Bidi overrides, `.`, and `..`), symlinks and directories are skipped, reads are bounded by `--max-file-bytes` (`16 MiB` default), and each poll is capped by `--max-files-per-poll`.

## Installation

```bash
go install github.com/dnoe/sftpbridge/cmd/sftpbridge@latest
```

## Quick Start

Populate `known_hosts` out of band (for example with `ssh-keyscan -p 22 sftp.bank.example > ~/.ssh/sftp_known_hosts`) and run a single cron pass:

```bash
export SFTPBRIDGE_API_KEY="r88_live_..."
sftpbridge \
  --host sftp.bank.example \
  --user statements \
  --remote-dir /outbound \
  --glob "*.bai2" \
  --key-file ~/.ssh/id_ed25519 \
  --known-hosts ~/.ssh/sftp_known_hosts \
  --watermark-file /var/lib/sftpbridge/watermarks.json \
  --dest-url https://record88.dev/v1/parse \
  --once
```

Or run continuously in Docker / daemon mode:

```bash
docker run --rm \
  -e SFTPBRIDGE_API_KEY_FILE=/run/secrets/api_key \
  -e SFTPBRIDGE_PASSWORD_FILE=/run/secrets/sftp_password \
  -v "$PWD/known_hosts:/etc/sftpbridge/known_hosts:ro" \
  -v "$PWD/state:/state" \
  ghcr.io/dnoe/sftpbridge:latest \
  --host sftp.trading-partner.example \
  --user edi_out \
  --remote-dir /out \
  --glob "*.x12" \
  --known-hosts /etc/sftpbridge/known_hosts \
  --watermark-file /state/watermarks.json \
  --dest-url https://api.x12hook.dev/v1/parse \
  --daemon --interval 5m
```

For legacy servers that still require SHA-1 `ssh-rsa` host/user algorithms, pass `--allow-legacy-sha1-rsa`.
