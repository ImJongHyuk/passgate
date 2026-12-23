# passgate

Capability proxy and 2-of-2 lease gateway for AI coding agents.

Upstream API keys stay inside `passgate-server` RAM and never enter an agent's
environment. Devices authenticate lease requests with hybrid P-256 ECDSA +
ML-DSA-65 (FIPS 204) signatures, humans approve time-limited leases (24 hours by
default) with a WebAuthn Passkey, and coordinators attenuate narrow short-lived
HMAC-SHA3-256 Macaroons offline for individual workers.

## Crates
- `passgate-core`: HMAC-SHA3-256 Macaroons, monotonic caveats (`exp`, `target`, `model`, `max_req`), P-256 + ML-DSA-65 hybrid signatures.
- `passgate-server`: Axum capability proxy, physical dual-listener split (`--listen` vs `--public-listen`), WebAuthn Passkey `/register` + `/approve` UI, sliding-window rate limit, strict security headers, atomic `0600` `--state-file` persistence, TCP and Unix socket listeners.
- `passgate-cli`: `passgate` CLI (`keygen`, `request`, `attenuate`, `inspect`, `revoke`, `action`, `answer`).

## Dual-Listener Security Architecture
Pass `--public-listen 127.0.0.1:8788` to physically isolate human approval traffic from internal proxy/admin routes:
- **Internal listener** (`--listen 127.0.0.1:8787` + `--unix-socket`): `/proxy/*`, `/v1/lease/{request,poll,revoke}`, `/v1/admin/approve/*`, `/healthz`.
- **Approval-only listener** (`--public-listen 127.0.0.1:8788`): `/approve/{id}`, `/v1/passkey/approve/*`, `/v1/passkey/deny/*` only (64 KiB body cap, rate limit, `CSP`/`X-Frame-Options: DENY`/`Referrer-Policy: no-referrer`/`Cache-Control: no-store`). `/register` is disabled (`404`) unless `--enable-register` is explicitly set during initial Passkey onboarding.

## Approved Actions

With `--page-url` and `--actions-file` a person approves one exact operation (copy one image to a new tag, or apply one Kubernetes manifest) with a Passkey, and passgate runs it once itself. No cloud credential is handed out. The request and the answer travel as a link and a code in a chat, so the host needs no public listener. Leases can use the same page. See [docs/approved-actions.md](docs/approved-actions.md).

## External VPS Deployment (Zero Inbound to Workstations)
See `deploy/vps/`:
- `Caddyfile.example`: Automatic Let's Encrypt HTTPS + strict route allowlist (`/v1/admin/*` and `/v1/lease/revoke` return `404` externally; manage via SSH loopback only).
- `install-vps.sh`: Hardened systemd + locked `passgate` user + Caddy + UFW installer for Ubuntu/Debian (ARM64 or x86_64, e.g., Oracle Cloud Always Free ARM VM).
- `Dockerfile` & `fly.toml.example`: Minimal container deployment (256 MB RAM).

## Lease Length and Renewal
- Every approved lease is cut to `--max-lease-ttl-secs` (`PASSGATE_MAX_LEASE_TTL_SECS`, default `86400`). The approval page shows the length the approval grants, not the length that was asked for.
- Set `PASSGATE_ROOT_KEY_HEX` (32 bytes, hex). Without it the server makes a new root key at every start and a restart ends every lease. `deploy/vps/install-vps.sh` writes one into `secrets.env` on first install.
- `contrib/macos/`: approve leases from a Mac with Touch ID (admin token in a sops file opened by a Secure Enclave age identity) and get a reminder before a weekly lease ends.

## Quick Test
```bash
cargo test --workspace
```
