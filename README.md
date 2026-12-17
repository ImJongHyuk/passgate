# passgate

Capability proxy and 2-of-2 lease gateway for AI coding agents.

Upstream API keys stay inside `passgate-server` RAM and never enter an agent's
environment. Devices authenticate lease requests with hybrid P-256 ECDSA +
ML-DSA-65 (FIPS 204) signatures, humans approve 24-hour leases with a WebAuthn
Passkey, and coordinators attenuate narrow short-lived HMAC-SHA3-256 Macaroons
offline for individual workers.

## Crates
- `passgate-core`: HMAC-SHA3-256 Macaroons, monotonic caveats (`exp`, `target`, `model`, `max_req`), P-256 + ML-DSA-65 hybrid signatures.
- `passgate-server`: Axum reverse proxy, WebAuthn Passkey approval UI, instant `jti` revocation, TCP and Unix socket listeners.
- `passgate-cli`: `passgate` CLI (`keygen`, `request`, `attenuate`, `inspect`, `revoke`).

## Quick Test
```bash
cargo test --workspace
```
