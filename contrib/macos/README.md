# Touch ID lease approval on macOS

These scripts let a person approve passgate leases from a Mac with Touch ID, and remind them
before a lease runs out. The agent host keeps working while the Mac sleeps, as long as someone
approves a new lease before the old one ends. Nothing here approves a lease on its own.

| File | What it does |
| --- | --- |
| `passgate-admin` | Asks the agent host for a lease, then approves that same request with the admin token. The token lives in a sops file that a Secure Enclave age identity opens, so every approval needs Touch ID. Also `plan`, `status`, `approve` and `revoke`. |
| `passgate-lease-watch` | Reads the lease state every 10 minutes and shows a "Renew" dialog when it is close to ending. It stays quiet while the lid is closed or the screen is locked. |
| `local.passgate-lease-watch.plist.example` | The launchd agent that runs the watcher. |

## Weekly leases

By default `passgate-admin lease` asks for a lease that ends on Monday at 18:00 local time, at
least two days ahead. Renew it on Sunday and the agent runs all week. If Sunday is missed, there
is still Monday daytime. The watcher's dialog first appears on Sunday at 00:00.

| Renewed on | Lease ends | Length |
| --- | --- | --- |
| Sunday | the Monday 8 days later, 18:00 | 7.75 to 8.75 days |
| Monday before 18:00 | the Monday 7 days later, 18:00 | 7 to 7.75 days |
| Saturday before 18:00 | the Monday 2 days later, 18:00; the dialog asks again on Sunday | 2 to 2.75 days |
| Saturday from 18:00 | the Monday 9 days later, 18:00 | 8.75 to 9 days |

The server cuts every lease to `--max-lease-ttl-secs` (`PASSGATE_MAX_LEASE_TTL_SECS`), which
defaults to 86400 seconds. Set it to 777600 (9 days) for weekly leases. When the server cuts a
lease, `passgate-admin` prints `LEASE_CLAMPED` and the watcher says so.

Change the anchor with `PASSGATE_LEASE_ANCHOR` ("1 18:00" is Monday 18:00, 7 is Sunday) and
`PASSGATE_LEASE_MIN_AHEAD`, or ask for a fixed length with `PASSGATE_LEASE_TTL`.

## Why a longer lease is acceptable

A lease Macaroon only works through the passgate proxy, so a token copied off the agent host
is useless unless the proxy is reachable too. Keep the proxy on loopback or a private network.
`passgate-admin revoke <jti>` ends a lease at once, and the revocation survives restarts when
the server has a `--state-file`. The `jti` is on the `LEASE_OK` line in the watcher log. What
remains is the window between an agent host compromise and the revocation, so also set a spend
limit with the upstream provider.

Set `PASSGATE_ROOT_KEY_HEX`. Without it the server makes a new root key at every start, and a
restart ends every lease.

## Setup

1. On the agent host: install the `passgate` CLI in `~/.local/bin` and create a device key
   (`passgate keygen`). Register its public key in the server's `--devices-file`.
2. On the Mac: create a Secure Enclave age identity (for example with `age-plugin-enclave`) and
   an offline backup identity. Put `PASSGATE_ADMIN_TOKEN=...` in a sops file encrypted to both.
3. Copy `passgate-admin` and `passgate-lease-watch` to `~/.local/bin`, and write
   `~/.config/passgate/admin.env`:

   ```sh
   PASSGATE_AGENT_SSH_HOST=agent-host
   ```

   The other settings are listed at the top of `passgate-admin`.
4. Check without Touch ID: `passgate-admin plan`, `passgate-admin status`,
   `passgate-lease-watch --dry-run --force`.
5. Get the first lease: `passgate-admin lease`.
6. Install the launchd agent from the example plist.

The agent reads its lease from `~/.local/state/passgate/<target>.tok` on the agent host, for
example through an identity command that prints that file.

## Requirements

macOS with Touch ID, `ssh` access to the agent and admin hosts, `sops`, an age plugin for a
Secure Enclave identity, and `python3`. The agent host needs `bash`, `curl` and `python3`.
