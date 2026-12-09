# fail2trap

A memory-safe SSH honeypot terminator written in Go. Banned attackers are not
dropped: fail2ban redirects them to a fake machine. The trap presents the
**real** SSH host key without ever holding its private key, then proxies the
session to a honeypot engine (Cowrie).

## Why

The naive way to redirect an attacker into a honeypot is to give the honeypot
the host's key so the attacker does not see a "REMOTE HOST IDENTIFICATION HAS
CHANGED" warning. But a honeypot is the most exposed service you have; if it is
compromised, that key is gone and can be used to impersonate the host forever.

fail2trap avoids the trade-off by splitting the honeypot in two:

1. **The terminator** (this project) completes the SSH key exchange with the
   real host key, supplied by an `ssh-agent` running on the host. The private
   key never enters the process or any container. It accepts any credentials,
   logs them, and forwards the session.
2. **The engine** (Cowrie) runs in a separate, gVisor-sandboxed pod with no host
   key and no egress. It is the real attack surface and holds no host secret.

The attacker sees the host key they already trust; the honeypot sees the
attacker's real IP (via a PROXY v1 header); the host key never leaves the host.

## How it works

```text
banned attacker
  |  fail2ban DNAT to 127.0.0.1:2222 (source IP preserved)
  v
fail2trap (Go, host network, no exec, no key)
  |  KEX signed by host ssh-agent; auth accepted + logged
  |  PROXY v1 header with the real attacker address
  v
Cowrie (gVisor pod, own key, egress denied)
  |  emulated shell: credentials/commands/files captured
  v
JSONL logs -> Fluent Bit -> OpenSearch lab
```

## Properties

- **No command execution**: the terminator only logs and relays. A bug in the
  Go code cannot shell out.
- **Memory-safe**: Go, with `golang.org/x/crypto/ssh`. No C parsing.
- **Host key stays on the host**: `ssh-agent` holds it and signs the KEX. The
  agent is re-exposed to the container through a root-owned `socat` proxy
  because `ssh-agent` only accepts same-UID clients.
- **Real source IP preserved** in the engine logs via PROXY protocol v1.
- **Bounded**: connection caps, handshake/idle timeouts, input caps, no egress
  from the engine.

## Run

```bash
fail2trap \
  --listen 127.0.0.1:2222 \
  --agent-sock /run/fail2trap/proxy.sock \
  --host-key-fingerprint SHA256:... \
  --backend honeypod-cowrie:2222 \
  --backend-proxy-protocol
```

With no `--backend`, it uses a built-in fake shell (useful for tests).

## Trap credentials

By default the frontend accepts every password (observe-only) and logs it.
With one or more `--allow-password user=pass` flags, only those exact pairs
authenticate; everything else is rejected with `Permission denied`. Every
attempt is logged with `accepted: true/false` and `reason: trap/denied`, so the
rejected credentials remain useful intelligence.

```bash
fail2trap --allow-password root=123456 --allow-password admin=admin ...
```

The accepted credential opens the session with the backend user configured by
`--backend-user` (default: the attacker's username). The real username and
password stay in the frontend log.

## Test

```bash
go test ./...
```

Tests cover the fake shell, the backend bridge (exec/shell relay), PROXY v1
framing, and the exact regression where closing the attacker's stdin used to
kill the engine's output.

## Deployment

The Kubernetes/GitOps wiring lives in
[savage-ovh-cluster](https://github.com/jordi-murgo/savage-ovh-cluster) under
`apps/honeypod` (frontend Deployment, Cowrie Deployment, NetworkPolicies) and
`apps/honeypod/host/` (ssh-agent unit, socat proxy, fail2ban action).

## Related

- [fail2ban-jsonl](https://github.com/jordi-murgo/fail2ban-jsonl) — native
  JSON-lines logging for fail2ban, used to feed the lab. Independent project.
- [Cowrie](https://github.com/cowrie/cowrie) — the honeypot engine this
  terminator feeds.

## License

Apache-2.0 (see LICENSE).
