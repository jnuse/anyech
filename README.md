# AnyECH

[![Release](https://github.com/losfair/anyech/actions/workflows/release.yml/badge.svg)](https://github.com/losfair/anyech/actions/workflows/release.yml)

A small HTTP reverse proxy that forwards every request to a single fixed upstream
over TLS with **mandatory Encrypted Client Hello (ECH)**.

"Mandatory" means fail-closed: the upstream connection is only made if ECH is
actually negotiated. If the upstream rejects ECH the request fails with
`502 Bad Gateway` instead of silently downgrading to a plaintext SNI. That is
enforced by `crypto/tls` (a rejected ECH handshake is an error) and re-asserted
against `ConnectionState.ECHAccepted`.

The ECH outer SNI (`public_name`) and the HPKE public key can each be overridden
independently, so anyech can present a different public name than the upstream
actually publishes.

---

## Table of contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Usage](#usage)
  - [Configuration options](#configuration-options)
  - [How the effective ECH config is assembled](#how-the-effective-ech-config-is-assembled)
  - [Self-healing when the upstream rotates its key](#self-healing-when-the-upstream-rotates-its-key)
- [Configuration file](#configuration-file)
- [Live reload](#live-reload)
- [Upstream address pinning and failover](#upstream-address-pinning-and-failover)
- [Runtime tracing](#runtime-tracing)
- [Deployment recipes](#deployment-recipes)
  - [Fronting a private DoH endpoint](#fronting-a-private-doh-endpoint)
  - [Two-hop deployment with inbound TLS termination](#two-hop-deployment-with-inbound-tls-termination)
  - [Service integration](#service-integration)
- [How it works](#how-it-works)
- [Security notes](#security-notes)
- [Limitations](#limitations)
- [Development](#development)

---

## Features

- **Mandatory ECH.** No plaintext-SNI fallback, ever. Rejection is a `502`.
- **ECH config from DNS.** Fetch the `ECHConfigList` from the upstream's DNS
  `HTTPS` record over DNS-over-HTTPS, optionally refreshed on a timer.
- **Self-healing on key rotation.** Adopts the retry config an upstream sends
  inside the authenticated outer handshake, so a rotated key costs no failed
  request.
- **Independent overrides.** Replace the outer SNI and/or the HPKE public key in
  every config, or synthesize a config from scratch.
- **Address pinning.** Resolve the upstream through `upstream-addr`, `upstream-addrs`,
  or the hosts file, avoiding the plaintext DNS lookup that would leak the real
  name ECH is protecting.
- **Sticky multi-address failover.** A working address stays in use until it
  breaks; then the next one is tried, wrapping around the list. Failed addresses
  are temporarily deprioritized (never permanently blacklisted), and backups are
  started only on failure or after an adaptive hedge delay.
- **Connection health checks.** HTTP/2 connections are probed with PING, so a
  peer that silently stops answering cannot keep a dead connection in rotation.
- **Inbound TLS termination.** Optional, with a strict SNI allow list and
  HTTP/2 support — for the two-hop shape where a browser talks plain HTTPS to
  anyech.
- **Live reload.** Every setting except the listening port can be changed without
  dropping connections, including the inbound certificate and SNI allow list.
- **Continuous runtime tracing.** One switch writes a JSON Lines file next to
  the executable recording every request, dial decision, handshake, ECH fetch,
  reload and runtime sample, with begin/end pairs so a hang is visible as an
  unmatched begin.
- **Pure Go, no cgo.** Each requires only the standard library except the DoH
  answer cache, which uses the pure-Go SQLite driver `modernc.org/sqlite`
  (transpiled C, no cgo, no C compiler needed).

## Requirements

- **Go 1.25.3 or newer** to build. Client-side ECH lives in the standard
  `crypto/tls`, so no third-party crypto is involved.
- An upstream that actually supports ECH. Most Cloudflare-fronted hostnames do,
  and publish their config in DNS.

## Installation

### From source

```sh
git clone https://github.com/losfair/anyech.git
cd anyech
go build -o anyech .
```

### With a release version

The version is injected at link time and printed by `anyech version`:

```sh
go build -trimpath -ldflags "-s -w -X main.version=0.0.1" -o anyech .
./anyech version
# anyech 0.0.1
```

### Windows bundle

A ready-to-use Windows bundle is published on the
[releases page](https://github.com/losfair/anyech/releases) for **windows-amd64**.
It contains `anyech.exe`, a pre-filled `anyech.conf`, `mkcert.exe`, and
`setup-cert.ps1`, which generates and installs a local CA certificate. See
[`packaging/win/README.md`](packaging/win/README.md) (Chinese) for the step-by-step
walkthrough.

Releases are cut by [`.github/workflows/release.yml`](.github/workflows/release.yml):
every push to `main` releases the next patch version (`0.0.1`, `0.0.2`, ...),
pushing a `v*` tag releases that exact version, and a manual run may pass an
explicit version. The bundle is reproducible locally with
`./scripts/package-windows.sh <version> [outdir]`.

## Quick start

Create an `anyech.conf` next to the executable:

```ini
listen = 127.0.0.1:8080
upstream = https://tls-ech.dev
ech-from-dns = true
```

Start it:

```sh
anyech
```

The proxy now listens on `127.0.0.1:8080` and forwards every request to
`https://tls-ech.dev` with mandatory ECH:

```sh
curl http://127.0.0.1:8080/
```

The default binds loopback only. anyech forwards everything to one upstream, so
binding all interfaces would expose an open relay.

## Usage

```
anyech
anyech check
anyech reload
anyech version
```

anyech is configured exclusively through the `anyech.conf` file next to the
executable. There are no configuration command-line flags; the only arguments are
the `reload` and `version` subcommands.

### Configuration options

Every option below lives in `anyech.conf` (key names are the long names without
any leading dash). See [`anyech.conf.example`](anyech.conf.example) for a fully
annotated Chinese reference.

| Key | Description |
| --- | --- |
| `listen` | Address to listen on for inbound requests (default `127.0.0.1:8080`). |
| `upstream` | Upstream URL to forward every request to, e.g. `https://example.com`. Must be `https`. Its hostname is the inner (real) SNI and the forwarded `Host`. **Required.** |
| `upstream-path` | Fixed path to request upstream, replacing the inbound path (e.g. `/dns-query`). Needed when the upstream serves exactly one route. |
| `upstream-addr` | Connect to this `host:port` instead of resolving the upstream name. Avoids a plaintext DNS lookup. |
| `upstream-addrs` | Comma-separated `host:port` list for sticky failover; takes precedence over `upstream-addr`. |
| `hosts-file` | Hosts file used before system DNS (default: the system hosts file). |
| `tls-cert` | PEM certificate for the inbound listener; enables HTTPS. Requires `tls-key`. |
| `tls-key` | PEM private key for the inbound listener. Requires `tls-cert`. |
| `tls-min-version` | Minimum inbound TLS version, `1.2` or `1.3` (default `1.3`). |
| `sni-allow` | Comma-separated SNI names accepted on the inbound listener. Strongly recommended when terminating TLS: without it anyech completes a handshake for *any* name pointed at it. |
| `trusted-proxies` | Comma-separated CIDRs whose inbound `X-Forwarded-*` headers are believed. Values from anywhere else are discarded. |
| `read-header-timeout` | Inbound HTTP `ReadHeaderTimeout` (default `15s`; `0` disables). |
| `read-timeout` | Inbound HTTP `ReadTimeout` (default `0`, disabled). |
| `write-timeout` | Inbound HTTP `WriteTimeout` (default `0`, disabled). |
| `idle-timeout` | Inbound HTTP `IdleTimeout` (default `120s`; `0` disables). |
| `max-header-bytes` | Inbound HTTP `MaxHeaderBytes` (default `1048576`). |
| `shutdown-timeout` | Graceful shutdown timeout (default `15s`). |
| `upstream-dial-timeout` | Per-address TCP connect timeout (default `10s`). |
| `upstream-tls-handshake-timeout` | Upstream TLS handshake timeout (default `10s`). |
| `upstream-response-header-timeout` | How long to wait for response headers after the request is written (default `30s`; `0` disables). This bounds a request whose upstream never answers. |
| `upstream-idle-conn-timeout` | Upstream idle connection timeout (default `90s`). |
| `upstream-max-idle-conns` | Upstream `MaxIdleConns` (default `100`). |
| `upstream-max-idle-conns-per-host` | Upstream `MaxIdleConnsPerHost` (default `16`). |
| `upstream-keepalive` | Upstream TCP keepalive interval (default `30s`). |
| `upstream-expect-continue-timeout` | Upstream `ExpectContinueTimeout` (default `1s`). |
| `upstream-http2` | Enable HTTP/2 to upstream (default `true`). |
| `upstream-server-name` | Override the upstream TLS `ServerName`/SNI used for verification (default: upstream host). |
| `upstream-failover-cooldown` | Base cooldown for a failed address (default `30s`; `0` disables cooldown, failures still advance the sticky address). |
| `upstream-failover-max-cooldown` | Maximum exponential backoff cooldown for repeated failures (default `10m`). |
| `upstream-h2-ping-interval` | How long an HTTP/2 connection may go without receiving a frame before a PING health check is sent (default `15s`; `0` disables it). |
| `upstream-h2-ping-timeout` | How long to wait for the PING ack before closing the connection (default `15s`). |
| `upstream-h2-write-byte-timeout` | Close an HTTP/2 connection when bytes cannot be written to it (default `10s`). |
| `upstream-conn-max-lifetime` | Retire and replace an upstream connection after this long, even if busy (default `2m`; `0` disables). |
| `trace-log` | Enables the continuous trace file (default `false`). |
| `trace-log-dir` | Trace directory; empty means next to the executable. |
| `trace-log-max-size`, `trace-log-max-files` | Size limit per file and how many rotated slices to keep (default `64MB`, `5`). |
| `trace-log-flush-interval` | How often buffered events reach the disk (default `200ms`). Begin and error events are always flushed promptly. |
| `trace-log-headers` | Record request/response headers (default `false`; credentials are always redacted). |
| `trace-log-categories` | `all`, or a comma list of `lifecycle, http, upstream, ech, reload, health, runtime`. |
| `upstream-dial-hedge` | Minimum delay before starting a backup address when the primary has not answered (default `500ms`; actual delay is `max(hedge, 2 × learned handshake time)`; `0` hedges immediately). `upstream-dial-stagger` is accepted as a legacy alias. |
| `health-check-enabled` | Enable background probes for pinned upstream addresses (default `false`). |
| `health-check-interval` | Interval between background probes (default `30s`). |
| `health-check-timeout` | Timeout for each background probe (default `5s`). |
| `doh-timeout` | DoH HTTP client timeout (default `10s`). |
| `doh-max-idle-conns` | DoH `MaxIdleConns` (default `4`). |
| `doh-idle-conn-timeout` | DoH `IdleTimeout` (default `60s`). |
| `doh-tls-handshake-timeout` | DoH TLS handshake timeout (default `10s`). |
| `doh-cache` | Cache DoH answers in a local SQLite database and serve stale answers optimistically (default `true`). Only `POST` requests with `Content-Type: application/dns-message` are affected. |
| `doh-cache-file` | SQLite file path; empty means `anyech-doh-cache.db` next to the executable. |
| `doh-cache-optimistic-ttl` | How long an expired answer may still be served while it is refreshed in the background (default `72h`). |
| `doh-cache-empty-ttl` | Fresh lifetime given to an empty NOERROR/NXDOMAIN answer with no records to take a TTL from, e.g. an HTTPS/SVCB query for a name without one (default `30s`; `0` disables caching empty answers). |
| `doh-cache-max-entries` | Upper bound on cached entries; the oldest are evicted beyond it (default `50000`). |
| `access-log` | Log one access line per request with status, duration, upstream address, and client cancellation. |
| `ech-config-list` | Base64 `ECHConfigList` to use as the source config (e.g. the `ech` value from a DNS `HTTPS`/`SVCB` record). |
| `ech-from-dns` | Fetch the source `ECHConfigList` from the upstream's DNS `HTTPS` record over DoH. Mutually exclusive with `ech-config-list`. |
| `ech-refresh` | Re-fetch the `ECHConfigList` from DNS at this interval (e.g. `5m`). Requires `ech-from-dns`. `0` disables. |
| `doh` | DNS-over-HTTPS resolver endpoint for `ech-from-dns` (default `https://cloudflare-dns.com/dns-query`; must be `https`). |
| `ech-dns-name` | Name to query for the `HTTPS` record (default: the upstream host). |
| `outer-sni` | Override the ECH outer SNI (`public_name`) sent in cleartext. |
| `hpke-public-key` | Override the ECH HPKE public key (base64). |

Base64 input accepts the standard and URL-safe alphabets, with or without
padding.

### How the effective ECH config is assembled

1. The **source** config list comes from exactly one of:
   - `ech-from-dns`: the `ech` SvcParam of the upstream's DNS `HTTPS` record,
     fetched over DoH;
   - `ech-config-list`: a base64 list supplied directly;
   - neither, in which case a single config is synthesized with `config_id = 0`,
     the `DHKEM(X25519, HKDF-SHA256)` KEM, and the `HKDF-SHA256` KDF with the
     `AES-128-GCM` and `ChaCha20Poly1305` AEADs.
2. `outer-sni` and `hpke-public-key`, when set, replace the corresponding field
   in **every** config. This is what lets you DNS-fetch the real key and
   `config_id` while fronting a different outer SNI.
3. The result must end up with a non-empty outer SNI and HPKE public key, so when
   no source list is supplied, both `outer-sni` and `hpke-public-key` are
   required.

Two caveats worth knowing:

> **`ech-from-dns` reveals the upstream name to the resolver.** The DoH lookup is
> explicit and opt-in; Go's standard library does not auto-discover ECH from DNS.

> **The from-scratch path uses `config_id = 0`.** A server selects its decryption
> key by `config_id`, and most publish something else, so to force ECH against
> them you need their real `ech-config-list` and should override only the field
> you actually need.

### Self-healing when the upstream rotates its key

An `ECHConfigList` is a snapshot. The ECH wire format carries no expiry, and
upstreams do rotate keys — Cloudflare, for instance, has been observed publishing
different keys for the same name within seconds, with overlapping validity.
anyech handles this two ways:

1. **Retry configs (always on).** When an upstream rejects our ECH, Go returns a
   `*tls.ECHRejectionError` carrying a `RetryConfigList` supplied *inside the
   authenticated outer handshake*. anyech parses it, installs it, and reconnects
   once, so no request fails. If the list is empty, the server has stated it does
   not support ECH for this name, and the request fails closed with `502` rather
   than downgrading to a plaintext SNI.
2. **Periodic refresh (opt-in).** `ech-refresh = 5m` re-reads the DoH record and
   installs a changed list, retiring idle connections negotiated with the old one.
   This avoids paying the reject-then-retry handshake after each rotation. A
   failed refresh keeps the current config, so a resolver outage cannot take the
   proxy offline.

The retry happens at the dial layer rather than around `RoundTrip`, so the request
body is untouched and never needs replaying.

## Configuration file

anyech reads `anyech.conf` from the directory holding the executable. The file is
required; there are no configuration flags.

```ini
listen = 127.0.0.1:8080
upstream = https://example.com
ech-from-dns = true
ech-refresh = 5m
doh = https://223.5.5.5/dns-query
```

Format: one `key = value` per line, `#` starts a comment, blank lines are ignored,
and values may be quoted. See [`anyech.conf.example`](anyech.conf.example) for
every option.

## Live reload

Ask a running instance to re-read its config without dropping connections:

```sh
anyech reload
```

A PID file (`anyech.pid`) next to the executable lets `reload` find the process.
The marker is a file rather than a signal because `SIGHUP` does not exist on
Windows. Reload re-reads the same `anyech.conf`. A config that fails to load
leaves the running server untouched.

Before reloading, `anyech check` validates the config, TLS material, ECH config,
and (when configured) DoH lookup without binding a port or changing running state.

Reload prints one line per changed setting stating whether it was applied, so you
never have to guess.

**Applied immediately** — the upstream side is rebuilt, and the inbound TLS
settings are swapped in place, so new connections and handshakes use the new
values:

| Setting | Notes |
| --- | --- |
| `upstream` | Also re-resolves its address. |
| `upstream-path`, `upstream-addr`, `upstream-addrs`, `hosts-file` | |
| `ech-from-dns`, `ech-config-list`, `ech-dns-name`, `ech-refresh`, `doh` | The ECH config is re-fetched and re-validated as on startup. |
| `outer-sni`, `hpke-public-key` | |
| `trusted-proxies` | Affects new requests immediately. |
| `tls-cert`, `tls-key`, `tls-min-version` | New handshakes get the new certificate/version policy; existing connections keep theirs. |
| `sni-allow` | New handshakes are checked against the new list. |
| `access-log`, `shutdown-timeout` | |
| Upstream/DoH timeout and connection-pool settings | New upstream connections/DoH requests use the new values. |
| `upstream-failover-cooldown`, `upstream-failover-max-cooldown`, `upstream-dial-hedge` | New dials use the new failover policy. |
| `health-check-enabled`, `health-check-interval`, `health-check-timeout` | Background health probes restart with the new settings. |
| `upstream-h2-ping-interval`, `upstream-h2-ping-timeout`, `upstream-h2-write-byte-timeout`, `upstream-conn-max-lifetime` | New connections and the recycling loop use the new values. |
| `trace-log`, `trace-log-dir`, `trace-log-max-size`, `trace-log-max-files`, `trace-log-flush-interval`, `trace-log-headers`, `trace-log-categories` | Tracing starts, stops or is reconfigured; the current file is kept unless the directory changes. |
| `doh-cache`, `doh-cache-file`, `doh-cache-optimistic-ttl`, `doh-cache-empty-ttl`, `doh-cache-max-entries` | The cache opens, closes or is tuned in place; cached entries are kept across a path change only if the same file is reopened (they live in that file). |

**Requires a restart** — listener/HTTP-server construction settings:

| Setting | Why |
| --- | --- |
| `listen` | The socket is already bound. Changing it means closing and re-binding, which drops every open connection. |
| `read-header-timeout`, `read-timeout`, `write-timeout`, `idle-timeout`, `max-header-bytes` | These are installed on the already-running `http.Server`. |

Unapplied restart-only changes are *not* forgotten: every subsequent `reload`
reports them again, so they cannot silently look like they took effect.

Example output for a port change plus one hot change:

```
anyech: listen changed ("127.0.0.1:8080" -> "127.0.0.1:9090") but was NOT applied: the listening socket is already bound; restart anyech
anyech: upstream-path changed (<unset> -> "/dns-query"), applied
anyech: reloaded: forwarding to https://example.com, upstream address 203.0.113.1:443 (via hosts file)
anyech: reload: done, but the settings above need a restart to take effect
```

Three properties are worth spelling out:

- **Reload affects new connections only.** Requests in flight keep the connection
  and certificate they hold. Idle upstream connections negotiated with the old
  config are closed so they are re-established with the new one.
- **Reload validates first.** `anyech check` performs the same config, TLS,
  ECH, and DoH validation without binding a port or changing running state.
- **Reload is all-or-nothing.** If the new certificate cannot be loaded, or the
  new `upstream`/ECH configuration fails validation, nothing is applied: the error
  is reported, the previous configuration keeps serving, and no setting is logged
  as `applied`.
- **The inbound TLS config is swapped atomically.** `http.Server.ServeTLS` clones
  `srv.TLSConfig` and gives the clone to `tls.NewListener`, so assigning
  `srv.TLSConfig` during a reload would never reach the listener. anyech instead
  keeps the certificate and allow list in an immutable snapshot behind an atomic
  pointer and returns the certificate from `GetConfigForClient`, which runs on
  every handshake. The next handshake therefore sees a consistent certificate
  *and* allow list — never half of one policy and half of another.

## Upstream address pinning and failover

By default the upstream hostname is resolved by the system resolver. That lookup
is plaintext DNS, so it reveals the real name even though ECH hides it from the
TLS handshake. anyech resolves in this order:

1. `upstream-addr = host:port` (explicit)
2. the system hosts file (`/etc/hosts`, or `%SystemRoot%\System32\drivers\etc\hosts`
   on Windows)
3. the system resolver

If you already pin names in `hosts`, it is honoured automatically and no plaintext
lookup happens. The startup log says which applied and lists every address found:

```
anyech: upstream address 203.0.113.1:443, 198.51.100.2:443, [2001:db8::3]:443 (resolved via hosts file)
```

A name may map to several addresses; all are kept and ordered IPv4 before IPv6.
The address that last completed a handshake is reused for every following
connection, so a healthy address costs no extra attempts. When it fails the next
one is tried, and after the last the list wraps around:

```
anyech: upstream address 203.0.113.1:443 failed: dial tcp ...: i/o timeout; trying next
```

With `203.0.113.1, 198.51.100.2, 2001:db8::3` the sequence is therefore
1 → 1 → 1 ... until 1 breaks, then 2 → 2 → 2 ... until it breaks, then 3, then back
to 1. A failed address is temporarily deprioritized for
`upstream-failover-cooldown` (default 30s), with exponential backoff up to
`upstream-failover-max-cooldown` (default 10m) for repeated failures. It is never
permanently blacklisted: after the cooldown it rejoins the rotation, and an
optional background health check (`health-check-enabled`) can clear its failure
state sooner. A recovered address is picked up again without a restart or manual
reset. Each address is attempted at most once per connection, so an upstream
whose addresses are all down fails the request instead of looping.

Multi-address dialling is primary-first with adaptive hedging, not a race of
every address on every connection:

- The preferred healthy address is dialled alone. If it completes normally,
  exactly one TCP/TLS handshake happens.
- If it fails immediately, the next healthy address starts immediately.
- If it has not answered within `max(upstream-dial-hedge, 2 × EWMA)`, a backup
  address starts. The learned EWMA is the address's recent successful handshake
  time, so a consistently fast primary is not raced unnecessarily while a hung
  primary still fails over in well under the dial timeout.
- At most 3 addresses are dialled concurrently. The first successful handshake
  wins; the remaining attempts are cancelled and their connections closed.
- Backups are ordered by learned handshake time, and cooling addresses by when
  their cooldown ends, so recovery follows the most promising candidates first.

TLS still verifies the certificate against the real upstream name, so pinning
cannot weaken authentication.

### Connection-level health

Address failover only helps when a *dial* fails. A different failure mode is an
already-established connection that stops working: TCP stays open, the request is
written, and no response ever arrives. `http.Transport` only retires *idle*
connections, so a busy HTTP/2 connection can be reused indefinitely and every
request on it blocks until it times out.

These defences cover that:

| Setting | Catches |
| --- | --- |
| `upstream-h2-ping-interval` / `upstream-h2-ping-timeout` | A peer that stops answering at the packet level (frozen edge node, blackholed path). The client sends HTTP/2 PING frames and closes the connection when the ack does not arrive. |
| `upstream-h2-write-byte-timeout` | A peer that accepts the connection but never drains what is written to it. |
| `upstream-response-header-timeout` | An alive connection whose handler never produces a response. This is the per-request backstop: default 30s, so no request can wait forever. |
| `upstream-conn-max-lifetime` | A connection that passes all the checks above but still misbehaves at the application layer. It is retired and replaced after 2 minutes by default. |

Requests that are safe to replay are retried once when a connection-level fault
occurs (`http2: client connection lost`, or a response header timeout). The shard
that carried the failure is retired and replaced with a freshly built one, so the
retry is guaranteed a new connection instead of another stale pooled HTTP/2
connection the standard library has not noticed is dead yet. A DoH query is a
POST with `Content-Type: application/dns-message`, which is idempotent — the same
question yields the same answer and the upstream performs no side effect — so it
is buffered (up to 64 KiB) and retried. Ordinary POST requests are never retried.

Requests are also spread across three independent upstream transports. A trace
showed that an HTTP/2 connection can stall at the stream level while its TCP
connection and PING health check still look fine, and every request assigned to
that connection then fails together. With three transports each holding its own
connection, one such connection only affects about a third of the in-flight
requests. The address selection state (sticky active address, cooldowns, EWMA)
is shared across all of them, so failover still behaves the same.

Ping failures are reported on stderr (`upstream HTTP/2 connection failed health
check (...)`) and appear in the runtime trace as `h2_conn_error` events, so a
connection dying underneath the proxy is never invisible.

## Runtime tracing

The hardest failures to diagnose in a proxy are the ones that leave no trace: a
request that hangs, an address that silently stops working, a pool that stops
handing out connections. Counters and sampled summaries tend to miss exactly
those moments, because by the time you read them the interesting window is gone.

Turning on `trace-log` instead records what the process actually did, as it did
it, into `anyech-trace-<timestamp>.jsonl` next to the executable:

```ini
trace-log = true
```

Every operation writes a begin event and, when it finishes, an end event sharing
the same `id`. **A hung operation therefore leaves an unmatched begin at the end
of the file, and that unmatched begin is the evidence of where it stopped** — no
inference required. The file is also flushed every `trace-log-flush-interval`
(default 200ms), so the events immediately preceding a crash are already on disk.

What is recorded:

| Category | Events |
| --- | --- |
| `lifecycle` | Startup (with the resolved config), shutdown begin/done/forced, server stop, sampled runtime counters. |
| `http` | One `request` begin/end per inbound request with status, TTFB, outcome, and the upstream error text on failure (`err`); `first_byte`, `wrote_request`, client cancels. |
| `upstream` | Address selection, `tcp_connect`, `tls_handshake` (version, ALPN, `ech`), hedge firing, race winner, per-address failure with the cooldown applied, and `get_conn`/`got_conn` (reused or new). |
| `ech` | DoH fetches with timing and outcome, config installs, adopted retry configs. |
| `reload` | Reload requested, applied, failed, or needing a restart, with the changed settings. |
| `health` | Each background probe and its result. |
| `runtime` | Counters once a second: goroutines, heap, GC, file descriptors. |

A line looks like this:

```json
{"ts":9123492,"cat":"upstream","tid":7,"ph":"E","name":"tcp_connect","id":41,"args":{"addr":"203.0.113.1:443","ok":false,"err":"i/o timeout","elapsed":"10.0s"}}
```

Inspect it three ways:

```sh
# 1. Read the failures in order
grep '"ok":false' anyech-trace-*.jsonl

# 2. What was in flight when it hung: begins whose id has no matching end.
#    Whatever those ids name is what never returned.
grep '"ph":"B"' anyech-trace-*.jsonl | jq -r '.id' | sort > begun
jq -r 'select(.ph=="E") | .id' anyech-trace-*.jsonl | sort > ended
comm -23 begun ended

# 3. Or load the whole thing as a timeline in chrome://tracing / Perfetto
jq -s . anyech-trace-*.jsonl > trace.json
```

Three guarantees make the file trustworthy:

- **Loss is never silent.** Events queue in memory (8192 entries). If that ever
  overflows, the count is written into the file itself as a `trace_overflow`
  event and reported on stderr, so a gap is always visible rather than looking
  like nothing happened.
- **Writing failure is never silent.** A full disk or unwritable directory is
  reported on stderr and counted in a `trace_write_failed`-visible metric rather
  than quietly disabling tracing.
- **The recorder reports its own cost.** A `trace_stats` event every second
  carries event count, dropped count, queue depth and write errors, so "is
tracing the problem?" is answered by the file itself.

Headers are not recorded unless `trace-log-headers = true`, and even then
`authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key` and
`api-key` are always written as `<redacted>`.

Size: roughly 2KB per request. With the defaults (`64MB` x 5 slices) that is
several hours of history, which is what makes it possible to enable tracing
before a problem appears instead of after.

## Deployment recipes

### Fronting a private DoH endpoint

Two-hop shape, TLS terminated at anyech, inbound SNI pinned:

```ini
listen = :8443
upstream = https://crypto.cloudflare.com
upstream-path = /
tls-cert = cert.pem
tls-key = key.pem
sni-allow = anyech.example
ech-from-dns = true
ech-refresh = 5m
```

#### DoH answer cache

When the proxied traffic is DoH (`POST` with `Content-Type:
application/dns-message`), anyech keeps a persistent cache of answers in a
local SQLite database (`doh-cache = true` by default). The cache key is the
canonical DNS question (name lower-cased, type, class, EDNS DO bit, CD bit) and
the lifetime of an answer is taken from the minimum TTL in the DNS response
(SOA MINIMUM also caps negative answers). The transaction ID in the cached
response is rewritten to match each client query.

Caching is optimistic (serve-stale, RFC 8767): an answer whose TTL has expired is
still returned immediately while anyech refreshes it from upstream in the
background. It keeps being served for up to `doh-cache-optimistic-ttl`
(default `72h`, i.e. 3 days) after expiry, so a transient upstream failure or a
stalled HTTP/2 connection does not turn into a browser-visible
`ERR_NAME_NOT_RESOLVED` for a name that was resolved recently. A valid empty
NOERROR/NXDOMAIN answer with no records to take a TTL from is cached with the
short `doh-cache-empty-ttl` lifetime (default `30s`) and then refreshed in the
background like any stale answer. Responses with an explicit TTL 0, truncated
responses, and server failures are never stored; ordinary POSTs and GETs are
never cached. If the client cancels a cacheable DoH query before upstream
answers (browsers routinely cancel HTTPS/SVCB queries within milliseconds), the
query is finished in the background and its answer stored, so the next query is
a cache hit instead of another upstream request. Cache hits, stale hits, misses,
stores, refreshes and background fills appear in the trace as `doh_cache_*`
events (`doh_cache_fill_start`, `doh_cache_fill`, `doh_cache_fill_failed`).

### Two-hop deployment with inbound TLS termination

A common shape is:

```
browser --HTTPS(plaintext SNI)--> anyech (TLS terminated) --HTTP--> anyech --> HTTPS+ECH --> upstream
```

That requires:

- `tls-cert` / `tls-key` to terminate the inbound TLS leg, and
- `sni-allow` to pin the plaintext SNI to the names you actually serve.

The inbound listener speaks HTTP/2 as well as HTTP/1.1. `X-Forwarded-Proto` is
preserved across hops only from `trusted-proxies`; `X-Forwarded-For` is appended
to, never taken from, an untrusted peer.

### More examples

```ini
# Config list supplied directly (the "ech" value from a DNS HTTPS record)
upstream = https://tls-ech.dev
ech-config-list = AEn+DQBF...AAA=
```

```ini
# Same config, but front a different public name
upstream = https://tls-ech.dev
ech-config-list = AEn+DQBF...AAA=
outer-sni = public.tls-ech.dev
```

```ini
# Synthesize a config from just the outer SNI and HPKE key (config_id = 0 server)
upstream = https://example.internal
outer-sni = public.example
hpke-public-key = AViB1Bo+...Jig=
```

### Service integration

A ready-to-use Windows service example using WinSW lives in
[`service_examples.md`](service_examples.md). The key point is that
`anyech reload` uses `anyech.pid` and `anyech.pid.reload` next to the executable,
so the service account must be able to write to that directory.

## How it works

| File | Responsibility |
| --- | --- |
| `main.go` | Entry point, config loading/validation, wiring, periodic ECH refresh. |
| `proxy.go` | `echTransport`: custom `DialTLSContext`, mandatory-ECH assertion, retry-config adoption, sticky address failover, and the `ReverseProxy` handler. |
| `trace.go`, `trace_runtime.go`, `trace_parse.go` | Continuous runtime tracing: event queue, file rotation, flushing, runtime sampling, and parsing of the `trace-log-*` settings. |
| `dohcache.go` | Persistent optimistic DoH answer cache: DNS wire-format query/response parsing, cache lookup/store/prune, serve-stale with background refresh, and the SQLite-backed store. |
| `ech.go` | `ECHConfigList` parsing, validation, and construction (including overrides and from-scratch synthesis). |
| `wire.go` | Minimal TLS presentation-language reader/writer for the ECH wire format. |
| `dns.go` | DoH lookup of `HTTPS` (type 65) records and `ech` SvcParam extraction. |
| `hosts.go` | Address resolution: `upstream-addr`/`upstream-addrs` → hosts file → system resolver, with IPv4-first ordering. |
| `tlsin.go` | Inbound TLS policy: SNI allow list and certificate, reloadable via an atomic snapshot. |
| `configfile.go` | `key = value` config file parsing. |
| `reload.go` / `reloadstate.go` / `reloaddiff.go` | Marker-file reload, and the table classifying each setting as hot or restart-bound. |
| `service_examples.md` | Windows service integration with WinSW. |
| `process_unix.go` / `process_windows.go` | Cross-platform process liveness probing. |

## Security notes

- **Fail-closed by construction.** ECH rejection produces an error, never a
  downgrade. `VerifyConnection` additionally asserts `ECHAccepted`, so even an
  empty config list cannot silently yield a plaintext SNI.
- **No proxy for privacy-sensitive hops.** Both the upstream transport and the DoH
  client set `Proxy: nil`. Honouring `HTTP_PROXY` would send the query — and
  therefore the real upstream name — through an intermediary.
- **Pinning cannot weaken authentication.** TLS always verifies the certificate
  against the real upstream name, whatever address is dialled.
- **Inbound TLS is not an open terminator.** With `sni-allow` set, handshakes for
  other names are refused, and a handshake without SNI is refused too unless an IP
  literal appears in the allow list. An allow list that yields no usable names is a
  startup *and* reload error rather than "allow everything".
- **Forwarded headers are opt-in.** `X-Forwarded-*` is only believed from
  `trusted-proxies`; from any other peer the values are dropped.

## Limitations

- **Configuration is file-only.** anyech reads `anyech.conf` next to the
  executable; there are no configuration command-line flags.
- **Windows builds are amd64 only.** The release bundle is not produced for
  arm64.
- **`listen` cannot be reloaded.** The socket is already bound; restart to change
  it.
- **Upstream is fixed.** anyech forwards every request to one upstream; the
  inbound `Host` is not used for routing.
- **PROXY protocol is not supported.**
- **Tracing is not a metrics endpoint.** The trace file is meant for
  post-mortem reading; there is no Prometheus/StatsD exporter.

## Development

```sh
go build ./...       # build
go test ./...        # test
go test -race ./...  # test with the race detector
go vet ./...         # vet
gofmt -l .           # formatting check
```

The test suite exercises real TLS handshakes, including ECH negotiation, retry
config adoption, address failover, and reload-time swaps under `-race`.

## License

No license file is present in this repository yet.
