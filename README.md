# AnyECH

A small HTTP reverse proxy that forwards every request to a fixed upstream over
TLS with **mandatory Encrypted Client Hello (ECH)**. The ECH outer SNI
(`public_name`) and the HPKE public key are independently overridable.

Mandatory means fail-closed: the connection to the upstream is only made if ECH
is actually negotiated. If the upstream rejects ECH, the request fails with
`502 Bad Gateway` rather than falling back to a plaintext SNI. This is enforced
by `crypto/tls` (a rejected ECH handshake returns an error) and re-asserted via
`ConnectionState.ECHAccepted`.

## Build

```
go build -o anyech .
```

Requires Go 1.25+ (client-side ECH lives in the standard `crypto/tls`).

The release version is injected at link time and printed by `-version`:

```
go build -trimpath -ldflags "-s -w -X main.version=0.0.1" -o anyech .
anyech -version
```

### Windows releases

`.github/workflows/release.yml` builds Windows binaries (`amd64`, `arm64`) and
publishes a GitHub release with `.zip` archives and `SHA256SUMS.txt`. Versions
auto-increment at the patch level starting from `0.0.1`: every push to `main`
releases the next patch (`0.0.1`, `0.0.2`, ...). Pushing a `v*` tag releases that
exact version, and a manual run can pass an explicit version.

## Usage

```
anyech -upstream https://host [flags]
```

| Flag | Description |
| --- | --- |
| `-listen` | Address to listen on for inbound requests (default `:8080`). |
| `-upstream` | Upstream URL to forward all requests to, e.g. `https://example.com`. Must be `https`. Its hostname is the inner (real) SNI and the forwarded `Host`. **Required.** |
| `-upstream-path` | Fixed path to request upstream, replacing the inbound path (e.g. `/dns-query`). Needed when the upstream serves exactly one route. |
| `-tls-cert` | PEM certificate for the inbound listener; enables HTTPS. Requires `-tls-key`. |
| `-tls-key` | PEM private key for the inbound listener. Requires `-tls-cert`. |
| `-sni-allow` | Comma-separated SNI names accepted on the inbound listener. Strongly recommended when terminating TLS: without it anyech will complete a handshake for *any* name pointed at it. |
| `-trusted-proxies` | Comma-separated CIDRs whose inbound `X-Forwarded-*` headers are believed. Values from anywhere else are discarded. |
| `-ech-config-list` | Base64 `ECHConfigList` to use as the source config (e.g. the `ech` value from a DNS `HTTPS`/`SVCB` record). |
| `-ech-from-dns` | Fetch the source `ECHConfigList` from the upstream's DNS `HTTPS` record over DoH. Mutually exclusive with `-ech-config-list`. |
| `-ech-refresh` | Re-fetch the `ECHConfigList` from DNS at this interval (e.g. `5m`). Requires `-ech-from-dns`. `0` disables. |
| `-doh` | DNS-over-HTTPS resolver endpoint for `-ech-from-dns` (default `https://cloudflare-dns.com/dns-query`; must be `https`). |
| `-ech-dns-name` | Name to query for the `HTTPS` record (default: the upstream host). |
| `-outer-sni` | Override the ECH outer SNI (`public_name`) sent in cleartext. |
| `-hpke-public-key` | Override the HPKE public key (base64). |
| `-version` | Print the build version and exit. |

Base64 input accepts standard or URL-safe alphabets, with or without padding.

### How the effective ECH config is assembled

1. The **source** config list comes from exactly one of: `-ech-from-dns` (the
   `ech` SvcParam of the upstream's DNS `HTTPS` record, fetched over DoH),
   `-ech-config-list`, or — if neither is given — a single config synthesized
   with `config_id = 0`, the `DHKEM(X25519, HKDF-SHA256)` KEM, and the
   `HKDF-SHA256` KDF with the `AES-128-GCM` and `ChaCha20Poly1305` AEADs.
2. `-outer-sni` and `-hpke-public-key`, when set, replace the corresponding
   field in **every** config (so you can, e.g., DNS-fetch the real key and
   `config_id` but front with a different outer SNI).
3. The result must have a non-empty outer SNI and HPKE public key, so when no
   source list is supplied both `-outer-sni` and `-hpke-public-key` are required.

> `-ech-from-dns` performs a DoH lookup of the upstream name at startup, which
> reveals that name to the configured resolver. Go's standard library does not
> auto-discover ECH from DNS, so this lookup is explicit and opt-in.

> The from-scratch path uses `config_id = 0`. A server selects its decryption
> key by `config_id`, so to force ECH against a server that publishes a
> different `config_id` (most do), pass that server's real `-ech-config-list`
> and override only the field(s) you need.

### Self-healing when the upstream rotates its key

An `ECHConfigList` is a snapshot: the ECH wire format carries no expiry, and
upstreams do rotate keys (Cloudflare, for example, was observed publishing
different keys for the same name within seconds, with overlapping validity).
anyech handles this in two ways:

1. **Retry configs (always on).** When an upstream rejects our ECH, Go returns a
   `*tls.ECHRejectionError` carrying a `RetryConfigList` supplied *inside the
   authenticated outer handshake*. anyech parses it, installs it, and reconnects
   once, so no request fails. If the list is empty the server has stated it does
   not support ECH for this name, and the request fails closed with `502` rather
   than downgrading to a plaintext SNI.
2. **Periodic refresh (opt-in).** `-ech-refresh 5m` re-reads the DoH record and
   installs a changed list, retiring idle connections negotiated with the old
   one. This avoids paying the reject-then-retry handshake after each rotation.
   A failed refresh keeps the current config, so the resolver being down cannot
   take the proxy offline.

### Two-hop deployments (TLS termination in front)

A common shape is `browser --HTTPS(plaintext SNI)--> anyech (TLS terminated)
--HTTP--> anyech --> HTTPS+ECH --> upstream`. For that, anyech needs:

* `-tls-cert` / `-tls-key` to terminate the inbound TLS leg, and
* `-sni-allow` to pin the plaintext SNI to the names you actually serve.

The inbound listener speaks HTTP/2 as well as HTTP/1.1, and
`X-Forwarded-Proto` is preserved across hops only from `-trusted-proxies`;
`X-Forwarded-For` is appended to, never taken from, an untrusted peer.

## Examples

Auto-fetch the `ECHConfigList` from the upstream's DNS `HTTPS` record:

```
anyech -upstream https://tls-ech.dev -ech-from-dns
```

Forward to a host using an `ECHConfigList` supplied directly (e.g. the `ech`
value from a DNS `HTTPS` record):

```
anyech -upstream https://tls-ech.dev \
  -ech-config-list 'AEn+DQBF...AAA='
```

Use that config but override the outer SNI (e.g. to front a different public
name):

```
anyech -upstream https://tls-ech.dev \
  -ech-config-list 'AEn+DQBF...AAA=' \
  -outer-sni public.tls-ech.dev
```

Synthesize a config from just the outer SNI and HPKE public key (for a
`config_id = 0` server):

```
anyech -upstream https://example.internal \
  -outer-sni public.example \
  -hpke-public-key 'AViB1Bo+...Jig='
```

Terminate TLS in front, then forward with mandatory ECH:

```
anyech -listen :8443 \
  -upstream https://crypto.cloudflare.com \
  -upstream-path / \
  -tls-cert cert.pem -tls-key key.pem \
  -sni-allow anyech.example \
  -ech-from-dns -ech-refresh 5m
```

## Configuration file and reload

Instead of dozens of flags, anyech reads `anyech.conf` from the directory holding
the executable. Flags still work and take precedence over file values.

```
listen = 127.0.0.1:8080
upstream = https://example.com
ech-from-dns = true
ech-refresh = 5m
doh = https://223.5.5.5/dns-query
```

Format: `key = value` per line, `#` starts a comment, values may be quoted. Keys
are the long flag names. See `anyech.conf.example` for every option.

Restart-free reload (inbound listener keeps running, only the upstream side is
rebuilt):

```
anyech reload
```

A PID file (`anyech.pid`) next to the executable lets `reload` find the running
process. Reload reads the same config file and command line. A config that fails
to load leaves the running server untouched.

### What can be reloaded

Reload prints one line per changed setting saying whether it was applied, so you
do not have to guess. A setting changed on the command line overrides the file and
is reported as such.

**Applied immediately** (the upstream side is rebuilt, and the inbound TLS
settings are swapped in place, so new connections and handshakes use the new
values):

| Setting | |
| --- | --- |
| `upstream` | also re-resolves its address |
| `upstream-path` | |
| `upstream-addr` | |
| `ech-from-dns`, `ech-config-list`, `ech-dns-name`, `ech-refresh`, `doh` | the ECH config is re-fetched and re-validated as on startup |
| `outer-sni`, `hpke-public-key` | |
| `trusted-proxies` | affects new requests immediately |
| `tls-cert`, `tls-key` | new handshakes are served the new certificate; existing connections keep theirs |
| `sni-allow` | new handshakes are checked against the new list |

**Requires a restart** — only one setting is left:

| Setting | Why |
| --- | --- |
| `listen` | the socket is already bound; changing it means closing and re-binding, which drops every open connection. Restart the process instead. |

The unapplied `listen` change is *not* forgotten: every subsequent `reload`
reports it again, so it cannot silently look like it took effect.

Example output for a port change plus one hot change:

```
anyech: listen changed ("127.0.0.1:8080" -> "127.0.0.1:9090") but was NOT applied: the listening socket is already bound; restart anyech
anyech: upstream-path changed (<unset> -> "/dns-query"), applied
anyech: reloaded: forwarding to https://example.com, upstream address 203.0.113.1:443 (via hosts file)
anyech: reload: done, but the settings above need a restart to take effect
```

Note that hot reload affects *new* connections. Requests already in flight keep
the connection and certificate they hold; idle upstream connections negotiated
with the old configuration are closed so they are re-established with the new one.

A reload is all-or-nothing. If the new certificate cannot be loaded, or the new
`upstream`/ECH configuration fails validation, nothing is applied: the error is
reported, the previous configuration keeps serving, and no setting is logged as
`applied` (a reload that fails must not leave you believing a change is live).

Why `tls-cert` and `sni-allow` can be reloaded: `http.Server.ServeTLS` clones
`srv.TLSConfig` and gives the clone to `tls.NewListener`, so assigning
`srv.TLSConfig` during a reload would never reach the listener. anyech therefore
keeps the certificate and the allow list in an immutable snapshot behind an atomic
pointer, and returns the matching certificate from `GetConfigForClient`, which is
invoked on every handshake. A reload swaps the pointer, and the next handshake
sees a consistent certificate plus allow list — never half of one policy and half
of another.

## Pinning the upstream address

By default the upstream hostname is resolved by the system resolver. That lookup
is plaintext DNS, so it reveals the real name even though ECH hides it from the
TLS handshake.

anyech resolves the address in this order:

1. `-upstream-addr host:port` (explicit)
2. the system hosts file (`/etc/hosts`, or `%SystemRoot%\System32\drivers\etc\hosts`)
3. the system resolver

So if you already pin names in `hosts`, it is honoured automatically and no
plaintext lookup happens. The startup log says which applied, and lists every
address found:

```
anyech: upstream address 203.0.113.1:443, 198.51.100.2:443, [2001:db8::3]:443 (resolved via hosts file)
```

A name may map to several addresses; all of them are kept and tried in order,
IPv4 before IPv6. The address that last worked is reused for every following
connection, so a healthy address costs no extra attempts. When it fails the next
one is tried, and after the last one the list wraps around:

```
anyech: upstream address 203.0.113.1:443 failed: dial tcp ...: i/o timeout; trying next
```

With `203.0.113.1, 198.51.100.2, 2001:db8::3` the sequence is therefore 1 → 1 →
1 ... until 1 breaks, then 2 → 2 → 2 ... until it breaks, then 3, then back to
1. A recovered address is picked up again on the next round: no restart and no
manual reset. Each address is attempted at most once per connection, so an
upstream whose addresses are all down fails the request instead of hanging on
one attempt per address in a loop.

TLS still verifies the certificate against the real upstream name, so pinning
cannot weaken authentication.
