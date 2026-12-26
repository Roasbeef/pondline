# ADR-001 — Arti runs as a sidecar process behind an Erlang port, not as a NIF

**Status**: accepted · **Date**: 2026-10-31 · **Spec ref**: §6.1, §10.3, §10.4, §10.5, §13.1

## Decision

Tor is provided by `pondline-tor` (`native/pondline-tor`), a Rust binary on
`arti-client` that runs as a separate OS process. The BEAM starts it from an
Erlang port (`{packet, 4}`, binary, `exit_status`) owned by one actor in the
`tor` package (`packages/tor`), and the sidecar exits when its stdin reaches
end of file. This replaces the NIF of spec §10.3.

Two channels connect them:

- **Control frames** on the port: `Bootstrap`, `HostOnion(nickname,
  local_port)`, `Shutdown` out; `Ready`, `Bootstrapped`, `OnionReady`,
  `Failed`, `ServiceStatus` back. A small tag-and-length binary encoding with
  total decoding on both sides, documented in `tor/internal/codec` and
  `src/frame.rs`.
- **Streams** on sockets. Outbound: one unix-socket connection per stream to
  `<state-dir>/connect.sock`, opened with `CONNECT <v3>.onion:<port> <group>`
  and answered `OK` or `ERR <code>`, then raw bytes. The group selects an Arti
  `IsolationToken`: same group may share circuits, different groups never do.
  Inbound: the onion service forwards every accepted stream to
  `127.0.0.1:local_port`. The sidecar refuses any non-v3-onion target with
  `ERR not-onion` before touching Tor, and the Gleam `connect` takes an
  `OnionAddress`, so clearnet is unrepresentable on one side and refused on
  the other (spec §13.1).

The Gleam streams are passive-mode sockets (`{active, false}`). The spec's
read-credit machinery (§10.4, "Read credit") is not built.

## Why

A NIF is inside the VM, so a crash, abort or stall in Arti takes the BEAM
with it (spec §10.5). A process boundary makes that failure an `exit_status`
message the owner can restart from. Bytes that cross a real socket also give
ordinary backpressure: when the Gleam side stops calling `recv`, the kernel
buffer fills, the sidecar's write waits, `copy_bidirectional` stops reading
from Arti, and Arti's stream window stops granting the far end credit.

Evidence from the spike, run on the development machine (macOS, Rust 1.98,
OTP 29) against the live Tor network, with `PONDLINE_TOR_NETWORK=1 gleam test`
in `packages/tor` (passed on both runs; the second run, with all events
logged, is the source of the numbers below, and the first run agreed on the
rest):

| Measurement | Value |
|---|---|
| Release binary size | 16.9 MB |
| Bootstrap, cold state directory | 5.1 s and 6.3 s (host, client; an earlier run: 1.5 s, 8.1 s) |
| Bootstrap, warm state directory after restart | 0.2 s |
| `host_onion` returned | under 0.1 s (before the service is reachable) |
| Onion service launch to first successful stream | 10.6 s |
| First connect after a sidecar restart | 8.5 s (earlier run: 5.9 s) |
| Sidecar RSS (`ps -o rss=`), idle, one service or one stream | 38 to 45 MB |
| Round trip of bytes through two sidecars and Tor to a local echo server | ok |
| `kill -9` of the client sidecar with a stream open | BEAM survived; `recv` returned `Error(Closed)` at once; the actor restarted the sidecar and notified subscribers; a re-bootstrap and a new connection to the same onion succeeded |
| Slow reader (sink that never reads) | sender stalled with `send` timeout after 851,968 bytes accepted, and the next send succeeded once the sink drained |
| Sidecar exits when the owner dies without `Shutdown` | pid gone within 5 s (test) |

Versions and licenses: `arti-client`, `tor-hsservice`, `tor-cell`,
`tor-rtcompat` 0.47.0, `safelog` 0.10 (Arti crates are MIT OR Apache-2.0);
`tokio` 1.54; `rustls` 0.23 with the `ring` provider, installed explicitly
because Arti's `rustls` feature selects none (without it the sidecar panics
at its first TLS use).

Implemented and tested: the codec (Gleam and Rust, with shared golden
vectors), the port actor with bounded restarts, the unix-socket stream
handshake, clearnet refusal, onion hosting, and the crash and backpressure
behaviour above. Without the network flag the package's tests cover the
codec, the sidecar's refusals, EOF exit, `Shutdown`, and `kill -9` recovery
with no network.

## Consequences

- **Packaging**: the release bundle carries a second binary (16.9 MB). The
  Gleam tests need it built (`make sidecar`, or `PONDLINE_TOR_BIN`).
- **State directory**: holds Arti's keystore, so it is the secret. It is
  created mode 0700, must be unique per sidecar, and must be short enough
  for a unix socket path (about 100 bytes on macOS). Onion service identity
  keys live under it keyed by nickname; the same nickname is expected to
  give the same address after a restart, but the spike restarted only the
  client sidecar, so that is assumed, not shown.
- **Restart semantics**: a restarted sidecar is not bootstrapped and hosts no
  services; the owner re-bootstraps and re-hosts. The actor bounds
  consecutive restarts without a successful bootstrap (default 3).
- **Onion service hosting in Arti is newer than its client**, and its status
  reporting is not reliable: the service reported `DegradedUnreachable`
  throughout a run in which it was reachable within 10.6 s, and never
  reported `Running`. Callers must establish reachability by connecting, not
  by the status events.
- **Unmeasured**: long-running memory, circuit and descriptor churn over
  hours, many concurrent streams, and throughput. The sidecar bounds
  concurrent outbound streams (64), inbound streams (256), services (4) and
  isolation groups (1024); none was stress-tested. Vanguards, client
  authorization and multi-service management are not built.
- **Backpressure** here is the socket path only. A stalled stream holds a
  sidecar slot until closed, so the owner must close streams it abandons.
- **Revisit** if sustained hosting proves unstable, if the unreachable
  status persists in a way that breaks operations tooling, if Arti's
  onion-service API changes shape, or if the 16.9 MB binary or 40 MB idle
  footprint matters for the target deployments. A NIF is not an option to
  return to without a separate process-level crash story.

## Addendum: 2026-11-02

The project was renamed from Reedwire, and this record was updated to match. [ADR-014](014-the-name-is-pondline.md) has the decision.

## Addendum: 2026-11-29, exit streams for name resolution

[ADR-017](017-named-intro-endpoints.md) resolves a published name over Tor, and resolution is not onion traffic. It asks a recursive resolver over TCP, and for the fallback a web origin over HTTPS, so it needs a stream that leaves Tor through an exit relay. This addendum widens the sidecar's contract to carry exactly that and nothing else. The decision above stands: the control frames are unchanged, `CONNECT` is unchanged, and the sidecar still refuses every non-onion target on that verb.

**The verb is `RESOLVE-CONNECT`.** A client sends one line on the same socket, `<state-dir>/connect.sock`:

```text
RESOLVE-CONNECT <host>:<port>\n
```

and receives `OK\n` and raw bytes, or `ERR <code>\n` and a close, as for `CONNECT`. The name says what the verb is for. `CONNECT-EXIT` or `CONNECT-CLEARNET` would read as a variant of `CONNECT` and invite the next caller to use it for something else, and a bare `EXIT` would name a mechanism and not a purpose. The first token is matched whole, so no prefix test on `CONNECT` can catch it, and the `CONNECT` parser refuses it as malformed. The line has two tokens and no more. The rules, each enforced in the sidecar before the Tor client is touched:

- **A separate verb, a separate parser.** `connect::parse_line` is untouched and its tests still hold: `CONNECT` refuses every host that is not a v3 onion, including a resolver address and an exit target, with `not-onion`. `exit::parse_line` has its own grammar and shares no host logic with it. A new test fails if `CONNECT` ever accepts an exit target.
- **One fixed isolation group, and no name for it.** The line has no group field, and a third token is refused with `bad-request`, never ignored. Every exit stream uses one Arti isolation token that the sidecar creates at startup and keeps outside the map from group names to tokens. A reserved *name* would still be a name that some `CONNECT` line could try, and the parser would have to refuse it forever; a token that no name maps to cannot be reached by any line, and filling the map to its 1,024 groups cannot take it away. Arti never lets streams with different tokens share a circuit, so an exit stream never shares a circuit with a mailbox stream. The cost is that all resolutions by one daemon share a circuit group among themselves (below).
- **The host is an IPv4 literal or a strictly validated DNS name, and never an onion name.** A name ending in `.onion`, in any case and however malformed, is refused with `onion-host` before any other check. Otherwise the host is a dotted-quad IPv4 literal (no leading zeros, nothing else) or a DNS name of lowercase letters, digits and interior hyphens, in labels of 1 to 63 bytes, at least two labels, at most 253 bytes, whose last label contains a letter. There is no uppercase, no trailing dot, no underscore, no single label such as `localhost`, and no shorthand such as `1.2.3`. Anything else is `bad-host`. IPv6 literals are refused in this version: the default resolvers are IPv4 and an origin reached by name is reached over IPv6 by the exit's own resolution. A later change can add them with one grammar rule.
- **The port is 53 or 443**, matched as text, so `053` and `+53` are `bad-port`. 53 is DNS over TCP (RFC 7766) and 443 is the HTTPS fallback. No other port is expressible.
- **Arti is told, too.** The stream is opened with onion services switched off explicitly, so a host that slipped past the parser still could not become an onion connection, and Arti's own address filter refuses a local or private target, which the sidecar reports as `forbidden-target` before bootstrap or any circuit. The attempt is bounded at 30 seconds, since there is no descriptor fetch or rendezvous.

The new codes are `onion-host`, `bad-host`, `bad-port`, `exit-disabled` and `forbidden-target`. The rest (`bad-request`, `busy`, `not-bootstrapped`, `timeout`, `connect-failed`) are `CONNECT`'s. The sidecar logs no host and no payload for an exit stream, as it logs none for an onion stream.

**The Gleam side puts it in a module of its own.** `tor/exit` is the only place the verb is spoken, and only name-resolution code should import it. An `ExitHost` is built only by `parse_host`, which mirrors the sidecar's grammar and returns `OnionHost` for an onion name. An `ExitPort` has two variants, `DnsOverTcp` and `Https`, so no other port can be written. `open` takes the `Tor` handle and returns an `ExitStream`, a type distinct from `tor/stream.Stream`. Both are passive sockets with the same three operations, so the distinction adds no capability and a few repeated lines. It adds a wall: a function written for mailbox traffic cannot be handed a stream that left through an exit, and resolution code cannot pass its stream to it. The shared part is only the one-line exchange (`tor/internal/handshake`), which builds no line itself and so cannot widen either verb. `tor.outbound_socket` exposes the socket path that both `connect` and `exit.open` dial, and nothing else about the sidecar's internals. The restriction that mailbox and delivery code must not import `tor/exit` is a convention, not a compiler rule, and `make lint` does not check it yet.

**The operator can turn it off.** The sidecar takes `--no-exit-streams`, and `tor.Config` carries it as `exit_streams: ExitStreamsAllowed | ExitStreamsRefused`, set with `tor.with_exit_streams`. A refused sidecar answers every well-formed exit request `ERR exit-disabled`, and the choice is part of the command line the port owner rebuilds at each respawn, so a restarted sidecar keeps it (a test kills the sidecar and checks). The default is allowed. No exit traffic exists until the operator asks to resolve a name, so allowing it costs nothing at rest, and a default of refused would make the feature fail on first use with a code the operator has to look up. The security argument for refusing by default is a bug elsewhere that reaches the verb; the separate verb, the single importer and the explicit `ExitDisabled` code are what answer it, and an operator who will not accept exit traffic at all sets the switch and pastes a DNSSEC chain instead (ADR-017). The daemon's own configuration is not wired to this switch yet; that is for the change that adds the resolver.

**What it costs.**

- *Exit traffic is new.* Until now every byte left through an onion service. An exit relay sees the destination of an exit stream (the resolver's address, or the origin's) and, for DNS over TCP, the query in the clear. A DNSSEC chain makes a forged answer detectable but does not make the query private, so the exit and the resolver learn which name was looked up, though not by whom. For the fallback they see the origin and the TLS server name, not the content. An exit can delay, drop or refuse a stream, which is denial of service that falls back to the other path.
- *Resolutions by one daemon share circuits with each other.* One group for all exit streams means lookups of different names can ride one circuit and be linked to each other by whoever watches it. Per-lookup groups would unlink them at the price of a circuit build each, and the lookups are rare, so this may be worth changing; it is not decided here and costs one token per lookup if so.
- *Exit streams take slots from the 64 the sidecar allows for outbound streams.* A caller that opens many could starve mailbox streams. There is no separate cap, because a bounded number of resolution callers is a property of the code that will use it.
- *The sidecar's surface grew by one parser,* which is why it is small, tested against the `CONNECT` parser's own cases, and each of its refusals was broken once to see a named test fail.

**Implemented, tested, assumed.** Implemented: the verb, the policy switch, the Gleam module, and the changes to `Config`, the port arguments and `tor_ffi`. Tested without network, against the real sidecar binary: every refusal on the wire (onion host, other ports, malformed hosts, a group field, other verbs), `CONNECT`'s refusal of exit targets, `exit-disabled` and its survival of a restart, Tor's refusal of local addresses, and `not-bootstrapped` for a valid request. Unit tests cover the grammar, the isolation token and the wire codes. Tested on the live Tor network, opt-in with `PONDLINE_TOR_NETWORK=1` and so not in CI: `exit_network_test`, which bootstraps, sends one DNS query over TCP to `1.1.1.1:53` through an exit, and checks that the reply carries the query's id and the response bit. It passed on 2026-11-29 on macOS arm64. No HTTPS stream has been opened through an exit. Not tested by any test: that the exit stream's Arti preferences name the exit token and switch onion services off, since Arti's `StreamPrefs` cannot be read back; they are two lines in `open_exit`, visible in review.

**The spike: TLS over the stream, and the certificate store.** The HTTPS fallback needs `ssl` to run over the stream the sidecar hands back. It can. The socket is an ordinary `gen_tcp` socket in passive mode, connected through a unix-domain address and switched to `{packet, raw}` after the handshake, and a probe on OTP 29 showed `ssl:connect(Socket, Opts)` completing a TLS 1.3 handshake over exactly that, with `verify_peer`, `server_name_indication` and `public_key:pkix_verify_hostname_match_fun(https)`, followed by `ssl:send` and `ssl:recv` round trips. No `cb_info` or custom transport is needed, the stream stays passive, so backpressure is unchanged, and the calling process must own the socket, as it already does. The probe ran against a local `ssl` server on a unix-domain socket with a test CA, not through Tor and an exit, so a handshake through the sidecar to a real origin is unproven. The code is not kept: wiring it means one more external in `tor_ffi.erl` and a TLS stream type in `tor/exit`, and its test needs either a network or a test hook that builds an `ExitStream` from a socket, so it belongs with the resolver slice that will call it. As for trust anchors, `public_key:cacerts_get/0` in OTP 29 reads the host's store: on macOS by running `/usr/bin/security`, on Linux by trying the files `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem` and `/etc/ssl/cert.pem` among others, and it returns `{error, no_cacerts_found}` when none exists. On the development machine it returned 156 certificates. That is not usable as the release's only store under ADR-003. That release promises to run on a machine with none of the build toolchain, and a minimal container has no `ca-certificates` package, so the fallback would fail at first use on exactly the hosts the self-contained release targets. It also makes what the daemon trusts a property of the host and not of the release, the opposite of the root-zone trust anchor the release ships for DNSSEC. The release should carry a pinned Mozilla root bundle as a PEM file under its `priv`, load it at startup with `public_key:cacerts_load/1` (checked here: it replaces the store, and `cacerts_get/0` then returns the bundle's 128 certificates), and pass `public_key:cacerts_get()` as the `cacerts` option. A bundle goes stale, so a revoked root needs a release, the same cost as a root-key rollover, and the release script should record the bundle's source and hash. An operator-controlled setting that selects the host store instead is a reasonable later addition and is not needed first. The `ssl`, `public_key` and `asn1` applications already ship in the release (ADR-003, finding 3), so this adds one data file and no code dependency. The Linux half of this paragraph is read from the OTP source, not run.

## Addendum: 2026-11-30, one circuit for each exit stream, and TLS

This replaces "one fixed isolation group" in the exit-stream addendum.

**Every exit stream gets its own isolation token.** With one token, both
DNS resolvers and the web request could use the same circuit. One
hostile exit could then block both resolvers, which forces the web
origin when the requester has allowed it. It could also link a daemon's
lookups by their circuit. The sidecar now makes a new token for each
`RESOLVE-CONNECT`. No `CONNECT` line can name a token, and the sidecar
never uses one again, so Arti cannot put an exit stream on the same
circuit as any other stream. The request line does not change. Each
resolver attempt and each web fetch needs its own circuit, so a lookup
takes longer. A hostile exit can still block the stream it carries, and
Arti may choose the same relay for two circuits. The risk is lower, not
gone.

**TLS is built and was tested through a live exit.** On 2026-11-29, on
macOS arm64, a verified HTTPS request to `example.com` got an HTTP
response. The same request with an unrelated root certificate was
refused. CI does not run this test. The certificates are passed to each
connection. The advice above to load them with `cacerts_load/1` and pass
`cacerts_get/0` is withdrawn, because `cacerts_get/0` loads the host's
certificates when OTP's own store is empty. Revoked certificates are not
checked for.

**Lint R23 now enforces who may import exit streams.** Only `tor` and
`daemon/resolver` may import `tor/exit` and the modules below it. Only
`tor` may import `tor/internal`, and only `daemon/resolver` may import
its own dialer. Tests and the simulation are exempt. The rule cannot see
a new dialer that opens an ordinary socket.

**The isolation preferences are now tested.** The first exit-stream
addendum says that no test can read Arti's `StreamPrefs`. The tests now
check the token and the onion-service setting through its `Debug` text,
and fail if they cannot find exactly one token. An Arti upgrade can
change that text, and the tests must then be fixed, not removed.

**A live exit can fail to open.** On 2026-11-29, one of three live DNS
runs failed when an exit stream could not be opened. In a separate
probe, 38 of 40 streams opened, and the other two timed out at 30
seconds. Most took a few seconds, and one took 19. The earlier build
with one shared token was not measured, so this does not show whether
the new tokens cause failures. The resolver's limits stay at 45 seconds
for each attempt and 180 seconds for a lookup. A lookup tries the second
resolver when the first fails. The live test checks each resolver on its
own, so it fails if either one does, and it does not retry.

## Addendum: 2026-11-30, a full group table starts again

The sidecar remembers 1024 isolation groups, and until now it refused a
new one once it had them. It forgot none until it restarted. Each queue,
ticket and rendezvous uses a group, and each ADR-017 request adds one
where it is sent and one where it is redeemed. With `--auto-approve`,
strangers cause some of those. A daemon that ran long enough could
therefore reach nothing new until its sidecar restarted.

**A new group that finds the table full now empties it first.** Arti never
repeats a token, so a group that was forgotten gets a new one, and its
next stream uses a new circuit. Two groups still never share a circuit.
Open streams keep theirs, and exit streams never used the table. The cost
is at most one new circuit for each group still in use, once in every 1024
new groups. The `too-many-groups` refusal is gone, because nothing can
cause it.

**Forgetting only the oldest group was rejected.** It would keep more
circuits, but needs an order to be kept as groups are used. Emptying the
table keeps the same separation with less code.
