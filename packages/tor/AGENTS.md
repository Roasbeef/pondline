# tor

## Purpose

Tor for Pondline: outbound onion streams, onion-service hosting, and exit
streams for name resolution only, through `pondline-tor`, a separate OS
process running Arti (`native/pondline-tor`).
The sidecar replaces the NIF of spec §10.3. A crash in Arti cannot take the
BEAM down, and because stream bytes cross a real socket, the BEAM's
passive-mode socket buffers give backpressure end to end, so this package
builds no read-credit machinery (spec §10.4).

## Key Types

- `tor`: `start(Config)` returns a `Tor`; `bootstrap`, `host_onion`,
  `connect`, `outbound_socket`, `subscribe`, `sidecar_pid`, `shutdown`.
  `TorError`, `Event` and `OnionHost` are the typed outcomes. `Config`
  carries `exit_streams` (`ExitStreamsAllowed` by default, set with
  `with_exit_streams`). The port owner is a
  `weft/state_machine` (below) that owns the port and the restart policy.
- `tor/stream`: the opaque passive `Stream` (`send`, `recv`, `close`) and
  the handshake that opens one over the sidecar's unix socket, with
  `OpenError` and `Refusal` for typed failures.
- `tor/exit`: the exit verb, `RESOLVE-CONNECT`, in a module of its own.
  `ExitHost` (an IPv4 literal or a strict DNS name, never onion), `ExitPort`
  (`DnsOverTcp` 53 or `Https` 443, nothing else representable), `open`, and
  an `ExitStream` that is not a `tor/stream.Stream`. Only name-resolution
  code may import it; mailbox and delivery code must not, and lint R23 fails
  the build if any does. `connect` is `@internal` and exists for
  `tor/exit/tls`.
- `tor/exit/tls`: verified TLS over an exit stream, for the HTTPS fallback.
  `open` takes one `ExitHost`, which is where the exit connects, the SNI and
  the name that is checked. An IPv4 literal is refused before a stream
  opens. A `TrustStore` comes only from `trust_store(pem)`, which refuses a
  bundle that has no certificate, or any entry it cannot decode. A
  `TlsStream` has `send`, `recv` and `close`.
- `tor/address`: `OnionAddress` and `Port`, mirroring `core/endpoint`
  because `tor` must not depend on `core`. There is no constructor for a
  clearnet host.
- `tor/internal/codec`: the control protocol, requests out and events back,
  with total decoding. The wire format is documented in its module doc and
  in `native/pondline-tor/src/frame.rs`.
- `tor/internal/handshake`: the one-line `OK` or `ERR <code>` exchange both
  verbs share. It builds no request line, so it cannot widen either verb.
- `tor/internal/ffi_port`, `tor/internal/ffi_socket`,
  `tor/internal/ffi_tls`, `src/tor_ffi.erl`: the externals and the one
  Erlang shim; every function catches every exception.

## Relationships

Depends on `gleam_stdlib`, `gleam_erlang`, `gleam_otp` and `weft`
(pinned `== 0.4.6`; `docs/weft.md`), and on OTP's `ssl` and `public_key`,
which the release already carries (ADR-003) and which the shim starts on
first use. Does not depend on `core` or any other Pondline package. Consumed later by the mailbox
(hosting) and the delivery path (outbound streams). The binary it drives is
`native/pondline-tor` (`make sidecar`); the tests find it through
`PONDLINE_TOR_BIN`, defaulting to the release build in the repository.

## The port owner

`tor` is a weft state machine, the shape `spindle` uses for its helper
process. The state is the sidecar's phase; the data (config, next request
id, pending requests, subscribers, restart count) changes without moving a
deadline, which is why it is not part of the phase.

| Phase | Entered from | Leaves on |
|---|---|---|
| `Starting(port)` | init; `Restarting` on `Respawn` | `Ready` to `Serving`; exit, bad frame or `ReadyTimeout` to `Restarting` or `GivenUp` |
| `Serving(port)` | `Starting` on `Ready` | exit or bad frame to `Restarting` or `GivenUp` |
| `Restarting` | `Starting` or `Serving` on failure | `Respawn` to `Starting`; a failed spawn counts as another failure |
| `GivenUp` | any failure past `max_restarts` | terminal |

The same table, checked by lint R14 against the type, is in the module doc
of `src/tor.gleam`. Two deadlines are the machine's: `ReadyTimeout` is the
state timeout of `Starting`, armed by the enter callback, and `Respawn` is
the named timeout `respawn`, armed only in `sidecar_failed`. `AwaitReady`
is postponed in `Starting` and `Restarting` and replayed by the next phase
change; `Bootstrap` and `HostOnion` outside `Serving` are answered at once
with `SidecarUnavailable`. Each port gets its own selector
(`with_selector` at `Respawn`), so a dead port's last messages are never
read as the new port's. A request's reply deadline belongs to its caller.
`start`'s own wait is the worst case of a sidecar silent every time: one
ready timeout per start plus the summed respawn backoffs, derived from the
same `backoff_ms` the machine arms (`lifecycle_test`).

## Traffic

- Control frames over an Erlang port, `{packet, 4}`, 4-byte big-endian
  length prefix: `Bootstrap`, `HostOnion`, `Shutdown` out; `Ready`,
  `Bootstrapped`, `OnionReady`, `Failed`, `ServiceStatus` back. Requests
  carry an id echoed by the reply.
- Messages to the machine: one `Subject` message per call, a reply
  `Subject` per request, and `Abandon*` when a caller times out.
  Subscribers receive `Event`s.
- One unix-socket connection per outbound stream, to
  `<state-dir>/connect.sock`: a `CONNECT` line (onion) or a
  `RESOLVE-CONNECT <host>:<port>` line (exit, name resolution only), `OK`
  or `ERR <code>`, then raw bytes. These never pass through the machine.
  Exit streams leave Tor through an exit relay, the only Pondline traffic
  that does (ADR-001, exit-stream addendum).
- The sidecar's command line is `--state-dir <dir>` and, when the operator
  refuses exit traffic, `--no-exit-streams`. The machine rebuilds it at every
  respawn.

## Invariants

- The sidecar exits when its stdin closes, so a dead owner never leaves an
  orphan (`test/tor/sidecar_test.gleam`, owner killed without `Shutdown`).
- A sidecar that never reports ready, or that exits at once, ends in
  `GivenUp` and `start` returns `NeverReady`
  (`test/tor/lifecycle_test.gleam`, with stand-in scripts).
- A killed sidecar (`kill -9`) does not affect the VM: the machine fails
  pending requests, tells subscribers, and restarts it within
  `max_restarts` consecutive restarts without a successful bootstrap. A
  restarted sidecar is not bootstrapped; the owner re-bootstraps and
  re-hosts.
- No clearnet connect path: `connect` takes an `OnionAddress`, and the
  sidecar independently refuses a non-v3-onion host with `ERR not-onion`
  before any Tor work (spec §13.1).
- Exit streams are a separate verb with a separate parser. The sidecar's
  `CONNECT` still refuses every non-onion host, including an exit target
  (`exit_test`, `connect_verb_still_refuses_exit_targets_test`). The exit
  verb has no group field. Its hosts are IPv4 literals or strict DNS names,
  never `.onion`, and its ports are 53 and 443 only, on both sides of the
  socket.
- Each exit stream has an isolation token that nothing else has used or
  will use, so it never shares a circuit with a mailbox stream or with
  another exit stream (ADR-001, "one circuit for each exit stream"). In
  `native/pondline-tor/src/isolation.rs` no token leaves the module. An
  `ExitRoute` takes no argument to make, cannot be copied, is consumed by
  its one `connect`, and opens only an `ExitTarget`. An `OnionRoute` opens
  only an onion `Target`. Only group tokens are kept, so a full group table
  does not affect exit streams. A new group that finds the table full
  empties it first, and none is refused. A forgotten group gets a token
  nothing has had, so two groups still never share a circuit (ADR-001). The tests read the token from the
  preferences Arti is given, along with whether onion services are allowed.
- With `ExitStreamsRefused` every exit request is `Refused(ExitDisabled)`,
  and a respawned sidecar keeps the choice
  (`exit_refusal_survives_a_restart_test`).
- No TLS connection is opened without verification, and no function or
  option turns it off. The peer, its chain and its host name are checked
  against the certificates the caller passes. The versions are 1.2 and 1.3.
  The host's certificate store is never read, and neither is OTP's store for
  the whole VM, because `public_key:cacerts_get/0` reads the host's when that
  one is empty. Session resumption is off, so an origin cannot use it to link
  two lookups. `log_level` is off, because OTP logs a refused certificate
  with the host name beside it. Revocation is not checked, and certificate
  dates are judged by the host's clock.
- A failed handshake closes its socket. A caller killed during a handshake
  or a read leaves nothing open, although OTP may wait up to five seconds
  for the peer to close first. `exit_tls_test` runs all of this with a real
  TLS server on a real unix socket, through the same `open_at` production
  uses, with certificates made for each test.
- Decoding is total on both sides; an undecodable control frame closes the
  sidecar rather than being guessed at.
- Streams are passive. A reader that stops calling `recv` stops the
  sender through the socket; a `send` timeout means stalled, not failed.
- Secrets never appear in argv (only `--state-dir`) or logs. The state
  directory is mode 0700 and holds Arti's keys, so it is the secret.
- The state directory path must be short enough for a unix socket
  (about 100 bytes on macOS) and unique to one sidecar.

## Deep Docs

- `docs/adr/001-tor-sidecar.md` (the decision, measurements, limits, and
  the exit-stream addendum with the TLS and certificate-store spike).
- `docs/adr/017-named-intro-endpoints.md` (why resolution needs exits).
- `docs/spec.md` §6.1, §10.3–10.5, §11.1, §13.1.
- `docs/weft.md` (the rules this port is held to) and
  `docs/gleam-style.md` Part III (process machinery, FFI) and Part IV.
