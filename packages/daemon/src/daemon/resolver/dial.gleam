//// How the resolver opens a stream: through a Tor exit in production, and
//// through whatever a test supplies.
////
//// Name resolution is the one Pondline traffic that leaves onion services
//// (spec §6.1). This module is where that happens, and
//// `docs/adr/001-tor-sidecar.md` says why the exit verb has a module of its
//// own. `over_tor` is the only function in `src` that builds a `Dialer`, and
//// it reaches the network only through `tor/exit` and `tor/exit/tls`, so no
//// configuration can make a release resolve a name over clearnet. Lint R23
//// keeps those two modules out of the rest of the tree.
////
//// A `Dialer` is a record of two functions, so that a test or the
//// simulation can run every branch of the resolver without Tor. There is no
//// loopback dialer here, even for the loopback carrier. A resolver and a
//// web origin are not mailboxes, so no loopback address stands for one, and
//// a daemon without Tor gets `NoSidecar`.
////
//// ## Why not `transport.Connection`
////
//// `daemon/transport` already has a record of send, receive and close, and
//// mailbox calls take it. If an exit stream were wrapped in it, the wall that
//// `tor/exit`'s stream types put between resolution and mailbox traffic
//// would be gone. `Stream` is a separate type with the same three fields,
//// so neither kind of code can be given the other's stream.

import gleam/result
import tor
import tor/exit.{type ExitError, type ExitHost}
import tor/exit/tls.{type TlsError, type TrustStore}
import tor/stream.{type StreamError}

/// The most bytes asked of a DNS stream in one read.
pub const read_chunk_bytes = 4096

/// One open byte stream for resolution. It belongs to the process that
/// opened it and closes when that process dies.
pub type Stream {
  Stream(
    /// Writes all of the bytes or fails.
    send: fn(BitArray) -> Result(Nil, StreamError),
    /// Waits up to this many milliseconds for the next bytes.
    receive: fn(Int) -> Result(BitArray, StreamError),
    /// Releases the stream. Safe to call after any failure.
    close: fn() -> Nil,
  )
}

/// Why a stream could not be opened. No variant carries a host or anything
/// a peer sent.
pub type DialError {
  /// The daemon runs no Tor sidecar, so there is no exit to use.
  NoSidecar

  /// The exit stream could not be opened.
  ExitFailed(reason: ExitError)

  /// The verified TLS connection could not be opened. This covers the exit
  /// stream under it.
  TlsFailed(reason: TlsError)
}

/// Opens the two kinds of stream resolution needs.
pub type Dialer {
  Dialer(
    /// Opens a stream to port 53 of a recursive resolver. The integer is
    /// the timeout of each step, in milliseconds.
    dns: fn(ExitHost, Int) -> Result(Stream, DialError),
    /// Opens a TLS stream to port 443 of a web origin, verified for that
    /// host against these certificates. The integer is the timeout of each
    /// step, in milliseconds.
    web: fn(ExitHost, TrustStore, Int) -> Result(Stream, DialError),
  )
}

/// The production dialer, which reaches everything through a Tor exit.
/// `sidecar` is asked for the handle on every dial and not captured, so a
/// carrier restart never leaves a stale handle here (`daemon/carrier`).
///
/// ## Examples
///
/// ```gleam
/// dial.over_tor(fn() { carrier.sidecar(handle) })
/// // -> Dialer(..)
/// ```
pub fn over_tor(sidecar: fn() -> Result(tor.Tor, Nil)) -> Dialer {
  let running = fn() { sidecar() |> result.replace_error(NoSidecar) }

  Dialer(
    dns: fn(host, timeout_ms) {
      use started <- result.try(running())
      use opened <- result.map(
        exit.open(started, host, exit.DnsOverTcp, timeout_ms)
        |> result.map_error(ExitFailed),
      )

      Stream(
        send: exit.send(opened, _, timeout_ms),
        receive: exit.recv(opened, read_chunk_bytes, _),
        close: fn() { exit.close(opened) },
      )
    },
    web: fn(host, roots, timeout_ms) {
      use started <- result.try(running())
      use opened <- result.map(
        tls.open(started, host, roots, timeout_ms)
        |> result.map_error(TlsFailed),
      )

      Stream(
        send: tls.send(opened, _),
        receive: tls.recv(opened, _),
        close: fn() { tls.close(opened) },
      )
    },
  )
}
