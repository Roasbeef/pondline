//// Exit streams, for resolving a published name and for nothing else.
////
//// Pondline's mailbox traffic is onion-only (spec section 6.1). Resolving a
//// name is the one traffic that cannot be: it asks a DNS resolver over TCP,
//// or a web origin over HTTPS, and neither is an onion service
//// (`docs/adr/017-named-intro-endpoints.md`, and the exit-stream addendum
//// of `docs/adr/001-tor-sidecar.md`). This module is the whole of that
//// exception on the Gleam side, and only name-resolution code should
//// import it. Mailbox and delivery code must not.
////
//// ## Why a module of its own, with types of its own
////
//// A stream here is an `ExitStream`, not a `tor/stream.Stream`. Both are
//// passive sockets with the same three operations, so the types add no
//// capability. They add a wall: a function written for mailbox traffic
//// cannot be handed a stream that left through an exit, and resolution
//// code cannot pass its stream where an onion stream is expected. The
//// destination is fixed when the stream opens, which is why the type
//// carries the distinction and the three operations repeat.
////
//// ## What a caller can say
////
//// - The host is an `ExitHost`: an IPv4 literal or a strictly validated DNS
////   name. There is no constructor for an onion name; `parse_host` refuses
////   one with `OnionHost`, and so does the sidecar.
//// - The port is an `ExitPort`, which has two values: DNS over TCP (53) and
////   HTTPS (443). No other port is representable.
//// - There is no isolation group. The sidecar gives each exit stream an
////   isolation token of its own, which it never uses again and which no
////   mailbox group can name. An exit stream therefore never shares a
////   circuit with a mailbox stream or with another exit stream, and opening
////   one usually means building a circuit (ADR-001, "one circuit for each
////   exit stream").
////
//// The sidecar enforces all three again, so a bug here does not open a
//// path to clearnet. It can be told to refuse exit streams outright
//// (`tor.with_exit_streams`), in which case every `open` is
//// `Refused(ExitDisabled)`.
////
//// A stream opened here carries whatever is written to it in the clear, so
//// it suits DNS alone. HTTPS goes through `tor/exit/tls`, which opens its
//// own stream with `connect` and verifies the origin before it returns.

import gleam/int
import gleam/list
import gleam/result
import gleam/string
import tor.{type Tor}
import tor/internal/ffi_socket.{type Socket}
import tor/internal/handshake
import tor/stream.{type StreamError}

/// The longest DNS name, in bytes, without a trailing dot.
pub const max_name_bytes = 253

/// The longest DNS label, in bytes.
pub const max_label_bytes = 63

/// Where an exit stream may go: an IPv4 literal or a DNS name, never an
/// onion service. The text is exactly what goes on the wire.
pub opaque type ExitHost {
  ExitHost(text: String)
}

/// Why a host was refused.
pub type HostError {
  /// The name ends in `.onion`. Judged first, so a malformed onion name is
  /// still reported as one.
  OnionHost

  /// Neither an IPv4 literal nor a valid DNS name.
  MalformedHost
}

/// The ports an exit stream may reach. Nothing else is representable.
pub type ExitPort {
  /// DNS over TCP, port 53, to a recursive resolver (RFC 7766).
  DnsOverTcp

  /// HTTPS, port 443, to a web origin for the well-known fallback.
  Https
}

/// An open, passive-mode exit stream.
pub opaque type ExitStream {
  ExitStream(socket: Socket)
}

/// Why the sidecar refused to open an exit stream. The variants are the
/// closed set of `ERR` codes this verb can produce.
pub type ExitRefusal {
  /// The host ends in `.onion`.
  RefusedOnionHost

  /// The host is not an IPv4 literal or a valid DNS name.
  RefusedBadHost

  /// The port is not 53 or 443.
  RefusedBadPort

  /// The request line was malformed.
  BadRequest

  /// The operator started the sidecar with exit streams off.
  ExitDisabled

  /// The sidecar has as many streams open as it allows.
  Busy

  /// The Tor client has not bootstrapped.
  NotBootstrapped

  /// Tor refused the target, as it does for a private or local address.
  ForbiddenTarget

  /// Opening the stream took too long.
  ConnectTimedOut

  /// Any other connect failure, such as an exit that rejects the port.
  ConnectFailed

  /// A code this version does not know.
  UnknownRefusal
}

/// Why opening an exit stream failed.
pub type ExitError {
  /// The sidecar's socket could not be reached or the reply did not
  /// arrive.
  SidecarUnreachable(reason: StreamError)

  /// The sidecar refused.
  Refused(reason: ExitRefusal)

  /// The sidecar answered with something that is neither `OK` nor `ERR`.
  HandshakeViolation
}

/// Parses an exit host: an IPv4 literal, or a DNS name of lowercase
/// letters, digits and interior hyphens in labels of 1 to 63 bytes, at
/// least two labels, 253 bytes at most, with a letter in the last label.
/// No uppercase, no trailing dot, no underscore, no IPv6 literal: there is
/// one spelling per name. An onion name is `OnionHost`.
///
/// ## Examples
///
/// ```gleam
/// assert exit.parse_host("example.onion") == Error(exit.OnionHost)
/// ```
///
/// ```gleam
/// assert exit.parse_host("Example.com") == Error(exit.MalformedHost)
/// ```
pub fn parse_host(text: String) -> Result(ExitHost, HostError) {
  case string.ends_with(string.lowercase(text), ".onion") {
    True -> Error(OnionHost)
    False ->
      case is_ipv4(text) || is_dns_name(text) {
        True -> Ok(ExitHost(text:))
        False -> Error(MalformedHost)
      }
  }
}

/// The host as it goes on the wire.
///
/// ## Examples
///
/// ```gleam
/// exit.host_text(host)
/// // -> "1.1.1.1"
/// ```
pub fn host_text(host: ExitHost) -> String {
  host.text
}

/// What kind of address an `ExitHost` is.
pub type HostKind {
  /// A dotted-quad IPv4 literal.
  Ipv4Literal

  /// A DNS name.
  DnsName
}

/// Whether the host is an IPv4 literal or a DNS name. The two cannot be
/// confused, because the last label of a DNS name has a letter in it.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(host) = exit.parse_host("1.1.1.1")
/// assert exit.host_kind(host) == exit.Ipv4Literal
/// ```
pub fn host_kind(host: ExitHost) -> HostKind {
  case is_ipv4(host.text) {
    True -> Ipv4Literal
    False -> DnsName
  }
}

/// The port's number: 53 or 443.
///
/// ## Examples
///
/// ```gleam
/// assert exit.port_number(exit.Https) == 443
/// ```
pub fn port_number(port: ExitPort) -> Int {
  case port {
    DnsOverTcp -> 53
    Https -> 443
  }
}

/// True for four decimal octets, each 0 to 255 with no leading zero.
fn is_ipv4(text: String) -> Bool {
  let octet = fn(part: String) {
    is_decimal(part)
    && { part == "0" || !string.starts_with(part, "0") }
    && result.unwrap(int.parse(part), 256) <= 255
  }

  // Exactly four parts, each an octet; any other count is not an address.
  case string.split(text, ".") {
    [_, _, _, _] as parts -> list.all(parts, octet)
    _ -> False
  }
}

/// True for a non-empty string of ASCII digits only. `int.parse` accepts a
/// sign, which an octet must not have.
fn is_decimal(text: String) -> Bool {
  text != ""
  && list.all(string.to_graphemes(text), string.contains("0123456789", _))
}

/// True for a DNS name by the rules in `parse_host`.
fn is_dns_name(text: String) -> Bool {
  let labels = string.split(text, ".")
  let letters = "abcdefghijklmnopqrstuvwxyz"
  let label_ok = fn(label: String) {
    let size = string.byte_size(label)
    size >= 1
    && size <= max_label_bytes
    && !string.starts_with(label, "-")
    && !string.ends_with(label, "-")
    && list.all(string.to_graphemes(label), string.contains(
      letters <> "0123456789-",
      _,
    ))
  }
  let tld_has_letter =
    list.last(labels)
    |> result.map(fn(tld) {
      list.any(string.to_graphemes(tld), string.contains(letters, _))
    })
    |> result.unwrap(False)

  // Dropping one label leaves something only when there are two or more.
  string.byte_size(text) <= max_name_bytes
  && list.drop(labels, 1) != []
  && list.all(labels, label_ok)
  && tld_has_letter
}

/// Opens an exit stream through `sidecar`. `timeout` bounds
/// each step of the handshake; the sidecar itself gives up on an exit
/// connection after 30 seconds. The stream belongs to the calling process.
///
/// Do not call this from mailbox or delivery code. It is for resolving a
/// name and fetching its well-known document, which is the only traffic
/// allowed to leave through an exit.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(host) = exit.parse_host("1.1.1.1")
/// exit.open(tor, host, exit.DnsOverTcp, 40_000)
/// // -> Ok(stream)
/// ```
pub fn open(
  sidecar: Tor,
  host: ExitHost,
  port: ExitPort,
  timeout: Int,
) -> Result(ExitStream, ExitError) {
  open_at(tor.outbound_socket(sidecar), host, port, timeout)
}

/// Opens an exit stream through the sidecar socket at `socket_path`. Split
/// from `open` so tests can drive a sidecar they started themselves.
///
/// ## Examples
///
/// ```gleam
/// exit.open_at("/tmp/pl/connect.sock", host, exit.Https, 40_000)
/// // -> Ok(stream)
/// ```
pub fn open_at(
  socket_path: String,
  host: ExitHost,
  port: ExitPort,
  timeout: Int,
) -> Result(ExitStream, ExitError) {
  connect(socket_path, host, port, timeout) |> result.map(ExitStream)
}

/// Opens an exit stream and returns its bare socket, which the calling
/// process owns. It exists for `tor/exit/tls`, which takes the socket over
/// for TLS. Everything else uses `open`, whose stream type keeps exit
/// traffic apart from mailbox traffic.
///
/// ## Examples
///
/// ```gleam
/// exit.connect("/tmp/pl/connect.sock", host, exit.Https, 40_000)
/// // -> Ok(socket)
/// ```
@internal
pub fn connect(
  socket_path: String,
  host: ExitHost,
  port: ExitPort,
  timeout: Int,
) -> Result(Socket, ExitError) {
  let line =
    "RESOLVE-CONNECT "
    <> host.text
    <> ":"
    <> int.to_string(port_number(port))
    <> "\n"

  handshake.exchange(socket_path, line, timeout)
  |> result.map_error(open_error)
}

/// Maps the shared handshake's failure to this verb's typed error.
fn open_error(failure: handshake.Failure) -> ExitError {
  case failure {
    handshake.Unreachable(reason) -> SidecarUnreachable(stream_error(reason))
    handshake.Coded(code) -> Refused(refusal(code))
    handshake.Violation -> HandshakeViolation
  }
}

/// The refusal for an `ERR` code.
fn refusal(code: String) -> ExitRefusal {
  case code {
    "onion-host" -> RefusedOnionHost
    "bad-host" -> RefusedBadHost
    "bad-port" -> RefusedBadPort
    "bad-request" -> BadRequest
    "exit-disabled" -> ExitDisabled
    "busy" -> Busy
    "not-bootstrapped" -> NotBootstrapped
    "forbidden-target" -> ForbiddenTarget
    "timeout" -> ConnectTimedOut
    "connect-failed" -> ConnectFailed
    _ -> UnknownRefusal
  }
}

/// Maps the socket layer's error to the public one.
fn stream_error(error: ffi_socket.SocketError) -> StreamError {
  case error {
    ffi_socket.Closed -> stream.Closed
    ffi_socket.Timeout -> stream.Timeout
    ffi_socket.SocketFailed -> stream.Failed
  }
}

/// Sends bytes, waiting at most `timeout` milliseconds while the socket is
/// full. A `Timeout` means the reader is not keeping up; treat the stream
/// as stalled rather than resend.
///
/// ## Examples
///
/// ```gleam
/// exit.send(s, <<"query":utf8>>, 5000)
/// // -> Ok(Nil)
/// ```
pub fn send(
  stream: ExitStream,
  data: BitArray,
  timeout: Int,
) -> Result(Nil, StreamError) {
  ffi_socket.send(stream.socket, data, timeout)
  |> result.map_error(stream_error)
}

/// Receives between one and `max_bytes` bytes, waiting at most `timeout`
/// milliseconds. The stream is passive, so bytes arrive only when this is
/// called.
///
/// ## Examples
///
/// ```gleam
/// exit.recv(s, 4096, 5000)
/// // -> Ok(<<...>>)
/// ```
pub fn recv(
  stream: ExitStream,
  max_bytes: Int,
  timeout: Int,
) -> Result(BitArray, StreamError) {
  ffi_socket.recv(stream.socket, max_bytes, timeout)
  |> result.map_error(stream_error)
}

/// Closes the stream. Closing an already-closed stream is harmless.
///
/// ## Examples
///
/// ```gleam
/// exit.close(s)
/// // -> Nil
/// ```
pub fn close(stream: ExitStream) -> Nil {
  let _ = ffi_socket.close(stream.socket)
  Nil
}
