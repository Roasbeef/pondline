//// TLS over an exit stream, for the HTTPS half of name resolution (ADR-017)
//// and for nothing else.
////
//// An exit relay carries these bytes and can change any of them, so the
//// certificate check is the only thing that ties an answer to its web
//// origin. This module is built so that the check cannot be left out. There
//// is no function that opens a connection without verifying it, no option
//// that changes what is verified, and no way to pair one host's stream with
//// another host's name.
////
//// ## What a caller can say
////
//// - **The host.** `open` takes one `ExitHost`. That host is where the exit
////   connects, the name sent as SNI, and the name the certificate must
////   match. An IPv4 literal is refused with `NotADnsName` before a stream is
////   opened. SNI cannot carry one (RFC 6066), and a public CA will certify
////   some addresses, so a name whose domain was an address could otherwise
////   pass the check.
//// - **The trusted certificates.** A `TrustStore` comes only from
////   `trust_store`, which refuses a bundle that holds no certificate or
////   holds one it cannot read. Every store therefore has at least one
////   certificate and all the certificates of its file. Nothing here reads
////   the host's store, and nothing uses OTP's store for the whole VM, which
////   reads the host's when it is empty.
//// - **The time allowed.** The handshake and each read have a bound.
////
//// The port is always 443. The versions are TLS 1.2 and 1.3, with OTP's
//// default cipher suites. Session resumption is off, so an origin cannot use
//// it to link two lookups. OTP's own TLS log is off for these connections,
//// because it records the host name when it refuses a certificate. The
//// other rules are listed beside `tls_connect` in `tor_ffi.erl`.
////
//// ## What is not checked
////
//// Revocation is not checked: there is no CRL or OCSP request, and each
//// would be more exit traffic that names the origin. Certificate validity
//// is judged by the host's clock. OTP reads that clock itself, so it is not
//// the clock the DNSSEC verifier is given.
////
//// ## Ownership
////
//// A `TlsStream` belongs to the process that opened it. If that process
//// dies, even during the handshake, OTP's TLS connection process sees it
//// and closes the socket, so the sidecar ends the exit stream. That can
//// take up to five seconds if the peer does not close first. A failed
//// `open` leaves nothing open.

import gleam/bool
import gleam/result
import tor.{type Tor}
import tor/exit.{type ExitError, type ExitHost}
import tor/internal/ffi_socket
import tor/internal/ffi_tls
import tor/stream.{type StreamError}

/// The certificates a connection may be verified against. It is never
/// empty, and `trust_store` is the only way to make one.
pub opaque type TrustStore {
  TrustStore(roots: List(ffi_tls.Root))
}

/// Why a PEM bundle is not a trust store.
pub type TrustStoreError {
  /// The bundle holds no certificate.
  NoCertificates

  /// A block of the bundle is cut short, is not a certificate, or does not
  /// decode. The whole bundle is refused, so a root is never lost silently.
  MalformedBundle
}

/// An open TLS connection to a verified origin.
pub opaque type TlsStream {
  TlsStream(tls: ffi_tls.Tls)
}

/// Why a verified connection could not be opened. No variant carries the
/// host's name or anything the peer sent.
pub type TlsError {
  /// The host is an IPv4 literal. No stream was opened.
  NotADnsName

  /// The exit stream could not be opened, so TLS never started.
  ExitFailed(reason: ExitError)

  /// The handshake did not finish in time.
  HandshakeTimedOut

  /// The origin's certificate chain does not end at a certificate in the
  /// trust store.
  UnknownAuthority

  /// A certificate in the chain is expired or not yet valid.
  CertificateExpired

  /// The origin's certificate is for another name.
  HostnameMismatch

  /// A certificate in the chain was refused for another reason.
  CertificateRefused

  /// The handshake failed in some other way, such as having no TLS version
  /// in common, or the peer closing the connection.
  HandshakeFailed
}

/// Reads a trust store from a PEM bundle. Text outside the PEM blocks is
/// ignored, as it is in any PEM file.
///
/// ## Examples
///
/// ```gleam
/// assert tls.trust_store(<<>>) == Error(tls.NoCertificates)
/// ```
pub fn trust_store(pem: BitArray) -> Result(TrustStore, TrustStoreError) {
  case ffi_tls.decode_roots(pem) {
    Ok([]) | Error(ffi_tls.NoCertificates) -> Error(NoCertificates)
    Ok(roots) -> Ok(TrustStore(roots:))
    Error(ffi_tls.MalformedBundle) -> Error(MalformedBundle)
  }
}

/// Opens an exit stream to port 443 of `host` through `sidecar` and
/// completes a verified TLS handshake over it. `timeout` bounds each step
/// of opening the stream, then the handshake, then each write. The stream
/// belongs to the calling process.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(host) = exit.parse_host("example.com")
/// tls.open(tor, host, roots, 40_000)
/// // -> Ok(stream)
/// ```
pub fn open(
  sidecar: Tor,
  host: ExitHost,
  roots: TrustStore,
  timeout: Int,
) -> Result(TlsStream, TlsError) {
  open_at(tor.outbound_socket(sidecar), host, roots, timeout)
}

/// `open` through the sidecar socket at `socket_path`. It is separate so
/// that a test can stand in for the sidecar and the exit on a real unix
/// socket, which is the transport production uses.
///
/// ## Examples
///
/// ```gleam
/// tls.open_at("/tmp/pl/connect.sock", host, roots, 40_000)
/// // -> Ok(stream)
/// ```
pub fn open_at(
  socket_path: String,
  host: ExitHost,
  roots: TrustStore,
  timeout: Int,
) -> Result(TlsStream, TlsError) {
  use <- bool.guard(
    exit.host_kind(host) == exit.Ipv4Literal,
    Error(NotADnsName),
  )
  use socket <- result.try(
    exit.connect(socket_path, host, exit.Https, timeout)
    |> result.map_error(ExitFailed),
  )

  // The handshake takes the socket over, so a failure closes it there.
  ffi_tls.connect(socket, exit.host_text(host), roots.roots, timeout)
  |> result.map(TlsStream)
  |> result.map_error(handshake_error)
}

/// The public name for a handshake failure.
fn handshake_error(error: ffi_tls.HandshakeError) -> TlsError {
  case error {
    ffi_tls.HandshakeTimedOut -> HandshakeTimedOut
    ffi_tls.UnknownAuthority -> UnknownAuthority
    ffi_tls.CertificateExpired -> CertificateExpired
    ffi_tls.HostnameMismatch -> HostnameMismatch
    ffi_tls.CertificateRefused -> CertificateRefused
    ffi_tls.HandshakeFailed -> HandshakeFailed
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

/// Sends bytes. The timeout given to `open` bounds the wait for a peer
/// that does not read. After any error the stream is finished.
///
/// ## Examples
///
/// ```gleam
/// tls.send(stream, <<"GET / HTTP/1.1\r\n":utf8>>)
/// // -> Ok(Nil)
/// ```
pub fn send(stream: TlsStream, data: BitArray) -> Result(Nil, StreamError) {
  ffi_tls.send(stream.tls, data) |> result.map_error(stream_error)
}

/// Receives the next decrypted bytes, waiting at most `timeout`
/// milliseconds.
///
/// Unlike `exit.recv` it takes no size, because OTP decrypts whole records
/// and returns what it has. While nobody reads, OTP stops reading from the
/// socket once it holds some data, so a peer that keeps sending fills a
/// bounded buffer and then waits. The caller must still bound the total it
/// accepts.
///
/// ## Examples
///
/// ```gleam
/// tls.recv(stream, 5000)
/// // -> Ok(<<...>>)
/// ```
pub fn recv(stream: TlsStream, timeout: Int) -> Result(BitArray, StreamError) {
  ffi_tls.recv(stream.tls, timeout) |> result.map_error(stream_error)
}

/// Closes the connection and its exit stream. Closing one that is already
/// closed is harmless.
///
/// ## Examples
///
/// ```gleam
/// tls.close(stream)
/// // -> Nil
/// ```
pub fn close(stream: TlsStream) -> Nil {
  let _ = ffi_tls.close(stream.tls)
  Nil
}
