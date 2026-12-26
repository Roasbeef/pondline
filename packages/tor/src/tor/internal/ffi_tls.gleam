//// TLS as a client over a connected unix socket, through OTP's `ssl`.
////
//// The sidecar hands back an ordinary passive `gen_tcp` socket, and OTP can
//// upgrade one to TLS in place, so no transport callback is needed
//// (ADR-001, exit-stream addendum). Gleam has no binding for `ssl` or
//// `public_key`, and a pure implementation of either is out of the
//// question, so both are reached here. Every external lands in
//// `tor_ffi.erl`, which catches every exception and returns only the atoms
//// that the error types below name.
////
//// There is no external here that connects without verifying the peer, and
//// none that reads the host's certificate store.

import tor/internal/ffi_socket.{type Socket, type SocketError}

/// A TLS connection.
pub type Tls

/// One decoded trusted certificate: OTP's `#cert{}` record, which `ssl`
/// takes as it is and so does not decode again for each connection.
pub type Root

/// Why a PEM bundle was refused.
pub type BundleError {
  /// It holds no PEM block at all.
  NoCertificates

  /// A block is cut short, is not a certificate, or does not decode.
  MalformedBundle
}

/// Why a TLS handshake failed.
pub type HandshakeError {
  /// It did not finish in time.
  HandshakeTimedOut

  /// The peer's chain does not end at a trusted certificate.
  UnknownAuthority

  /// A certificate in the chain is outside its validity period.
  CertificateExpired

  /// The peer's certificate is for another name.
  HostnameMismatch

  /// A certificate was refused for any other reason.
  CertificateRefused

  /// Anything else: no common version, a broken handshake, or a peer that
  /// closed the connection.
  HandshakeFailed
}

/// Decodes a PEM bundle. Success is never an empty list, and no entry is
/// skipped.
///
/// Foreign function: `tor_ffi:tls_decode_roots/1`, which wraps
/// `public_key:pem_decode/1` and `public_key:pkix_decode_cert/2`.
@external(erlang, "tor_ffi", "tls_decode_roots")
pub fn decode_roots(pem: BitArray) -> Result(List(Root), BundleError)

/// Upgrades the socket to TLS, verifying the peer against `roots` and
/// `host`. It takes the socket over, and closes it on every failure.
///
/// Foreign function: `tor_ffi:tls_connect/4`, which wraps `ssl:connect/3`.
@external(erlang, "tor_ffi", "tls_connect")
pub fn connect(
  socket: Socket,
  host: String,
  roots: List(Root),
  timeout: Int,
) -> Result(Tls, HandshakeError)

/// Sends all of the data, within the timeout given to `connect`.
///
/// Foreign function: `tor_ffi:tls_send/2`, which wraps `ssl:send/2`.
@external(erlang, "tor_ffi", "tls_send")
pub fn send(tls: Tls, data: BitArray) -> Result(Nil, SocketError)

/// Receives whatever has been decrypted, waiting at most `timeout`.
///
/// Foreign function: `tor_ffi:tls_recv/2`, which wraps `ssl:recv/3`.
@external(erlang, "tor_ffi", "tls_recv")
pub fn recv(tls: Tls, timeout: Int) -> Result(BitArray, SocketError)

/// Sends the close alert and closes, without waiting for the peer.
///
/// Foreign function: `tor_ffi:tls_close/1`, which wraps `ssl:close/2`.
@external(erlang, "tor_ffi", "tls_close")
pub fn close(tls: Tls) -> Result(Nil, Nil)
