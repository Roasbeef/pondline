//// The one-line handshake with the sidecar's outbound socket, shared by
//// both verbs.
////
//// Why it is shared and nothing else is: `CONNECT` and `RESOLVE-CONNECT`
//// open the same kind of socket and read the same kind of reply, so the
//// exchange of one request line for `OK` or `ERR <code>` is written once.
//// What each verb may say, and how its refusal codes read, stays in
//// `tor/stream` and `tor/exit`, which is where the difference between
//// mailbox traffic and resolution traffic must stay visible. This module
//// builds no line itself, so it cannot be used to widen either verb.

import gleam/bit_array
import gleam/result
import gleam/string
import tor/internal/ffi_socket.{type Socket, type SocketError}

/// Why the exchange did not end in an open stream.
pub type Failure {
  /// The sidecar's socket could not be reached, or the reply did not
  /// arrive.
  Unreachable(reason: SocketError)

  /// The sidecar answered `ERR` with this code.
  Coded(code: String)

  /// The reply was neither `OK` nor `ERR`.
  Violation
}

/// Connects to the sidecar's socket, sends the request line, and reads the
/// one-line reply. On `OK` the socket is switched to raw mode and returned;
/// on any failure it is closed here, so a refused or failed handshake never
/// leaves a descriptor behind. `timeout` bounds each step.
pub fn exchange(
  socket_path: String,
  line: String,
  timeout: Int,
) -> Result(Socket, Failure) {
  use socket <- result.try(
    ffi_socket.connect_unix(socket_path, timeout)
    |> result.map_error(Unreachable),
  )

  // Success keeps the socket open for the caller; every failure closes it.
  case handshake(socket, line, timeout) {
    Ok(Nil) -> Ok(socket)
    Error(failure) -> {
      let _ = ffi_socket.close(socket)
      Error(failure)
    }
  }
}

/// Sends the request line, reads the one-line reply, and switches the
/// socket to raw mode on `OK`.
fn handshake(
  socket: Socket,
  line: String,
  timeout: Int,
) -> Result(Nil, Failure) {
  use Nil <- result.try(
    ffi_socket.send(socket, <<line:utf8>>, timeout)
    |> result.map_error(Unreachable),
  )
  use reply <- result.try(
    ffi_socket.recv(socket, 512, timeout)
    |> result.map_error(Unreachable),
  )

  // Only the first line is the reply; bytes after it, if the far end
  // spoke first, stay in the socket for the first `recv`.
  case bit_array.to_string(reply) {
    Ok("OK\n") ->
      ffi_socket.set_raw(socket)
      |> result.map_error(Unreachable)

    Ok("ERR " <> code) -> Error(Coded(string.trim(code)))

    _ -> Error(Violation)
  }
}
