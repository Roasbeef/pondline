//// One HTTPS fetch from a name's web origin, for the well-known fallback
//// (ADR-017, "The well-known document is the record line").
////
//// A fetch is one `GET` on one verified TLS stream, and it accepts one
//// answer: status 200, and a body within the caller's bound. What it leaves
//// out is deliberate:
////
//// - A redirect is a status other than 200 and is never followed. The
////   document speaks for the name's own origin, and an origin that points
////   elsewhere has not served it.
//// - There is no proxy setting to read. The dialer is the only way out.
//// - The request has only the four lines HTTP and this client need. It has
////   no cookie, no `User-Agent`, and nothing else that names the software.
//// - The response's content type is not checked. ADR-017 says which type an
////   origin serves and does not require a client to check it. The body is
////   read by a strict decoder or by the chain verifier, whatever its type.
////
//// The response is read with `core/http1`, the parser that mailbox calls
//// use. It limits the head, refuses a declared body over the bound before
//// reading any of it, and accepts only a body framed by one
//// `Content-Length`. That framing also means a connection cut short can
//// never look complete. The cost is that an origin which sends the document
//// with chunked encoding cannot be used. Accepting that would mean a
//// looser parser for mailbox calls too.

import core/http1
import daemon/resolver/dial.{type DialError, type Dialer, type Stream}
import gleam/result
import tor/exit.{type ExitHost}
import tor/exit/tls.{type TrustStore}
import tor/stream.{type StreamError}

/// Why a fetch gave no body. No variant carries the host, the path or any
/// byte the origin sent. A status code is only its number.
pub type FetchError {
  /// The verified stream could not be opened.
  DialFailed(reason: DialError)

  /// The stream failed, closed or stalled before a whole response arrived.
  StreamFailed(reason: StreamError)

  /// The response is outside `core/http1`'s subset, or its body is over
  /// the bound.
  HttpRefused(reason: http1.HttpError)

  /// The status was not 200. A redirect ends here.
  NotOk(status: Int)
}

/// Fetches `path` from `host` and returns a body of at most `max_body`
/// bytes. `timeout_ms` bounds each step, and the caller bounds the whole
/// fetch. The stream is closed on every path.
///
/// ## Examples
///
/// ```gleam
/// web.fetch(dialer, host, roots, "/.well-known/pondline/agents", 1024, 45_000)
/// // -> Ok(body)
/// ```
pub fn fetch(
  dialer: Dialer,
  host: ExitHost,
  roots: TrustStore,
  path: String,
  max_body: Int,
  timeout_ms: Int,
) -> Result(BitArray, FetchError) {
  use stream <- result.try(
    dialer.web(host, roots, timeout_ms) |> result.map_error(DialFailed),
  )

  // As for DNS, the stream closes whatever the exchange came to, and closes
  // by itself if this process is killed.
  let outcome = exchange(stream, encode_get(host, path), max_body, timeout_ms)
  stream.close()
  outcome
}

/// Sends the request and accepts only a 200.
fn exchange(
  stream: Stream,
  request: BitArray,
  max_body: Int,
  timeout_ms: Int,
) -> Result(BitArray, FetchError) {
  use Nil <- result.try(stream.send(request) |> result.map_error(StreamFailed))
  use response <- result.try(read_response(
    stream,
    http1.new_parser(max_body),
    timeout_ms,
  ))

  // Every status but 200, a redirect among them, is the end.
  case response.status {
    200 -> Ok(response.body)
    status -> Error(NotOk(status:))
  }
}

/// Reads until the parser has the whole response. The parser bounds the
/// bytes of the head and of the body.
fn read_response(
  stream: Stream,
  parser: http1.Parser,
  timeout_ms: Int,
) -> Result(http1.Response, FetchError) {
  use bytes <- result.try(
    stream.receive(timeout_ms) |> result.map_error(StreamFailed),
  )
  use progress <- result.try(
    http1.feed(parser, bytes) |> result.map_error(HttpRefused),
  )

  // The parser decides whether the response is whole.
  case progress {
    http1.Complete(response:) -> Ok(response)
    http1.NeedMore(parser: next) -> read_response(stream, next, timeout_ms)
  }
}

/// The whole request. Both parts come from a parsed name, whose characters
/// are lowercase letters, digits, hyphens and dots, so there is nothing to
/// escape.
fn encode_get(host: ExitHost, path: String) -> BitArray {
  <<
    "GET ":utf8,
    path:utf8,
    " HTTP/1.1\r\nHost: ":utf8,
    exit.host_text(host):utf8,
    "\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n":utf8,
  >>
}
