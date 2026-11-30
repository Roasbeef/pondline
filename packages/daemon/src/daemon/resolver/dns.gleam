//// One conversation with one recursive resolver: the shell around
//// `core/dns/assembly` (ADR-017, "Resolution queries DNS over TCP").
////
//// The assembly decides what to ask and when to stop. This module carries
//// each query to the resolver and each response back, over one stream. Both
//// default resolvers answer every question on one connection, and one
//// connection is one exit stream, so a lookup takes one of the sidecar's 64
//// outbound slots and not one for every question.
////
//// One query is outstanding at a time. A resolver that closes the stream
//// early has failed, and the next one is tried. Reopening the stream would
//// let it choose how many streams a lookup costs.
////
//// The chain that comes back has not been verified. `daemon/resolver` gives
//// it to the verifier.

import core/dns/assembly
import core/dns/message
import core/dnssec/wire.{type Name}
import daemon/resolver/dial.{type DialError, type Dialer, type Stream}
import gleam/result
import tor/exit.{type ExitHost}
import tor/stream.{type StreamError}

/// Why a resolver gave no chain. It is never proof that the name has no
/// record, and no variant carries the name or anything the resolver sent.
pub type FetchError {
  /// The stream could not be opened.
  DialFailed(reason: DialError)

  /// The stream failed, closed or stalled before a whole response arrived.
  StreamFailed(reason: StreamError)

  /// The bytes were not one response in DNS-over-TCP framing.
  FramingRefused(reason: message.FrameError)

  /// The conversation ended without a whole chain. `Stop` says at which
  /// kind of RRset and why.
  Stopped(stop: assembly.Stop)

  /// The randomness source did not return the two bytes asked for, so no
  /// query could be given an unpredictable id.
  NoRandomness
}

/// Asks one resolver for the chain of the TXT RRset at `owner`. `random`
/// returns that many random bytes. `timeout_ms` bounds each step, and the
/// caller bounds the whole conversation. The stream is closed on every path.
///
/// ## Examples
///
/// ```gleam
/// dns.fetch_chain(dialer, resolver, owner, random, 45_000)
/// // -> Ok(chain)
/// ```
pub fn fetch_chain(
  dialer: Dialer,
  resolver: ExitHost,
  owner: Name,
  random: fn(Int) -> BitArray,
  timeout_ms: Int,
) -> Result(BitArray, FetchError) {
  use id <- result.try(fresh_id(random))
  use stream <- result.try(
    dialer.dns(resolver, timeout_ms) |> result.map_error(DialFailed),
  )

  // The stream closes whatever the conversation came to. If this process is
  // killed instead, the stream closes because this process owns it.
  let outcome = converse(stream, assembly.start(owner, id), random, timeout_ms)
  stream.close()
  outcome
}

/// Sends what the assembly asks and feeds it what comes back, until it has
/// a chain or stops. The assembly bounds how many rounds there can be.
fn converse(
  stream: Stream,
  step: assembly.Step,
  random: fn(Int) -> BitArray,
  timeout_ms: Int,
) -> Result(BitArray, FetchError) {
  // Only `Ask` continues, so a finished assembly sends nothing more.
  case step {
    assembly.Assembled(chain:) -> Ok(chain)

    assembly.Ask(assembly: waiting, query:) -> {
      use Nil <- result.try(
        stream.send(message.frame(query)) |> result.map_error(StreamFailed),
      )
      use response <- result.try(read_response(
        stream,
        message.new_framer(),
        timeout_ms,
      ))
      use next_id <- result.try(fresh_id(random))
      use next <- result.try(
        assembly.feed(waiting, response, next_id)
        |> result.map_error(Stopped),
      )

      converse(stream, next, random, timeout_ms)
    }
  }
}

/// Reads until the framer has one whole response. The framer bounds the
/// bytes, and a chunk that goes past the response is refused.
fn read_response(
  stream: Stream,
  framer: message.Framer,
  timeout_ms: Int,
) -> Result(BitArray, FetchError) {
  use bytes <- result.try(
    stream.receive(timeout_ms) |> result.map_error(StreamFailed),
  )
  use framing <- result.try(
    message.feed(framer, bytes) |> result.map_error(FramingRefused),
  )

  // The length prefix says when the response is whole.
  case framing {
    message.Complete(message: response) -> Ok(response)
    message.NeedMore(framer: next) -> read_response(stream, next, timeout_ms)
  }
}

/// A transaction id from fresh random bytes.
fn fresh_id(
  random: fn(Int) -> BitArray,
) -> Result(message.QueryId, FetchError) {
  message.query_id(random(2)) |> result.replace_error(NoRandomness)
}
