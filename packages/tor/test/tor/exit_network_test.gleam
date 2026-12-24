//// The exit verb on the real Tor network: one DNS query over TCP through an
//// exit circuit.
////
//// It runs only with `PONDLINE_TOR_NETWORK=1`, through `tor_slow_test.erl`,
//// for the reason `network_spike_test` gives. Without the flag it reports a
//// skip, so CI does not cover the claim that exit streams carry bytes end
//// to end; a run with the flag does.

import gleam/bit_array
import tor
import tor/exit
import tor/support

pub fn run() -> Nil {
  case support.network_enabled() {
    True -> exit_over_tor()
    False -> support.skip("exit_network")
  }
}

/// A DNS query for `example.com` A, in RFC 7766 framing: a two-byte length,
/// then the message, with id 0xBEEF and the recursion-desired bit.
const query = <<
  0, 29, 0xBE, 0xEF, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, "example":utf8, 3,
  "com":utf8, 0, 0, 1, 0, 1,
>>

fn exit_over_tor() -> Nil {
  let dir = support.make_scratch_dir()
  let assert Ok(t) = tor.start(tor.config(support.binary_path(), dir))
  let assert Ok(Nil) = tor.bootstrap(t, 300_000)

  // A resolver answers a query sent over an exit stream, and the answer
  // echoes the id and sets the response bit.
  let assert Ok(resolver) = exit.parse_host("1.1.1.1")
  let assert Ok(s) = exit.open(t, resolver, exit.DnsOverTcp, 60_000)
  let assert Ok(Nil) = exit.send(s, query, 10_000)
  let assert Ok(reply) = read_at_least(s, <<>>, 6)
  let assert <<_length:16, 0xBE, 0xEF, response:1, _:bits>> = reply
  assert response == 1
  exit.close(s)

  tor.shutdown(t)
  support.remove_dir(dir)
}

/// Receives until at least `wanted` bytes have arrived, since a stream
/// may deliver a reply in pieces.
fn read_at_least(
  s: exit.ExitStream,
  have: BitArray,
  wanted: Int,
) -> Result(BitArray, Nil) {
  case bit_array.byte_size(have) >= wanted {
    True -> Ok(have)
    False ->
      case exit.recv(s, 512, 30_000) {
        Ok(more) -> read_at_least(s, bit_array.append(have, more), wanted)
        Error(_) -> Error(Nil)
      }
  }
}
