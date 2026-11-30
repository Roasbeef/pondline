//// TLS to a real web origin through a real Tor exit.
////
//// It runs only with `PONDLINE_TOR_NETWORK=1` and `PONDLINE_TLS_ROOTS`
//// naming a PEM file of certificates, through `tor_slow_test.erl`. Nothing
//// here downloads a bundle, and the host's own store is never used, so
//// without the second variable it reports a skip.

import gleam/bit_array
import gleam/io
import gleam/string
import tor
import tor/exit
import tor/exit/tls
import tor/exit_tls_test
import tor/support

pub fn run() -> Nil {
  case support.network_enabled(), support.getenv("PONDLINE_TLS_ROOTS") {
    True, Ok(path) -> https_over_tor(path)
    True, Error(Nil) ->
      io.println_error(
        "SKIP exit_tls_network: needs PONDLINE_TLS_ROOTS=<PEM file>",
      )
    False, _ -> support.skip("exit_tls_network")
  }
}

fn https_over_tor(path: String) -> Nil {
  let assert Ok(pem) = support.read_file(path)
  let assert Ok(roots) = tls.trust_store(pem)
  let dir = support.make_scratch_dir()
  let assert Ok(t) = tor.start(tor.config(support.binary_path(), dir))
  let assert Ok(Nil) = tor.bootstrap(t, 300_000)

  // The origin verifies against the bundle and answers in HTTP.
  let assert Ok(host) = exit.parse_host("example.com")
  let assert Ok(opened) = tls.open(t, host, roots, 60_000)
  let request =
    "GET / HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: identity\r\n"
    <> "Connection: close\r\n\r\n"
  let assert Ok(Nil) = tls.send(opened, <<request:utf8>>)
  let assert Ok(reply) = tls.recv(opened, 60_000)
  let assert Ok(start) = bit_array.slice(reply, 0, 9)
  let assert Ok(start) = bit_array.to_string(start)
  assert string.starts_with(start, "HTTP/1.1 ")
  tls.close(opened)

  // With the real origin and a store that does not hold its authority, the
  // same connection is refused.
  let assert Ok(others) = tls.trust_store(exit_tls_test.unrelated_roots())
  let assert Error(tls.UnknownAuthority) = tls.open(t, host, others, 60_000)

  tor.shutdown(t)
  support.remove_dir(dir)
}
