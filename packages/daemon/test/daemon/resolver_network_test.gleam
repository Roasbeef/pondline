//// The resolver on the real network: a chain for a real signed TXT record,
//// fetched through a Tor exit from each default resolver and verified
//// against the release's anchors at the real time.
////
//// It runs only with `PONDLINE_TOR_NETWORK=1`, through
//// `daemon_slow_test.erl`, and reports a skip otherwise. No real name
//// publishes a Pondline record yet, so the chain is checked one step below
//// the record. A whole lookup of a name that does not exist is then run,
//// which checks everything else end to end, its answer included.

import core/dns/assembly
import core/dns/message
import core/dnssec/chain
import core/dnssec/wire
import core/name_record
import daemon/config
import daemon/internal/ffi_clock
import daemon/resolver
import daemon/resolver/dial
import daemon/resolver/dns
import daemon/support
import gleam/bit_array
import gleam/int
import gleam/io
import gleam/list
import gleam/option.{None}
import gleam/result
import primitives
import simplifile
import tor
import tor/exit

/// A signed TXT record that has existed for years. It is also the RSA
/// chain in `core`'s fixtures.
const signed_name = "_dmarc.torproject.org"

/// A name in a signed zone that has no record.
const absent_name = "pondline-absent@torproject.org"

pub fn run() -> Nil {
  case support.env("PONDLINE_TOR_NETWORK") == Ok("1") {
    True -> over_tor()
    False ->
      io.println_error("SKIP resolver_network: needs PONDLINE_TOR_NETWORK=1")
  }
}

fn over_tor() -> Nil {
  let binary =
    support.env("PONDLINE_TOR_BIN")
    |> result.unwrap("../../native/pondline-tor/target/release/pondline-tor")

  // A unix socket's path is limited to about 100 bytes, so this one is not
  // under `build/`.
  let directory = "/tmp/plr" <> int.to_string(int.random(1_000_000_000))
  let assert Ok(sidecar) = tor.start(tor.config(binary, directory))
  let assert Ok(Nil) = tor.bootstrap(sidecar, 300_000)

  let assert Ok(settings) =
    resolver.new(
      fn() { Ok(sidecar) },
      config.system_clock(),
      tor.ExitStreamsAllowed,
      resolver.default_resolvers,
      None,
    )
  let settings = resolver.Config(..settings, dialer: timed(settings.dialer))

  let resolver.Resolvers(first:, rest:) = settings.resolvers
  list.each([first, ..rest], check_chain(settings.dialer, settings.trust, _))
  check_absent(settings)

  // The sidecar may still be writing its state as it exits, so one delete
  // can leave part of the directory behind.
  tor.shutdown(sidecar)
  support.eventually(5000, fn() {
    let _ = simplifile.delete(directory)
    support.when(simplifile.is_directory(directory) == Ok(False))
  })
}

/// The dialer, reporting how long each DNS stream took to open. Every
/// stream has a circuit of its own, so this includes building one.
fn timed(dialer: dial.Dialer) -> dial.Dialer {
  dial.Dialer(..dialer, dns: fn(host, timeout_ms) {
    let started = ffi_clock.now_milliseconds()
    let opened = dialer.dns(host, timeout_ms)
    report("a stream to " <> exit.host_text(host) <> " opened", started)
    opened
  })
}

/// Prints how long something took since `started`.
fn report(what: String, started: Int) -> Nil {
  let taken = ffi_clock.now_milliseconds() - started
  io.println_error(
    "resolver_network: " <> what <> " after " <> int.to_string(taken) <> " ms",
  )
}

/// Fetches the chain from one resolver and verifies it.
fn check_chain(
  dialer: dial.Dialer,
  trust: resolver.Trust,
  address: exit.ExitHost,
) -> Nil {
  let started = ffi_clock.now_milliseconds()
  let assert Ok(owner) = wire.parse_name(signed_name)
  let assert Ok(bytes) =
    dns.fetch_chain(
      dialer,
      address,
      owner,
      primitives.random_bytes,
      resolver.dns_attempt_ms,
    )
  let assert Ok([_, ..]) =
    chain.verify(
      trust.verifier,
      trust.anchors,
      bytes,
      signed_name,
      trust.clock(),
    )

  report(
    exit.host_text(address)
      <> " gave a "
      <> int.to_string(bit_array.byte_size(bytes))
      <> "-byte chain that verified",
    started,
  )
}

/// Looks up a name with no record. Both resolvers answer that it does not
/// exist, and neither answer ends the lookup. With DNSSEC alone the lookup
/// ends there. With the web origin allowed, it ends because no certificate
/// file is configured.
fn check_absent(settings: resolver.Config) -> Nil {
  let assert Ok(name) = name_record.parse_name(absent_name)
  let no_such_name =
    resolver.NoChainFetched(
      dns.Stopped(assembly.Stop(
        message.Text,
        assembly.ResponseRefused(message.ServerAnswered(message.NoSuchName)),
      )),
    )

  let started = ffi_clock.now_milliseconds()
  assert resolver.resolve(settings, name, resolver.DnssecOnly)
    == Error(resolver.FallbackNotAllowed([no_such_name, no_such_name]))
  report("a DNSSEC-only lookup of an absent name ended", started)

  assert resolver.resolve(settings, name, resolver.WebOriginAllowed)
    == Error(resolver.NotResolved(
      [no_such_name, no_such_name],
      resolver.NoRootsConfigured,
    ))
}
