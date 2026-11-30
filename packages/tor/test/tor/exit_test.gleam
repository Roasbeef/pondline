//// Exit streams: the host and port a caller can express, and what the real
//// sidecar does with each request line, with no network. A line is refused
//// before the Tor client is touched, so these tests need no bootstrap.

import gleam/erlang/process
import gleam/list
import gleam/result
import gleam/string
import tor
import tor/address
import tor/exit
import tor/stream
import tor/support

const onion = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion"

pub fn parse_host_accepts_resolvers_and_origins_test() {
  let accepted = [
    "1.1.1.1", "9.9.9.9", "0.0.0.0", "255.255.255.255", "example.com",
    "a-b.c1.example.org", "xn--bcher-kva.example",
  ]
  list.each(accepted, fn(text) {
    assert result.map(exit.parse_host(text), exit.host_text) == Ok(text)
  })
}

pub fn parse_host_refuses_onion_names_test() {
  let names = [
    onion, "abc.onion", "ABC.ONION", "bad_name.onion", "example.onion",
  ]
  list.each(names, fn(text) {
    assert exit.parse_host(text) == Error(exit.OnionHost)
  })
}

pub fn parse_host_refuses_malformed_hosts_test() {
  let long_label = string.repeat("a", 64) <> ".com"
  let long_name = string.repeat("a.", 130) <> "com"
  let refused = [
    "", "localhost", "example", "Example.com", "example.com.", ".example.com",
    "exa..mple.com", "-a.example.com", "a-.example.com", "ex_ample.com",
    "exa mple.com", "exämple.com", "1.2.3", "1.2.3.4.5", "01.1.1.1", "256.1.1.1",
    "1.1.1.1.1", "+1.1.1.1", "1.1.1.-1", "[2606:4700:4700::1111]",
    "2606:4700:4700::1111", "user@example.com", long_label, long_name,
  ]
  list.each(refused, fn(text) {
    assert exit.parse_host(text) == Error(exit.MalformedHost)
  })
}

/// The port type has two values, and they are the two ports the sidecar
/// accepts.
pub fn exit_ports_are_dns_and_https_test() {
  assert exit.port_number(exit.DnsOverTcp) == 53
  assert exit.port_number(exit.Https) == 443
}

/// A valid exit request reaches the Tor client, which is not bootstrapped,
/// so it is refused as such. That shows the request passed every check on
/// the line and that the verb is served.
pub fn exit_open_before_bootstrap_is_refused_test() {
  use t, _ <- support.with_sidecar
  let assert Ok(host) = exit.parse_host("1.1.1.1")
  let assert Error(error) = exit.open(t, host, exit.DnsOverTcp, 5000)
  assert error == exit.Refused(exit.NotBootstrapped)
}

/// Tor itself refuses a local or private target, before any bootstrap and
/// so before any exit is chosen. This is a second wall behind the sidecar's
/// own checks: a resolver address in a private range cannot be reached.
pub fn local_addresses_are_refused_by_tor_test() {
  use t, _ <- support.with_sidecar
  list.each(["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1"], fn(text) {
    let assert Ok(host) = exit.parse_host(text)
    assert exit.open(t, host, exit.DnsOverTcp, 5000)
      == Error(exit.Refused(exit.ForbiddenTarget))
  })
}

/// With exit streams switched off the sidecar refuses a well-formed
/// request with its own code, and the onion verb is unaffected.
pub fn exit_streams_can_be_refused_test() {
  use t, _ <- support.with_sidecar_config(tor.with_exit_streams(
    _,
    tor.ExitStreamsRefused,
  ))
  let assert Ok(host) = exit.parse_host("example.com")
  let assert Error(error) = exit.open(t, host, exit.Https, 5000)
  assert error == exit.Refused(exit.ExitDisabled)

  let assert Ok(addr) =
    address.parse_onion(
      "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
    )
  let assert Ok(port) = address.port(80)
  assert tor.connect(t, addr, port, "g", 5000)
    == Error(tor.OpenFailed(stream.Refused(stream.NotBootstrapped)))
}

/// A restarted sidecar keeps the operator's choice: the option is part of
/// the command line the machine rebuilds at every respawn.
pub fn exit_refusal_survives_a_restart_test() {
  use t, _ <- support.with_sidecar_config(tor.with_exit_streams(
    _,
    tor.ExitStreamsRefused,
  ))
  let events = process.new_subject()
  tor.subscribe(t, events)
  let assert Ok(pid) = tor.sidecar_pid(t)
  support.kill_nine(pid)

  let restarted = fn(e) { e == tor.SidecarRestarted }
  assert support.wait_event(events, restarted, 20_000)
    == Ok(tor.SidecarRestarted)

  let assert Ok(host) = exit.parse_host("example.com")
  assert exit.open(t, host, exit.Https, 5000)
    == Error(exit.Refused(exit.ExitDisabled))
}

/// The sidecar judges the line itself, whatever this package's types
/// allow: each refusal below is its own, raw, with no bootstrap.
pub fn sidecar_refuses_bad_exit_lines_test() {
  use _, dir <- support.with_sidecar
  let cases = [
    #("RESOLVE-CONNECT " <> onion <> ":443", "ERR onion-host\n"),
    #("RESOLVE-CONNECT abc.onion:80", "ERR onion-host\n"),
    #("RESOLVE-CONNECT example.com:80", "ERR bad-port\n"),
    #("RESOLVE-CONNECT example.com:853", "ERR bad-port\n"),
    #("RESOLVE-CONNECT example.com:053", "ERR bad-port\n"),
    #("RESOLVE-CONNECT localhost:53", "ERR bad-host\n"),
    #("RESOLVE-CONNECT Example.com:53", "ERR bad-host\n"),
    #("RESOLVE-CONNECT [2606:4700:4700::1111]:53", "ERR bad-host\n"),
    #("RESOLVE-CONNECT 1.1.1.1:53 g", "ERR bad-request\n"),
    #("RESOLVE-CONNECT 1.1.1.1:53 resolve", "ERR bad-request\n"),
    #("RESOLVE-CONNECT", "ERR bad-request\n"),
    #("resolve-connect 1.1.1.1:53", "ERR bad-request\n"),
  ]
  list.each(cases, fn(c) {
    assert support.raw_reply(dir, c.0) == c.1
  })
}

/// No `CONNECT` line reaches clearnet, including one aimed at a resolver
/// and one that guesses at an exit group name.
pub fn connect_verb_still_refuses_exit_targets_test() {
  use _, dir <- support.with_sidecar
  let lines = [
    "CONNECT 1.1.1.1:53 g", "CONNECT example.com:443 g",
    "CONNECT example.com:443 resolve", "CONNECT 1.1.1.1:53 RESOLVE-CONNECT",
  ]
  list.each(lines, fn(line) {
    assert support.raw_reply(dir, line) == "ERR not-onion\n"
  })
}
