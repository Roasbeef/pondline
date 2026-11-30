//// TLS over an exit stream, against a real TLS server on a real unix
//// socket, with certificates made for each test.
////
//// The server stands in for the sidecar and for the origin behind it. It
//// reads the request line from the same kind of socket production uses,
//// answers `OK`, and becomes a TLS server, so every line of `tor/exit/tls`
//// and its shim runs. Only Tor is missing. `exit_tls_network_test` adds it.

import gleam/bit_array
import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import tor/exit
import tor/exit/tls
import tor/stream
import tor/support

/// The name the tests ask for.
const host = "pondline-tls.example.com"

/// Long enough never to be what ends a test that expects an answer.
const patient = 5000

/// Short enough to wait out in a test that expects a timeout.
const brief = 300

/// A server's certificates and key, and the roots that vouch for them.
type Certificates

type Validity {
  Valid
  Expired
  NotYetValid
}

/// What the origin does. The variants match the atoms and tuples in
/// `tor_tls_test_ffi.erl`.
type Mode {
  Echo
  Partial
  CutOff
  Flood
  Stall
  Garbage
  HangUp
  HangUpFirst
  Ignore
  Refuse(code: String)
  Version(version: Protocol)
}

/// A TLS version, as OTP's `ssl` spells it.
type Protocol

@external(erlang, "erlang", "binary_to_atom")
fn protocol(name: String) -> Protocol

@external(erlang, "tor_tls_test_ffi", "certificates")
fn certificates(host: String, validity: Validity) -> Certificates

@external(erlang, "tor_tls_test_ffi", "root_pem")
fn root_pem(certificates: Certificates) -> BitArray

@external(erlang, "tor_tls_test_ffi", "key_pem")
fn key_pem(certificates: Certificates) -> BitArray

@external(erlang, "tor_tls_test_ffi", "start_origin")
fn start_origin(
  path: String,
  certificates: Certificates,
  mode: Mode,
) -> process.Pid

@external(erlang, "tor_tls_test_ffi", "next_event")
fn next_event(origin: process.Pid, timeout: Int) -> Result(BitArray, Nil)

@external(erlang, "tor_tls_test_ffi", "stop_origin")
fn stop_origin(origin: process.Pid) -> Nil

/// A socket in this VM.
type Port

@external(erlang, "tor_tls_test_ffi", "client_ports")
fn client_ports(origin: process.Pid) -> List(Port)

@external(erlang, "tor_tls_test_ffi", "log_events_during")
fn log_events_during(run: fn() -> a) -> List(String)

@external(erlang, "tor_tls_test_ffi", "host_roots_file")
fn host_roots_file() -> Result(BitArray, Nil)

fn roots_of(certificates: Certificates) -> tls.TrustStore {
  let assert Ok(store) = tls.trust_store(root_pem(certificates))
  store
}

/// A bundle that vouches for nothing but a certificate made here. The
/// network test uses it to see a real origin refused.
pub fn unrelated_roots() -> BitArray {
  root_pem(certificates(host, Valid))
}

fn exit_host(text: String) -> exit.ExitHost {
  let assert Ok(parsed) = exit.parse_host(text)
  parsed
}

/// Runs a body with an origin listening, and always removes it.
fn with_origin(
  certificates: Certificates,
  mode: Mode,
  body: fn(String, process.Pid) -> a,
) -> a {
  let dir = support.make_scratch_dir()
  let path = dir <> "/connect.sock"
  let origin = start_origin(path, certificates, mode)
  let result = body(path, origin)
  stop_origin(origin)
  support.remove_dir(dir)
  result
}

/// Asserts the origin's next event is this text.
fn expect(origin: process.Pid, event: String) -> Nil {
  assert next_event(origin, patient) == Ok(<<event:utf8>>)
}

// ------------------------------------------------------------- trust stores

pub fn a_store_is_read_from_a_bundle_test() {
  let one = root_pem(certificates(host, Valid))
  let two = root_pem(certificates(host, Valid))

  let assert Ok(_) = tls.trust_store(one)
  let assert Ok(_) =
    tls.trust_store(<<"a comment\n":utf8, one:bits, "# more\n":utf8, two:bits>>)
}

/// There is no store with no certificates, so a connection can never be
/// made against one.
pub fn an_empty_bundle_is_refused_test() {
  list.each(
    [<<>>, <<"\n\n":utf8>>, <<"# no certificates\n":utf8>>, <<255, 0>>],
    fn(pem) {
      assert tls.trust_store(pem) == Error(tls.NoCertificates)
    },
  )
}

/// One bad entry refuses the bundle, wherever it is. A bundle that had
/// quietly lost a root would fail later and look like a network fault.
pub fn a_bundle_with_a_bad_entry_is_refused_test() {
  let made = certificates(host, Valid)
  let good = root_pem(made)
  let assert Ok(cut) = bit_array.slice(good, 0, bit_array.byte_size(good) - 40)
  let not_der = <<
    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n":utf8,
  >>

  list.each([cut, not_der, key_pem(made)], fn(bad) {
    assert tls.trust_store(bad) == Error(tls.MalformedBundle)
    assert tls.trust_store(<<good:bits, bad:bits>>)
      == Error(tls.MalformedBundle)
    assert tls.trust_store(<<bad:bits, good:bits>>)
      == Error(tls.MalformedBundle)
  })
}

/// The parser reads a real bundle whole. The host's own is used because it
/// is at hand, and nothing trusts it. A host without one skips.
pub fn a_real_bundle_is_read_test() {
  case host_roots_file() {
    Ok(bundle) -> {
      let assert Ok(_) = tls.trust_store(bundle)
      Nil
    }
    Error(Nil) -> support.skip("real_bundle (no bundle file on this host)")
  }
}

// ------------------------------------------------------------------ success

/// The whole path: the exit line, the SNI, the chain through an
/// intermediate to the root, bytes each way, and the close.
pub fn a_verified_origin_carries_bytes_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Echo)

  let assert Ok(opened) =
    tls.open_at(path, exit_host(host), roots_of(made), patient)
  expect(origin, "line RESOLVE-CONNECT " <> host <> ":443\n")
  expect(origin, "sni " <> host)
  expect(origin, "version tlsv1.3")

  assert tls.send(opened, <<"hello":utf8>>) == Ok(Nil)
  assert tls.recv(opened, patient) == Ok(<<"hello":utf8>>)

  tls.close(opened)
  expect(origin, "closed")

  // Closing again is harmless, and a closed stream carries nothing.
  tls.close(opened)
  assert tls.recv(opened, patient) == Error(stream.Closed)
}

pub fn tls_1_2_is_accepted_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Version(protocol("tlsv1.2")))

  let assert Ok(opened) =
    tls.open_at(path, exit_host(host), roots_of(made), patient)
  let assert Ok(_) = next_event(origin, patient)
  let assert Ok(_) = next_event(origin, patient)
  expect(origin, "version tlsv1.2")
  tls.close(opened)
}

/// The versions offered are exactly 1.3 and 1.2, read from the bytes of the
/// ClientHello: extension 43, five bytes long, with a four-byte list. The
/// hello also has no session ticket (extension 35) or pre-shared key
/// (extension 41) to link this connection to an earlier one.
pub fn the_hello_offers_only_1_3_and_1_2_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Stall)

  assert tls.open_at(path, exit_host(host), roots_of(made), brief)
    == Error(tls.HandshakeTimedOut)
  let assert Ok(_line) = next_event(origin, patient)
  let assert Ok(<<"hello ":utf8, hello:bytes>>) = next_event(origin, patient)

  let extensions = hello_extensions(hello)
  assert list.key_find(extensions, 43) == Ok(<<4, 3, 4, 3, 3>>)
  assert list.key_find(extensions, 35) == Error(Nil)
  assert list.key_find(extensions, 41) == Error(Nil)
}

/// The extensions of a ClientHello in one TLS record (RFC 8446 section 4.1.2).
fn hello_extensions(hello: BitArray) -> List(#(Int, BitArray)) {
  let assert <<
    22,
    _:size(16),
    _:size(16),
    1,
    _:size(24),
    _:size(16),
    _:bytes-size(32),
    session:size(8),
    _:bytes-size(session),
    suites:size(16),
    _:bytes-size(suites),
    compression:size(8),
    _:bytes-size(compression),
    length:size(16),
    extensions:bytes-size(length),
    _:bytes,
  >> = hello

  split_extensions(extensions)
}

fn split_extensions(bytes: BitArray) -> List(#(Int, BitArray)) {
  case bytes {
    <<kind:size(16), length:size(16), data:bytes-size(length), rest:bytes>> -> [
      #(kind, data),
      ..split_extensions(rest)
    ]
    _ -> []
  }
}

// ------------------------------------------------------------ refused peers

/// Opens against an origin whose certificate must be refused, and returns
/// the error. The origin must have been reached.
fn refused(
  certificates: Certificates,
  roots: tls.TrustStore,
  asked: String,
) -> tls.TlsError {
  use path, origin <- with_origin(certificates, Echo)
  let assert Error(error) = tls.open_at(path, exit_host(asked), roots, patient)
  let assert Ok(_line) = next_event(origin, patient)

  // In TLS 1.3 a server can finish its half before it hears the refusal,
  // so either event may come. No request follows in either case.
  case next_event(origin, patient) {
    Ok(<<"handshake refused":utf8>>) | Ok(<<"sni ":utf8, _:bytes>>) -> error
    _ -> panic as "the origin reported something else"
  }
}

pub fn the_wrong_host_name_is_refused_test() {
  let made = certificates(host, Valid)
  let roots = roots_of(made)

  // A sibling, a parent, and a child, of which none is the name certified.
  list.each(
    [
      "other.example.com",
      "example.com",
      "a." <> host,
    ],
    fn(asked) {
      assert refused(made, roots, asked) == tls.HostnameMismatch
    },
  )
}

pub fn an_expired_certificate_is_refused_test() {
  let made = certificates(host, Expired)
  assert refused(made, roots_of(made), host) == tls.CertificateExpired
}

pub fn a_certificate_from_the_future_is_refused_test() {
  let made = certificates(host, NotYetValid)
  assert refused(made, roots_of(made), host) == tls.CertificateExpired
}

/// The origin's chain is sound and for the right name, but its root is not
/// in the store.
pub fn an_untrusted_authority_is_refused_test() {
  let trusted = certificates(host, Valid)
  let presented = certificates(host, Valid)
  assert refused(presented, roots_of(trusted), host) == tls.UnknownAuthority
}

/// Nothing about a refusal is logged. Without `log_level` off, OTP reports
/// the refused certificate with the host name beside it.
pub fn a_refusal_logs_nothing_test() {
  let made = certificates("other.example.com", Valid)
  let roots = roots_of(made)
  let events =
    log_events_during(fn() {
      assert refused(made, roots, host) == tls.HostnameMismatch
    })

  assert list.filter(events, string.contains(_, host)) == []
  assert list.filter(events, string.contains(_, "TLS")) == []
}

// ------------------------------------------------------- failures and limits

pub fn an_address_is_refused_before_a_stream_opens_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Echo)

  assert tls.open_at(path, exit_host("1.1.1.1"), roots_of(made), patient)
    == Error(tls.NotADnsName)
  assert next_event(origin, 0) == Error(Nil)
}

pub fn a_sidecar_refusal_is_reported_test() {
  let made = certificates(host, Valid)
  use path, _ <- with_origin(made, Refuse("exit-disabled"))

  assert tls.open_at(path, exit_host(host), roots_of(made), patient)
    == Error(tls.ExitFailed(exit.Refused(exit.ExitDisabled)))
}

pub fn an_absent_sidecar_is_reported_test() {
  let roots = roots_of(certificates(host, Valid))

  assert tls.open_at("/nonexistent/connect.sock", exit_host(host), roots, brief)
    == Error(tls.ExitFailed(exit.SidecarUnreachable(stream.Failed)))
}

/// A peer that never answers the handshake ends in the timeout, and the
/// socket is closed, not left to the sidecar's slot.
pub fn a_stalled_handshake_times_out_and_closes_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Stall)
  let started = support.monotonic_ms()

  assert tls.open_at(path, exit_host(host), roots_of(made), brief)
    == Error(tls.HandshakeTimedOut)
  assert support.monotonic_ms() - started < patient

  let assert Ok(_line) = next_event(origin, patient)
  let assert Ok(_hello) = next_event(origin, patient)
  expect(origin, "closed")
}

pub fn a_peer_that_is_not_tls_is_refused_and_closed_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Garbage)

  assert tls.open_at(path, exit_host(host), roots_of(made), patient)
    == Error(tls.HandshakeFailed)
  let assert Ok(_line) = next_event(origin, patient)
  expect(origin, "closed")
}

pub fn a_peer_that_hangs_up_is_a_failed_handshake_test() {
  let made = certificates(host, Valid)
  use path, _ <- with_origin(made, HangUp)

  assert tls.open_at(path, exit_host(host), roots_of(made), patient)
    == Error(tls.HandshakeFailed)
}

/// A failed open has closed its socket by the time it returns. OTP's TLS
/// process alone would hold it for up to five seconds against a peer that
/// ignores it, and would never take it from a peer that was already gone.
pub fn a_failed_open_has_already_closed_its_socket_test() {
  let made = certificates(host, Valid)

  list.each([Ignore, HangUpFirst], fn(mode) {
    use path, origin <- with_origin(made, mode)
    let before = client_ports(origin)

    let assert Error(_) =
      tls.open_at(path, exit_host(host), roots_of(made), brief)
    assert client_ports(origin) == before
    Nil
  })
}

/// A peer that stops partway through a body costs one read's timeout. The
/// bytes before it are delivered.
pub fn a_peer_that_stops_midway_times_out_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Partial)
  let assert Ok(opened) =
    tls.open_at(path, exit_host(host), roots_of(made), patient)

  assert tls.recv(opened, patient) == Ok(<<"half":utf8>>)
  assert tls.recv(opened, brief) == Error(stream.Timeout)

  tls.close(opened)
  let assert Ok(_line) = next_event(origin, patient)
  let assert Ok(_sni) = next_event(origin, patient)
  let assert Ok(_version) = next_event(origin, patient)
  expect(origin, "closed")
}

pub fn a_peer_that_closes_midway_is_closed_test() {
  let made = certificates(host, Valid)
  use path, _ <- with_origin(made, CutOff)
  let assert Ok(opened) =
    tls.open_at(path, exit_host(host), roots_of(made), patient)

  assert tls.recv(opened, patient) == Ok(<<"half":utf8>>)
  assert tls.recv(opened, patient) == Error(stream.Closed)
  tls.close(opened)
}

/// The caller is killed while the handshake waits on a peer that will never
/// answer. The TLS connection process outlives the caller long enough to
/// see it die, and closes the socket.
pub fn a_caller_killed_in_the_handshake_leaves_nothing_open_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Stall)
  let roots = roots_of(made)
  let caller =
    process.spawn_unlinked(fn() {
      tls.open_at(path, exit_host(host), roots, 60_000)
    })

  // The hello's arrival shows that the handshake is under way.
  let assert Ok(_line) = next_event(origin, patient)
  let assert Ok(_hello) = next_event(origin, patient)
  process.kill(caller)
  assert next_event(origin, 8000) == Ok(<<"closed":utf8>>)
}

/// The same for a caller killed while it waits for a body.
pub fn a_caller_killed_in_a_read_leaves_nothing_open_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Partial)
  let roots = roots_of(made)
  let ready = process.new_subject()
  let caller =
    process.spawn_unlinked(fn() {
      let assert Ok(opened) = tls.open_at(path, exit_host(host), roots, patient)
      assert tls.recv(opened, patient) == Ok(<<"half":utf8>>)
      process.send(ready, Nil)
      tls.recv(opened, 60_000)
    })

  let assert Ok(Nil) = process.receive(ready, patient)
  process.kill(caller)
  let assert Ok(_line) = next_event(origin, patient)
  let assert Ok(_sni) = next_event(origin, patient)
  let assert Ok(_version) = next_event(origin, patient)
  assert next_event(origin, 8000) == Ok(<<"closed":utf8>>)
}

/// A peer that sends without end to a client that does not read is stopped
/// by the socket. What it can fill is OTP's buffer and the kernel's, not
/// the VM's memory. The origin would stop by itself only after 64 MiB.
pub fn a_flooding_peer_is_held_back_test() {
  let made = certificates(host, Valid)
  use path, origin <- with_origin(made, Flood)
  let assert Ok(opened) =
    tls.open_at(path, exit_host(host), roots_of(made), patient)

  let assert Ok(_line) = next_event(origin, patient)
  let assert Ok(_sni) = next_event(origin, patient)
  let assert Ok(_version) = next_event(origin, patient)
  let assert Ok(<<"flooded ":utf8, count:bytes>>) = next_event(origin, 20_000)
  let assert Ok(sent) = bit_array.to_string(count) |> result.try(int.parse)

  assert sent < 1_048_576
  tls.close(opened)
}
