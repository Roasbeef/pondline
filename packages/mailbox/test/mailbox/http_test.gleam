import core/envelope
import core/id
import core/intro_key
import core/intro_pow
import core/intro_seal
import core/limits
import core/mailbox/codec
import core/mailbox/protocol
import core/secret
import core/time.{Instant}
import gleam/bit_array
import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import mailbox.{grant}
import mailbox/http
import mailbox/intro_support
import mailbox/node
import mailbox/service
import mailbox/store
import mailbox/support.{cap, eid, now, padded, qid}
import primitives/suite
import simplifile
import telemetry/handler
import telemetry/level
import weft/timer

type Reply =
  Result(#(Int, List(#(String, String)), BitArray), Nil)

@external(erlang, "support_ffi", "http_exchange")
fn exchange(port: Int, raw: BitArray, timeout_ms: Int) -> Reply

@external(erlang, "support_ffi", "file_mode")
fn file_mode(path: String) -> Int

/// Starts a node with a fixed clock and one grant on a fresh database, and
/// an HTTP server on an ephemeral port. Returns the port and the grant.
fn start() {
  let #(port, provision, _) = start_at()
  #(port, provision)
}

/// `start`, also returning the database's path.
fn start_at() {
  let path = support.fresh_path()
  let assert Ok(db) = store.open(path)
  let assert Ok(provision) = service.create_grant(db, 5, support.random(77))
  let assert Ok(Nil) = store.close(db)

  let config =
    node.Config(
      path:,
      sweep_period_ms: 60_000,
      clock: fn() { Instant(now.unix_seconds) },
      names: node.new_names(),
      timer: timer.WallClock,
      interceptor: None,
      store_faults: None,
      random: None,
    )
  let assert Ok(#(_, running)) = node.start(config)
  let assert Ok(server) =
    http.start(running, http.Config(interface: "127.0.0.1", port: 0))

  #(server.port, provision, path)
}

@external(erlang, "support_ffi", "capture_start")
fn capture_start() -> Nil

@external(erlang, "support_ffi", "capture_stop")
fn capture_stop() -> BitArray

fn raw(method: String, path: String, length: Int, body: BitArray) -> BitArray {
  let head =
    method
    <> " "
    <> path
    <> " HTTP/1.1\r\nHost: localhost\r\nContent-Type: "
    <> http.media_type
    <> "\r\nContent-Length: "
    <> int.to_string(length)
    <> "\r\n\r\n"

  <<head:utf8, body:bits>>
}

/// POSTs a body and returns the decoded protocol response, after checking
/// the headers every answer must carry.
fn call(port: Int, body: BitArray) -> protocol.Response {
  let assert Ok(#(200, headers, reply)) =
    exchange(
      port,
      raw("POST", "/v1/mailbox", bit_array.byte_size(body), body),
      5000,
    )

  assert list.key_find(headers, "content-type") == Ok(http.media_type)
  assert list.key_find(headers, "connection") == Ok("close")
  assert list.key_find(headers, "content-length")
    == Ok(int.to_string(bit_array.byte_size(reply)))

  let assert Ok(response) = codec.decode_response(reply)
  response
}

fn send(port: Int, request: protocol.Request) -> protocol.Response {
  call(port, codec.encode_request(request))
}

fn create(provision) -> protocol.Request {
  protocol.CreateQueue(
    provision:,
    queue: qid(1),
    read: cap(11),
    append: cap(12),
    admin: cap(13),
  )
}

fn append_request(n: Int) -> protocol.Request {
  protocol.Append(
    queue: qid(1),
    append: cap(12),
    envelope: eid(n),
    retention_deadline: time.add(now, 3600),
    ciphertext: padded(n),
  )
}

fn fetch_request(wait: Int) -> protocol.Request {
  protocol.Fetch(
    queue: qid(1),
    read: cap(11),
    wait_seconds: wait,
    max_envelopes: 10,
  )
}

pub fn every_request_kind_round_trips_over_http_test() {
  let #(port, provision) = start()

  assert send(port, create(provision)) == protocol.QueueCreated(qid(1))

  let assert protocol.Appended(_) = send(port, append_request(1))
  assert support.batch_ids(send(port, fetch_request(0))) == [1]

  assert send(
      port,
      protocol.Ack(queue: qid(1), read: cap(11), envelopes: [eid(1)]),
    )
    == protocol.Acked
  assert support.batch_ids(send(port, fetch_request(0))) == []

  assert send(port, protocol.DeleteQueue(queue: qid(1), admin: cap(13)))
    == protocol.QueueDeleted
}

pub fn a_wrong_capability_is_a_refusal_not_an_http_error_test() {
  let #(port, provision) = start()
  let assert protocol.QueueCreated(_) = send(port, create(provision))

  let wrong =
    protocol.Fetch(
      queue: qid(1),
      read: cap(99),
      wait_seconds: 0,
      max_envelopes: 10,
    )

  assert send(port, wrong) == protocol.Refused(protocol.Unauthorized)
}

pub fn an_undecodable_body_is_refused_malformed_test() {
  let #(port, _) = start()

  assert call(port, <<255, 255, 255>>) == protocol.Refused(protocol.Malformed)
}

pub fn a_truncated_request_is_refused_malformed_test() {
  let #(port, _) = start()
  let whole = codec.encode_request(fetch_request(0))
  let assert Ok(truncated) =
    bit_array.slice(whole, 0, bit_array.byte_size(whole) - 3)

  assert call(port, truncated) == protocol.Refused(protocol.Malformed)
}

pub fn a_future_version_is_refused_unsupported_test() {
  let #(port, _) = start()
  let assert <<0, 2, 0, 1, rest:bytes>> = codec.encode_request(fetch_request(0))

  assert call(port, <<0, 2, 0, 2, rest:bits>>)
    == protocol.Refused(protocol.UnsupportedVersion)
}

pub fn an_oversize_content_length_is_413_without_reading_the_body_test() {
  let #(port, _) = start()
  let length = codec.max_request_bytes() + 1

  // Only the head is sent. A server that waited for the body would hit the
  // client's timeout instead of answering.
  let assert Ok(#(413, headers, _)) =
    exchange(port, raw("POST", "/v1/mailbox", length, <<>>), 2000)

  assert list.key_find(headers, "connection") == Ok("close")
}

pub fn another_path_is_404_test() {
  let #(port, _) = start()

  let assert Ok(#(404, _, _)) =
    exchange(port, raw("POST", "/v1/other", 0, <<>>), 2000)
  let assert Ok(#(404, _, _)) =
    exchange(port, raw("GET", "/elsewhere", 0, <<>>), 2000)
}

pub fn another_method_on_the_route_is_405_test() {
  let #(port, _) = start()

  let assert Ok(#(405, headers, _)) =
    exchange(port, raw("GET", "/v1/mailbox", 0, <<>>), 2000)

  assert list.key_find(headers, "allow") == Ok("POST")
}

pub fn a_post_without_content_length_is_400_test() {
  let #(port, _) = start()
  let bare = <<"POST /v1/mailbox HTTP/1.1\r\nHost: localhost\r\n\r\n":utf8>>

  let assert Ok(#(400, _, _)) = exchange(port, bare, 2000)
}

pub fn a_long_poll_is_answered_by_an_append_on_another_connection_test() {
  let #(port, provision) = start()
  let assert protocol.QueueCreated(_) = send(port, create(provision))

  let answer = process.new_subject()
  let started = support.monotonic_ms()
  let _ =
    process.spawn(fn() { process.send(answer, send(port, fetch_request(10))) })

  // The poll is parked while this connection is served.
  process.sleep(500)
  let assert protocol.Appended(_) = send(port, append_request(7))

  let assert Ok(response) = process.receive(answer, 4000)
  assert support.batch_ids(response) == [7]
  assert support.monotonic_ms() - started < 4000
}

pub fn grant_writes_a_private_32_byte_file_and_never_overwrites_test() {
  let db = support.fresh_path()
  let out = db <> ".cap"
  let _ = simplifile.delete(out)

  assert grant(db, 3, out) == Ok(Nil)
  assert file_mode(out) == 0o600
  let assert Ok(bytes) = simplifile.read_bits(out)
  assert bit_array.byte_size(bytes) == 32

  let assert Error(message) = grant(db, 3, out)
  assert string.contains(message, "refusing to overwrite")
  assert simplifile.read_bits(out) == Ok(bytes)

  support.remove_files(db)
  let _ = simplifile.delete(out)
}

/// An intro queue over HTTP (ADR-017), with the real suite. The owner
/// creates the queue and stores its key. A stranger with no capability
/// fetches the key, seals a ticket to it, solves the proof and appends. The
/// owner then fetches the request, opens it and acknowledges it.
pub fn a_stranger_asks_over_http_and_the_owner_opens_it_test() {
  let #(port, provision, path) = start_at()
  let suite = suite.suite()
  let assert Ok(pair) = intro_key.generate(suite)
  let keys = protocol.IntroKeys(current: intro_key.public(pair), previous: None)

  assert send(
      port,
      protocol.CreateIntroQueue(
        provision:,
        queue: qid(7),
        read: cap(71),
        admin: cap(73),
      ),
    )
    == protocol.QueueCreated(qid(7))
  assert send(port, protocol.GetIntroKey(qid(7)))
    == protocol.Refused(protocol.Unauthorized)
  assert send(port, protocol.PutIntroKey(queue: qid(7), admin: cap(73), keys:))
    == protocol.IntroKeyStored
  intro_support.set_difficulty(path, qid(7), limits.min_intro_pow_bits)

  // From here to the append, only what a stranger has is used.
  let assert protocol.IntroKeyServed(
    keys: served,
    offers: [protocol.ProofOfWorkOffer(challenge:, difficulty:)],
  ) = send(port, protocol.GetIntroKey(qid(7)))
  assert served == keys
  assert difficulty == limits.min_intro_pow_bits

  let fields =
    intro_seal.Fields(
      ticket: secret.new(<<"pl1example":utf8>>),
      deadline: time.add(now, 600),
      description: <<"hello":utf8>>,
    )
  let assert Ok(request) = intro_seal.seal(suite, served.current, fields)
  let digest = suite.sha256(request)
  let assert Ok(nonce) =
    intro_pow.solve(
      suite.sha256,
      qid(7),
      challenge,
      digest,
      difficulty,
      1,
      10_000_000,
    )
  let ask = fn(nonce) {
    send(
      port,
      protocol.IntroAppend(
        queue: qid(7),
        request:,
        retention_deadline: time.add(now, 600),
        admission: protocol.ProofOfWork(nonce:),
      ),
    )
  }
  let assert Ok(envelope) = intro_pow.envelope_id(digest)
  let receipt =
    protocol.Appended(protocol.AppendReceipt(
      queue: qid(7),
      envelope:,
      digest:,
      retention_deadline: time.add(now, 600),
    ))
  assert ask(nonce) == receipt
  assert ask(nonce) == receipt

  // The owner's side: an ordinary fetch, the open, and an ordinary ack.
  let fetch =
    protocol.Fetch(
      queue: qid(7),
      read: cap(71),
      wait_seconds: 0,
      max_envelopes: 10,
    )
  let assert protocol.Batch([stored]) = send(port, fetch)
  assert stored.envelope == envelope
  let assert Ok(opened) = envelope.unpad(stored.ciphertext)
  assert intro_seal.open(
      suite,
      intro_seal.Held(current: pair, previous: None),
      opened,
    )
    == Ok(fields)

  assert send(
      port,
      protocol.Ack(queue: qid(7), read: cap(71), envelopes: [envelope]),
    )
    == protocol.Acked
  assert send(port, fetch) == protocol.Batch([])
  assert ask(nonce) == receipt
}

/// The log of an intro exchange names each kind of answer and never spells
/// the challenge secret, whether it was used, refused or drawn.
pub fn the_log_of_an_intro_exchange_has_no_secret_test() {
  let assert Ok(Nil) = handler.install(level.Info)
  let #(port, provision, path) = start_at()
  capture_start()

  let create =
    protocol.CreateIntroQueue(
      provision:,
      queue: qid(7),
      read: cap(71),
      admin: cap(73),
    )
  let keys = protocol.IntroKeys(current: intro_support.key(1), previous: None)
  let _ = send(port, create)
  let _ = send(port, protocol.PutIntroKey(qid(7), admin: cap(73), keys:))
  let served = send(port, protocol.GetIntroKey(qid(7)))
  let refused =
    send(
      port,
      intro_support.intro_append(intro_support.request(1, now, <<0:64>>)),
    )
  let captured = string.lowercase(flattened(capture_stop()))

  let assert protocol.IntroKeyServed(..) = served
  assert refused == protocol.Refused(protocol.BadDeadline)

  // The log has the lines it should, so the search below means something.
  assert string.contains(captured, "response=intro_key_served")
  assert string.contains(captured, "response=refused")

  let assert Ok(db) = store.open(path)
  let assert Ok(Some(state)) = store.intro_state(db)
  let assert Ok(Nil) = store.close(db)
  let hidden = secret.expose(state.mailbox_secret)

  // As hex, as base64, and as the inside of a printed bit array.
  list.each(
    [
      bit_array.base16_encode(hidden),
      bit_array.base64_encode(hidden, False),
      string.inspect(hidden) |> string.drop_start(2) |> string.drop_end(2),
    ],
    fn(spelling) {
      let spelling = string.lowercase(string.replace(spelling, " ", ""))
      assert !string.contains(captured, spelling)
    },
  )
}

/// An admission of an unknown kind is `BadAdmission` over HTTP, and one past
/// its bound is `Malformed`. Either may be a paid credential, so its bytes
/// must not reach the log or the database's files. They are all 0xb9, which
/// is 185, or b9b9 in hex.
pub fn an_unknown_admission_is_refused_and_never_recorded_test() {
  let assert Ok(Nil) = handler.install(level.Info)
  let #(port, provision, path) = start_at()
  let keys = protocol.IntroKeys(current: intro_support.key(1), previous: None)
  let assert protocol.QueueCreated(_) =
    send(
      port,
      protocol.CreateIntroQueue(
        provision:,
        queue: qid(7),
        read: cap(71),
        admin: cap(73),
      ),
    )
  let assert protocol.IntroKeyStored =
    send(port, protocol.PutIntroKey(qid(7), admin: cap(73), keys:))

  // The request is encoded with no admission body, so its last record is
  // `60, 1, 0`, and the credential takes that record's place.
  let bytes =
    codec.encode_request(
      intro_support.intro_append(intro_support.unfamiliar(1, time.add(now, 60))),
    )
  let kept = bit_array.byte_size(bytes) - 3
  let assert <<head:bytes-size(kept), 60, 1, 0>> = bytes
  let credential = fn(size) { bit_array.concat(list.repeat(<<0xb9>>, size)) }
  let ask = fn(size) {
    let length = size + 1
    let body = <<
      head:bits,
      60,
      0xfd,
      length:16,
      200,
      credential(size):bits,
    >>
    #(bit_array.byte_size(body), call(port, body))
  }

  capture_start()
  let refused = ask(16_384)
  let malformed = ask(16_385)
  let captured = string.lowercase(flattened(capture_stop()))

  // The first is the largest `IntroAppend` there can be.
  assert refused == #(18_597, protocol.Refused(protocol.BadAdmission))
  assert malformed == #(18_598, protocol.Refused(protocol.Malformed))

  assert string.contains(captured, "response=refused")
  assert !string.contains(captured, "185,185")
  assert !string.contains(captured, "b9b9")

  // The queue's identifier is in the files, so the search does find what
  // is there.
  let files =
    list.map([path, path <> "-wal"], fn(file) {
      let assert Ok(held) = simplifile.read_bits(file)
      held
    })
    |> bit_array.concat
  assert occurs(files, id.to_bytes(qid(7)))
  assert !occurs(files, credential(8))
}

@external(erlang, "support_ffi", "occurs")
fn occurs(whole: BitArray, part: BitArray) -> Bool

/// Captured output without spaces or newlines, so a value is found however
/// it was wrapped.
fn flattened(captured: BitArray) -> String {
  let assert Ok(text) = bit_array.to_string(captured)

  text
  |> string.replace(" ", "")
  |> string.replace("\n", "")
}
