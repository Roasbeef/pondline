import core/capability.{
  type Admin, type Append, type Capability, type Provision, type Read,
}
import core/envelope.{type Padded}
import core/id.{type Id, type Queue}
import core/intro_key.{type IntroKey}
import core/limits
import core/mailbox/codec
import core/mailbox/protocol.{type Request, type Response}
import core/nameplate.{type Nameplate}
import core/time.{type Instant}
import core/tlv
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import qcheck

const property_count = 200

const property_seed = 23

const max_u64 = 0xffff_ffff_ffff_ffff

fn property(generator: qcheck.Generator(a), check: fn(a) -> Nil) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(property_count)
  |> qcheck.with_seed(qcheck.seed(property_seed))
  |> qcheck.run(generator, check)
}

// ------------------------------------------------------------ generators

fn ids() -> qcheck.Generator(Id(kind)) {
  qcheck.fixed_size_byte_aligned_bit_array(id.id_bytes)
  |> qcheck.map(fn(bytes) {
    let assert Ok(value) = id.from_bytes(bytes)
    value
  })
}

// Capabilities are filled with one recognisable byte so a test can look for
// it in a rendering. 0xa7 is 167.
const marker = 0xa7

fn capabilities() -> qcheck.Generator(Capability(authority)) {
  qcheck.constant(Nil)
  |> qcheck.map(fn(_) { marked_capability() })
}

fn marked_capability() -> Capability(authority) {
  let assert Ok(value) =
    capability.from_bytes(fill(capability.capability_bytes))
  value
}

fn fill(size: Int) -> BitArray {
  bit_array.concat(list.repeat(<<marker>>, size))
}

fn instants() -> qcheck.Generator(Instant) {
  qcheck.from_generators(qcheck.bounded_int(0, 2_000_000_000), [
    qcheck.bounded_int(0, 3),
    qcheck.bounded_int(max_u64 - 3, max_u64),
  ])
  |> qcheck.map(fn(seconds) { time.Instant(unix_seconds: seconds) })
}

// A short random ciphertext, padded: the contents are random, the padding
// is the 4096-byte bucket.
fn ciphertexts() -> qcheck.Generator(Padded) {
  qcheck.generic_byte_aligned_bit_array(
    values_from: qcheck.bounded_int(0, 255),
    byte_size_from: qcheck.bounded_int(0, 40),
  )
  |> qcheck.map(fn(sealed) {
    let assert Ok(padded) = envelope.pad(sealed)
    padded
  })
}

fn u32s() -> qcheck.Generator(Int) {
  qcheck.from_generators(qcheck.bounded_int(0, 100), [
    qcheck.bounded_int(0, 0xffff_ffff),
  ])
}

fn requests() -> qcheck.Generator(Request) {
  let create = {
    use provision, queue, read, append, admin <- qcheck.map5(
      capabilities(),
      ids(),
      capabilities(),
      capabilities(),
      capabilities(),
    )
    protocol.CreateQueue(provision:, queue:, read:, append:, admin:)
  }
  let append = {
    use queue, append, envelope, retention_deadline, ciphertext <- qcheck.map5(
      ids(),
      capabilities(),
      ids(),
      instants(),
      ciphertexts(),
    )
    protocol.Append(
      queue:,
      append:,
      envelope:,
      retention_deadline:,
      ciphertext:,
    )
  }
  let fetch = {
    use queue, read, wait_seconds, max_envelopes <- qcheck.map4(
      ids(),
      capabilities(),
      u32s(),
      u32s(),
    )
    protocol.Fetch(queue:, read:, wait_seconds:, max_envelopes:)
  }
  let ack = {
    use queue, read, envelopes <- qcheck.map3(
      ids(),
      capabilities(),
      qcheck.generic_list(
        elements_from: ids(),
        length_from: qcheck.bounded_int(0, codec.max_ack_envelopes),
      ),
    )
    protocol.Ack(queue:, read:, envelopes:)
  }
  let delete = {
    use queue, admin <- qcheck.map2(ids(), capabilities())
    protocol.DeleteQueue(queue:, admin:)
  }
  let put_blob = {
    use #(queue, admin), #(blob, retrieve), #(retention_deadline, sealed) <- qcheck.map3(
      qcheck.tuple2(ids(), capabilities()),
      qcheck.tuple2(ids(), capabilities()),
      qcheck.tuple2(instants(), blobs()),
    )
    protocol.PutBlob(
      queue:,
      admin:,
      blob:,
      retrieve:,
      retention_deadline:,
      sealed:,
    )
  }
  let get_blob = {
    use blob, retrieve <- qcheck.map2(ids(), capabilities())
    protocol.GetBlob(blob:, retrieve:)
  }

  qcheck.from_generators(create, [
    append,
    fetch,
    ack,
    delete,
    put_blob,
    get_blob,
    ..list.append(rendezvous_requests(), intro_requests())
  ])
}

/// The five rendezvous requests (ADR-016), each over the whole range its
/// fields can carry on the wire.
fn rendezvous_requests() -> List(qcheck.Generator(Request)) {
  let open = {
    use provision, rendezvous, read, append, lifetime_seconds <- qcheck.map5(
      capabilities(),
      ids(),
      capabilities(),
      capabilities(),
      u32s(),
    )
    protocol.OpenRendezvous(
      provision:,
      rendezvous:,
      read:,
      append:,
      lifetime_seconds:,
    )
  }
  let claim = {
    use nameplate, read, append <- qcheck.map3(
      nameplates(),
      capabilities(),
      capabilities(),
    )
    protocol.ClaimRendezvous(nameplate:, read:, append:)
  }
  let send = {
    use rendezvous, append, index, body <- qcheck.map4(
      ids(),
      capabilities(),
      qcheck.bounded_int(0, 255),
      bodies(),
    )
    protocol.RendezvousSend(rendezvous:, append:, index:, body:)
  }
  let fetch = {
    use rendezvous, read, after, wait_seconds <- qcheck.map4(
      ids(),
      capabilities(),
      qcheck.bounded_int(-1, 254),
      u32s(),
    )
    protocol.RendezvousFetch(rendezvous:, read:, after:, wait_seconds:)
  }
  let close = {
    use rendezvous, read <- qcheck.map2(ids(), capabilities())
    protocol.CloseRendezvous(rendezvous:, read:)
  }

  [open, claim, send, fetch, close]
}

/// The four intro queue requests (ADR-017). A request body is never filled
/// with the marker byte: a damaged length can make the parser read the
/// body's bytes as type numbers, and an error does carry those.
fn intro_requests() -> List(qcheck.Generator(Request)) {
  let create = {
    use provision, queue, read, admin <- qcheck.map4(
      capabilities(),
      ids(),
      capabilities(),
      capabilities(),
    )
    protocol.CreateIntroQueue(provision:, queue:, read:, admin:)
  }
  let put = {
    use queue, admin, keys <- qcheck.map3(ids(), capabilities(), key_sets())
    protocol.PutIntroKey(queue:, admin:, keys:)
  }
  let get = qcheck.map(ids(), fn(queue) { protocol.GetIntroKey(queue:) })
  let append = {
    use queue, first, retention_deadline, admission <- qcheck.map4(
      ids(),
      qcheck.bounded_int(0, 255),
      instants(),
      admissions(),
    )
    protocol.IntroAppend(
      queue:,
      request: <<first, sealed(limits.intro_request_bytes - 1):bits>>,
      retention_deadline:,
      admission:,
    )
  }

  [create, put, get, append]
}

/// A proof of work, or an admission of a kind this build does not know.
fn admissions() -> qcheck.Generator(protocol.Admission) {
  qcheck.from_generators(
    qcheck.fixed_size_byte_aligned_bit_array(8)
      |> qcheck.map(protocol.ProofOfWork),
    [qcheck.constant(protocol.UnknownAdmission)],
  )
}

/// Every set of offers that can be made from a proof of work and three
/// kinds this build does not know: one to four offers, of different kinds.
fn offer_lists() -> qcheck.Generator(List(protocol.Offer)) {
  use chosen, challenge, difficulty <- qcheck.map3(
    qcheck.bounded_int(1, 15),
    qcheck.fixed_size_byte_aligned_bit_array(32),
    qcheck.bounded_int(0, 255),
  )

  [
    #(1, protocol.ProofOfWorkOffer(challenge:, difficulty:)),
    #(2, protocol.UnknownOffer(0)),
    #(4, protocol.UnknownOffer(2)),
    #(8, protocol.UnknownOffer(255)),
  ]
  |> list.filter(fn(offer) { int.bitwise_and(chosen, offer.0) != 0 })
  |> list.map(fn(offer) { offer.1 })
}

/// A key document that differs for each `n`; the ML-KEM half is opaque to
/// the codec.
fn key_document(n: Int) -> IntroKey {
  let rest = { limits.intro_key_bytes - 1 } * 8
  let assert Ok(key) = intro_key.decode(<<1, n:size(rest)>>)
  key
}

/// One document, or a current one and its predecessor.
fn key_sets() -> qcheck.Generator(protocol.IntroKeys) {
  use n, rotating <- qcheck.map2(qcheck.bounded_int(0, 1000), qcheck.bool())

  case rotating {
    False -> protocol.IntroKeys(current: key_document(n), previous: None)
    True ->
      protocol.IntroKeys(
        current: key_document(n),
        previous: Some(key_document(n + 1)),
      )
  }
}

/// Nameplates over the whole six-digit range, with the edges drawn often.
fn nameplates() -> qcheck.Generator(Nameplate) {
  qcheck.from_generators(qcheck.bounded_int(0, 999_999), [
    qcheck.bounded_int(0, 2),
    qcheck.bounded_int(999_997, 999_999),
  ])
  |> qcheck.map(fn(value) {
    let assert Ok(plate) = nameplate.from_int(value)
    plate
  })
}

/// A rendezvous body: usually short, sometimes exactly the largest allowed.
fn bodies() -> qcheck.Generator(BitArray) {
  qcheck.from_generators(blobs(), [
    qcheck.constant(fill(limits.max_rendezvous_body_bytes)),
  ])
}

/// One side's messages, as a fetch returns them.
fn rendezvous_messages() -> qcheck.Generator(List(protocol.RendezvousMessage)) {
  let message = {
    use index, body <- qcheck.map2(qcheck.bounded_int(0, 255), bodies())
    protocol.RendezvousMessage(index:, body:)
  }

  qcheck.generic_list(
    elements_from: message,
    length_from: qcheck.bounded_int(0, limits.max_rendezvous_messages),
  )
}

/// A short sealed blob; its contents are opaque to the codec.
fn blobs() -> qcheck.Generator(BitArray) {
  qcheck.generic_byte_aligned_bit_array(
    values_from: qcheck.bounded_int(0, 255),
    byte_size_from: qcheck.bounded_int(0, 80),
  )
}

fn stored_envelopes() -> qcheck.Generator(envelope.StoredEnvelope) {
  use queue, envelope, retention_deadline, ciphertext <- qcheck.map4(
    ids(),
    ids(),
    instants(),
    ciphertexts(),
  )
  envelope.StoredEnvelope(queue:, envelope:, retention_deadline:, ciphertext:)
}

const refusals = [
  protocol.Unauthorized,
  protocol.Conflict,
  protocol.QuotaExceeded,
  protocol.TooLarge,
  protocol.BadDeadline,
  protocol.Malformed,
  protocol.UnsupportedVersion,
  protocol.Unavailable,
  protocol.BadAdmission,
]

fn responses() -> qcheck.Generator(Response) {
  let created = qcheck.map(ids(), fn(queue) { protocol.QueueCreated(queue:) })
  let appended = {
    use queue, envelope, digest, retention_deadline <- qcheck.map4(
      ids(),
      ids(),
      qcheck.fixed_size_byte_aligned_bit_array(32),
      instants(),
    )
    protocol.Appended(receipt: protocol.AppendReceipt(
      queue:,
      envelope:,
      digest:,
      retention_deadline:,
    ))
  }
  let batch =
    qcheck.generic_list(
      elements_from: stored_envelopes(),
      length_from: qcheck.bounded_int(0, 4),
    )
    |> qcheck.map(fn(envelopes) { protocol.Batch(envelopes:) })
  let refused =
    qcheck.bounded_int(0, 8)
    |> qcheck.map(fn(index) {
      let assert Ok(reason) = list.first(list.drop(refusals, index))
      protocol.Refused(reason:)
    })

  let stored = qcheck.map(ids(), fn(blob) { protocol.BlobStored(blob:) })
  let found = qcheck.map(blobs(), fn(sealed) { protocol.SealedBlob(sealed:) })

  let opened = {
    use nameplate, expires_at <- qcheck.map2(nameplates(), instants())
    protocol.RendezvousOpened(nameplate:, expires_at:)
  }
  let claimed = {
    use rendezvous, expires_at <- qcheck.map2(ids(), instants())
    protocol.RendezvousClaimed(rendezvous:, expires_at:)
  }
  let messages =
    qcheck.map(rendezvous_messages(), fn(messages) {
      protocol.RendezvousMessages(messages:)
    })

  let served = {
    use keys, offers <- qcheck.map2(key_sets(), offer_lists())
    protocol.IntroKeyServed(keys:, offers:)
  }

  qcheck.from_generators(created, [
    appended,
    batch,
    qcheck.constant(protocol.Acked),
    qcheck.constant(protocol.QueueDeleted),
    refused,
    stored,
    found,
    opened,
    claimed,
    qcheck.constant(protocol.RendezvousSent),
    messages,
    qcheck.constant(protocol.RendezvousClosed),
    qcheck.constant(protocol.IntroKeyStored),
    served,
  ])
}

// ------------------------------------------------------------- mutations

// The bytes with the byte at `position` replaced; unchanged when the
// position is past the end.
fn flip(bytes: BitArray, position: Int, value: Int) -> BitArray {
  let size = bit_array.byte_size(bytes)

  case position < size {
    True -> {
      let assert Ok(head) = bit_array.slice(bytes, 0, position)
      let assert Ok(tail) =
        bit_array.slice(bytes, position + 1, size - position - 1)
      <<head:bits, value:size(8), tail:bits>>
    }
    False -> bytes
  }
}

fn truncate(bytes: BitArray, length: Int) -> BitArray {
  let assert Ok(prefix) =
    bit_array.slice(bytes, 0, int.min(length, bit_array.byte_size(bytes)))
  prefix
}

// The bytes with the version record's value replaced. Records are sorted,
// so the version, type 0, is always first: <<0, 2, version:16, ...>>.
fn with_version(bytes: BitArray, version: Int) -> BitArray {
  let assert <<0, 2, _:size(16), rest:bits>> = bytes
  <<0, 2, version:size(16), rest:bits>>
}

// The bytes with one more record, through the TLV layer so order holds.
fn with_record(bytes: BitArray, tag: Int, value: BitArray) -> BitArray {
  let assert Ok(stream) = tlv.parse(bytes, max_bytes: 1_000_000)

  list.fold(tlv.records(stream), tlv.new(), fn(builder, record) {
    tlv.put(builder, record.0, record.1)
  })
  |> tlv.put(tag, value)
  |> tlv.encode
}

fn is_error(result: Result(a, b)) -> Bool {
  case result {
    Ok(_) -> False
    Error(_) -> True
  }
}

// ---------------------------------------------------------------- tests

/// Every request round trips, and re-encoding the decoded request gives
/// the same bytes.
pub fn request_round_trip_property_test() {
  use request <- property(requests())

  let bytes = codec.encode_request(request)

  assert codec.decode_request(bytes) == Ok(request)
  assert codec.encode_request(request) == bytes
}

/// Every response round trips, and re-encodes identically.
pub fn response_round_trip_property_test() {
  use response <- property(responses())

  let bytes = codec.encode_response(response)

  assert codec.decode_response(bytes) == Ok(response)
  assert codec.encode_response(response) == bytes
}

/// Each refusal has its own code and survives the wire.
pub fn every_refusal_round_trips_test() {
  list.each(refusals, fn(reason) {
    let response = protocol.Refused(reason:)

    assert codec.decode_response(codec.encode_response(response))
      == Ok(response)
  })
}

/// Any version but ours is `UnsupportedVersion`, for requests and
/// responses, even when the rest of the stream is garbage-shaped.
pub fn wrong_version_is_detected_property_test() {
  use #(request, response, version) <- property(qcheck.tuple3(
    requests(),
    responses(),
    qcheck.from_generators(qcheck.bounded_int(0, 5), [
      qcheck.bounded_int(0, 65_535),
    ]),
  ))

  case version == protocol.version {
    True -> Nil

    False -> {
      let request_bytes = with_version(codec.encode_request(request), version)
      let response_bytes =
        with_version(codec.encode_response(response), version)

      assert codec.decode_request(request_bytes)
        == Error(codec.UnsupportedVersion)
      assert codec.decode_response(response_bytes)
        == Error(codec.UnsupportedVersion)
      assert codec.decode_request(with_record(request_bytes, 100, <<>>))
        == Error(codec.UnsupportedVersion)
    }
  }
}

/// A version that is not two bytes, or no version, is malformed rather
/// than unsupported.
pub fn missing_or_misshapen_version_is_malformed_test() {
  assert codec.decode_request(<<>>)
    == Error(codec.Malformed(tlv.MissingRequired(0)))
  assert codec.decode_request(<<0, 1, 1, 2, 1, 3>>)
    == Error(codec.Malformed(tlv.InvalidField(0)))
  assert codec.decode_response(<<2, 1, 4>>)
    == Error(codec.Malformed(tlv.MissingRequired(0)))
}

/// Cutting a message short is always an error, never a crash and never a
/// shorter valid message.
pub fn truncation_is_always_rejected_property_test() {
  use #(request, response, cut) <- property(qcheck.tuple3(
    requests(),
    responses(),
    qcheck.bounded_int(0, 400),
  ))

  let request_bytes = codec.encode_request(request)
  let response_bytes = codec.encode_response(response)

  case cut < bit_array.byte_size(request_bytes) {
    True -> {
      assert is_error(codec.decode_request(truncate(request_bytes, cut)))
    }
    False -> Nil
  }

  case cut < bit_array.byte_size(response_bytes) {
    True -> {
      assert is_error(codec.decode_response(truncate(response_bytes, cut)))
    }
    False -> Nil
  }
}

/// Changing one byte never crashes the decoder, and whatever it still
/// accepts re-encodes to the changed bytes.
pub fn single_byte_flip_never_crashes_property_test() {
  use #(request, response, position, value) <- property(qcheck.tuple4(
    requests(),
    responses(),
    qcheck.bounded_int(0, 400),
    qcheck.bounded_int(0, 255),
  ))

  let request_bytes = flip(codec.encode_request(request), position, value)
  let response_bytes = flip(codec.encode_response(response), position, value)

  case codec.decode_request(request_bytes) {
    Ok(decoded) -> {
      assert codec.encode_request(decoded) == request_bytes
    }
    Error(_) -> Nil
  }

  case codec.decode_response(response_bytes) {
    Ok(decoded) -> {
      assert codec.encode_response(decoded) == response_bytes
    }
    Error(_) -> Nil
  }
}

/// Random bytes never crash either decoder.
pub fn random_bytes_never_crash_property_test() {
  use bytes <- property(qcheck.byte_aligned_bit_array())

  assert is_error(codec.decode_request(bytes))
  assert is_error(codec.decode_response(bytes))
}

/// A capability never appears in an error, however the message is broken.
/// The capabilities here are all `0xa7` bytes, so their rendering is
/// distinctive.
pub fn capabilities_never_appear_in_errors_property_test() {
  use #(request, cut, position, value) <- property(qcheck.tuple4(
    requests(),
    qcheck.bounded_int(0, 400),
    qcheck.bounded_int(0, 400),
    qcheck.bounded_int(0, 255),
  ))

  let bytes = codec.encode_request(request)
  let broken = [
    truncate(bytes, cut),
    flip(bytes, position, value),
    with_version(bytes, 9),
    with_record(bytes, 100, <<>>),
    with_record(bytes, 8, <<1, 2, 3>>),
    with_record(bytes, 4, fill(capability.capability_bytes)),
  ]

  list.each(broken, fn(candidate) {
    case codec.decode_request(candidate) {
      Ok(_) -> Nil

      Error(error) -> {
        let rendered = string.inspect(error)
        assert !string.contains(rendered, "167")
        assert !string.contains(rendered, "<<")
      }
    }
  })
}

/// A field the wrong size, an unknown kind, a stray known field, an
/// unknown even field and an unknown odd field each get the right answer.
pub fn field_errors_are_specific_test() {
  let queue = fill(id.id_bytes)
  let assert Ok(queue_id) = id.from_bytes(queue)
  let queue_id: Id(Queue) = queue_id
  let request =
    protocol.DeleteQueue(queue: queue_id, admin: marked_capability())
  let bytes = codec.encode_request(request)

  assert codec.decode_request(with_record(bytes, 4, <<1, 2>>))
    == Error(codec.Malformed(tlv.InvalidField(4)))
  assert codec.decode_request(with_record(bytes, 2, <<99>>))
    == Error(codec.Malformed(tlv.InvalidField(2)))
  assert codec.decode_request(with_record(bytes, 8, <<>>))
    == Error(codec.Malformed(tlv.UnknownRequired(8)))
  assert codec.decode_request(with_record(bytes, 100, <<>>))
    == Error(codec.Malformed(tlv.UnknownRequired(100)))
  assert codec.decode_request(with_record(bytes, 101, <<7, 7>>)) == Ok(request)
  assert codec.decode_request(with_record(bytes, 1, <<7, 7>>)) == Ok(request)
}

/// A ciphertext that is not a bucket size is refused at decode, so an
/// unpadded body cannot reach storage.
pub fn non_bucket_ciphertext_is_refused_test() {
  let assert Ok(padded) = envelope.pad(<<1, 2, 3>>)
  let request =
    protocol.Append(
      queue: ident(),
      append: marked_capability(),
      envelope: ident(),
      retention_deadline: time.Instant(unix_seconds: 5),
      ciphertext: padded,
    )
  let bytes = codec.encode_request(request)

  assert codec.decode_request(with_record(bytes, 18, <<1, 2, 3>>))
    == Error(codec.Malformed(tlv.InvalidField(18)))
}

fn ident() -> Id(kind) {
  let assert Ok(value) = id.from_bytes(fill(id.id_bytes))
  value
}

/// The errors a mailbox answers with: version, size, and everything else.
pub fn errors_map_to_refusals_test() {
  assert codec.refusal(codec.UnsupportedVersion) == protocol.UnsupportedVersion
  assert codec.refusal(codec.Malformed(tlv.InputTooLarge)) == protocol.TooLarge
  assert codec.refusal(codec.Malformed(tlv.Truncated)) == protocol.Malformed
  assert codec.refusal(codec.Malformed(tlv.MissingRequired(4)))
    == protocol.Malformed
}

/// The largest legitimate request, an `Append` with a largest-bucket
/// ciphertext, is inside the bound; one byte over the bound is refused as
/// too large without being read.
pub fn request_bound_holds_at_the_largest_append_test() {
  let assert Ok(padded) = envelope.pad(sealed(limits.max_ciphertext_bytes - 4))
  let request =
    protocol.Append(
      queue: ident(),
      append: marked_capability(),
      envelope: ident(),
      retention_deadline: time.Instant(unix_seconds: max_u64),
      ciphertext: padded,
    )
  let bytes = codec.encode_request(request)

  assert bit_array.byte_size(bytes) <= codec.max_request_bytes()
  assert codec.decode_request(bytes) == Ok(request)

  let oversize = <<0:size({ { codec.max_request_bytes() + 1 } * 8 })>>
  assert codec.decode_request(oversize)
    == Error(codec.Malformed(tlv.InputTooLarge))
}

fn sealed(size: Int) -> BitArray {
  <<0:size({ size * 8 })>>
}

/// The largest legitimate response, a full batch holding the batch byte
/// limit, is inside the bound; more envelopes than the batch limit are
/// refused.
pub fn response_bound_holds_at_a_full_batch_test() {
  let assert Ok(big) = envelope.pad(sealed(limits.max_ciphertext_bytes - 4))
  let stored = fn(padded) {
    envelope.StoredEnvelope(
      queue: ident(),
      envelope: ident(),
      retention_deadline: time.Instant(unix_seconds: max_u64),
      ciphertext: padded,
    )
  }

  // Four of the largest bucket make exactly `fetch_batch_bytes`.
  let full = protocol.Batch(list.repeat(stored(big), 4))
  let full_bytes = codec.encode_response(full)

  assert 4 * limits.max_ciphertext_bytes == limits.fetch_batch_bytes
  assert bit_array.byte_size(full_bytes) <= codec.max_response_bytes()
  assert codec.decode_response(full_bytes) == Ok(full)

  // Sixteen small ones are the envelope-count limit.
  let assert Ok(small) = envelope.pad(<<1>>)
  let sixteen = protocol.Batch(list.repeat(stored(small), 16))
  let seventeen = protocol.Batch(list.repeat(stored(small), 17))

  assert codec.decode_response(codec.encode_response(sixteen)) == Ok(sixteen)
  assert codec.decode_response(codec.encode_response(seventeen))
    == Error(codec.Malformed(tlv.TooManyItems))
}

/// An `Ack` may name one batch's worth of envelopes and no more.
pub fn ack_list_is_bounded_test() {
  let ack = fn(count) {
    protocol.Ack(
      queue: ident(),
      read: marked_capability(),
      envelopes: list.repeat(ident(), count),
    )
  }

  assert codec.decode_request(codec.encode_request(ack(16))) == Ok(ack(16))
  assert codec.decode_request(codec.encode_request(ack(0))) == Ok(ack(0))
  assert codec.decode_request(codec.encode_request(ack(17)))
    == Error(codec.Malformed(tlv.InvalidField(24)))
}

/// Provision, read, append and admin capabilities decode into their own
/// slots, not each other's.
pub fn capabilities_land_in_their_own_slots_test() {
  let provision: Capability(Provision) = distinct_capability(1)
  let read: Capability(Read) = distinct_capability(2)
  let append: Capability(Append) = distinct_capability(3)
  let admin: Capability(Admin) = distinct_capability(4)
  let queue: Id(Queue) = ident()
  let request = protocol.CreateQueue(provision:, queue:, read:, append:, admin:)

  let assert Ok(protocol.CreateQueue(
    provision: got_provision,
    read: got_read,
    append: got_append,
    admin: got_admin,
    ..,
  )) = codec.decode_request(codec.encode_request(request))

  assert capability.expose(got_provision) == capability.expose(provision)
  assert capability.expose(got_read) == capability.expose(read)
  assert capability.expose(got_append) == capability.expose(append)
  assert capability.expose(got_admin) == capability.expose(admin)
}

fn distinct_capability(byte: Int) -> Capability(authority) {
  let assert Ok(value) =
    capability.from_bytes(
      bit_array.concat(list.repeat(<<byte>>, capability.capability_bytes)),
    )
  value
}

/// A sealed blob is bounded in both directions: the largest allowed one
/// round trips as a request and a response, and one byte more is refused
/// as a malformed field before anything else is read (ADR-009).
pub fn sealed_blobs_are_bounded_test() {
  let largest = fill(limits.max_ticket_blob_bytes)
  let over = fill(limits.max_ticket_blob_bytes + 1)
  let put = fn(sealed) {
    protocol.PutBlob(
      queue: ident(),
      admin: marked_capability(),
      blob: ident(),
      retrieve: marked_capability(),
      retention_deadline: time.Instant(10),
      sealed:,
    )
  }

  assert codec.decode_request(codec.encode_request(put(largest)))
    == Ok(put(largest))
  assert codec.decode_response(
      codec.encode_response(protocol.SealedBlob(largest)),
    )
    == Ok(protocol.SealedBlob(largest))

  assert is_error(codec.decode_request(codec.encode_request(put(over))))
  assert is_error(
    codec.decode_response(codec.encode_response(protocol.SealedBlob(over))),
  )
}

/// A `GetBlob` that also carries a field of `PutBlob` is refused: each
/// kind reads exactly its own fields.
pub fn a_get_blob_with_a_stray_field_is_refused_test() {
  let bytes =
    codec.encode_request(protocol.GetBlob(
      blob: ident(),
      retrieve: marked_capability(),
    ))

  assert is_error(codec.decode_request(with_record(bytes, 38, <<1, 2, 3>>)))
}

// ------------------------------------------------------------ rendezvous

/// A rendezvous request every test below starts from, with a marked
/// capability so a stray rendering would show it.
fn a_send(body: BitArray) -> Request {
  protocol.RendezvousSend(
    rendezvous: ident(),
    append: marked_capability(),
    index: 0,
    body:,
  )
}

/// The generators reach every rendezvous kind, so the round trip, version,
/// truncation and secrecy properties above are about them too.
pub fn the_generators_reach_every_rendezvous_kind_test() {
  let #(drawn, _) =
    qcheck.generate(
      qcheck.tuple2(requests(), responses()),
      2000,
      qcheck.seed(property_seed),
    )
  let kinds =
    list.fold(drawn, #(0, 0), fn(counts, pair) {
      let #(request, response) = pair
      #(
        int.bitwise_or(counts.0, request_kind(request)),
        int.bitwise_or(counts.1, response_kind(response)),
      )
    })

  // Each kind has its own bit, so all five are set only when every kind
  // was drawn at least once.
  assert kinds == #(0b11111, 0b11111)
}

/// A bit per rendezvous request kind, zero for every other request.
fn request_kind(request: Request) -> Int {
  case request {
    protocol.OpenRendezvous(..) -> 0b00001
    protocol.ClaimRendezvous(..) -> 0b00010
    protocol.RendezvousSend(..) -> 0b00100
    protocol.RendezvousFetch(..) -> 0b01000
    protocol.CloseRendezvous(..) -> 0b10000
    protocol.CreateQueue(..)
    | protocol.Append(..)
    | protocol.Fetch(..)
    | protocol.Ack(..)
    | protocol.DeleteQueue(..)
    | protocol.PutBlob(..)
    | protocol.GetBlob(..)
    | protocol.CreateIntroQueue(..)
    | protocol.PutIntroKey(..)
    | protocol.GetIntroKey(..)
    | protocol.IntroAppend(..) -> 0
  }
}

/// A bit per rendezvous response kind, zero for every other response.
fn response_kind(response: Response) -> Int {
  case response {
    protocol.RendezvousOpened(..) -> 0b00001
    protocol.RendezvousClaimed(..) -> 0b00010
    protocol.RendezvousSent -> 0b00100
    protocol.RendezvousMessages(..) -> 0b01000
    protocol.RendezvousClosed -> 0b10000
    protocol.QueueCreated(..)
    | protocol.Appended(..)
    | protocol.Batch(..)
    | protocol.Acked
    | protocol.QueueDeleted
    | protocol.BlobStored(..)
    | protocol.SealedBlob(..)
    | protocol.IntroKeyStored
    | protocol.IntroKeyServed(..)
    | protocol.Refused(..) -> 0
  }
}

/// A fetch from the start (`after` of `-1`) goes on the wire as zero
/// indices seen, and comes back as `-1`.
pub fn a_fetch_from_the_start_carries_after_as_a_count_test() {
  let request =
    protocol.RendezvousFetch(
      rendezvous: ident(),
      read: marked_capability(),
      after: -1,
      wait_seconds: 25,
    )
  let bytes = codec.encode_request(request)
  let assert Ok(stream) = tlv.parse(bytes, max_bytes: 1000)

  assert tlv.peek(stream, 52, tlv.u8) == Ok(0)
  assert codec.decode_request(bytes) == Ok(request)
}

/// A nameplate past the six-digit range is refused as that field, in a
/// claim and in an answer, rather than reaching the mailbox's lookup.
pub fn a_nameplate_out_of_range_is_refused_test() {
  let assert Ok(plate) = nameplate.from_int(999_999)
  let claim =
    codec.encode_request(protocol.ClaimRendezvous(
      nameplate: plate,
      read: marked_capability(),
      append: marked_capability(),
    ))
  let opened =
    codec.encode_response(protocol.RendezvousOpened(
      nameplate: plate,
      expires_at: time.Instant(10),
    ))

  assert codec.decode_request(with_record(claim, 42, <<1_000_000:size(32)>>))
    == Error(codec.Malformed(tlv.InvalidField(42)))
  assert codec.decode_response(with_record(opened, 42, <<1_000_000:size(32)>>))
    == Error(codec.Malformed(tlv.InvalidField(42)))
}

/// A body is bounded in both directions: the largest allowed one round
/// trips in a send and in a fetch's answer, and one byte more is refused as
/// that field before anything is stored.
pub fn rendezvous_bodies_are_bounded_test() {
  let largest = fill(limits.max_rendezvous_body_bytes)
  let over = fill(limits.max_rendezvous_body_bytes + 1)
  let answer = fn(body) {
    protocol.RendezvousMessages([protocol.RendezvousMessage(index: 0, body:)])
  }

  assert codec.decode_request(codec.encode_request(a_send(largest)))
    == Ok(a_send(largest))
  assert codec.decode_response(codec.encode_response(answer(largest)))
    == Ok(answer(largest))

  assert codec.decode_request(codec.encode_request(a_send(over)))
    == Error(codec.Malformed(tlv.InvalidField(50)))
  assert is_error(codec.decode_response(codec.encode_response(answer(over))))
}

/// A fetch's answer holds at most one side's worth of messages; a longer
/// list is refused rather than read.
pub fn rendezvous_answers_are_bounded_test() {
  let messages = fn(count) {
    list.repeat(protocol.RendezvousMessage(index: 0, body: <<1>>), count)
    |> protocol.RendezvousMessages
  }
  let most = messages(limits.max_rendezvous_messages)
  let more = messages(limits.max_rendezvous_messages + 1)

  assert codec.decode_response(codec.encode_response(most)) == Ok(most)
  assert codec.decode_response(codec.encode_response(more))
    == Error(codec.Malformed(tlv.TooManyItems))
}

/// The largest legitimate rendezvous answer, a full side of largest bodies,
/// is far inside the response bound.
pub fn the_largest_rendezvous_answer_fits_the_response_bound_test() {
  let full =
    protocol.RendezvousMessages(list.repeat(
      protocol.RendezvousMessage(
        index: 255,
        body: fill(limits.max_rendezvous_body_bytes),
      ),
      limits.max_rendezvous_messages,
    ))
  let bytes = codec.encode_response(full)

  assert bit_array.byte_size(bytes) < codec.max_response_bytes()
  assert codec.decode_response(bytes) == Ok(full)
}

/// Each rendezvous kind reads exactly its own fields: a send carrying a
/// fetch's count, a claim carrying a slot identifier and a close carrying a
/// body are each refused.
pub fn rendezvous_requests_with_a_stray_field_are_refused_test() {
  let assert Ok(plate) = nameplate.from_int(7)
  let claim =
    codec.encode_request(protocol.ClaimRendezvous(
      nameplate: plate,
      read: marked_capability(),
      append: marked_capability(),
    ))
  let close =
    codec.encode_request(protocol.CloseRendezvous(
      rendezvous: ident(),
      read: marked_capability(),
    ))

  assert codec.decode_request(
      with_record(codec.encode_request(a_send(<<1>>)), 52, <<0>>),
    )
    == Error(codec.Malformed(tlv.UnknownRequired(52)))
  assert codec.decode_request(with_record(claim, 40, fill(id.id_bytes)))
    == Error(codec.Malformed(tlv.UnknownRequired(40)))
  assert codec.decode_request(with_record(close, 50, <<1>>))
    == Error(codec.Malformed(tlv.UnknownRequired(50)))
}

/// The version is read before anything else in a rendezvous request too,
/// so a peer on another version is told so rather than told its fields
/// are wrong.
pub fn a_rendezvous_request_checks_the_version_first_test() {
  let bytes = codec.encode_request(a_send(<<1, 2, 3>>))

  assert codec.decode_request(with_version(bytes, 2))
    == Error(codec.UnsupportedVersion)
}

// ----------------------------------------------------- unchanged encodings

@external(erlang, "erlang", "md5")
fn md5(data: BitArray) -> BitArray

/// Every message that existed before ADR-017 encodes to the bytes it did
/// then. The digest was computed by this test against the codec as it was
/// before that change, over each request, response and refusal in order.
pub fn earlier_messages_keep_their_bytes_test() {
  let assert Ok(padded) = envelope.pad(<<1, 2, 3>>)
  let assert Ok(plate) = nameplate.from_int(123_456)
  let at = time.Instant(1_800_000_000)
  let read = distinct_capability(1)
  let append = distinct_capability(2)

  let requests = [
    protocol.CreateQueue(
      provision: distinct_capability(3),
      queue: ident(),
      read:,
      append:,
      admin: distinct_capability(4),
    ),
    protocol.Append(
      queue: ident(),
      append:,
      envelope: ident(),
      retention_deadline: at,
      ciphertext: padded,
    ),
    protocol.Fetch(queue: ident(), read:, wait_seconds: 25, max_envelopes: 16),
    protocol.Ack(queue: ident(), read:, envelopes: [ident(), ident()]),
    protocol.DeleteQueue(queue: ident(), admin: distinct_capability(4)),
    protocol.PutBlob(
      queue: ident(),
      admin: distinct_capability(4),
      blob: ident(),
      retrieve: distinct_capability(5),
      retention_deadline: at,
      sealed: <<9, 9>>,
    ),
    protocol.GetBlob(blob: ident(), retrieve: distinct_capability(5)),
    protocol.OpenRendezvous(
      provision: distinct_capability(3),
      rendezvous: ident(),
      read:,
      append:,
      lifetime_seconds: 600,
    ),
    protocol.ClaimRendezvous(nameplate: plate, read:, append:),
    a_send(<<1, 2, 3>>),
    protocol.RendezvousFetch(
      rendezvous: ident(),
      read:,
      after: -1,
      wait_seconds: 5,
    ),
    protocol.CloseRendezvous(rendezvous: ident(), read:),
  ]

  let answers = [
    protocol.QueueCreated(ident()),
    protocol.Appended(protocol.AppendReceipt(
      queue: ident(),
      envelope: ident(),
      digest: <<7:256>>,
      retention_deadline: at,
    )),
    protocol.Batch([
      envelope.StoredEnvelope(
        queue: ident(),
        envelope: ident(),
        retention_deadline: at,
        ciphertext: padded,
      ),
    ]),
    protocol.Acked,
    protocol.QueueDeleted,
    protocol.BlobStored(ident()),
    protocol.SealedBlob(<<9, 9>>),
    protocol.RendezvousOpened(nameplate: plate, expires_at: at),
    protocol.RendezvousClaimed(rendezvous: ident(), expires_at: at),
    protocol.RendezvousSent,
    protocol.RendezvousMessages([
      protocol.RendezvousMessage(index: 1, body: <<5>>),
    ]),
    protocol.RendezvousClosed,
    protocol.Refused(protocol.Unauthorized),
    protocol.Refused(protocol.Conflict),
    protocol.Refused(protocol.QuotaExceeded),
    protocol.Refused(protocol.TooLarge),
    protocol.Refused(protocol.BadDeadline),
    protocol.Refused(protocol.Malformed),
    protocol.Refused(protocol.UnsupportedVersion),
    protocol.Refused(protocol.Unavailable),
  ]

  let bytes =
    bit_array.concat(list.append(
      list.map(requests, codec.encode_request),
      list.map(answers, codec.encode_response),
    ))

  assert bit_array.base16_encode(md5(bytes))
    == "5F672D17731681B3B4EF65A4A9B7CA2F"
}

// ------------------------------------------------------------ intro queues

/// An intro append every test below starts from.
fn an_intro_append() -> Request {
  protocol.IntroAppend(
    queue: ident(),
    request: fill(limits.intro_request_bytes),
    retention_deadline: time.Instant(unix_seconds: 5),
    admission: protocol.ProofOfWork(nonce: <<1, 2, 3, 4, 5, 6, 7, 8>>),
  )
}

fn served(keys: protocol.IntroKeys) -> Response {
  protocol.IntroKeyServed(keys:, offers: [work_offer()])
}

fn work_offer() -> protocol.Offer {
  protocol.ProofOfWorkOffer(challenge: fill(32), difficulty: 22)
}

/// `work_offer` as it is on the wire.
fn work_offer_bytes() -> BitArray {
  <<1, 33, fill(32):bits, 22>>
}

/// The generators reach every intro queue kind, with one document and with
/// two, so the properties above are about them too.
pub fn the_generators_reach_every_intro_kind_test() {
  let #(drawn, _) =
    qcheck.generate(
      qcheck.tuple2(requests(), responses()),
      2000,
      qcheck.seed(property_seed),
    )
  let reached =
    list.fold(drawn, 0, fn(seen, pair) {
      let request = case pair.0 {
        protocol.CreateIntroQueue(..) -> 1
        protocol.PutIntroKey(keys: protocol.IntroKeys(previous: None, ..), ..) ->
          2
        protocol.PutIntroKey(..) -> 4
        protocol.GetIntroKey(..) -> 8
        protocol.IntroAppend(admission: protocol.ProofOfWork(_), ..) -> 16
        protocol.IntroAppend(admission: protocol.UnknownAdmission, ..) -> 512
        _ -> 0
      }
      let response = case pair.1 {
        protocol.IntroKeyStored -> 32
        protocol.IntroKeyServed(
          keys: protocol.IntroKeys(previous: None, ..),
          ..,
        ) -> 64
        protocol.IntroKeyServed(..) -> 128
        protocol.Refused(protocol.BadAdmission) -> 256
        _ -> 0
      }
      int.bitwise_or(seen, int.bitwise_or(request, response))
    })

  assert reached == 1023
}

/// The exact bytes of the messages short enough to write out, and of the
/// fixed fields of the two long ones.
pub fn intro_messages_have_the_documented_bytes_test() {
  let queue = fill(id.id_bytes)

  assert codec.encode_request(protocol.GetIntroKey(queue: ident()))
    == <<0, 2, 0, 1, 2, 1, 15, 4, 16, queue:bits>>
  assert codec.encode_response(protocol.IntroKeyStored)
    == <<0, 2, 0, 1, 2, 1, 14>>
  assert codec.encode_response(protocol.Refused(protocol.BadAdmission))
    == <<0, 2, 0, 1, 2, 1, 6, 32, 1, 9>>

  // 2169 is a three-byte BigSize, 0xfd and then the length.
  assert codec.encode_request(an_intro_append())
    == <<
      0,
      2,
      0,
      1,
      2,
      1,
      16,
      4,
      16,
      queue:bits,
      16,
      8,
      5:64,
      58,
      0xfd,
      2169:16,
      fill(2169):bits,
      60,
      9,
      1,
      1,
      2,
      3,
      4,
      5,
      6,
      7,
      8,
    >>

  assert codec.encode_response(
      served(protocol.IntroKeys(current: key_document(7), previous: None)),
    )
    == <<
      0,
      2,
      0,
      1,
      2,
      1,
      15,
      56,
      0xfd,
      3202:16,
      intro_key.encode(key_document(7)):bits,
      0:size(12_808),
      62,
      35,
      1,
      33,
      fill(32):bits,
      22,
    >>

  // An admission with no kind to name encodes as the reserved kind.
  let assert protocol.IntroAppend(queue: id, request:, retention_deadline:, ..) =
    an_intro_append()
  let unknown =
    codec.encode_request(protocol.IntroAppend(
      queue: id,
      request:,
      retention_deadline:,
      admission: protocol.UnknownAdmission,
    ))
  assert bit_array.slice(unknown, bit_array.byte_size(unknown), -3)
    == Ok(<<60, 1, 0>>)
}

/// For one set of offers, an answer with one document and an answer with
/// two are the same size, whichever set it is. So is a `PutIntroKey` of
/// either.
pub fn one_document_and_two_are_the_same_size_test() {
  let one = protocol.IntroKeys(current: key_document(1), previous: None)
  let two =
    protocol.IntroKeys(
      current: key_document(1),
      previous: Some(key_document(2)),
    )
  let put = fn(keys) {
    codec.encode_request(protocol.PutIntroKey(
      queue: ident(),
      admin: marked_capability(),
      keys:,
    ))
  }

  assert bit_array.byte_size(codec.encode_response(served(one)))
    == bit_array.byte_size(codec.encode_response(served(two)))
  list.each(
    [
      [protocol.UnknownOffer(9)],
      [work_offer(), protocol.UnknownOffer(9), protocol.UnknownOffer(10)],
    ],
    fn(offers) {
      let size = fn(keys) {
        protocol.IntroKeyServed(keys:, offers:)
        |> codec.encode_response
        |> bit_array.byte_size
      }
      assert size(one) == size(two)
    },
  )
  assert bit_array.byte_size(put(one)) == bit_array.byte_size(put(two))

  // The slots are as many as a queue may hold documents.
  let assert Ok(stream) = tlv.parse(put(one), max_bytes: 10_000)
  let assert Ok(slots) = tlv.peek(stream, 56, tlv.bytes)
  assert bit_array.byte_size(slots)
    == limits.max_intro_keys * limits.intro_key_bytes
}

/// The key slots have one encoding: a first slot that is not a document, a
/// second that is neither a document nor zeros, and any other length are
/// refused, in the request and the answer alike.
pub fn intro_key_slots_are_strict_test() {
  let document = intro_key.encode(key_document(3))
  let empty = <<0:size({ limits.intro_key_bytes * 8 })>>
  let not_empty = <<0:size({ limits.intro_key_bytes * 8 - 8 }), 1>>
  let request =
    codec.encode_request(protocol.PutIntroKey(
      queue: ident(),
      admin: marked_capability(),
      keys: protocol.IntroKeys(current: key_document(3), previous: None),
    ))
  let answer =
    codec.encode_response(
      served(protocol.IntroKeys(current: key_document(3), previous: None)),
    )

  list.each(
    [
      <<>>,
      document,
      <<empty:bits, empty:bits>>,
      <<empty:bits, document:bits>>,
      <<document:bits, not_empty:bits>>,
      <<document:bits, 2, document:bits>>,
      <<document:bits, document:bits, document:bits>>,
      <<document:bits, empty:bits, 0>>,
    ],
    fn(slots) {
      assert codec.decode_request(with_record(request, 56, slots))
        == Error(codec.Malformed(tlv.InvalidField(56)))
      assert codec.decode_response(with_record(answer, 56, slots))
        == Error(codec.Malformed(tlv.InvalidField(56)))
    },
  )
}

/// A request is its one length: a byte fewer, a byte more, its padded size
/// and nothing at all are refused before the mailbox sees them.
pub fn an_intro_request_has_one_length_test() {
  let bytes = codec.encode_request(an_intro_append())

  assert codec.decode_request(bytes) == Ok(an_intro_append())
  list.each(
    [
      0,
      limits.intro_request_bytes - 1,
      limits.intro_request_bytes + 1,
      limits.max_intro_request_bytes,
    ],
    fn(size) {
      assert codec.decode_request(with_record(bytes, 58, fill(size)))
        == Error(codec.Malformed(tlv.InvalidField(58)))
    },
  )
}

/// An admission of a known kind has that kind's exact body. No kind, no
/// body, a short nonce and a long one are refused, however long, and so is
/// an append with no admission.
pub fn a_known_admission_has_its_exact_body_test() {
  let bytes = codec.encode_request(an_intro_append())

  list.each(
    [
      <<>>,
      <<1>>,
      <<1, 0:56>>,
      <<1, 0:72>>,
      <<1, fill(limits.max_intro_admission_bytes):bits>>,
    ],
    fn(admission) {
      assert codec.decode_request(with_record(bytes, 60, admission))
        == Error(codec.Malformed(tlv.InvalidField(60)))
    },
  )

  let assert Ok(without) =
    bit_array.slice(bytes, 0, bit_array.byte_size(bytes) - 11)
  assert codec.decode_request(without)
    == Error(codec.Malformed(tlv.MissingRequired(60)))
}

/// No encoding of an intro queue carries an append capability, and no
/// intro append carries a capability or names its own envelope.
pub fn intro_requests_with_a_stray_field_are_refused_test() {
  let capability = fill(capability.capability_bytes)
  let create =
    codec.encode_request(protocol.CreateIntroQueue(
      provision: marked_capability(),
      queue: ident(),
      read: marked_capability(),
      admin: marked_capability(),
    ))
  let append = codec.encode_request(an_intro_append())
  let get = codec.encode_request(protocol.GetIntroKey(queue: ident()))

  assert codec.decode_request(with_record(create, 10, capability))
    == Error(codec.Malformed(tlv.UnknownRequired(10)))
  assert codec.decode_request(with_record(append, 10, capability))
    == Error(codec.Malformed(tlv.UnknownRequired(10)))
  assert codec.decode_request(with_record(append, 14, fill(id.id_bytes)))
    == Error(codec.Malformed(tlv.UnknownRequired(14)))
  assert codec.decode_request(with_record(get, 8, capability))
    == Error(codec.Malformed(tlv.UnknownRequired(8)))
}

/// An admission of any other kind decodes, whatever its body, up to the
/// bound and not a byte past it. Nothing of it is kept, so no rendering of
/// the request can show it, and neither can the error for one too long.
pub fn an_unknown_admission_decodes_within_its_bound_test() {
  let bytes = codec.encode_request(an_intro_append())
  let largest = limits.max_intro_admission_bytes

  list.each([0, 2, 3, 255], fn(kind) {
    list.each([0, 1, 8, largest], fn(size) {
      let assert Ok(decoded) =
        codec.decode_request(
          with_record(bytes, 60, <<kind, fill_with(0xb9, size):bits>>),
        )
      let assert protocol.IntroAppend(admission:, ..) = decoded

      // 0xb9 is 185, and nothing else in the request holds it.
      assert admission == protocol.UnknownAdmission
      assert !string.contains(string.inspect(decoded), "185")
    })

    let over = with_record(bytes, 60, <<kind, fill(largest + 1):bits>>)
    let refused = codec.decode_request(over)
    assert refused == Error(codec.Malformed(tlv.InvalidField(60)))
    assert !string.contains(string.inspect(refused), "167")
  })
}

/// The largest intro append and the largest answer decode, and both are far
/// inside the bounds on every message. The sizes are exact, so a change to
/// any part of either shows here. An offer's bound fits the one byte that
/// carries its length.
pub fn the_postage_bounds_fit_the_message_bounds_test() {
  let request =
    codec.encode_request(an_intro_append())
    |> with_record(60, <<2, fill(limits.max_intro_admission_bytes):bits>>)
  let keys =
    protocol.IntroKeys(
      current: key_document(1),
      previous: Some(key_document(2)),
    )
  let answer = with_offers(keys, largest_offers(limits.max_intro_offers))

  assert limits.max_intro_admission_bytes == 16_384
  assert bit_array.byte_size(request) == 18_597
  assert bit_array.byte_size(request) <= codec.max_request_bytes()
  let assert Ok(protocol.IntroAppend(admission: protocol.UnknownAdmission, ..)) =
    codec.decode_request(request)

  assert bit_array.byte_size(answer) == 4257
  assert bit_array.byte_size(answer) <= codec.max_response_bytes()
  let assert Ok(protocol.IntroKeyServed(..)) = codec.decode_response(answer)

  assert limits.max_intro_offer_bytes == 128
  assert limits.max_intro_offer_bytes <= 255
}

fn fill_with(byte: Int, size: Int) -> BitArray {
  bit_array.concat(list.repeat(<<byte>>, size))
}

/// An answer whose offers field is exactly `raw`.
fn with_offers(keys: protocol.IntroKeys, raw: BitArray) -> BitArray {
  with_record(codec.encode_response(served(keys)), 62, raw)
}

/// Decodes the answer that `with_offers` makes, as its offers.
fn read_offers(
  raw: BitArray,
) -> Result(List(protocol.Offer), codec.CodecError) {
  let keys = protocol.IntroKeys(current: key_document(3), previous: None)

  case codec.decode_response(with_offers(keys, raw)) {
    Ok(protocol.IntroKeyServed(offers:, ..)) -> Ok(offers)
    Ok(_) -> panic as "the kind of the answer does not change"
    Error(error) -> Error(error)
  }
}

/// An offer of this kind with a body of this size.
fn offer_of(kind: Int, size: Int) -> BitArray {
  <<kind, size, fill_with(0xb9, size):bits>>
}

/// `count` offers of unknown kinds, each with the largest body allowed.
fn largest_offers(count: Int) -> BitArray {
  list.repeat(limits.max_intro_offer_bytes, count)
  |> list.index_map(fn(size, index) { offer_of(index + 2, size) })
  |> bit_array.concat
}

const bad_offers = Error(codec.Malformed(tlv.InvalidField(62)))

/// An offer of an unknown kind decodes beside the proof of work, before it
/// or after it, so a requester can skip the one and use the other. It keeps
/// its kind and nothing else.
pub fn an_unknown_offer_decodes_beside_a_known_one_test() {
  let work = work_offer_bytes()

  list.each([0, 2, 255], fn(kind) {
    let unknown = protocol.UnknownOffer(kind)

    list.each([0, 1, 33, limits.max_intro_offer_bytes], fn(size) {
      let raw = offer_of(kind, size)

      assert read_offers(<<work:bits, raw:bits>>) == Ok([work_offer(), unknown])
      assert read_offers(<<raw:bits, work:bits>>) == Ok([unknown, work_offer()])
      assert read_offers(raw) == Ok([unknown])
    })
  })
}

/// Any list of well-formed offers of different unknown kinds decodes beside
/// a proof of work, whatever the bodies hold.
pub fn unknown_offers_decode_whatever_they_hold_property_test() {
  use #(kind, first, second) <- property(qcheck.tuple3(
    qcheck.bounded_int(2, 254),
    blobs(),
    blobs(),
  ))
  let offer = fn(kind, body) {
    <<kind, { bit_array.byte_size(body) }, body:bits>>
  }
  let raw = <<
    offer(kind, first):bits,
    work_offer_bytes():bits,
    offer(kind + 1, second):bits,
  >>

  assert read_offers(raw)
    == Ok([
      protocol.UnknownOffer(kind),
      work_offer(),
      protocol.UnknownOffer(kind + 1),
    ])
}

/// A proof-of-work offer is exactly a 32-byte challenge and a difficulty.
/// Any other body is refused, even beside an offer that is well formed. A
/// difficulty out of range still decodes, so `intro_pow.solve` can refuse
/// it with its own error.
pub fn a_known_offer_has_its_exact_body_test() {
  list.each([0, 1, 32, 34, limits.max_intro_offer_bytes], fn(size) {
    assert read_offers(offer_of(1, size)) == bad_offers
    assert read_offers(<<offer_of(2, 4):bits, offer_of(1, size):bits>>)
      == bad_offers
  })

  assert read_offers(<<1, 33, fill(32):bits, 255>>)
    == Ok([protocol.ProofOfWorkOffer(challenge: fill(32), difficulty: 255)])
}

/// An offer whose body is cut short, has no length, or is followed by a
/// stray byte makes the list malformed, whatever its kind.
pub fn offers_must_be_whole_test() {
  let work = work_offer_bytes()

  list.each([1, 2], fn(kind) {
    assert read_offers(<<kind>>) == bad_offers
    assert read_offers(<<kind, 33, fill(32):bits>>) == bad_offers
  })
  assert read_offers(<<work:bits, 2>>) == bad_offers
  assert read_offers(<<work:bits, 2, 5, 1, 2, 3, 4>>) == bad_offers
}

/// No offers at all, and two offers of one kind, known or not and together
/// or apart, make no sense and are refused.
pub fn offers_are_some_and_each_kind_once_test() {
  let work = work_offer_bytes()
  let other = offer_of(7, 3)

  assert read_offers(<<>>) == bad_offers
  assert read_offers(<<work:bits, work:bits>>) == bad_offers
  assert read_offers(<<other:bits, other:bits>>) == bad_offers
  assert read_offers(<<other:bits, work:bits, offer_of(7, 4):bits>>)
    == bad_offers
  assert read_offers(<<work:bits, other:bits, work:bits>>) == bad_offers
}

/// The number of offers and the size of each are bounded exactly.
pub fn offers_are_bounded_test() {
  let most = limits.max_intro_offers
  let largest = limits.max_intro_offer_bytes
  let assert Ok(offers) = read_offers(largest_offers(most))

  assert list.length(offers) == most
  assert most == 8
  assert bit_array.byte_size(largest_offers(most)) == 1040
  assert read_offers(largest_offers(most + 1)) == bad_offers
  assert read_offers(offer_of(2, largest)) == Ok([protocol.UnknownOffer(2)])
  assert read_offers(offer_of(2, largest + 1)) == bad_offers
}
