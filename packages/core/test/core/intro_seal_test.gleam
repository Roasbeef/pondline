//// The intro request seal and open (ADR-017, crypto profile §13) over the
//// fake suite: round trips, every refusal in the profile's order, the
//// plaintext's strictness, and the checks that happen before a primitive
//// runs. The byte-for-byte checks against an independent implementation
//// are `packages/primitives/test/primitives/intro_seal_test.gleam`.

import core/crypto/fake_suite
import core/crypto/hkdf
import core/crypto/keys
import core/crypto/suite.{type Suite, Suite}
import core/intro_key.{type IntroKeyPair}
import core/intro_seal.{type Fields, Fields, Held}
import core/limits
import core/secret
import core/time.{Instant}
import gleam/bit_array
import gleam/option.{None, Some}
import gleam/string
import qcheck

/// How many values each property is checked over, and its fixed seed.
const property_count = 100

const property_seed = 1717

fn property(generator: qcheck.Generator(a), check: fn(a) -> Nil) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(property_count)
  |> qcheck.with_seed(qcheck.seed(property_seed))
  |> qcheck.run(generator, check)
}

fn suite() -> Suite {
  fake_suite.seeded(7)
}

fn pair(seed: Int) -> IntroKeyPair {
  let assert Ok(pair) = intro_key.generate(fake_suite.seeded(seed))
  pair
}

fn held(pair: IntroKeyPair) -> intro_seal.Held {
  Held(current: pair, previous: None)
}

fn fields(ticket: BitArray, description: BitArray) -> Fields {
  Fields(
    ticket: secret.new(ticket),
    deadline: Instant(1_800_000_000),
    description:,
  )
}

fn sealed(pair: IntroKeyPair, fields: Fields) -> BitArray {
  let assert Ok(request) =
    intro_seal.seal(suite(), intro_key.public(pair), fields)
  request
}

fn flip(bytes: BitArray, at: Int) -> BitArray {
  let assert <<head:bytes-size(at), byte, tail:bytes>> = bytes
  let changed = { byte + 1 } % 256
  <<head:bits, changed, tail:bits>>
}

/// A plaintext with the given length bytes, zero contents, and a last byte
/// of `padding_byte` where there is padding to hold it.
fn plaintext_with(
  ticket_length: Int,
  description_length: Int,
  padding_byte: Int,
) -> BitArray {
  let ticket_bits = ticket_length * 8
  let description_bits = description_length * 8
  let body = <<
    ticket_length,
    0:size(ticket_bits),
    0:64,
    description_length:size(16),
    0:size(description_bits),
  >>
  let padding = limits.intro_plaintext_bytes - bit_array.byte_size(body)
  let zero_bits = { padding - 1 } * 8

  case padding >= 1 {
    True -> <<body:bits, 0:size(zero_bits), padding_byte>>
    False -> body
  }
}

// ------------------------------------------------------------- round trips

/// A request opens to the fields it was sealed from, and is exactly
/// `intro_request_bytes` long.
pub fn a_request_opens_to_its_fields_test() {
  let pair = pair(1)
  let request = sealed(pair, fields(<<"pl1-ticket":utf8>>, <<"hello":utf8>>))
  let assert Ok(opened) = intro_seal.open(suite(), held(pair), request)

  assert bit_array.byte_size(request) == limits.intro_request_bytes
  assert secret.expose(opened.ticket) == <<"pl1-ticket":utf8>>
  assert opened.deadline == Instant(1_800_000_000)
  assert opened.description == <<"hello":utf8>>
}

/// The limits themselves are accepted: a ticket and a description at their
/// maximum, and the deadline at its largest.
pub fn fields_at_their_limits_round_trip_test() {
  let pair = pair(1)
  let ticket_bits = limits.max_ticket_bytes * 8
  let description_bits = limits.max_description_bytes * 8
  let ticket = <<0xAA:size(ticket_bits)>>
  let description = <<0xBB:size(description_bits)>>
  let at_limits =
    Fields(
      ticket: secret.new(ticket),
      deadline: Instant(0xFFFFFFFFFFFFFFFF),
      description:,
    )
  let assert Ok(opened) =
    intro_seal.open(suite(), held(pair), sealed(pair, at_limits))

  assert secret.expose(opened.ticket) == ticket
  assert opened.description == description
  assert opened.deadline == Instant(0xFFFFFFFFFFFFFFFF)
}

/// An empty ticket and description are within their limits and round
/// trip.
pub fn empty_fields_round_trip_test() {
  let pair = pair(1)
  let assert Ok(opened) =
    intro_seal.open(suite(), held(pair), sealed(pair, fields(<<>>, <<>>)))

  assert secret.expose(opened.ticket) == <<>>
  assert opened.description == <<>>
}

/// Any fields within the limits seal and open to themselves.
pub fn fields_round_trip_property_test() {
  let pair = pair(1)
  let generator =
    qcheck.map3(
      qcheck.bounded_int(0, limits.max_ticket_bytes)
        |> qcheck.then(qcheck.fixed_size_byte_aligned_bit_array),
      qcheck.bounded_int(0, limits.max_description_bytes)
        |> qcheck.then(qcheck.fixed_size_byte_aligned_bit_array),
      qcheck.bounded_int(0, 4_000_000_000),
      fn(ticket, description, deadline) {
        Fields(
          ticket: secret.new(ticket),
          deadline: Instant(deadline),
          description:,
        )
      },
    )

  property(generator, fn(fields) {
    assert intro_seal.open(suite(), held(pair), sealed(pair, fields))
      == Ok(fields)
  })
}

/// A plaintext encodes to exactly 512 bytes and decodes to its fields, so
/// the padding is invertible.
pub fn plaintext_pads_and_unpads_property_test() {
  let generator =
    qcheck.map2(
      qcheck.bounded_int(0, limits.max_ticket_bytes)
        |> qcheck.then(qcheck.fixed_size_byte_aligned_bit_array),
      qcheck.bounded_int(0, limits.max_description_bytes)
        |> qcheck.then(qcheck.fixed_size_byte_aligned_bit_array),
      fn(ticket, description) { fields(ticket, description) },
    )

  property(generator, fn(fields) {
    let assert Ok(plaintext) = intro_seal.encode_plaintext(fields)

    assert bit_array.byte_size(plaintext) == limits.intro_plaintext_bytes
    assert intro_seal.decode_plaintext(plaintext) == Ok(fields)
  })
}

/// A request sealed to the previous key opens while the current key is the
/// new one, and not once the previous key is gone.
pub fn a_rotation_overlap_opens_under_the_previous_key_test() {
  let old = pair(1)
  let new = pair(2)
  let request = sealed(old, fields(<<"t":utf8>>, <<>>))

  assert intro_seal.open(
      suite(),
      Held(current: new, previous: Some(old)),
      request,
    )
    == Ok(fields(<<"t":utf8>>, <<>>))
  assert intro_seal.open(suite(), held(new), request) == Error(Nil)
}

/// A request sealed to the current key opens when a previous key is also
/// held.
pub fn the_current_key_opens_during_an_overlap_test() {
  let old = pair(1)
  let new = pair(2)
  let request = sealed(new, fields(<<"t":utf8>>, <<>>))

  assert intro_seal.open(
      suite(),
      Held(current: new, previous: Some(old)),
      request,
    )
    == Ok(fields(<<"t":utf8>>, <<>>))
}

/// Fields print without the ticket.
pub fn fields_print_without_the_ticket_test() {
  let printed =
    string.inspect(fields(<<171, 172, 173, 174, 175, 176>>, <<"hi":utf8>>))

  assert !string.contains(printed, "171, 172, 173")
}

// ----------------------------------------------------------- seal refusals

/// A ticket past its limit, a description past its limit and a deadline
/// outside eight bytes are each refused by name.
pub fn seal_refuses_fields_past_their_limits_test() {
  let key = intro_key.public(pair(1))
  let seal = fn(fields) { intro_seal.seal(suite(), key, fields) }
  let ticket_bits = { limits.max_ticket_bytes + 1 } * 8
  let description_bits = { limits.max_description_bytes + 1 } * 8
  let long_ticket = <<0:size(ticket_bits)>>
  let long_description = <<0:size(description_bits)>>

  assert seal(fields(long_ticket, <<>>)) == Error(intro_seal.TicketTooLong)
  assert seal(fields(<<>>, long_description))
    == Error(intro_seal.DescriptionTooLong)
  assert seal(Fields(..fields(<<>>, <<>>), deadline: Instant(-1)))
    == Error(intro_seal.DeadlineOutOfRange)
  assert seal(
      Fields(..fields(<<>>, <<>>), deadline: Instant(0x10000000000000000)),
    )
    == Error(intro_seal.DeadlineOutOfRange)
}

/// A plaintext of another length is not sealed.
pub fn seal_plaintext_refuses_another_length_test() {
  let key = intro_key.public(pair(1))

  assert intro_seal.seal_plaintext(suite(), key, <<0:4088>>)
    == Error(intro_seal.PlaintextLength)
  assert intro_seal.seal_plaintext(suite(), key, <<0:4104>>)
    == Error(intro_seal.PlaintextLength)
}

/// A suite whose X25519 returns all zeros, which the profile aborts on
/// even though the suite did not refuse it.
pub fn seal_aborts_on_an_all_zero_agreement_test() {
  let zero = Suite(..suite(), x25519: fn(_, _) { Ok(<<0:256>>) })

  assert intro_seal.seal(zero, intro_key.public(pair(1)), fields(<<>>, <<>>))
    == Error(intro_seal.KeyAgreementFailed)
}

/// An encapsulation the suite refuses is reported as such.
pub fn seal_reports_a_refused_encapsulation_test() {
  let refusing = Suite(..suite(), kem_encapsulate: fn(_) { Error(Nil) })

  assert intro_seal.seal(
      refusing,
      intro_key.public(pair(1)),
      fields(<<>>, <<>>),
    )
    == Error(intro_seal.EncapsulationFailed)
}

// ------------------------------------------------------------ open refusals

/// Every byte of the request is covered: the version, the prefix, the
/// ephemeral key, the ciphertext, the commitment and the sealed plaintext
/// each refuse when one byte changes, wherever the change lands.
pub fn a_changed_byte_is_refused_everywhere_test() {
  let pair = pair(1)
  let request = sealed(pair, fields(<<"pl1-ticket":utf8>>, <<"hello":utf8>>))
  let positions = [0, 1, 8, 9, 40, 41, 1000, 1608, 1609, 1640, 1641, 2000, 2168]

  assert positions
    |> list_all(fn(at) {
      intro_seal.open(suite(), held(pair), flip(request, at)) == Error(Nil)
    })
}

fn list_all(items: List(a), check: fn(a) -> Bool) -> Bool {
  case items {
    [] -> True
    [first, ..rest] -> check(first) && list_all(rest, check)
  }
}

/// A request one byte short or one byte long is refused by length.
pub fn a_request_of_another_length_is_refused_test() {
  let pair = pair(1)
  let request = sealed(pair, fields(<<"t":utf8>>, <<>>))
  let assert Ok(short) = bit_array.slice(request, 0, 2168)

  assert intro_seal.open(suite(), held(pair), short) == Error(Nil)
  assert intro_seal.open(suite(), held(pair), <<request:bits, 0>>) == Error(Nil)
  assert intro_seal.open(suite(), held(pair), <<>>) == Error(Nil)
}

/// A request sealed to another daemon's key is refused.
pub fn a_request_for_another_key_is_refused_test() {
  let request = sealed(pair(1), fields(<<"t":utf8>>, <<>>))

  assert intro_seal.open(suite(), held(pair(2)), request) == Error(Nil)
}

/// A request with a changed commitment is refused although its AEAD is
/// intact: the commitment is not in the associated data, so only the
/// commitment check refuses it.
pub fn a_changed_commitment_alone_is_refused_test() {
  let pair = pair(1)
  let request = sealed(pair, fields(<<"t":utf8>>, <<>>))

  assert intro_seal.open(suite(), held(pair), flip(request, 1609)) == Error(Nil)
}

/// Padding that is not all zero is refused though the request is validly
/// sealed.
pub fn nonzero_padding_is_refused_test() {
  let pair = pair(1)
  let key = intro_key.public(pair)
  let good = plaintext_with(1, 0, 0)
  let bad = plaintext_with(1, 0, 1)
  let assert Ok(good) = intro_seal.seal_plaintext(suite(), key, good)
  let assert Ok(bad) = intro_seal.seal_plaintext(suite(), key, bad)

  assert intro_seal.open(suite(), held(pair), good) != Error(Nil)
  assert intro_seal.open(suite(), held(pair), bad) == Error(Nil)
}

/// A ticket or description length one past its limit is refused though
/// the request is validly sealed, and the limit itself is accepted.
pub fn lengths_past_their_limits_are_refused_test() {
  let pair = pair(1)
  let key = intro_key.public(pair)
  let open = fn(plaintext) {
    let assert Ok(request) = intro_seal.seal_plaintext(suite(), key, plaintext)
    intro_seal.open(suite(), held(pair), request)
  }

  assert open(plaintext_with(limits.max_ticket_bytes, 0, 0)) != Error(Nil)
  assert open(plaintext_with(limits.max_ticket_bytes + 1, 0, 0)) == Error(Nil)
  assert open(plaintext_with(1, limits.max_description_bytes, 0)) != Error(Nil)
  assert open(plaintext_with(1, limits.max_description_bytes + 1, 0))
    == Error(Nil)
}

/// A length byte of 255 claims more than the plaintext holds and is
/// refused by the same limit.
pub fn a_length_byte_of_255_is_refused_test() {
  assert intro_seal.decode_plaintext(<<255, 0:4088>>) == Error(Nil)
}

// ------------------------------------------------------------ check order

/// A suite that crashes if a primitive is reached, for tests that a request
/// is refused before the named check runs.
fn tripwire() -> Suite {
  Suite(
    ..suite(),
    x25519: fn(_, _) { panic as "x25519 reached" },
    kem_decapsulate: fn(_, _) { panic as "decapsulation reached" },
    aead_open: fn(_, _, _, _) { panic as "aead reached" },
  )
}

/// The length and the version are checked before any primitive runs.
pub fn length_and_version_are_checked_first_test() {
  let pair = pair(1)
  let request = sealed(pair, fields(<<"t":utf8>>, <<>>))
  let assert <<_, rest:bytes>> = request

  assert intro_seal.open(tripwire(), held(pair), <<request:bits, 0>>)
    == Error(Nil)
  assert intro_seal.open(tripwire(), held(pair), <<2, rest:bits>>) == Error(Nil)
}

/// A prefix no held key has is refused before any agreement or
/// decapsulation, so a stranger's request for another key costs a hash.
pub fn an_unknown_prefix_is_refused_before_any_agreement_test() {
  let pair = pair(1)
  let request = sealed(pair, fields(<<"t":utf8>>, <<>>))

  assert intro_seal.open(tripwire(), held(pair), flip(request, 1)) == Error(Nil)
}

/// An all-zero X25519 result is refused before the decapsulation, even
/// when the request is otherwise valid under that result. The request is
/// built by hand with a suite whose agreement is zero, which `seal` itself
/// refuses to do.
pub fn an_all_zero_agreement_is_refused_before_decapsulation_test() {
  let pair = pair(1)
  let zero = Suite(..suite(), x25519: fn(_, _) { Ok(<<0:256>>) })
  let request = forge(zero, intro_key.public(pair))
  let guarded =
    Suite(..zero, kem_decapsulate: fn(_, _) { panic as "decapsulation reached" })

  // Under the same suite and the zero agreement the forgery would open.
  assert intro_seal.open(zero, held(pair), request) == Error(Nil)
  assert intro_seal.open(guarded, held(pair), request) == Error(Nil)
}

/// Builds a request the way `seal` does, with every step explicit and a
/// zero X25519 agreement, so a test can ask whether `open` refuses it. It
/// repeats the profile's schedule on purpose: the point is to be a second
/// reading of §13.
fn forge(suite: Suite, key: intro_key.IntroKey) -> BitArray {
  let ephemeral = <<9:256>>
  let assert Ok(#(shared_m, ciphertext)) =
    keys.kem_encapsulate(suite, intro_key.kem_public(key))
  let ciphertext = keys.kem_ciphertext_bytes(ciphertext)
  let hash = intro_key.key_hash(suite, key)
  let header = <<
    1,
    intro_key.prefix(hash):bits,
    ephemeral:bits,
    ciphertext:bits,
  >>
  let prk =
    hkdf.extract(suite, <<"Pondline_IntroSeal_v1":utf8>>, <<
      shared_m:bits,
      0:256,
      ephemeral:bits,
      ciphertext:bits,
      intro_key.hash_to_bytes(hash):bits,
    >>)
  let assert Ok(<<aead_key:bytes-size(32), nonce:bytes-size(12)>>) =
    hkdf.expand(suite, prk, <<"Pondline_IntroSealKey_v1":utf8>>, 44)
  let assert Ok(commit_key) =
    hkdf.expand(suite, prk, <<"Pondline_IntroSealCommitment_v1":utf8>>, 32)
  let assert Ok(plaintext) =
    intro_seal.encode_plaintext(fields(<<"t":utf8>>, <<>>))
  let assert Ok(sealed) =
    suite.aead_seal(
      aead_key,
      nonce,
      <<"Pondline_IntroRequest_v1":utf8, header:bits>>,
      plaintext,
    )

  <<header:bits, suite.hmac_sha256(commit_key, plaintext):bits, sealed:bits>>
}
