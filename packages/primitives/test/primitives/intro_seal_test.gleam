//// The intro request seal (`core/intro_seal`, crypto profile §13) and its
//// proof of work (`core/intro_pow`) over the real primitives, against
//// values an independent implementation computed.
////
//// `intro_seal_vectors.txt` comes from `scripts/vectors/intro_seal.py`
//// (pyca/cryptography and the OpenSSL command line, which share no code
//// with this repository). For each `open_ok_*` vector the ML-KEM key pair
//// is derived from `mlkem_seed` by the test-only FIPS 203 reference, and
//// the suite's randomness is replaced by exactly the vector's: the
//// ephemeral X25519 key and the encapsulation message. Everything else, the
//// HKDF schedule, the AEAD, the commitment and the layout, runs for real,
//// and `seal` must give the vector's `request` byte for byte. Then the
//// real suite opens it. Every `open_bad_*` vector must be refused.
////
//// The proof-of-work values at the end were computed by Python's `hashlib`
//// and `hmac`: a challenge, the first nonce at 16 and at 20 leading zero
//// bits from nonce 0, and the hash widths of each.

import core/crypto/suite.{type Suite, Suite}
import core/id
import core/intro_key
import core/intro_pow
import core/intro_seal.{Fields, Held}
import core/limits
import core/secret
import core/time.{Instant}
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option.{None}
import gleam/string
import primitives
import primitives/mlkem_reference
import primitives/suite as real
import simplifile

/// One vector: its name and its hex fields. `deadline` is decimal, and
/// `description` may be empty.
type Vector {
  Vector(name: String, fields: Dict(String, String))
}

fn load() -> List(Vector) {
  let assert Ok(text) =
    simplifile.read("test/primitives/intro_seal_vectors.txt")
    as "the vector file is present"

  parse(string.split(text, "\n"), [])
}

/// Groups lines into vectors: a `vector NAME` line opens one and each
/// indented line adds a `key value` field; comments and blanks are skipped.
fn parse(lines: List(String), found: List(Vector)) -> List(Vector) {
  case lines {
    [] -> list.reverse(found)

    ["vector " <> name, ..rest] ->
      parse(rest, [Vector(name:, fields: dict.new()), ..found])

    ["  " <> field, ..rest] -> {
      let assert [Vector(name:, fields:), ..others] = found
        as "a field line follows its vector line"
      let #(key, value) = case string.split_once(field, " ") {
        Ok(pair) -> pair
        Error(Nil) -> #(field, "")
      }

      parse(rest, [
        Vector(name:, fields: dict.insert(fields, key, value)),
        ..others
      ])
    }

    [_, ..rest] -> parse(rest, found)
  }
}

fn text(vector: Vector, key: String) -> String {
  let assert Ok(value) = dict.get(vector.fields, key)
    as "the vector carries the field"
  value
}

fn hex(vector: Vector, key: String) -> BitArray {
  let assert Ok(bytes) =
    bit_array.base16_decode(string.uppercase(text(vector, key)))
    as "the field is well-formed hex"
  bytes
}

fn named(prefix: String) -> List(Vector) {
  list.filter(load(), fn(vector) { string.starts_with(vector.name, prefix) })
}

/// The intro key pair a vector's seeds define: the ML-KEM pair from the
/// reference, the X25519 secret as given, and the document the vector
/// states, which must be what they derive.
fn pair_of(vector: Vector) -> #(intro_key.IntroKeyPair, BitArray) {
  let #(encapsulation_key, decapsulation_key) =
    mlkem_reference.derive_key_pair(hex(vector, "mlkem_seed"))
  let x25519_secret = hex(vector, "x25519_secret")
  let assert Ok(x25519_public) = primitives.x25519_public(x25519_secret)
  let document = <<1, x25519_public:bits, encapsulation_key:bits>>

  let assert Ok(pair) =
    intro_key.from_secret(
      secret.new(<<document:bits, x25519_secret:bits, decapsulation_key:bits>>),
    )

  #(pair, encapsulation_key)
}

/// The real suite with the randomness of one seal replaced by the vector's:
/// the ephemeral key pair and the encapsulation message.
fn seeded(vector: Vector, encapsulation_key: BitArray) -> Suite {
  let ephemeral_secret = hex(vector, "ephemeral_secret")
  let assert Ok(ephemeral_public) = primitives.x25519_public(ephemeral_secret)

  Suite(
    ..real.suite(),
    x25519_keypair: fn() { #(ephemeral_secret, ephemeral_public) },
    kem_encapsulate: fn(key) {
      case key == encapsulation_key {
        True ->
          Ok(mlkem_reference.encaps_internal(key, hex(vector, "mlkem_message")))
        False -> Error(Nil)
      }
    },
  )
}

fn fields_of(vector: Vector) -> intro_seal.Fields {
  let assert Ok(deadline) = int.parse(text(vector, "deadline"))
    as "the deadline is decimal"

  Fields(
    ticket: secret.new(hex(vector, "ticket")),
    deadline: Instant(deadline),
    description: hex(vector, "description"),
  )
}

// ---------------------------------------------------------------- vectors

/// The file holds the two sealing vectors and eleven refusals.
pub fn the_file_has_the_expected_vectors_test() {
  assert list.length(named("open_ok_")) == 2
  assert list.length(named("open_bad_")) == 11
}

/// The document the vector states is what its seeds derive, and its hash is
/// the vector's `key_hash`: the layout of §13's `IntroKey` and the hash the
/// name record carries.
pub fn the_intro_key_document_matches_the_vector_test() {
  list.each(named("open_ok_"), fn(vector) {
    let #(pair, _) = pair_of(vector)
    let document = intro_key.encode(intro_key.public(pair))
    let hash = intro_key.key_hash(real.suite(), intro_key.public(pair))

    assert document == hex(vector, "intro_key")
    assert intro_key.hash_to_bytes(hash) == hex(vector, "key_hash")
  })
}

/// Sealing from the vector's seeds gives the vector's request byte for
/// byte, so the extract's inputs and their order, both labels, the 32/12
/// split, the commitment and the associated data all match an independent
/// implementation. Dropping `key_hash` from the extract, or reordering its
/// inputs, fails here.
pub fn sealing_reproduces_the_vector_request_test() {
  list.each(named("open_ok_"), fn(vector) {
    let #(pair, encapsulation_key) = pair_of(vector)
    let suite = seeded(vector, encapsulation_key)

    assert intro_seal.seal(suite, intro_key.public(pair), fields_of(vector))
      == Ok(hex(vector, "request"))
  })
}

/// The reference's encapsulation under the vector's message gives the
/// vector's ciphertext and shared secret, so the seal is tested against the
/// same ML-KEM values the independent script used.
pub fn the_reference_encapsulation_matches_the_vector_test() {
  list.each(named("open_ok_"), fn(vector) {
    let #(_, encapsulation_key) = pair_of(vector)
    let #(shared, ciphertext) =
      mlkem_reference.encaps_internal(
        encapsulation_key,
        hex(vector, "mlkem_message"),
      )

    assert ciphertext == hex(vector, "mlkem_ciphertext")
    assert shared == hex(vector, "mlkem_shared")
  })
}

/// The real suite opens the vector's request to the vector's fields, with
/// OpenSSL's decapsulation of the reference-derived key.
pub fn opening_recovers_the_vector_fields_test() {
  list.each(named("open_ok_"), fn(vector) {
    let #(pair, _) = pair_of(vector)
    let expected = fields_of(vector)
    let assert Ok(opened) =
      intro_seal.open(
        real.suite(),
        Held(current: pair, previous: None),
        hex(vector, "request"),
      )

    assert opened == expected
    assert bit_array.byte_size(hex(vector, "request"))
      == limits.intro_request_bytes
  })
}

/// Every refusal vector is refused, with nothing returned: a changed
/// version, key prefix, ML-KEM ciphertext, ephemeral key, commitment or AEAD
/// byte, a request one byte short or long, nonzero padding, and a ticket or
/// description length past its limit sealed under a valid key.
pub fn every_refusal_vector_is_refused_test() {
  list.each(named("open_bad_"), fn(vector) {
    let #(pair, _) = pair_of(vector)

    assert intro_seal.open(
        real.suite(),
        Held(current: pair, previous: None),
        hex(vector, "request"),
      )
      == Error(Nil)
  })
}

/// Each refusal vector is the valid request with one thing broken, so it is
/// refused for that thing: the same request unbroken opens, which a
/// vector that was refused for another reason would not show.
pub fn the_refusals_differ_from_the_valid_request_by_one_thing_test() {
  let assert [ok, ..] = named("open_ok_short")
  let #(pair, _) = pair_of(ok)
  let held = Held(current: pair, previous: None)

  assert intro_seal.open(real.suite(), held, hex(ok, "request")) != Error(Nil)
  assert named("open_bad_")
    |> list.filter(fn(vector) {
      let request = hex(vector, "request")
      bit_array.byte_size(request) == limits.intro_request_bytes
      && !list.contains(
        [
          "open_bad_padding",
          "open_bad_ticket_length",
          "open_bad_description_length",
        ],
        vector.name,
      )
    })
    |> list.all(fn(vector) {
      differs_in_one_byte(hex(vector, "request"), hex(ok, "request"))
    })
}

fn differs_in_one_byte(left: BitArray, right: BitArray) -> Bool {
  count_differences(left, right, 0) == 1
}

fn count_differences(left: BitArray, right: BitArray, found: Int) -> Int {
  case left, right {
    <<a, rest_left:bytes>>, <<b, rest_right:bytes>> if a == b ->
      count_differences(rest_left, rest_right, found)

    <<_, rest_left:bytes>>, <<_, rest_right:bytes>> ->
      count_differences(rest_left, rest_right, found + 1)

    _, _ -> found
  }
}

// ------------------------------------------------------------ real suite

/// A fresh key pair and a request sealed with the real randomness open
/// under the real suite, and two seals of the same fields differ: a retry
/// must resend the stored bytes.
pub fn a_fresh_seal_opens_and_is_not_repeatable_test() {
  let suite = real.suite()
  let assert Ok(pair) = intro_key.generate(suite)
  let fields =
    Fields(
      ticket: secret.new(<<"pl1-ticket":utf8>>),
      deadline: Instant(1_800_000_000),
      description: <<"hello":utf8>>,
    )
  let assert Ok(first) = intro_seal.seal(suite, intro_key.public(pair), fields)
  let assert Ok(second) = intro_seal.seal(suite, intro_key.public(pair), fields)

  assert intro_seal.open(suite, Held(current: pair, previous: None), first)
    == Ok(fields)
  assert first != second
}

/// An encapsulation key whose first coefficient is 4095, above ML-KEM's
/// modulus, is refused by the real encapsulation, which is where FIPS 203
/// §7.2's check is made.
pub fn an_unreduced_encapsulation_key_is_refused_at_seal_test() {
  let suite = real.suite()
  let assert Ok(pair) = intro_key.generate(suite)
  let document = intro_key.encode(intro_key.public(pair))
  let assert <<head:bytes-size(33), _, _, rest:bytes>> = document
  let assert Ok(unreduced) =
    intro_key.decode(<<head:bits, 0xFF, 0xFF, rest:bits>>)

  assert intro_seal.seal(
      suite,
      unreduced,
      Fields(ticket: secret.new(<<>>), deadline: Instant(1), description: <<>>),
    )
    == Error(intro_seal.EncapsulationFailed)
}

// ---------------------------------------------------------- proof of work

fn queue() -> id.Id(id.Queue) {
  let assert Ok(queue) = id.from_bytes(bit_array.concat(list.repeat(<<5>>, 16)))
  queue
}

fn pow_hex(text: String) -> BitArray {
  let assert Ok(bytes) = bit_array.base16_decode(string.uppercase(text))
  bytes
}

/// The challenge Python's `hmac` computes for a mailbox secret of 32 bytes
/// of 0x42, a queue of 16 bytes of 0x05 and epoch 3 000 000, so the label,
/// the field order and the big-endian epoch are checked against an
/// independent implementation.
const independent_challenge =
  "978b9080a46ce0bf0c4f210af1c80e0c79e26aad88db29c6ed3228f277ac548e"

/// `SHA-256("example request")`, the request digest of the proof vectors.
const independent_digest =
  "f98aac4f00bb49f73feb4e4cd1e09626e467b9c7a27050d6478d1c5350300246"

/// The challenge matches the independent computation.
pub fn the_challenge_matches_the_independent_value_test() {
  let mailbox_secret = secret.new(bit_array.concat(list.repeat(<<0x42>>, 32)))

  assert intro_pow.challenge(
      primitives.hmac_sha256,
      mailbox_secret,
      queue(),
      3_000_000,
    )
    == pow_hex(independent_challenge)
  assert intro_pow.epoch(Instant(1_800_000_000)) == 3_000_000
  assert primitives.sha256(<<"example request":utf8>>)
    == pow_hex(independent_digest)
}

/// Searching from nonce 0 finds the nonce Python found first, 23 918, at 16
/// bits, and 57 360 at 20: the hash input's layout and the leading-bit
/// count agree with an independent implementation, and the first nonce
/// that passes is returned.
pub fn the_search_finds_the_independent_nonces_test() {
  let challenge = pow_hex(independent_challenge)
  let digest = pow_hex(independent_digest)
  let solve = fn(bits) {
    intro_pow.solve(
      primitives.sha256,
      queue(),
      challenge,
      digest,
      bits,
      0,
      1_000_000,
    )
  }

  assert solve(16) == Ok(<<23_918:size(64)>>)
  assert solve(20) == Ok(<<57_360:size(64)>>)
}

/// Those nonces verify at the width they were found for, and the 17-bit
/// hash of nonce 23 918 fails at 18 and the 20-bit one fails at 21.
pub fn the_independent_nonces_verify_to_their_exact_width_test() {
  let challenge = pow_hex(independent_challenge)
  let digest = pow_hex(independent_digest)
  let verify = fn(nonce: Int, bits) {
    intro_pow.verify(
      primitives.sha256,
      queue(),
      challenge,
      digest,
      <<nonce:size(64)>>,
      bits,
    )
  }

  assert verify(23_918, 16) == Ok(Nil)
  assert verify(23_918, 17) == Ok(Nil)
  assert verify(23_918, 18) == Error(intro_pow.InsufficientWork)
  assert verify(57_360, 20) == Ok(Nil)
  assert verify(57_360, 21) == Error(intro_pow.InsufficientWork)
  assert verify(57_360, 29) == Error(intro_pow.DifficultyOutOfRange)
  assert verify(57_360, 15) == Error(intro_pow.DifficultyOutOfRange)
}
