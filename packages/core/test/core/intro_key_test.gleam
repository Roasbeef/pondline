//// The intro key document and its pair (ADR-017, crypto profile §13), over
//// the fake suite: the document's exact shape, the hash and prefix, the
//// store round trip, and that a pair prints no private half.

import core/crypto/fake_suite
import core/crypto/suite.{type Suite, Suite}
import core/intro_key
import core/secret
import gleam/bit_array
import gleam/list
import gleam/string

fn pair() {
  let assert Ok(pair) = intro_key.generate(fake_suite.seeded(1))
  pair
}

/// A suite whose private halves are recognizable runs of one byte value and
/// whose public halves are runs of another, so a rendering that leaks a
/// private half can be found by its decimal form.
fn marked_suite() -> Suite {
  Suite(
    ..fake_suite.seeded(2),
    x25519_keypair: fn() { #(run(171, 32), run(205, 32)) },
    kem_keypair: fn() { #(run(238, 3168), run(221, 1568)) },
  )
}

/// `count` copies of one byte.
fn run(value: Int, count: Int) -> BitArray {
  bit_array.concat(list.repeat(<<value>>, count))
}

/// A generated document is exactly 1601 bytes, begins with the version, and
/// holds the X25519 half and then the encapsulation key.
pub fn a_generated_document_has_the_profile_shape_test() {
  let document = intro_key.encode(intro_key.public(pair()))

  assert bit_array.byte_size(document) == 1601
  assert bit_array.slice(document, 0, 1) == Ok(<<1>>)
}

/// A document decodes to the key it encodes, and re-encodes to the same
/// bytes.
pub fn a_document_round_trips_test() {
  let key = intro_key.public(pair())

  assert intro_key.decode(intro_key.encode(key)) == Ok(key)
}

/// A document of any other length is `WrongLength`, whatever its first
/// byte is.
pub fn a_document_of_another_length_is_refused_test() {
  let document = intro_key.encode(intro_key.public(pair()))
  let assert Ok(short) = bit_array.slice(document, 0, 1600)

  assert intro_key.decode(<<>>) == Error(intro_key.WrongLength)
  assert intro_key.decode(short) == Error(intro_key.WrongLength)
  assert intro_key.decode(<<document:bits, 0>>) == Error(intro_key.WrongLength)
}

/// Another version byte on a document of the right length fails closed.
pub fn another_version_is_refused_test() {
  let document = intro_key.encode(intro_key.public(pair()))
  let assert <<_, rest:bytes>> = document

  assert intro_key.decode(<<0, rest:bits>>) == Error(intro_key.UnknownVersion)
  assert intro_key.decode(<<2, rest:bits>>) == Error(intro_key.UnknownVersion)
}

/// The hash is SHA-256 of the whole document and the prefix is its first
/// eight bytes, so a name record's `ik` and a request's prefix agree.
pub fn the_hash_is_sha256_of_the_document_and_the_prefix_its_head_test() {
  let suite = fake_suite.seeded(1)
  let key = intro_key.public(pair())
  let hash = intro_key.key_hash(suite, key)

  assert intro_key.hash_to_bytes(hash) == suite.sha256(intro_key.encode(key))
  assert bit_array.slice(intro_key.hash_to_bytes(hash), 0, 8)
    == Ok(intro_key.prefix(hash))
  assert string.length(intro_key.hash_to_hex(hash)) == 64
}

/// A key hash is exactly 32 bytes.
pub fn a_hash_has_exactly_32_bytes_test() {
  assert intro_key.hash_from_bytes(<<0:248>>) == Error(Nil)
  assert intro_key.hash_from_bytes(<<0:264>>) == Error(Nil)
  assert intro_key.hash_from_bytes(<<0:256>>) != Error(Nil)
}

/// A pair survives the store: `from_secret` reads back what `to_secret`
/// wrote, with the same document and the same private halves.
pub fn a_pair_round_trips_through_the_store_test() {
  let pair = pair()
  let stored = intro_key.to_secret(pair)

  assert secret.byte_size(stored) == 4801
  assert intro_key.from_secret(stored) == Ok(pair)
}

/// A stored pair of another length is refused.
pub fn a_stored_pair_of_another_length_is_refused_test() {
  let bytes = secret.expose(intro_key.to_secret(pair()))

  assert intro_key.from_secret(secret.new(<<bytes:bits, 0>>)) == Error(Nil)
  assert intro_key.from_secret(secret.new(<<>>)) == Error(Nil)
}

/// A pair's rendering shows the public halves and neither private half.
pub fn a_pair_prints_no_private_half_test() {
  let assert Ok(pair) = intro_key.generate(marked_suite())
  let printed = string.inspect(pair)

  assert string.contains(printed, "221, 221, 221")
  assert !string.contains(printed, "171, 171, 171")
  assert !string.contains(printed, "238, 238, 238")
}
