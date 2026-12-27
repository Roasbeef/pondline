//// BIP 340's own vectors through the `primitives` Schnorr API, and the
//// refusals the protocol needs from it.
////
//// The vectors reach this API without a gap: the signing rows give the
//// secret, the auxiliary randomness and the signature byte for byte, and
//// the last four sign messages of 0, 1, 17 and 100 bytes, which is the
//// variable-length form Pondline uses. The invalid rows matter to the
//// protocol because the fingerprint hashes an identity's signature bytes: a
//// mailbox that could turn one valid signature into another, as negating
//// `s` does to ECDSA, could change them without the owner's keys.

import gleam/bit_array
import gleam/int
import gleam/list
import primitives
import primitives/vectors

/// The order of the secp256k1 group (SEC 2, section 2.4.1).
const order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

fn verifies(v: vectors.Vector) -> Bool {
  primitives.schnorr_verify(
    vectors.hex(v, "pk"),
    vectors.hex(v, "msg"),
    vectors.hex(v, "sig"),
  )
}

fn flip_bit(bytes: BitArray, index: Int) -> BitArray {
  let assert Ok(head) = bit_array.slice(bytes, 0, index)
  let assert Ok(<<byte>>) = bit_array.slice(bytes, index, 1)
  let assert Ok(tail) =
    bit_array.slice(bytes, index + 1, bit_array.byte_size(bytes) - index - 1)

  <<head:bits, int.bitwise_exclusive_or(byte, 1), tail:bits>>
}

pub fn bip340_every_signing_row_is_reproduced_test() {
  let rows =
    vectors.load("bip340") |> list.filter(fn(v) { vectors.has(v, "sk") })

  assert list.length(rows) == 8
  assert vectors.failing(rows, fn(v) {
      let secret = vectors.hex(v, "sk")
      let signed =
        primitives.schnorr_sign_with(
          secret,
          vectors.hex(v, "msg"),
          vectors.hex(v, "aux"),
        )

      primitives.schnorr_public(secret) == Ok(vectors.hex(v, "pk"))
      && signed == Ok(vectors.hex(v, "sig"))
    })
    == []
}

pub fn bip340_every_row_verifies_as_listed_test() {
  let rows = vectors.load("bip340")
  let valid = vectors.where(rows, "result", "valid")
  let invalid = vectors.where(rows, "result", "invalid")

  assert list.length(valid) == 9
  assert list.length(invalid) == 10
  assert vectors.failing(valid, verifies) == []
  assert vectors.failing(invalid, fn(v) { !verifies(v) }) == []
}

pub fn schnorr_sizes_and_round_trip_test() {
  let #(secret, public) = primitives.schnorr_keypair()
  let assert Ok(signature) = primitives.schnorr_sign(secret, <<"message">>)

  assert bit_array.byte_size(secret) == primitives.schnorr_key_bytes
  assert bit_array.byte_size(public) == primitives.schnorr_key_bytes
  assert bit_array.byte_size(signature) == primitives.schnorr_signature_bytes
  assert primitives.schnorr_public(secret) == Ok(public)
  assert primitives.schnorr_verify(public, <<"message">>, signature)
}

/// Production signing draws fresh auxiliary randomness, and fixing it fixes
/// the signature, which is what lets the simulation replay.
pub fn schnorr_signing_is_hedged_and_can_be_fixed_test() {
  let #(secret, public) = primitives.schnorr_keypair()
  let assert Ok(first) = primitives.schnorr_sign(secret, <<"same">>)
  let assert Ok(second) = primitives.schnorr_sign(secret, <<"same">>)

  assert first != second
  assert primitives.schnorr_verify(public, <<"same">>, first)
  assert primitives.schnorr_verify(public, <<"same">>, second)
  assert primitives.schnorr_sign_with(secret, <<"same">>, <<7:256>>)
    == primitives.schnorr_sign_with(secret, <<"same">>, <<7:256>>)
}

pub fn schnorr_rejects_any_change_test() {
  let #(secret, public) = primitives.schnorr_keypair()
  let #(_, other) = primitives.schnorr_keypair()
  let assert Ok(signature) = primitives.schnorr_sign(secret, <<"hello">>)

  assert !primitives.schnorr_verify(public, <<"hellp">>, signature)
  assert !primitives.schnorr_verify(public, <<"hello", 0>>, signature)
  assert !primitives.schnorr_verify(other, <<"hello">>, signature)
  assert int.range(from: 0, to: 64, with: [], run: fn(accepted, index) {
      case
        primitives.schnorr_verify(
          public,
          <<"hello">>,
          flip_bit(signature, index),
        )
      {
        True -> [index, ..accepted]
        False -> accepted
      }
    })
    == []
}

/// Negating `s` gives a second valid signature in ECDSA and none here. The
/// other way to write one signature twice, an `s` at or above the order, is
/// index 13 of the vectors.
pub fn schnorr_signatures_are_not_malleable_test() {
  let #(secret, public) = primitives.schnorr_keypair()
  let assert Ok(signature) = primitives.schnorr_sign(secret, <<"m">>)
  let assert <<r:bytes-size(32), s:size(256)>> = signature

  assert !primitives.schnorr_verify(public, <<"m">>, <<
    r:bits,
    { order - s }:size(256),
  >>)
}

/// A secret must be 32 bytes and from 1 to the order less one.
pub fn schnorr_refuses_secrets_out_of_range_test() {
  let refused = [
    <<>>,
    <<1:248>>,
    <<1:264>>,
    <<0:256>>,
    <<order:256>>,
    <<-1:256>>,
  ]

  assert list.filter(refused, fn(secret) {
      primitives.schnorr_public(secret) != Error(Nil)
      || primitives.schnorr_sign(secret, <<"m">>) != Error(Nil)
    })
    == []

  assert primitives.schnorr_sign(<<{ order - 1 }:256>>, <<"m">>) != Error(Nil)
}

/// Wrong sizes are refused without raising.
pub fn schnorr_refuses_wrong_sizes_test() {
  let #(secret, public) = primitives.schnorr_keypair()
  let assert Ok(signature) = primitives.schnorr_sign(secret, <<"m">>)
  let assert Ok(short) = bit_array.slice(signature, 0, 63)
  let assert Ok(short_key) = bit_array.slice(public, 0, 31)

  assert primitives.schnorr_sign_with(secret, <<"m">>, <<0:248>>) == Error(Nil)
  assert !primitives.schnorr_verify(public, <<"m">>, short)
  assert !primitives.schnorr_verify(public, <<"m">>, <<signature:bits, 0>>)
  assert !primitives.schnorr_verify(public, <<"m">>, <<>>)
  assert !primitives.schnorr_verify(short_key, <<"m">>, signature)
  assert !primitives.schnorr_verify(<<public:bits, 0>>, <<"m">>, signature)
  assert !primitives.schnorr_verify(<<>>, <<"m">>, signature)
}

/// An argument that is not whole bytes makes the NIF raise. The shim turns
/// that into a refusal, so no stack trace can carry the secret.
pub fn schnorr_never_raises_test() {
  let #(secret, public) = primitives.schnorr_keypair()

  assert primitives.schnorr_public(<<secret:bits, 1:size(1)>>) == Error(Nil)
  assert primitives.schnorr_sign(secret, <<1:size(1)>>) == Error(Nil)
  assert !primitives.schnorr_verify(public, <<1:size(1)>>, <<0:512>>)
}
