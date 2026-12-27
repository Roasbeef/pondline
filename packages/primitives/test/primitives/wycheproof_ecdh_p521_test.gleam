//// Wycheproof P-521 ECDH vectors through `primitives.p521_agree`.
////
//// The upstream file gives public keys as SEC1 points, 133 bytes or, for the
//// cases about compression, 67. The binding takes the packed form alone, so
//// `packed` translates here, by a different route from the one the shim
//// uses. The binding owes the protocol two things: the right x coordinate,
//// at its full 66 bytes even when it starts with zeros, and a refusal of
//// every x that belongs to no point of the curve. Those are the file's
//// twist points, whose orders are small, so an implementation that skipped
//// the check would hand an attacker bits of a long-term key.
////
//// One upstream category cannot be stated here. Its 16 `InvalidCurveAttack`
//// cases pair a good x with a wrong y, and the packed form carries one bit of
//// y, not y itself. Whatever it decodes to is on the curve.

import gleam/bit_array
import gleam/list
import primitives
import primitives/vectors.{type Vector}

fn load() -> List(Vector) {
  vectors.load("wycheproof_ecdh_p521")
}

/// The packed form of a SEC1 point, compressed or not.
fn packed(point: BitArray) -> Result(BitArray, Nil) {
  case point {
    // Compressed: the prefix is 2 for an even y and 3 for an odd one.
    <<prefix, x:size(528)>> if prefix == 2 || prefix == 3 ->
      Ok(<<{ x + { prefix - 2 } * power_527() }:size(528)>>)

    <<4, x:size(528), y:size(528)>> ->
      Ok(<<{ x + y % 2 * power_527() }:size(528)>>)

    _ -> Error(Nil)
  }
}

/// 2^527, the value of the parity bit.
fn power_527() -> Int {
  let assert <<value:size(528)>> = <<1:1, 0:527>>
  value
}

/// The private key as the binding takes it, 66 bytes. The file drops
/// leading zeros from some of them.
fn private(vector: Vector) -> BitArray {
  let bytes = vectors.hex(vector, "private")
  let missing = { 66 - bit_array.byte_size(bytes) } * 8

  <<0:size(missing), bytes:bits>>
}

/// Whether the binding computes the file's shared secret for this case.
fn agrees(vector: Vector) -> Bool {
  let assert Ok(public) = packed(vectors.hex(vector, "public"))
    as "the case gives a point"

  primitives.p521_agree(private(vector), public)
  == Ok(vectors.hex(vector, "shared"))
}

pub fn ecdh_p521_wycheproof_count_test() {
  assert list.length(load()) == 191
}

/// Every valid case, and the one that the file marks acceptable because its
/// public key is compressed, which here every key is.
pub fn ecdh_p521_every_valid_case_agrees_test() {
  let valid = vectors.where(load(), "result", "valid")
  let compressed = vectors.where(load(), "result", "acceptable")

  assert list.length(valid) == 162
  assert list.length(compressed) == 1
  assert vectors.failing(list.append(valid, compressed), agrees) == []
}

/// Compressed points whose x is on the twist and not on the curve, ten of
/// them of small order there.
pub fn ecdh_p521_points_off_the_curve_are_refused_test() {
  let off_curve =
    vectors.where(load(), "result", "invalid")
    |> list.filter(vectors.flagged(_, "CompressedPoint"))

  assert list.length(off_curve) == 11
  assert vectors.failing(off_curve, fn(vector) {
      let assert Ok(public) = packed(vectors.hex(vector, "public"))
        as "the case gives a compressed point"

      primitives.p521_agree(private(vector), public) == Error(Nil)
    })
    == []
}

/// The public key of a private key, checked against an agreement: with the
/// secret key 1, the shared secret is the peer's x itself.
pub fn p521_public_is_the_point_of_the_secret_test() {
  let #(secret, public) = primitives.p521_keypair()
  let assert <<_parity:1, x:bits>> = public

  assert bit_array.byte_size(secret) == primitives.p521_bytes
  assert bit_array.byte_size(public) == primitives.p521_bytes
  assert primitives.p521_public(secret) == Ok(public)
  assert primitives.p521_agree(<<1:528>>, public) == Ok(<<0:1, x:bits>>)
}

/// RFC 5903 section 8.3: the initiator's and the responder's P-521 keys and
/// their shared secret.
pub fn p521_rfc_5903_test() {
  let i = <<
    0x0037ADE9319A89F4DABDB3EF411AACCCA5123C61ACAB57B5393DCE47608172A095AA85A30FE1C2952C6771D937BA9777F5957B2639BAB072462F68C27A57382D4A52:size(528),
  >>
  let r = <<
    0x0145BA99A847AF43793FDD0E872E7CDFA16BE30FDC780F97BCCC3F078380201E9C677D600B343757A3BDBF2A3163E4C2F869CCA7458AA4A4EFFC311F5CB151685EB9:size(528),
  >>
  let shared = <<
    0x01144C7D79AE6956BC8EDB8E7C787C4521CB086FA64407F97894E5E6B2D79B04D1427E73CA4BAA240A34786859810C06B3C715A3A8CC3151F2BEE417996D19F3DDEA:size(528),
  >>
  let assert Ok(i_public) = primitives.p521_public(i)
  let assert Ok(r_public) = primitives.p521_public(r)

  // gix is 0015417E... and grx is 00D0B397..., both with an even y.
  let assert <<0:1, 0x15417E:size(31), _:bits>> = i_public
  let assert <<0:1, 0xD0B397:size(31), _:bits>> = r_public

  assert primitives.p521_agree(i, r_public) == Ok(shared)
  assert primitives.p521_agree(r, i_public) == Ok(shared)
}

/// The parity bit. An agreement gives the same secret for either parity, so
/// no vector above would notice a wrong one, and a peer with another
/// implementation would. These are the packed keys of the secrets 2 and 3,
/// an even and an odd y, computed with pyca/cryptography.
pub fn p521_the_packed_parity_is_the_parity_of_y_test() {
  assert primitives.p521_public(<<2:528>>)
    == Ok(<<
      0x00433C219024277E7E682FCB288148C282747403279B1CCC06352C6E5505D769BE97B3B204DA6EF55507AA104A3A35C5AF41CF2FA364D60FD967F43E3933BA6D783D:size(528),
    >>)
  assert primitives.p521_public(<<3:528>>)
    == Ok(<<
      0x81A73D352443DE29195DD91D6A64B5959479B52A6E5B123D9AB9E5AD7A112D7A8DD1AD3F164A3A4832051DA6BD16B59FE21BAEB490862C32EA05A5919D2EDE37AD7D:size(528),
    >>)
}

/// One point has one encoding: a spare bit, or an x at or above the field
/// prime, is refused.
pub fn p521_refuses_a_second_encoding_of_a_key_test() {
  let #(secret, public) = primitives.p521_keypair()
  let assert <<parity:1, _spare:6, x:size(521)>> = public
  let with_spare = fn(spare) {
    primitives.p521_agree(secret, <<parity:1, spare:6, x:size(521)>>)
  }

  assert with_spare(0) != Error(Nil)
  assert list.map([1, 2, 4, 8, 16, 32], with_spare)
    == list.repeat(Error(Nil), 6)

  // x = 0 is a point of the curve; the prime itself, 2^521 - 1, is the same
  // residue and must not be read as it.
  let assert Ok(_) = primitives.p521_agree(secret, <<0:528>>)
  let assert <<prime:size(521)>> = <<-1:521>>
  assert primitives.p521_agree(secret, <<0:7, prime:size(521)>>) == Error(Nil)
}

/// The negated key gives the same secret. That is why the protocols bind the
/// keys themselves; this pins the fact they rely on.
pub fn p521_a_negated_key_agrees_alike_test() {
  let #(secret, _) = primitives.p521_keypair()
  let #(_, public) = primitives.p521_keypair()
  let assert <<parity:1, rest:bits>> = public

  let agreed = primitives.p521_agree(secret, public)
  assert agreed != Error(Nil)
  assert primitives.p521_agree(secret, <<{ 1 - parity }:1, rest:bits>>)
    == agreed
}

pub fn p521_refuses_wrong_sizes_and_a_zero_secret_test() {
  let #(secret, public) = primitives.p521_keypair()

  assert primitives.p521_agree(<<secret:bits, 0>>, public) == Error(Nil)
  assert primitives.p521_agree(secret, <<public:bits, 0>>) == Error(Nil)
  assert primitives.p521_agree(secret, <<>>) == Error(Nil)
  assert primitives.p521_public(<<1, 2, 3>>) == Error(Nil)
  assert primitives.p521_public(<<0:528>>) == Error(Nil)
  assert primitives.p521_agree(<<0:528>>, public) == Error(Nil)
}
