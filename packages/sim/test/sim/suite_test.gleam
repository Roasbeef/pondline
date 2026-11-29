//// The fake ML-KEM against the spoken-code path (ADR-016): OQUAKE's
//// ML-BUA-sKEM Kemeleon-encodes the fake's public key and decodes it again
//// before encapsulating, and a run of `core/rendezvous` over the fake
//// pairs on the right words and fails its confirmation, not its framing or
//// its primitives, on a misheard one. Without this, an honest simulated
//// code run could fail for the harness's reason, and a misheard one could
//// fail for a reason that is not the PAKE's.

import core/crypto/bua_skem
import core/crypto/kemeleon
import core/id
import core/nameplate
import core/pairing_code
import core/rendezvous
import core/secret
import gleam/bit_array
import gleam/string
import sim/suite

/// A fresh slot identifier.
fn slot(n: Int) -> id.Id(id.Rendezvous) {
  let assert Ok(made) = id.from_bytes(<<n:size(128)>>)
  made
}

/// The code with its last word replaced by another word on the list.
fn misheard(code: pairing_code.PairingCode) -> pairing_code.PairingCode {
  let assert Ok(text) =
    bit_array.to_string(secret.expose(pairing_code.encode(code)))
  let assert [plate, first, second, third] = string.split(text, "-")
  let other = case third {
    "abandon" -> "ability"
    _ -> "abandon"
  }
  let assert Ok(heard) =
    pairing_code.decode(string.join([plate, first, second, other], "-"))
  heard
}

pub fn the_fake_public_key_survives_kemeleon_test() {
  let fake = suite.new(<<3>>, "a")
  let #(_, public) = fake.kem_keypair()
  let assert Ok(randomness) =
    kemeleon.randomness(secret.new(fake.random(kemeleon.randomness_bytes)))

  let assert Ok(encoded) = kemeleon.encode(public, randomness)
  assert kemeleon.decode(encoded) == Ok(public)
}

pub fn the_fake_encapsulates_through_bua_skem_test() {
  let fake = suite.new(<<4>>, "a")
  let assert Ok(pair) = bua_skem.keygen(fake)
  let assert Ok(sealed) = bua_skem.encapsulate(fake, pair.public_key)

  assert bua_skem.decapsulate(fake, pair.decapsulation_key, sealed.ciphertext)
    == Ok(sealed.shared_secret)
}

/// What OQUAKE does with a wrong password: `ut` unmasks to other bytes and
/// `rho` stays. The fake must then disagree, as ML-KEM would.
pub fn a_key_unmasked_wrongly_decapsulates_to_another_secret_test() {
  let fake = suite.new(<<5>>, "a")
  let assert Ok(pair) = bua_skem.keygen(fake)
  let assert Ok(bua_skem.SplitKey(ut:, rho:)) = bua_skem.split(pair.public_key)
  let assert <<first, rest:bytes>> = ut
  let changed = { first + 1 } % 256
  let assert Ok(wrong) = bua_skem.combine(<<changed, rest:bits>>, rho)

  let assert Ok(sealed) = bua_skem.encapsulate(fake, wrong)
  let assert Ok(opened) =
    bua_skem.decapsulate(fake, pair.decapsulation_key, sealed.ciphertext)
  assert secret.expose(opened) != secret.expose(sealed.shared_secret)
}

/// The run as both daemons drive it, over the fake: the right words
/// release and open the hand-off; one misheard word fails the inviter's
/// check of `confirm_J`, the counted failure, and nothing else.
pub fn a_run_over_the_fake_pairs_and_a_misheard_one_fails_confirmation_test() {
  let inviter = suite.new(<<6>>, "a")
  let joiner = suite.new(<<6>>, "b")
  let assert Ok(plate) = nameplate.from_int(482_719)
  let code = pairing_code.generate(inviter, plate)
  let ticket = secret.new(<<"pl1-ticket":utf8>>)

  let assert Ok(waiting) = rendezvous.invite(code, slot(1), ticket)
  let assert Ok(#(sent, m1)) = rendezvous.join(joiner, code, slot(1))
  let assert Ok(#(answered, m2)) =
    rendezvous.inviter_answer(inviter, waiting, m1)
  let assert Ok(#(confirmed, m3)) = rendezvous.joiner_confirm(joiner, sent, m2)
  let assert Ok(released) = rendezvous.inviter_release(inviter, answered, m3)
  let assert Ok(opened) =
    rendezvous.joiner_receive(joiner, confirmed, released.message)
  assert secret.expose(opened) == secret.expose(ticket)

  let assert Ok(waiting) = rendezvous.invite(code, slot(2), ticket)
  let assert Ok(#(sent, m1)) = rendezvous.join(joiner, misheard(code), slot(2))
  let assert Ok(#(answered, m2)) =
    rendezvous.inviter_answer(inviter, waiting, m1)
  let assert Ok(#(_, m3)) = rendezvous.joiner_confirm(joiner, sent, m2)
  assert rendezvous.inviter_release(inviter, answered, m3)
    == Error(rendezvous.ConfirmationFailed)
}
