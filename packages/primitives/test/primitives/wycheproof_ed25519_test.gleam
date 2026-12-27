//// Wycheproof Ed25519 vectors through the DNSSEC verifier's
//// `ed25519_verify`, the only place Pondline still checks Ed25519: a zone's
//// owner may sign with it (RFC 8080), and no Pondline key does (ADR-021).
////
//// The invalid cases are the ones that matter. Truncated signatures,
//// signatures with trailing garbage and invalid encodings come from the
//// network, so they must all verify as false rather than raise.

import gleam/list
import primitives/dnssec_verifier
import primitives/vectors

fn verifies(v: vectors.Vector) -> Bool {
  dnssec_verifier.new().ed25519_verify(
    vectors.hex(v, "pk"),
    vectors.hex(v, "msg"),
    vectors.hex(v, "sig"),
  )
}

pub fn ed25519_wycheproof_count_test() {
  assert list.length(vectors.load("wycheproof_ed25519")) == 210
}

pub fn ed25519_every_valid_signature_verifies_test() {
  let valid =
    vectors.where(vectors.load("wycheproof_ed25519"), "result", "valid")

  assert list.length(valid) == 117
  assert vectors.failing(valid, verifies) == []
}

pub fn ed25519_every_invalid_signature_is_refused_test() {
  let invalid =
    vectors.where(vectors.load("wycheproof_ed25519"), "result", "invalid")

  assert list.length(invalid) == 64
  assert vectors.failing(invalid, fn(v) { !verifies(v) }) == []
}

/// Malleated signatures: the S component is not reduced.
pub fn ed25519_malleated_signatures_are_refused_test() {
  let malleated =
    vectors.load("wycheproof_ed25519")
    |> list.filter(fn(v) { vectors.flagged(v, "SignatureMalleability") })

  assert list.length(malleated) == 8
  assert vectors.failing(malleated, fn(v) { !verifies(v) }) == []
}

/// Small-order and mixed-order public keys are `acceptable` upstream: a
/// verifier may accept or refuse them. OpenSSL checks the RFC 8032 equation
/// without a cofactor or an order check on the key, so every one of these
/// cases verifies, and the test pins that. It is safe here because a zone's
/// key is trusted only through the digest its parent signed, so an attacker
/// cannot put a key of its choice in a chain.
pub fn ed25519_acceptable_cases_are_pinned_test() {
  let acceptable =
    vectors.where(vectors.load("wycheproof_ed25519"), "result", "acceptable")

  assert list.length(acceptable) == 29
  assert vectors.failing(acceptable, verifies) == []
}
