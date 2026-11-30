//// The production DNSSEC `Verifier` over OTP's `crypto`.
////
//// Two kinds of evidence. Wycheproof's RSASSA-PKCS1-v1_5 and ECDSA P-256
//// files (trimmed by `test/vectors/trim_dnssec.py`) hold the primitives to
//// the cases a signature verifier gets wrong: malformed DER, out-of-range
//// `r` and `s`, padding variants. The ECDSA file is the P1363 one, whose
//// signatures are the raw `r || s` that DNSSEC carries, so what is tested
//// is exactly what `chain.verify` hands over. And the chains captured for
//// `core`'s tests (`packages/core/test/core/dnssec/fixtures`) are run
//// through the whole of `chain.verify` with this verifier, once per
//// signature algorithm, so that a verifier that agrees with the test
//// shim in `core` but not with the real DNS cannot pass both suites.
////
//// RFC 8080's Ed25519 vectors are Wycheproof's, already covered by
//// `wycheproof_ed25519_test`; the verifier's Ed25519 function is
//// `primitives.ed25519_verify` itself.

import core/dnssec/anchors
import core/dnssec/chain
import core/dnssec/wire
import core/time.{Instant}
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string
import primitives
import primitives/dnssec_verifier
import primitives/vectors
import simplifile

fn rsa(v: vectors.Vector) -> Bool {
  dnssec_verifier.new().rsa_sha256_verify(
    vectors.hex(v, "e"),
    vectors.hex(v, "n"),
    vectors.hex(v, "msg"),
    vectors.hex(v, "sig"),
  )
}

fn ecdsa(v: vectors.Vector) -> Bool {
  dnssec_verifier.new().ecdsa_p256_sha256_verify(
    vectors.hex(v, "pk"),
    vectors.hex(v, "msg"),
    vectors.hex(v, "sig"),
  )
}

pub fn rsa_wycheproof_count_test() {
  assert list.length(vectors.load("wycheproof_rsa_2048_sha256")) == 259
}

pub fn rsa_every_valid_signature_verifies_test() {
  let valid =
    vectors.where(vectors.load("wycheproof_rsa_2048_sha256"), "result", "valid")

  assert list.length(valid) == 9
  assert vectors.failing(valid, rsa) == []
}

pub fn rsa_every_invalid_signature_is_refused_test() {
  let invalid =
    vectors.where(
      vectors.load("wycheproof_rsa_2048_sha256"),
      "result",
      "invalid",
    )

  assert list.length(invalid) == 249
  assert vectors.failing(invalid, fn(v) { !rsa(v) }) == []
}

pub fn ecdsa_wycheproof_count_test() {
  assert list.length(vectors.load("wycheproof_ecdsa_p256_sha256")) == 262
}

pub fn ecdsa_every_valid_signature_verifies_test() {
  let valid =
    vectors.where(
      vectors.load("wycheproof_ecdsa_p256_sha256"),
      "result",
      "valid",
    )

  assert list.length(valid) == 173
  assert vectors.failing(valid, ecdsa) == []
}

pub fn ecdsa_every_invalid_signature_is_refused_test() {
  let invalid =
    vectors.where(
      vectors.load("wycheproof_ecdsa_p256_sha256"),
      "result",
      "invalid",
    )

  assert list.length(invalid) == 89
  assert vectors.failing(invalid, fn(v) { !ecdsa(v) }) == []
}

pub fn ecdsa_refuses_a_wrong_sized_key_or_signature_test() {
  let verifier = dnssec_verifier.new()

  assert !verifier.ecdsa_p256_sha256_verify(<<0:size(504)>>, <<>>, <<0:512>>)
  assert !verifier.ecdsa_p256_sha256_verify(<<0:512>>, <<>>, <<0:504>>)
  assert !verifier.ecdsa_p256_sha256_verify(<<0:512>>, <<>>, <<0:512>>)
}

pub fn der_integers_are_minimal_and_signed_correctly_test() {
  assert dnssec_verifier.der_signature(<<1:256>>, <<2:256>>)
    == <<0x30, 6, 2, 1, 1, 2, 1, 2>>

  // A set top bit needs a leading zero octet; an all-zero value is one octet.
  assert dnssec_verifier.der_signature(<<0x80, 0:248>>, <<0:256>>)
    == <<0x30, 38, 2, 33, 0, 0x80, 0:248, 2, 1, 0>>
}

pub fn the_digests_match_openssl_test() {
  let verifier = dnssec_verifier.new()

  assert verifier.sha256(<<"abc":utf8>>) == primitives.sha256(<<"abc":utf8>>)
  assert bit_array.byte_size(verifier.sha384(<<"abc":utf8>>)) == 48
  assert bit_array.base16_encode(verifier.sha384(<<>>))
    == "38B060A751AC96384CD9327EB1B1E36A21FDB71114BE07434C0CC7BF63F6E1DA274EDEBFE76F65FBD51AD2F14898B95B"
}

// ------------------------------------------------------- captured chains

const fixtures = "../core/test/core/dnssec/fixtures/"

/// A fixture's chain and capture time, read from `core`'s test tree.
fn capture(file: String) -> #(BitArray, Int) {
  let assert Ok(text) = simplifile.read(fixtures <> file)
    as "the fixture is present"
  let lines = string.split(text, "\n")
  let body =
    lines
    |> list.filter(fn(line) { !string.starts_with(line, "#") })
    |> string.join("")
    |> string.uppercase
  let assert Ok(bytes) = bit_array.base16_decode(body) as "the body is hex"
  let assert Ok(line) =
    list.find(lines, fn(line) { string.starts_with(line, "# captured_unix: ") })
    as "the capture time is recorded"
  let assert Ok(captured) = int.parse(string.drop_start(line, 17))
    as "the capture time is a number"

  #(bytes, captured)
}

fn verify(file: String, name: String, change: fn(BitArray) -> BitArray) {
  let #(bytes, captured) = capture(file)

  chain.verify(
    dnssec_verifier.new(),
    anchors.root(),
    change(bytes),
    name,
    Instant(captured),
  )
}

fn same(bytes: BitArray) -> BitArray {
  bytes
}

/// The chain with every signature of every record flipped at its last
/// byte, so no signature in it can verify. The first to fail is the
/// signer zone's DNSKEY RRset, which the answer's signature needs.
fn break_signatures(bytes: BitArray) -> BitArray {
  let assert Ok(records) = wire.decode(bytes) as "the fixture decodes"

  records
  |> list.map(fn(record) {
    case record.data {
      wire.Rrsig(fields) -> {
        let size = bit_array.byte_size(fields.signature)
        let assert Ok(head) = bit_array.slice(fields.signature, 0, size - 1)
        let assert Ok(<<last>>) = bit_array.slice(fields.signature, size - 1, 1)
        let flipped = <<
          head:bits,
          { int.bitwise_exclusive_or(last, 1) }:size(8),
        >>

        wire.Record(
          ..record,
          data: wire.Rrsig(wire.RrsigFields(..fields, signature: flipped)),
        )
      }
      wire.Alias(..) | wire.Dnskey(..) | wire.Ds(..) | wire.Txt(..) -> record
    }
  })
  |> wire.encode
}

pub fn an_rsa_chain_verifies_test() {
  assert verify("torproject_org_rsa.chain", "_dmarc.torproject.org", same)
    == Ok([
      <<"v=DMARC1;p=none;pct=100;rua=mailto:dmarc-reports@torproject.org":utf8>>,
    ])
}

pub fn an_ecdsa_chain_verifies_test() {
  let assert Ok([record]) =
    verify("cloudflare_com_ecdsa.chain", "_dmarc.cloudflare.com", same)

  assert string.starts_with(text(record), "v=DMARC1; p=reject")
}

pub fn a_mixed_chain_verifies_test() {
  let assert Ok([_]) = verify("ietf_org_mixed.chain", "_dmarc.ietf.org", same)
}

pub fn an_ed25519_zone_verifies_test() {
  let #(bytes, captured) = capture("ed25519_nl_zone.chain")
  let assert Ok(tags) =
    chain.zone_key_tags(
      dnssec_verifier.new(),
      anchors.root(),
      bytes,
      "ed25519.nl",
      Instant(captured),
    )

  assert list.contains(tags, 27_662)
}

pub fn broken_signatures_are_refused_test() {
  assert verify(
      "cloudflare_com_ecdsa.chain",
      "_dmarc.cloudflare.com",
      break_signatures,
    )
    == Error(chain.Rejected(chain.ZoneKeys, chain.BadSignature))
  assert verify(
      "torproject_org_rsa.chain",
      "_dmarc.torproject.org",
      break_signatures,
    )
    == Error(chain.Rejected(chain.ZoneKeys, chain.BadSignature))
}

fn text(bytes: BitArray) -> String {
  let assert Ok(text) = bit_array.to_string(bytes) as "the record is text"
  text
}
