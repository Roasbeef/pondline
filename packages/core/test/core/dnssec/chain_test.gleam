//// The verifier against chains captured from the live DNS, and against
//// those chains broken in each way a hostile resolver could break them.
////
//// The fixtures (`fixtures/*.chain`, taken by `fixtures/capture_chain.py`
//// on 2026-11-30 UTC) are the part of this suite that does not come from
//// the author's reading of the RFCs: real zones, real signers, real
//// canonical orderings. Between them they cover every signature algorithm
//// the verifier supports at least once (RSA/SHA-256 at the root, `org` and
//// `torproject.org`; ECDSA P-256 at `com`, `cloudflare.com` and `ietf.org`;
//// Ed25519 at `ed25519.nl`), and the clock of each test is the capture
//// time recorded in its fixture, which every signature in it spans.
////
//// A fixture is read-only truth; every tampered variant here is made in
//// memory from it. The structural rules that a real zone would never
//// break (zone depth, a child signing its own DS, revoked keys) are in
//// `synthetic_test`, on chains this suite signs itself.

import core/dnssec/anchors.{Anchor}
import core/dnssec/chain.{
  AliasRefused, AnchorMismatch, Answer, BadSignature, Delegation, DsMismatch,
  Expired, MissingRecordSet, NoMatchingKey, NotYetValid, Rejected,
  UnsupportedAlgorithm, WildcardRefused, ZoneKeys,
}
import core/dnssec/support
import core/dnssec/wire.{type Record, Record}
import core/time.{Instant}
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string

/// One captured name: its fixture, the name asked for and the zone that
/// signs it.
type Fixture {
  Fixture(file: String, name: String, zone: String, parent: String)
}

fn torproject() -> Fixture {
  Fixture(
    "torproject_org_rsa.chain",
    "_dmarc.torproject.org",
    "torproject.org",
    "org",
  )
}

fn cloudflare() -> Fixture {
  Fixture(
    "cloudflare_com_ecdsa.chain",
    "_dmarc.cloudflare.com",
    "cloudflare.com",
    "com",
  )
}

fn ietf() -> Fixture {
  Fixture("ietf_org_mixed.chain", "_dmarc.ietf.org", "ietf.org", "org")
}

fn all() -> List(Fixture) {
  [torproject(), cloudflare(), ietf()]
}

/// A fixture's chain as records and its capture time.
fn load(fixture: Fixture) -> #(List(Record), Int) {
  let captured = support.capture(fixture.file)

  #(support.records(captured.bytes), captured.captured.unix_seconds)
}

fn verify_at(fixture: Fixture, records: List(Record), now: Int) {
  chain.verify(
    support.verifier(),
    anchors.root(),
    wire.encode(records),
    fixture.name,
    Instant(now),
  )
}

/// Verifies the (possibly altered) records at the capture time.
fn verify(fixture: Fixture, change: fn(List(Record)) -> List(Record)) {
  let #(records, captured) = load(fixture)

  verify_at(fixture, change(records), captured)
}

fn unchanged(records: List(Record)) -> List(Record) {
  records
}

// ---------------------------------------------------------- real chains

pub fn captured_rsa_chain_verifies_test() {
  assert verify(torproject(), unchanged)
    == Ok([
      <<"v=DMARC1;p=none;pct=100;rua=mailto:dmarc-reports@torproject.org":utf8>>,
    ])
}

pub fn captured_ecdsa_chain_verifies_test() {
  assert verify(cloudflare(), unchanged)
    == Ok([
      bit_array.from_string(
        "v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; pct=100; "
        <> "rua=mailto:a1c47f179bc04efd8ee4dcd4d85dfc65@dmarc-reports."
        <> "cloudflare.net,mailto:rua@cloudflare.com",
      ),
    ])
}

pub fn captured_mixed_chain_verifies_test() {
  let assert Ok([record]) = verify(ietf(), unchanged)

  assert string.starts_with(text(record), "v=DMARC1")
}

/// No Ed25519-signed zone with a TXT record could be found, so the
/// Ed25519 signatures of `ed25519.nl` are checked at the zone-key level:
/// its DNSKEY RRset is signed with algorithm 15 under a DS that `nl`
/// (ECDSA) signed, under a DS that the root (RSA) signed.
pub fn captured_ed25519_zone_keys_verify_test() {
  let captured = support.capture("ed25519_nl_zone.chain")
  let assert Ok(tags) =
    chain.zone_key_tags(
      support.verifier(),
      anchors.root(),
      captured.bytes,
      "ed25519.nl",
      captured.captured,
    )

  assert list.contains(tags, 27_662)
}

pub fn name_case_does_not_matter_test() {
  let #(records, captured) = load(torproject())

  assert chain.verify(
      support.verifier(),
      anchors.root(),
      wire.encode(records),
      "_DMARC.TorProject.ORG.",
      Instant(captured),
    )
    == verify(torproject(), unchanged)
}

pub fn a_name_the_chain_lacks_is_missing_test() {
  let #(records, captured) = load(torproject())

  assert chain.verify(
      support.verifier(),
      anchors.root(),
      wire.encode(records),
      "_pondline.torproject.org",
      Instant(captured),
    )
    == Error(MissingRecordSet(Answer))
}

// ------------------------------------------------------------- ordering

/// RFC 9102 puts the records of a chain in no order. Reversing the whole
/// chain reverses every RRset too (the root has three DNSKEYs), so this
/// is also the canonical-ordering test: the signed data must come out the
/// same whatever order the keys arrived in.
pub fn record_order_does_not_matter_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, list.reverse) == verify(fixture, unchanged)
  })
}

fn rotate(records: List(Record)) -> List(Record) {
  let #(front, back) = list.split(records, 5)

  list.append(back, front)
}

pub fn rotated_chain_verifies_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, rotate) == verify(fixture, unchanged)
  })
}

pub fn duplicate_records_are_one_record_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) { list.append(records, records) })
      == verify(fixture, unchanged)
  })
}

pub fn the_root_dnskey_set_has_several_keys_to_reorder_test() {
  let #(records, _) = load(torproject())
  let root_keys =
    list.filter(records, fn(record) {
      support.is_data(record, wire.type_dnskey, ".")
    })

  assert list.length(root_keys) == 3
}

// --------------------------------------------------------------- tamper

fn answer_signature(fixture: Fixture) -> fn(Record) -> Bool {
  fn(record) { support.is_signature(record, wire.type_txt, fixture.name) }
}

pub fn a_flipped_answer_signature_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(
          records,
          answer_signature(fixture),
          support.flip_signature,
        )
      })
      == Error(Rejected(Answer, BadSignature))
  })
}

pub fn a_flipped_answer_byte_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(
          records,
          fn(record) { support.is_data(record, wire.type_txt, fixture.name) },
          support.flip_data,
        )
      })
      == Error(Rejected(Answer, BadSignature))
  })
}

pub fn a_flipped_dnskey_set_signature_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(
          records,
          fn(record) {
            support.is_signature(record, wire.type_dnskey, fixture.zone)
          },
          support.flip_signature,
        )
      })
      == Error(Rejected(ZoneKeys, BadSignature))
  })
}

pub fn a_flipped_ds_signature_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(
          records,
          fn(record) {
            support.is_signature(record, wire.type_ds, fixture.zone)
          },
          support.flip_signature,
        )
      })
      == Error(Rejected(Delegation, BadSignature))
  })
}

/// The parent's signature over the DS is checked with the parent's own
/// keys, one zone up, so tampering there is reached through the child.
pub fn a_flipped_parent_dnskey_signature_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(
          records,
          fn(record) {
            support.is_signature(record, wire.type_dnskey, fixture.parent)
          },
          support.flip_signature,
        )
      })
      == Error(Rejected(ZoneKeys, BadSignature))
  })
}

pub fn a_flipped_root_dnskey_signature_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(
          records,
          fn(record) { support.is_signature(record, wire.type_dnskey, ".") },
          support.flip_signature,
        )
      })
      == Error(Rejected(ZoneKeys, BadSignature))
  })
}

/// Changing the data of a DS breaks the parent's signature over it before
/// the digest is ever compared, so this reports the signature. The
/// digest comparison itself is tested where the DS can be re-signed, in
/// `synthetic_test`.
pub fn a_flipped_ds_digest_breaks_its_signature_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(
          records,
          fn(record) { support.is_data(record, wire.type_ds, fixture.zone) },
          support.flip_data,
        )
      })
      == Error(Rejected(Delegation, BadSignature))
  })
}

/// A changed key is caught one of two ways: if it is the key the DS
/// names, no DS matches any key; if it is the other key, the RRset's
/// signature no longer covers what the chain says.
pub fn a_flipped_dnskey_is_refused_test() {
  list.each(all(), fn(fixture) {
    let #(records, _) = load(fixture)
    let keys =
      list.filter(records, fn(record) {
        support.is_data(record, wire.type_dnskey, fixture.zone)
      })

    list.index_map(keys, fn(_, index) {
      let flipped =
        list.index_map(keys, fn(key, other) {
          case index == other {
            True -> support.flip_data(key)
            False -> key
          }
        })
      let altered =
        list.append(
          list.filter(records, fn(record) {
            !support.is_data(record, wire.type_dnskey, fixture.zone)
          }),
          flipped,
        )
      let outcome = verify_at(fixture, altered, load(fixture).1)

      assert outcome == Error(DsMismatch)
        || outcome == Error(Rejected(ZoneKeys, BadSignature))
    })
  })
}

pub fn a_signature_that_claims_to_be_a_wildcard_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(records, answer_signature(fixture), fn(record) {
          support.with_signature(record, fn(fields) {
            wire.RrsigFields(..fields, labels: fields.labels - 1)
          })
        })
      })
      == Error(Rejected(Answer, WildcardRefused))
  })
}

pub fn an_alias_at_the_owner_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        [
          Record(
            support.name(fixture.name),
            300,
            wire.Alias(wire.type_cname, <<0>>),
          ),
          ..records
        ]
      })
      == Error(AliasRefused)
  })
}

pub fn a_dname_anywhere_in_the_chain_is_refused_test() {
  assert verify(torproject(), fn(records) {
      [
        Record(support.name("org"), 300, wire.Alias(wire.type_dname, <<0>>)),
        ..records
      ]
    })
    == Error(AliasRefused)
}

/// Only the answer's own RRSIG is rewritten to an algorithm the verifier
/// lacks, so the RRset has no verifiable signature at all.
pub fn an_unsupported_algorithm_alone_is_unverifiable_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(records, answer_signature(fixture), fn(record) {
          support.with_signature(record, fn(fields) {
            wire.RrsigFields(..fields, algorithm: 5)
          })
        })
      })
      == Error(Rejected(Answer, UnsupportedAlgorithm))
  })
}

/// RRSIGs the verifier cannot check are skipped, not fatal, when another
/// one verifies: a zone mid-rollover publishes both.
pub fn an_extra_unsupported_signature_is_ignored_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        let extra =
          list.filter(records, answer_signature(fixture))
          |> list.map(fn(record) {
            support.with_signature(record, fn(fields) {
              wire.RrsigFields(..fields, algorithm: 7)
            })
          })

        list.append(records, extra)
      })
      == verify(fixture, unchanged)
  })
}

pub fn a_signature_with_the_wrong_key_tag_matches_no_key_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(records, answer_signature(fixture), fn(record) {
          support.with_signature(record, fn(fields) {
            wire.RrsigFields(..fields, key_tag: fields.key_tag + 1)
          })
        })
      })
      == Error(Rejected(Answer, NoMatchingKey))
  })
}

pub fn a_signature_that_changes_its_ttl_is_refused_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        support.update(records, answer_signature(fixture), fn(record) {
          support.with_signature(record, fn(fields) {
            wire.RrsigFields(..fields, original_ttl: fields.original_ttl + 1)
          })
        })
      })
      == Error(Rejected(Answer, BadSignature))
  })
}

/// The TTL on the record itself is not signed: a resolver counts it down.
pub fn the_record_ttl_is_not_covered_by_the_signature_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        list.map(records, fn(record) { Record(..record, ttl: 7) })
      })
      == verify(fixture, unchanged)
  })
}

pub fn upper_case_owner_names_still_verify_test() {
  list.each(all(), fn(fixture) {
    assert verify(fixture, fn(records) {
        list.map(records, fn(record) {
          let labels = wire.name_labels(record.owner)
          let assert Ok(upper) =
            labels
            |> list.map(fn(label) {
              let assert Ok(text) = bit_array.to_string(label)
              bit_array.from_string(upper_case(text))
            })
            |> wire.from_labels

          Record(..record, owner: upper)
        })
      })
      == verify(fixture, unchanged)
  })
}

@external(erlang, "string", "uppercase")
fn upper_case(text: String) -> String

// ---------------------------------------------------------------- clock

fn window(fixture: Fixture) -> #(Int, Int) {
  case fixture.file {
    "torproject_org_rsa.chain" -> #(1_795_968_000, 1_796_947_200)
    "cloudflare_com_ecdsa.chain" -> #(1_795_968_000, 1_796_087_458)
    _ -> #(1_795_968_000, 1_796_087_468)
  }
}

pub fn a_clock_before_the_window_is_refused_test() {
  list.each(all(), fn(fixture) {
    let #(records, _) = load(fixture)
    let #(inception, _) = window(fixture)
    let outcome = verify_at(fixture, records, inception - 1)

    assert outcome == Error(Rejected(Answer, NotYetValid))
      || outcome == Error(Rejected(ZoneKeys, NotYetValid))
      || outcome == Error(Rejected(Delegation, NotYetValid))
  })
}

pub fn a_clock_after_the_window_is_refused_test() {
  list.each(all(), fn(fixture) {
    let #(records, _) = load(fixture)
    let #(_, expiration) = window(fixture)
    let outcome = verify_at(fixture, records, expiration + 1)

    assert outcome == Error(Rejected(Answer, Expired))
      || outcome == Error(Rejected(ZoneKeys, Expired))
      || outcome == Error(Rejected(Delegation, Expired))
  })
}

/// Both ends of the window are inclusive (RFC 4034 section 3.1.5).
pub fn the_window_ends_are_inclusive_test() {
  list.each(all(), fn(fixture) {
    let #(records, _) = load(fixture)
    let #(inception, expiration) = window(fixture)

    assert verify_at(fixture, records, inception) == verify(fixture, unchanged)
    assert verify_at(fixture, records, expiration) == verify(fixture, unchanged)
  })
}

// --------------------------------------------------------------- anchors

pub fn a_root_key_the_anchors_do_not_name_is_refused_test() {
  list.each(all(), fn(fixture) {
    let #(records, captured) = load(fixture)
    let wrong =
      list.map(anchors.root(), fn(anchor) {
        Anchor(..anchor, digest: support.flip(anchor.digest))
      })

    assert chain.verify(
        support.verifier(),
        wrong,
        wire.encode(records),
        fixture.name,
        Instant(captured),
      )
      == Error(AnchorMismatch)
  })
}

pub fn no_anchors_trust_nothing_test() {
  let #(records, captured) = load(torproject())

  assert chain.verify(
      support.verifier(),
      [],
      wire.encode(records),
      "_dmarc.torproject.org",
      Instant(captured),
    )
    == Error(AnchorMismatch)
}

/// The root DNSKEY RRset lists KSK-2017 (20326), which is a valid anchor,
/// but KSK-2024 (38696) made the signature. A key may anchor the RRset
/// only by signing it.
pub fn an_anchored_key_that_did_not_sign_is_refused_test() {
  let #(records, captured) = load(torproject())

  assert chain.verify(
      support.verifier(),
      [anchors.ksk_2017],
      wire.encode(records),
      "_dmarc.torproject.org",
      Instant(captured),
    )
    == Error(Rejected(ZoneKeys, NoMatchingKey))
}

pub fn the_current_anchor_alone_is_enough_test() {
  let #(records, captured) = load(torproject())

  assert chain.verify(
      support.verifier(),
      [anchors.ksk_2024],
      wire.encode(records),
      "_dmarc.torproject.org",
      Instant(captured),
    )
    == verify(torproject(), unchanged)
}

// ----------------------------------------------------------------- shape

pub fn an_oversize_chain_is_refused_test() {
  let #(records, captured) = load(torproject())
  let padding = <<0:size(33_000 * 8)>>

  assert chain.verify(
      support.verifier(),
      anchors.root(),
      bit_array.append(wire.encode(records), padding),
      "_dmarc.torproject.org",
      Instant(captured),
    )
    == Error(chain.Malformed(wire.TooLarge))
}

pub fn trailing_bytes_are_refused_test() {
  let #(records, captured) = load(torproject())

  assert chain.verify(
      support.verifier(),
      anchors.root(),
      bit_array.append(wire.encode(records), <<1>>),
      "_dmarc.torproject.org",
      Instant(captured),
    )
    == Error(chain.Malformed(wire.Truncated))
}

pub fn a_chain_without_a_zone_is_refused_test() {
  list.each(all(), fn(fixture) {
    let outcome =
      verify(fixture, fn(records) {
        list.filter(records, fn(record) {
          !support.owner_is(record, fixture.zone)
          || support.is_data(record, wire.type_txt, fixture.name)
          || support.is_signature(record, wire.type_txt, fixture.name)
        })
      })

    assert outcome == Error(MissingRecordSet(ZoneKeys))
  })
}

pub fn a_chain_without_a_delegation_is_refused_test() {
  list.each(all(), fn(fixture) {
    let outcome =
      verify(fixture, fn(records) {
        list.filter(records, fn(record) {
          !support.is_data(record, wire.type_ds, fixture.zone)
          && !support.is_signature(record, wire.type_ds, fixture.zone)
        })
      })

    assert outcome == Error(MissingRecordSet(Delegation))
  })
}

// ----------------------------------------------------------- sweep

/// Flips one bit in every byte of each chain in turn, and requires that
/// the answer is either unchanged or refused, never different. Bytes that
/// no signature covers (the TTL of a record, say) leave the answer
/// unchanged, and a change anywhere else must be caught; the point of the
/// sweep is that "anywhere else" is not a list this test has to know.
pub fn no_single_bit_flip_changes_the_answer_test() {
  list.each(all(), fn(fixture) {
    let #(records, captured) = load(fixture)
    let bytes = wire.encode(records)
    let expected = verify(fixture, unchanged)
    let size = bit_array.byte_size(bytes)

    int.range(from: 0, to: size, with: Nil, run: fn(_, index) {
      let assert Ok(head) = bit_array.slice(bytes, 0, index)
      let assert Ok(<<byte>>) = bit_array.slice(bytes, index, 1)
      let assert Ok(tail) = bit_array.slice(bytes, index + 1, size - index - 1)
      let flipped = <<
        head:bits,
        { int.bitwise_exclusive_or(byte, 1) }:size(8),
        tail:bits,
      >>
      let outcome =
        chain.verify(
          support.verifier(),
          anchors.root(),
          flipped,
          fixture.name,
          Instant(captured),
        )

      assert outcome == expected || outcome_is_error(outcome)
    })
  })
}

fn outcome_is_error(outcome: Result(a, b)) -> Bool {
  case outcome {
    Ok(_) -> False
    Error(_) -> True
  }
}

fn text(bytes: BitArray) -> String {
  let assert Ok(text) = bit_array.to_string(bytes) as "the record is text"
  text
}
