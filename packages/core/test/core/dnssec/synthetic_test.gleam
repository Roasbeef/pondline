//// The verifier's structural rules, on chains this suite signs itself.
////
//// A real zone never publishes a chain nine zones deep, a DS signed by its
//// own child, or a wildcard answer with its proof stripped, so no capture
//// can test that the verifier refuses them. `support.build` signs a chain
//// of any shape with fresh Ed25519 keys; each test changes one thing.

import core/dnssec/anchors.{Anchor}
import core/dnssec/chain.{
  AliasRefused, AnchorMismatch, Answer, BadSignature, Delegation, DsMismatch,
  Expired, LabelsExceedOwner, MissingRecordSet, NoMatchingKey, NoSignature,
  NotYetValid, Rejected, SignerNotAncestor, TooManyZones, WildcardRefused,
  ZoneKeys,
}
import core/dnssec/support.{type World, Shape}
import core/dnssec/wire.{type Record, Record}
import core/time.{Instant}
import gleam/list

fn world() -> World {
  support.build(support.shape())
}

fn ok(world: World) {
  support.check(world, world.records, support.now)
}

fn answer_signature(record: Record) -> Bool {
  support.is_signature(record, wire.type_txt, "_pondline.example.com")
}

fn change_answer_signature(
  world: World,
  change: fn(wire.RrsigFields) -> wire.RrsigFields,
) {
  support.update(world.records, answer_signature, fn(record) {
    support.with_signature(record, change)
  })
}

pub fn a_built_chain_verifies_test() {
  assert ok(world()) == Ok([<<"pondline:v=1;test":utf8>>])
}

// ------------------------------------------------------------ zone depth

fn deep(count: Int) -> Result(List(BitArray), chain.ChainError) {
  let world = support.build(support.deep_shape(count))

  support.check(world, world.records, support.now)
}

pub fn eight_zones_are_allowed_test() {
  assert deep(8) == Ok([<<"pondline:v=1;test":utf8>>])
}

pub fn nine_zones_are_too_many_test() {
  assert deep(9) == Error(TooManyZones)
}

// ----------------------------------------------------------------- clock

fn at(world: World, now: Int) {
  support.check(world, world.records, now)
}

pub fn the_window_is_inclusive_at_both_ends_test() {
  let world = world()
  let shape = support.shape()

  assert at(world, shape.inception) == Ok([<<"pondline:v=1;test":utf8>>])
  assert at(world, shape.expiration) == Ok([<<"pondline:v=1;test":utf8>>])
}

pub fn a_second_before_inception_is_not_yet_valid_test() {
  assert at(world(), support.shape().inception - 1)
    == Error(Rejected(Answer, NotYetValid))
}

pub fn a_second_after_expiration_is_expired_test() {
  assert at(world(), support.shape().expiration + 1)
    == Error(Rejected(Answer, Expired))
}

/// A window that straddles 2^32 seconds (February 2106) is the case the
/// RFC 1982 arithmetic exists for: the expiration is numerically smaller
/// than the inception.
pub fn serial_arithmetic_handles_the_2106_wrap_test() {
  let wrap = 4_294_967_296
  let shape = Shape(..support.shape(), inception: wrap - 500, expiration: 500)
  let world = support.build(shape)

  assert at(world, wrap - 400) == Ok([<<"pondline:v=1;test":utf8>>])
  assert at(world, wrap + 400) == Ok([<<"pondline:v=1;test":utf8>>])
  assert at(world, wrap - 501) == Error(Rejected(Answer, NotYetValid))
  assert at(world, wrap + 501) == Error(Rejected(Answer, Expired))
}

// -------------------------------------------------------------- refusals

pub fn a_wildcard_expansion_is_refused_test() {
  let world = world()
  let records =
    change_answer_signature(world, fn(fields) {
      wire.RrsigFields(..fields, labels: fields.labels - 1)
    })

  assert support.check(world, records, support.now)
    == Error(Rejected(Answer, WildcardRefused))
}

pub fn more_labels_than_the_owner_has_are_refused_test() {
  let world = world()
  let records =
    change_answer_signature(world, fn(fields) {
      wire.RrsigFields(..fields, labels: fields.labels + 1)
    })

  assert support.check(world, records, support.now)
    == Error(Rejected(Answer, LabelsExceedOwner))
}

pub fn a_cname_at_the_owner_is_refused_test() {
  let world = world()
  let cname =
    Record(support.name(world.owner), 300, wire.Alias(wire.type_cname, <<0>>))

  assert support.check(world, [cname, ..world.records], support.now)
    == Error(AliasRefused)
}

pub fn a_dname_above_the_owner_is_refused_test() {
  let world = world()
  let dname =
    Record(support.name("example.com"), 300, wire.Alias(wire.type_dname, <<0>>))

  assert support.check(world, [dname, ..world.records], support.now)
    == Error(AliasRefused)
}

pub fn an_answer_with_no_signature_is_refused_test() {
  let world = world()
  let records =
    list.filter(world.records, fn(record) { !answer_signature(record) })

  assert support.check(world, records, support.now)
    == Error(Rejected(Answer, NoSignature))
}

pub fn a_missing_answer_is_reported_test() {
  let world = world()
  let records =
    list.filter(world.records, fn(record) {
      !support.is_data(record, wire.type_txt, "_pondline.example.com")
    })

  assert support.check(world, records, support.now)
    == Error(MissingRecordSet(Answer))
}

pub fn a_missing_dnskey_set_is_reported_test() {
  let world = world()
  let records =
    list.filter(world.records, fn(record) {
      !support.is_data(record, wire.type_dnskey, "com")
    })

  assert support.check(world, records, support.now)
    == Error(MissingRecordSet(ZoneKeys))
}

pub fn a_missing_ds_set_is_reported_test() {
  let world = world()
  let records =
    list.filter(world.records, fn(record) {
      !support.is_data(record, wire.type_ds, "com")
    })

  assert support.check(world, records, support.now)
    == Error(MissingRecordSet(Delegation))
}

pub fn a_signature_by_the_wrong_key_tag_matches_no_key_test() {
  let world = world()
  let records =
    change_answer_signature(world, fn(fields) {
      wire.RrsigFields(..fields, key_tag: fields.key_tag + 1)
    })

  assert support.check(world, records, support.now)
    == Error(Rejected(Answer, NoMatchingKey))
}

pub fn the_original_ttl_is_part_of_the_signature_test() {
  let world = world()
  let records =
    change_answer_signature(world, fn(fields) {
      wire.RrsigFields(..fields, original_ttl: 1)
    })

  assert support.check(world, records, support.now)
    == Error(Rejected(Answer, BadSignature))
}

// -------------------------------------------------------- delegation

/// The records of `ds` for the zone named `zone`, replaced with `data` and
/// signed by `signer`.
fn replace_ds(
  world: World,
  zone: String,
  data: wire.Rdata,
  signer: support.Zone,
) -> List(Record) {
  let kept =
    list.filter(world.records, fn(record) {
      !support.is_data(record, wire.type_ds, zone)
      && !support.is_signature(record, wire.type_ds, zone)
    })

  [
    Record(support.name(zone), 3600, data),
    support.sign(signer, support.name(zone), [data], support.shape()),
    ..kept
  ]
}

fn zone_at(world: World, index: Int) -> support.Zone {
  let assert Ok(zone) = list.drop(world.zones, index) |> list.first
    as "the world has the zone"
  zone
}

fn ds_of(world: World, index: Int) -> wire.Rdata {
  support.ds_for(zone_at(world, index), support.shape().key_flags)
}

/// A zone that signs its own DS would vouch for itself.
pub fn a_child_cannot_sign_its_own_ds_test() {
  let world = world()
  let records =
    replace_ds(world, "example.com", ds_of(world, 2), zone_at(world, 2))

  assert support.check(world, records, support.now)
    == Error(Rejected(Delegation, SignerNotAncestor))
}

pub fn a_ds_for_another_key_is_refused_test() {
  let world = world()
  let records =
    replace_ds(world, "example.com", ds_of(world, 1), zone_at(world, 1))

  assert support.check(world, records, support.now) == Error(DsMismatch)
}

/// Right key tag and algorithm, wrong digest, properly signed by the
/// parent: only the digest comparison can refuse it.
pub fn a_ds_with_the_wrong_digest_is_refused_test() {
  let world = world()
  let assert wire.Ds(digest:, ..) as ds = ds_of(world, 2)
  let bad = wire.Ds(..ds, digest: support.flip(digest))
  let records = replace_ds(world, "example.com", bad, zone_at(world, 1))

  assert support.check(world, records, support.now) == Error(DsMismatch)
}

pub fn a_ds_with_an_unknown_digest_type_names_nothing_test() {
  let world = world()
  let assert wire.Ds(..) as ds = ds_of(world, 2)
  let records =
    replace_ds(
      world,
      "example.com",
      wire.Ds(..ds, digest_type: 99),
      zone_at(world, 1),
    )

  assert support.check(world, records, support.now) == Error(DsMismatch)
}

pub fn a_ds_with_the_wrong_algorithm_names_nothing_test() {
  let world = world()
  let assert wire.Ds(..) as ds = ds_of(world, 2)
  let records =
    replace_ds(
      world,
      "example.com",
      wire.Ds(..ds, algorithm: 13),
      zone_at(world, 1),
    )

  assert support.check(world, records, support.now) == Error(DsMismatch)
}

// ----------------------------------------------------------------- keys

pub fn a_revoked_key_is_not_a_key_test() {
  let world = support.build(Shape(..support.shape(), key_flags: 257 + 128))

  assert ok(world) == Error(AnchorMismatch)
}

pub fn a_key_without_the_zone_flag_is_not_a_key_test() {
  let world = support.build(Shape(..support.shape(), key_flags: 1))

  assert ok(world) == Error(AnchorMismatch)
}

pub fn a_key_with_another_protocol_is_not_a_key_test() {
  let world = world()
  let records =
    support.update(
      world.records,
      fn(record) { support.is_data(record, wire.type_dnskey, ".") },
      fn(record) {
        case record.data {
          wire.Dnskey(..) as key ->
            Record(..record, data: wire.Dnskey(..key, protocol: 2))
          wire.Alias(..) | wire.Ds(..) | wire.Rrsig(..) | wire.Txt(..) -> record
        }
      },
    )

  assert support.check(world, records, support.now) == Error(AnchorMismatch)
}

pub fn an_anchor_for_another_key_is_refused_test() {
  let world = world()
  let other = world.anchor

  assert chain.verify(
      support.verifier(),
      [Anchor(..other, digest: support.flip(other.digest))],
      wire.encode(world.records),
      world.owner,
      Instant(support.now),
    )
    == Error(AnchorMismatch)
}

pub fn zone_key_tags_name_the_zones_keys_test() {
  let world = world()
  let assert Ok(tags) =
    chain.zone_key_tags(
      support.verifier(),
      [world.anchor],
      wire.encode(world.records),
      "example.com",
      Instant(support.now),
    )

  assert list.length(tags) == 1
}

// ---------------------------------------------------------- the answer

fn with_answer(world: World, strings: List(List(BitArray))) {
  let owner = support.name(world.owner)
  let leaf = zone_at(world, 2)
  let data = list.map(strings, wire.Txt)
  let kept =
    list.filter(world.records, fn(record) {
      !support.is_data(record, wire.type_txt, "_pondline.example.com")
      && !answer_signature(record)
    })
  let records = list.map(data, fn(item) { Record(owner, 300, item) })

  list.flatten([
    records,
    [support.sign(leaf, owner, data, support.shape())],
    kept,
  ])
}

pub fn several_strings_of_a_record_are_joined_test() {
  let world = support.build(Shape(..support.shape(), strings: ["pond", "line"]))

  assert ok(world) == Ok([<<"pondline":utf8>>])
}

/// Records come back in canonical order whatever order they arrived in,
/// so two honest resolvers give the same list.
pub fn several_records_come_back_in_canonical_order_test() {
  let world = world()
  let records = with_answer(world, [[<<"b":utf8>>], [<<"a":utf8>>]])

  assert support.check(world, records, support.now)
    == Ok([<<"a":utf8>>, <<"b":utf8>>])
  assert support.check(world, list.reverse(records), support.now)
    == Ok([<<"a":utf8>>, <<"b":utf8>>])
}

pub fn a_record_that_is_not_text_is_kept_test() {
  let world = world()
  let records = with_answer(world, [[<<255, 254>>], [<<"ok":utf8>>]])

  assert support.check(world, records, support.now)
    == Ok([<<"ok":utf8>>, <<255, 254>>])
}

pub fn an_rrset_the_signer_ordered_differently_still_verifies_test() {
  let world = world()
  let records =
    with_answer(world, [[<<"a":utf8>>], [<<"b":utf8>>], [<<"c":utf8>>]])

  assert support.check(world, list.reverse(records), support.now)
    == Ok([<<"a":utf8>>, <<"b":utf8>>, <<"c":utf8>>])
}

// ------------------------------------------------------------- signatures

pub fn one_good_signature_is_enough_test() {
  let world = world()
  let bad =
    list.filter(world.records, answer_signature)
    |> list.map(support.flip_signature)

  assert support.check(world, list.append(bad, world.records), support.now)
    == ok(world)
}

pub fn the_error_is_the_signature_that_got_furthest_test() {
  let world = world()
  let unsupported =
    list.filter(world.records, answer_signature)
    |> list.map(fn(record) {
      support.with_signature(record, fn(fields) {
        wire.RrsigFields(..fields, algorithm: 5)
      })
    })
  let records =
    list.map(world.records, fn(record) {
      case answer_signature(record) {
        True -> support.flip_signature(record)
        False -> record
      }
    })

  assert support.check(world, list.append(unsupported, records), support.now)
    == Error(Rejected(Answer, BadSignature))
}

pub fn upper_case_names_verify_test() {
  let world = world()
  let records =
    list.map(world.records, fn(record) {
      let assert Ok(upper) =
        wire.name_labels(record.owner)
        |> list.map(upper_case)
        |> wire.from_labels

      Record(..record, owner: upper)
    })

  assert support.check(world, records, support.now) == ok(world)
}

fn upper_case(label: BitArray) -> BitArray {
  upper_bytes(label)
}

@external(erlang, "string", "uppercase")
fn upper_bytes(label: BitArray) -> BitArray
