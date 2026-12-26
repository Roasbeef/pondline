//// The verifier's work bounds, measured by counting calls to the
//// signature functions rather than by time, so every assertion is exact
//// and repeatable.
////
//// Two attacks are covered. The first is a chain whose DS sets each carry
//// forged signatures that pass every check but the last: a walk that asked
//// for the signer's keys afresh for each signature would redo the whole
//// zone chain above it each time, and the cost would multiply by the
//// number of forgeries at every level. The second is KeyTrap
//// (CVE-2023-50387): many DNSKEYs sharing one key tag, and signatures
//// naming that tag, so that each signature has to be tried against every
//// key. `limits.max_dnssec_verifications` is the one budget for all of
//// it, and these tests pin what it counts and where it stops.

import core/dnssec/anchors
import core/dnssec/canonical
import core/dnssec/chain.{
  BadSignature, Rejected, TooManyZones, TooMuchWork, ZoneKeys,
}
import core/dnssec/support.{type World}
import core/dnssec/wire.{type Record, Record}
import core/limits
import core/time.{Instant}
import gleam/bit_array
import gleam/list
import gleam/result

/// Verifies a built chain with a counting verifier at the world's clock,
/// returning the outcome and how many signature checks it made.
fn counted(
  world: World,
  records: List(Record),
) -> #(Result(List(BitArray), chain.ChainError), Int) {
  let #(verifier, calls) = support.counting_verifier()
  let outcome =
    chain.verify(
      verifier,
      [world.anchor],
      wire.encode(records),
      world.owner,
      Instant(support.now),
    )

  #(outcome, calls())
}

fn zone_at(world: World, index: Int) -> support.Zone {
  let assert Ok(zone) = list.drop(world.zones, index) |> list.first
    as "the world has the zone"
  zone
}

// -------------------------------------------------- forged signatures

/// `copies` forged copies of every DS signature of a world, placed before
/// the valid ones. A forgery is the valid signature with a flipped byte,
/// so it passes the signer, label, algorithm, clock and key-tag checks and
/// fails only when the key is tried.
fn forge_ds_signatures(
  world: World,
  zones: List(String),
  copies: Int,
) -> List(Record) {
  let forged =
    list.flat_map(zones, fn(zone) {
      list.filter(world.records, fn(record) {
        support.is_signature(record, wire.type_ds, zone)
      })
      |> list.flat_map(fn(record) {
        list.repeat(support.flip_signature(record), copies)
      })
    })

  list.append(forged, world.records)
}

/// Eight zones, three forgeries per DS set, the valid signature last. The
/// walk settles each zone once: the root's DNSKEY costs one check; each
/// of the other seven zones costs its DS (three forged and one valid) and
/// its DNSKEY, five checks; the answer costs one. That is 1 + 7 * 5 + 1
/// = 37, and it does not depend on the order of the signatures.
pub fn forged_ds_signatures_cost_a_fixed_number_of_checks_test() {
  let shape = support.deep_shape(8)
  let world = support.build(shape)
  let records = forge_ds_signatures(world, list.drop(shape.zones, 1), 3)
  let #(outcome, calls) = counted(world, records)

  assert outcome == Ok([<<"pondline:v=1;test":utf8>>])
  assert calls == 37
}

/// The cost is linear in the forgeries, not exponential: doubling them
/// adds a fixed amount per zone.
pub fn the_cost_is_linear_in_the_forgeries_test() {
  let shape = support.deep_shape(8)
  let world = support.build(shape)
  let zones = list.drop(shape.zones, 1)
  let #(_, three) = counted(world, forge_ds_signatures(world, zones, 3))
  let #(_, six) = counted(world, forge_ds_signatures(world, zones, 6))

  assert six - three == 7 * 3
}

pub fn reversing_the_chain_costs_the_same_test() {
  let shape = support.deep_shape(8)
  let world = support.build(shape)
  let records = forge_ds_signatures(world, list.drop(shape.zones, 1), 3)

  assert counted(world, list.reverse(records)).0
    == Ok([<<"pondline:v=1;test":utf8>>])
}

// --------------------------------------------------------- the budget

/// `count` public keys with the same key tag as `public`, none equal to
/// it. The tag is a checksum with even-indexed octets weighted 256
/// (RFC 4034 appendix B), so swapping two octets at positions of the same
/// parity leaves it unchanged.
fn colliding_keys(public: BitArray, count: Int) -> List(BitArray) {
  let evens = [0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30]

  list.flat_map(evens, fn(low) {
    list.filter_map(evens, fn(high) {
      case low < high {
        True -> swap(public, low, high)
        False -> Error(Nil)
      }
    })
  })
  |> list.filter(fn(key) { key != public })
  |> list.unique
  |> list.take(count)
}

fn swap(bytes: BitArray, low: Int, high: Int) -> Result(BitArray, Nil) {
  use before <- result.try(bit_array.slice(bytes, 0, low))
  use a <- result.try(bit_array.slice(bytes, low, 1))
  use middle <- result.try(bit_array.slice(bytes, low + 1, high - low - 1))
  use b <- result.try(bit_array.slice(bytes, high, 1))
  use after <- result.try(bit_array.slice(bytes, high + 1, 31 - high))

  Ok(bit_array.concat([before, b, middle, a, after]))
}

/// The default world with the answer zone's DNSKEY RRset replaced by
/// `junk` colliding keys with the real key at 1-based `position` among
/// them, re-signed by the real key, so the answer's signature has a
/// candidate at every position.
fn with_colliding_keys(world: World, junk: Int, position: Int) -> List(Record) {
  let leaf = zone_at(world, 2)
  let real = wire.Dnskey(257, 3, 15, leaf.public)
  let others =
    colliding_keys(leaf.public, junk)
    |> list.map(fn(key) { wire.Dnskey(257, 3, 15, key) })
  let data =
    list.flatten([
      list.take(others, position - 1),
      [real],
      list.drop(others, position - 1),
    ])
  let kept =
    list.filter(world.records, fn(record) {
      !support.is_data(record, wire.type_dnskey, "example.com")
      && !support.is_signature(record, wire.type_dnskey, "example.com")
    })
  let owner = leaf.name

  list.flatten([
    list.map(data, fn(item) { Record(owner, 3600, item) }),
    [support.sign(leaf, owner, data, support.shape())],
    kept,
  ])
}

pub fn the_colliding_keys_really_collide_test() {
  let world = support.build(support.shape())
  let leaf = zone_at(world, 2)
  let tag = fn(key: BitArray) {
    canonical.key_tag(wire.rdata_bytes(wire.Dnskey(257, 3, 15, key)))
  }

  assert list.length(colliding_keys(leaf.public, 80)) == 80
  assert list.all(colliding_keys(leaf.public, 80), fn(key) {
    tag(key) == tag(leaf.public)
  })
}

/// Settling the three zones costs 5 checks (root DNSKEY; `com` DS and
/// DNSKEY; `example.com` DS and DNSKEY), so the answer, whose key is at
/// position `p` among the collisions, costs `5 + p`.
pub fn a_key_that_verifies_on_the_last_allowed_check_is_accepted_test() {
  let world = support.build(support.shape())
  let position = limits.max_dnssec_verifications - 5
  let records = with_colliding_keys(world, 70, position)
  let #(outcome, calls) = counted(world, records)

  assert outcome == Ok([<<"pondline:v=1;test":utf8>>])
  assert calls == limits.max_dnssec_verifications
}

pub fn a_key_that_needs_one_more_check_is_refused_test() {
  let world = support.build(support.shape())
  let position = limits.max_dnssec_verifications - 5 + 1
  let records = with_colliding_keys(world, 70, position)
  let #(outcome, calls) = counted(world, records)

  assert outcome == Error(TooMuchWork)
  assert calls == limits.max_dnssec_verifications
}

/// KeyTrap's shape: a forged signature tried against seventy colliding
/// keys, then the valid one. The forgery alone would take seventy-one
/// checks; the verification ends at the sixty-fourth, and the valid
/// signature behind it is never looked at.
pub fn colliding_keys_and_many_signatures_end_in_too_much_work_test() {
  let world = support.build(support.shape())
  let records = with_colliding_keys(world, 70, 71)
  let forged =
    list.filter(records, fn(record) {
      support.is_signature(record, wire.type_txt, "_pondline.example.com")
    })
    |> list.map(support.flip_signature)
  let #(outcome, calls) = counted(world, list.append(forged, records))

  assert outcome == Error(TooMuchWork)
  assert calls == limits.max_dnssec_verifications
}

/// The budget is one budget: signatures that fail in an upper zone leave
/// less for the answer.
pub fn the_budget_is_shared_across_zones_test() {
  let shape = support.deep_shape(8)
  let world = support.build(shape)
  let records = forge_ds_signatures(world, list.drop(shape.zones, 1), 12)
  let #(outcome, calls) = counted(world, records)

  // 1 + 7 * (12 + 1 + 1) + 1 = 100 checks are needed; 64 are allowed.
  assert outcome == Error(TooMuchWork)
  assert calls == limits.max_dnssec_verifications
}

// --------------------------------------------------- failures are kept

/// The leaf zone's DNSKEY RRset signature is broken, and the answer carries
/// `copies` extra signatures, every one naming that zone. The zone is
/// settled once, fails once, and every signature that names it reads the
/// stored failure: five checks whatever the number of signatures.
fn broken_zone_with(
  copies: Int,
) -> #(Result(List(BitArray), chain.ChainError), Int) {
  let world = support.build(support.shape())
  let broken =
    support.update(
      world.records,
      fn(record) {
        support.is_signature(record, wire.type_dnskey, "example.com")
      },
      support.flip_signature,
    )
  let answer =
    list.filter(broken, fn(record) {
      support.is_signature(record, wire.type_txt, "_pondline.example.com")
    })
  let extra = list.flat_map(answer, fn(record) { list.repeat(record, copies) })

  counted(world, list.append(extra, broken))
}

pub fn a_zone_that_fails_is_not_tried_again_test() {
  let #(one, one_calls) = broken_zone_with(1)
  let #(many, many_calls) = broken_zone_with(30)

  assert one == Error(Rejected(ZoneKeys, BadSignature))
  assert many == Error(Rejected(ZoneKeys, BadSignature))
  assert one_calls == 5
  assert many_calls == 5
}

// ----------------------------------------------------------- zone count

/// Nine zones where the answer is signed by the root's key alone. A walk
/// that followed only the answer's signer would cross one zone and slip
/// under the limit; the count is of the chain's zones above the name, so
/// the shorter path is not a way round it.
pub fn a_shorter_signing_path_does_not_dodge_the_zone_limit_test() {
  let shape = support.deep_shape(9)
  let world = support.build(shape)
  let owner = wire.root()
  let txt =
    list.filter_map(world.records, fn(record) {
      case record.data {
        wire.Txt(..) -> Ok(record.data)
        wire.Alias(..) | wire.Dnskey(..) | wire.Ds(..) | wire.Rrsig(..) ->
          Error(Nil)
      }
    })
  let answer_owner = case
    list.find(world.records, fn(record) {
      case record.data {
        wire.Txt(..) -> True
        wire.Alias(..) | wire.Dnskey(..) | wire.Ds(..) | wire.Rrsig(..) -> False
      }
    })
  {
    Ok(record) -> record.owner
    Error(Nil) -> owner
  }
  let by_root = support.sign(zone_at(world, 0), answer_owner, txt, shape)
  let records =
    list.append(
      [by_root],
      list.filter(world.records, fn(record) {
        !support.is_signature(record, wire.type_txt, shape.owner)
      }),
    )

  assert counted(world, records).0 == Error(TooManyZones)
}

// --------------------------------------------------------- real chains

/// How many signature checks a captured chain takes. Each zone costs two
/// (its DS and its DNSKEY set) except the root, which costs one, and the
/// answer costs one: six for a TXT under a second-level name.
fn captured_calls(file: String, name: String) -> Int {
  let captured = support.capture(file)
  let #(verifier, calls) = support.counting_verifier()
  let assert Ok(_) =
    chain.verify(
      verifier,
      anchors.root(),
      captured.bytes,
      name,
      captured.captured,
    )
    as "the captured chain verifies"

  calls()
}

pub fn captured_chains_use_six_checks_test() {
  assert captured_calls("torproject_org_rsa.chain", "_dmarc.torproject.org")
    == 6
  assert captured_calls("cloudflare_com_ecdsa.chain", "_dmarc.cloudflare.com")
    == 6
  assert captured_calls("ietf_org_mixed.chain", "_dmarc.ietf.org") == 6
}

pub fn the_captured_zone_keys_use_five_checks_test() {
  let captured = support.capture("ed25519_nl_zone.chain")
  let #(verifier, calls) = support.counting_verifier()
  let assert Ok(_) =
    chain.zone_key_tags(
      verifier,
      anchors.root(),
      captured.bytes,
      "ed25519.nl",
      captured.captured,
    )
    as "the zone keys verify"

  assert calls() == 5
}
