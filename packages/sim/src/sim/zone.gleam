//// The signed zone the simulated names are published in.
////
//// A requester's evidence is a DNSSEC chain that its operator supplies
//// (`api.SuppliedChain`, the command line's `--chain-file`). This module
//// signs that chain with real Ed25519 keys. The daemon verifies it with
//// everything production has: the same parser, the same verifier and the
//// same signature check. Only the root anchor differs. `trusting` puts the
//// simulation's anchor in place of the release's, through
//// `config.adjust_resolver`, and changes nothing else.
////
//// The zone has two parts, as a real chain has. The root signs its own key
//// and the DS record of `example.com`, and `example.com` signs its key and
//// the name's TXT record. The keys are fixed. They are fake, and they never
//// leave this package.
////
//// ## Flow
////
//// 1. `trusting` gives a daemon the root's anchor.
//// 2. `name_of` is the published name of one daemon's desk.
//// 3. `chain` signs a record line. `forged_chain` signs it with a key that
////    the zone does not have, and its result must never verify.

import core/dnssec/anchors.{type Anchor, Anchor}
import core/dnssec/canonical
import core/dnssec/wire.{type Name, type Record, Record}
import core/name_record
import daemon/resolver
import gleam/bit_array
import gleam/list
import primitives
import sim/seed.{type Desk, type Party}

/// The zone every simulated name is in.
const zone = "example.com."

/// How long each side of the instant it is made for a signature is valid,
/// in seconds: longer than any skew a seed can set, and shorter than a run
/// can sleep.
pub const validity_seconds = 43_200

/// A daemon's resolver settings with the simulation's root in place of the
/// release's. The verifier, the clock and every bound stay.
///
/// ## Examples
///
/// ```gleam
/// config.Config(..base, adjust_resolver: Some(zone.trusting))
/// ```
pub fn trusting(built: resolver.Config) -> resolver.Config {
  resolver.Config(
    ..built,
    trust: resolver.Trust(..built.trust, anchors: [anchor()]),
  )
}

/// The name one daemon publishes for one of its desks.
///
/// ## Examples
///
/// ```gleam
/// zone.name_of(seed.A, seed.Staffed) |> name_record.name_to_string
/// // -> "staffed-a@example.com"
/// ```
pub fn name_of(party: Party, desk: Desk) -> name_record.Name {
  // Each desk has its own user part.
  let desk = case desk {
    seed.Staffed -> "staffed-"
    seed.Unstaffed -> "unstaffed-"
  }

  let assert Ok(name) =
    name_record.parse_name(desk <> seed.party_name(party) <> "@example.com")
    as "every desk's name parses"
  name
}

/// The chain that proves `line` is the name's record, signed at `at`.
///
/// ## Examples
///
/// ```gleam
/// api.SuppliedChain(zone.chain(name, "pondline:v=1;...", 1_800_000_000))
/// ```
pub fn chain(name: name_record.Name, line: String, at: Int) -> BitArray {
  signed_chain(name, line, at, zone)
}

/// A chain that differs from `chain`'s in one way: the key that signed the
/// TXT record is not one of the zone's.
///
/// ## Examples
///
/// ```gleam
/// api.SuppliedChain(zone.forged_chain(name, line, at))
/// ```
pub fn forged_chain(name: name_record.Name, line: String, at: Int) -> BitArray {
  signed_chain(name, line, at, "a key the zone does not have")
}

/// The four signed RRsets, with the TXT record's signed by `signing_key`.
fn signed_chain(
  name: name_record.Name,
  line: String,
  at: Int,
  signing_key: String,
) -> BitArray {
  let owner = name_record.owner_name(name)
  let text = wire.Txt([bit_array.from_string(line)])
  let #(key_tag, digest) = key_digest(zone)
  let ds = wire.Ds(key_tag:, algorithm: 15, digest_type: 2, digest:)

  [
    signed(zone, owner, text, at, signing_key),
    signed(zone, zone, dnskey(zone), at, zone),
    signed(".", zone, ds, at, "."),
    signed(".", ".", dnskey("."), at, "."),
  ]
  |> list.flatten
  |> wire.encode
}

/// The anchor that names the simulation's root key.
fn anchor() -> Anchor {
  let #(key_tag, digest) = key_digest(".")
  Anchor(key_tag:, algorithm: 15, digest_type: 2, digest:)
}

/// The fixed signing key of this label, as `#(secret, public)`.
fn key(label: String) -> #(BitArray, BitArray) {
  let secret = primitives.sha256(<<"sim-zone-key ":utf8, label:utf8>>)
  let assert Ok(public) = primitives.ed25519_public(secret)
    as "a 32-byte secret has a public key"

  #(secret, public)
}

/// A zone's one DNSKEY, a key-signing key under algorithm 15 (Ed25519).
fn dnskey(zone: String) -> wire.Rdata {
  wire.Dnskey(flags: 257, protocol: 3, algorithm: 15, public_key: key(zone).1)
}

/// The tag and the SHA-256 digest of a zone's key, as a DS record holds
/// them.
fn key_digest(zone: String) -> #(Int, BitArray) {
  let rdata = wire.rdata_bytes(dnskey(zone))
  let input = canonical.ds_digest_input(parsed(zone), rdata)

  #(canonical.key_tag(rdata), primitives.sha256(input))
}

/// One record and its RRSIG by `signer`, made with `signing_key`'s secret.
fn signed(
  signer: String,
  owner: String,
  data: wire.Rdata,
  at: Int,
  signing_key: String,
) -> List(Record) {
  let at_owner = parsed(owner)
  let fields =
    wire.RrsigFields(
      covered: wire.rdata_type(data),
      algorithm: 15,
      labels: canonical.label_count(at_owner),
      original_ttl: 3600,
      expiration: at + validity_seconds,
      inception: at - validity_seconds,
      key_tag: canonical.key_tag(wire.rdata_bytes(dnskey(signer))),
      signer: parsed(signer),
      signature: <<>>,
    )

  let covered =
    canonical.signed_data(fields, at_owner, [wire.rdata_bytes(data)])
  let assert Ok(signature) =
    primitives.ed25519_sign(key(signing_key).0, covered)
    as "a 32-byte secret signs"

  [
    Record(at_owner, 3600, data),
    Record(at_owner, 3600, wire.Rrsig(wire.RrsigFields(..fields, signature:))),
  ]
}

/// A name of this module's own, parsed.
fn parsed(text: String) -> Name {
  let assert Ok(name) = wire.parse_name(text) as "every name here parses"
  name
}
