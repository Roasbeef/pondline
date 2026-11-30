//// The DNSSEC authentication-chain verifier (ADR-017, "How a record is
//// trusted"): bytes of an RFC 9102 chain, a name, a trust anchor and a
//// time in; the TXT strings the zone's keys vouch for, or the reason they
//// do not, out.
////
//// A name record published in DNS is worth acting on only if the zone that
//// publishes it is the zone the DNS tree says it is, and the tree's answer
//// is a chain of signatures from the root. The chain proves it without
//// asking anyone: the verifier trusts nothing but the root anchors it was
//// given and the clock it was told. That is why the module is pure. The
//// resolver that fetched the chain, the exit that carried it and the
//// mailbox that relayed it are all outside the trust boundary, and a pure
//// function of bytes is the one shape in which that can be property
//// tested and replayed.
////
//// ## Flow
////
//// `verify` decodes the chain (`core/dnssec/wire`), refuses aliases, and
//// groups the records into RRsets with their RRSIGs. `authenticate` then
//// settles every zone above the name once each, from the root down, with
//// `zone_keys`: a zone's DNSKEY RRset is vouched for by the DS RRset its
//// parent side signed, and at the root by the anchors, and each of those
//// RRsets is checked by `verify_set` against keys already settled. Last,
//// `verify_set` checks the TXT RRset against the keys of its signer. Each
//// step is RFC 4035 section 5.
////
//// ## Why the walk goes down, and why it is bounded
////
//// A signature's signer is named by the signature, so the obvious walk
//// goes up: to check the answer, ask for the signer's keys; to get those,
//// check the DS, which names its own signer, and so on to the root. That
//// walk redoes each zone once per signature that names it, and an
//// attacker controls how many signatures name it: if each DS set carries
//// `m` forgeries that pass every cheap check, the cost multiplies by `m`
//// at every level, `m` to the power of the depth, and neither the size
//// limit nor the zone limit stops it. So the walk goes down. `authenticate`
//// lists the chain's zones among the name's ancestors, root first, and
//// settles each exactly once; a signature's signer is then a lookup in
//// the settled zones, and a zone that failed is stored as a failure, so a
//// failure is not retried either. Walking down was chosen over memoising
//// the upward walk because it has no memo to get wrong: the zone count
//// that `limits.max_dnssec_zones` bounds is the number of the chain's
//// DNSKEY owners above the name, so a zone reached by a shorter signing
//// path (an answer signed by the root alone) still counts, and the set of
//// zones does not depend on record order.
////
//// The second bound is KeyTrap (CVE-2023-50387): keys that share a key tag
//// and signatures that name it make every signature cost one check per
//// key. One budget, `limits.max_dnssec_verifications`, covers the whole
//// call and both entry points. Each call to a `Verifier` signature
//// function spends one unit, including each colliding candidate; a key or
//// signature of the wrong shape never reaches the function and costs
//// nothing. The check that would exceed the budget fails the whole
//// chain as `TooMuchWork`, and `verify_set` stops at that signature.
//// Hashing is not budgeted but is bounded: a DS record is hashed against a
//// key only if it names the key's tag and algorithm, once per digest type.
//// The signed data is built once per signature that will be tried, so its
//// sorting and encoding also happen at most as often as the budget allows.
////
//// ## What is verified
////
//// - A DNSKEY must hash to a DS the parent signed (or to an anchor at the
////   root), and must itself sign its zone's DNSKEY RRset (RFC 4035 section
////   5.2). Only then are all the zone's keys trusted.
//// - An RRSIG's signer must be the right zone for its role: the apex for a
////   DNSKEY RRset, a proper ancestor for a DS RRset (a zone cannot vouch
////   for its own delegation), an ancestor or the owner's own zone for the
////   answer. The key tag and algorithm must match a trusted key.
//// - The validity window is checked in RFC 1982 serial arithmetic against
////   the `now` the caller injects. Nothing in `core` reads a clock.
//// - The chain has at most `limits.max_dnssec_zones` zones and
////   `limits.max_dnssec_chain_bytes` bytes.
////
//// ## What is refused, and why
////
//// - **Wildcard expansions.** An answer whose RRSIG has fewer labels than
////   its owner was synthesised from a wildcard, and trusting it needs a
////   proof that no closer name exists, which is an NSEC or NSEC3 proof.
////   This verifier never proves nonexistence (ADR-017), so v1 refuses.
//// - **CNAME and DNAME.** An alias makes the record someone else's
////   (ADR-017): the chain is always the record's own.
//// - **Unsupported algorithms.** Only RSA/SHA-256 (8), ECDSA P-256
////   (13) and Ed25519 (15) verify; a signature in another algorithm is
////   unverifiable, as RFC 4035 section 5.2 treats it, and an RRset with
////   no verifiable signature is rejected. RSA keys under 1024 bits, with
////   an exponent over 32 bits, or with a leading zero octet are not used.
//// - **Revoked and non-zone keys.** A DNSKEY with the REVOKE flag (RFC 5011)
////   or without the zone-key flag, or with a protocol other than 3, is not
////   a key (RFC 4034 section 2.1).
////
//// The signature primitives arrive in a `Verifier`, a record of functions
//// the shell builds over OpenSSL (`primitives/dnssec_verifier`), exactly as
//// `core/crypto/suite.Suite` does for the protocol's keys, so `core` keeps
//// no foreign code.

import core/dnssec/anchors.{type Anchor, Anchor}
import core/dnssec/canonical
import core/dnssec/wire.{
  type Name, type Rdata, type RrsigFields, type WireError, Alias, Dnskey, Ds,
  Rrsig, Txt,
}
import core/limits
import core/time.{type Instant}
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/order
import gleam/result

/// The signature and hash primitives a verification needs, injected by the
/// caller. Every function is total: a malformed key or signature is
/// `False`, never a crash, because the inputs come from the network.
pub type Verifier {
  Verifier(
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 5702): the public exponent and
    /// the modulus as big-endian octets with no leading zero, the signed
    /// data, and the signature.
    rsa_sha256_verify: fn(BitArray, BitArray, BitArray, BitArray) -> Bool,
    /// ECDSA over P-256 with SHA-256 (RFC 6605): the 64-octet public key
    /// as `x` then `y`, the signed data, and the 64-octet signature as `r`
    /// then `s`.
    ecdsa_p256_sha256_verify: fn(BitArray, BitArray, BitArray) -> Bool,
    /// Ed25519 (RFC 8080): the 32-octet public key, the signed data, and
    /// the 64-octet signature.
    ed25519_verify: fn(BitArray, BitArray, BitArray) -> Bool,
    /// SHA-256, for DS digest type 2.
    sha256: fn(BitArray) -> BitArray,
    /// SHA-384, for DS digest type 4.
    sha384: fn(BitArray) -> BitArray,
  )
}

/// Which RRset a verification step concerns, so an error says where in the
/// chain it arose without repeating any name from it.
pub type Role {
  /// The TXT RRset the caller asked about.
  Answer

  /// A zone's DNSKEY RRset.
  ZoneKeys

  /// A zone's DS RRset, signed by its parent.
  Delegation
}

/// Why one RRSIG did not vouch for its RRset.
pub type RejectReason {
  /// The RRset has no RRSIG at all.
  NoSignature

  /// The signer is not a zone that may sign this RRset.
  SignerNotAncestor

  /// The RRSIG has fewer labels than the owner: a wildcard expansion.
  WildcardRefused

  /// The RRSIG claims more labels than the owner has.
  LabelsExceedOwner

  /// The signature algorithm is not 8, 13 or 15.
  UnsupportedAlgorithm

  /// The clock is before the signature's inception.
  NotYetValid

  /// The clock is after the signature's expiration.
  Expired

  /// No trusted key has the signature's key tag and algorithm.
  NoMatchingKey

  /// A trusted key matched and the signature did not verify.
  BadSignature
}

/// Why a chain did not verify. No variant carries a name or any other
/// byte from the chain, so an error can be shown or logged as it stands.
pub type ChainError {
  /// The bytes were not a chain of supported records, or were too long.
  Malformed(reason: WireError)

  /// The name to look up is not a name `wire.parse_name` accepts.
  InvalidName

  /// The chain holds a CNAME or DNAME record, which v1 refuses.
  AliasRefused

  /// An RRset the walk needs is not in the chain.
  MissingRecordSet(role: Role)

  /// An RRset is in the chain and no RRSIG of it verified. When several
  /// RRSIGs failed, this is the failure that got furthest.
  Rejected(role: Role, reason: RejectReason)

  /// The root DNSKEY RRset has no key that any anchor names.
  AnchorMismatch

  /// A zone's DNSKEY RRset has no key that the parent's DS names.
  DsMismatch

  /// The walk would cross more than `limits.max_dnssec_zones` zones.
  TooManyZones

  /// The chain needs more than `limits.max_dnssec_verifications` signature
  /// checks. The whole verification fails: a chain that burns the budget
  /// is not partly trusted.
  TooMuchWork
}

/// A DNSKEY the walk may use: protocol 3, the zone-key flag set, and not
/// revoked. `rdata` is kept for the DS digest.
type Key {
  Key(tag: Int, algorithm: Int, public_key: BitArray, rdata: BitArray)
}

/// One RRset: its owner as first seen, its data, and the RRSIGs that cover
/// it. A set with no data has only signatures and counts as absent.
type RrSet {
  RrSet(owner: Name, data: List(Rdata), signatures: List(RrsigFields))
}

/// What every step of one verification reads and never changes.
type Context {
  Context(
    verifier: Verifier,
    anchors: List(Anchor),
    now: Instant,
    sets: Dict(#(BitArray, Int), RrSet),
  )
}

/// The algorithms the verifier can check, by RFC 8624 number.
type Algorithm {
  RsaSha256
  EcdsaP256Sha256
  Ed25519
}

/// The DNSKEY flag bits of RFC 4034 section 2.1.1 and RFC 5011.
const zone_key_flag: Int = 0x0100

const revoke_flag: Int = 0x0080

/// Verifies a chain and returns the TXT records at `name`.
///
/// `anchors` are the DS-form roots of trust (`anchors.root()` in
/// production), `chain` is the RFC 9102 `AuthenticationChain` (the records
/// only, without the extension's lifetime prefix), `name` is the owner
/// name in text, and `now` is the instant the signatures are judged at.
///
/// The result has one `BitArray` per TXT record of the RRset: that
/// record's character-strings joined, with no UTF-8 check, in canonical
/// record order, exact duplicates removed. Nothing is dropped, so a caller
/// that must count records (the name record spec refuses an RRset with
/// more than one record starting `pondline:`) counts every record the zone
/// signed, including one that is not text. The caller must test the
/// prefix on the bytes, count the matches, and decode a match as UTF-8
/// itself, refusing the record if it does not decode.
///
/// What the caller may rely on: an `Ok` means every signature from the
/// answer to the root verified under the rules above, so the records are
/// what the zone published within the signatures' validity. It does not
/// mean the record is fresh beyond the signatures' windows (the RRSIG
/// lifetime, often a week or two, is the staleness bound), and it says
/// nothing about who the zone's operator is. At most
/// `limits.max_dnssec_verifications` signature checks are made; a chain
/// that needs more is `TooMuchWork`.
///
/// ## Examples
///
/// ```gleam
/// // chain.verify(verifier, anchors.root(), bytes, "_pondline.example.com",
/// //   time.Instant(1_795_997_458))
/// // -> Ok([<<"pondline:v=1;...":utf8>>])
/// ```
pub fn verify(
  verifier: Verifier,
  anchors: List(Anchor),
  chain: BitArray,
  name: String,
  now: Instant,
) -> Result(List(BitArray), ChainError) {
  use context <- result.try(open(verifier, anchors, chain, now))
  use owner <- result.try(parse(name))
  use set <- result.try(require_set(context, owner, wire.type_txt, Answer))
  use #(budget, zones) <- result.try(authenticate(context, owner))

  // Every zone above the answer is already settled, so the answer's own
  // signatures are checked against stored results and spend only the
  // verifications that are left.
  let #(_, outcome) = verify_set(context, budget, Answer, set, keys_in(zones))
  use Nil <- result.try(outcome)

  Ok(txt_records(set.data))
}

/// Authenticates a zone's keys from the chain with no answer RRset, and
/// returns the key tags of the zone's usable keys.
///
/// This is `verify` without its last step, and it exists to cover what
/// `verify` cannot reach from real data: no Ed25519-signed zone with a TXT
/// record could be captured, but a zone's own DNSKEY RRset can be checked,
/// and the test fixtures do so for `ed25519.nl`. It shares `verify`'s
/// budget of `limits.max_dnssec_verifications`.
///
/// ## Examples
///
/// ```gleam
/// // chain.zone_key_tags(verifier, anchors.root(), bytes, "ed25519.nl", now)
/// // -> Ok([27662, ...])
/// ```
pub fn zone_key_tags(
  verifier: Verifier,
  anchors: List(Anchor),
  chain: BitArray,
  zone: String,
  now: Instant,
) -> Result(List(Int), ChainError) {
  use context <- result.try(open(verifier, anchors, chain, now))
  use name <- result.try(parse(zone))
  use #(_, zones) <- result.try(authenticate(context, name))
  use keys <- result.map(keys_of(zones, name))

  list.map(keys, fn(key) { key.tag })
}

/// What each zone on the way to the answer turned out to be, by canonical
/// name: its usable keys, or why they cannot be trusted. A failure is
/// stored like a success, so no zone is ever authenticated twice.
type Zones =
  Dict(BitArray, Result(List(Key), ChainError))

/// The zones that sign for `name`, root first: every name from the root
/// down to `name` itself that has a DNSKEY RRset in the chain.
fn zones_above(context: Context, name: Name) -> List(Name) {
  suffixes(wire.name_labels(name))
  |> list.filter_map(wire.from_labels)
  |> list.filter(fn(candidate) {
    result.is_ok(require_set(context, candidate, wire.type_dnskey, ZoneKeys))
  })
}

/// Every suffix of a label list, shortest first: the root, then each
/// ancestor, then the whole name.
fn suffixes(labels: List(BitArray)) -> List(List(BitArray)) {
  case labels {
    [] -> [[]]
    [_, ..rest] -> list.append(suffixes(rest), [labels])
  }
}

/// Authenticates every zone above `name`, once each, from the root down.
///
/// Walking down settles a zone only after every zone that could sign its
/// DS has been settled, so a signature's signer is looked up and never
/// re-derived. Walking up from the answer (asking for the signer's keys
/// each time a signature names it) would redo a zone for each signature
/// that names it, and a chain whose DS sets carry `m` extra signatures
/// each would cost about `m` to the power of its depth. Here the cost is
/// one pass per zone whatever the signatures say. The zones are the chain's
/// own DNSKEY owners among `name`'s ancestors, so the count that
/// `limits.max_dnssec_zones` bounds cannot be lowered by taking a shorter
/// path, and which zones exist does not depend on record order.
fn authenticate(
  context: Context,
  name: Name,
) -> Result(#(Int, Zones), ChainError) {
  let zones = zones_above(context, name)

  // More zones than the limit is refused before any is examined; the
  // question is only whether one is left past the limit.
  use Nil <- result.try(case list.drop(zones, limits.max_dnssec_zones) {
    [] -> Ok(Nil)
    [_, ..] -> Error(TooManyZones)
  })

  list.try_fold(
    zones,
    #(limits.max_dnssec_verifications, dict.new()),
    fn(state, zone) {
      let #(budget, known) = state
      let #(budget, outcome) = zone_keys(context, budget, known, zone)

      // Running out of budget ends the whole verification. Any other
      // failure belongs to this zone alone and is stored for the
      // signatures that name it.
      case outcome {
        Error(TooMuchWork) -> Error(TooMuchWork)
        Ok(_) | Error(_) ->
          Ok(#(budget, dict.insert(known, canonical.name_wire(zone), outcome)))
      }
    },
  )
}

/// The stored keys of a zone, or the stored reason it has none. A zone
/// the walk did not settle has no DNSKEY RRset in the chain.
fn keys_of(zones: Zones, zone: Name) -> Result(List(Key), ChainError) {
  case dict.get(zones, canonical.name_wire(zone)) {
    Ok(outcome) -> outcome
    Error(Nil) -> Error(MissingRecordSet(ZoneKeys))
  }
}

/// The keys a signature may be checked against: those of its signer, as
/// already settled.
fn keys_in(zones: Zones) -> fn(RrsigFields) -> Result(List(Key), ChainError) {
  fn(signature: RrsigFields) { keys_of(zones, signature.signer) }
}

/// A step of the walk: the verifications still allowed, and the outcome.
/// The budget travels beside the result because it is spent by successes
/// and failures alike.
type Step(a) =
  #(Int, Result(a, ChainError))

/// Continues with the value of a step that succeeded; a failed step
/// passes through with its budget.
///
/// ```gleam
/// // use budget, value <- then(step)
/// ```
fn then(step: Step(a), next: fn(Int, a) -> Step(b)) -> Step(b) {
  case step {
    #(budget, Ok(value)) -> next(budget, value)
    #(budget, Error(error)) -> #(budget, Error(error))
  }
}

/// Decodes the chain, refuses aliases and indexes the records.
fn open(
  verifier: Verifier,
  anchors: List(Anchor),
  chain: BitArray,
  now: Instant,
) -> Result(Context, ChainError) {
  use records <- result.try(
    wire.decode(chain) |> result.map_error(fn(reason) { Malformed(reason) }),
  )
  use Nil <- result.try(refuse_aliases(records))

  Ok(Context(verifier:, anchors:, now:, sets: index(records)))
}

fn parse(name: String) -> Result(Name, ChainError) {
  wire.parse_name(name) |> result.replace_error(InvalidName)
}

/// A chain with any CNAME or DNAME in it is refused whole. Refusing only
/// an alias at the answer's own name would leave an alias elsewhere in the
/// chain to be silently ignored, and a chain is meant to be exactly the
/// proof.
fn refuse_aliases(records: List(wire.Record)) -> Result(Nil, ChainError) {
  case
    list.any(records, fn(record) {
      case record.data {
        Alias(..) -> True
        Dnskey(..) | Ds(..) | Rrsig(..) | Txt(..) -> False
      }
    })
  {
    True -> Error(AliasRefused)
    False -> Ok(Nil)
  }
}

/// Groups records into RRsets by canonical owner and type, and RRSIGs
/// under the type they cover. RFC 9102 puts the records in no order, so
/// nothing here depends on one. Each record is prepended and the lists
/// are reversed once at the end, which keeps the pass linear; a repeated
/// append would be quadratic in the chain.
fn index(records: List(wire.Record)) -> Dict(#(BitArray, Int), RrSet) {
  let filed =
    list.fold(records, dict.new(), fn(sets, record) {
      // An RRSIG is filed under the type it covers, so it lands beside the
      // RRset it vouches for whatever order the chain listed them in.
      let kind = case record.data {
        Rrsig(fields:) -> fields.covered
        other -> wire.rdata_type(other)
      }

      let key = #(canonical.name_wire(record.owner), kind)

      // The first record of a set fixes the owner's spelling; later ones
      // differ at most in case, which the key already ignores.
      let set = case dict.get(sets, key) {
        Ok(existing) -> existing
        Error(Nil) -> RrSet(owner: record.owner, data: [], signatures: [])
      }

      // Signatures and data are kept apart, because only the data is signed.
      let updated = case record.data {
        Rrsig(fields:) -> RrSet(..set, signatures: [fields, ..set.signatures])
        other -> RrSet(..set, data: [other, ..set.data])
      }

      dict.insert(sets, key, updated)
    })

  dict.map_values(filed, fn(_, set) {
    RrSet(
      ..set,
      data: list.reverse(set.data),
      signatures: list.reverse(set.signatures),
    )
  })
}

/// The RRset of a type at a name, or `MissingRecordSet` for the role the
/// caller needs it in.
fn require_set(
  context: Context,
  owner: Name,
  rtype: Int,
  role: Role,
) -> Result(RrSet, ChainError) {
  case dict.get(context.sets, #(canonical.name_wire(owner), rtype)) {
    Ok(RrSet(data: [_, ..], ..) as set) -> Ok(set)
    Ok(RrSet(data: [], ..)) | Error(Nil) -> Error(MissingRecordSet(role))
  }
}

/// Settles one zone: its DNSKEY RRset's usable keys, trusted because a DS
/// the parent signed (or an anchor) names one of them and that one signs
/// the whole RRset. `known` holds the zones above, already settled.
fn zone_keys(
  context: Context,
  budget: Int,
  known: Zones,
  zone: Name,
) -> Step(List(Key)) {
  use budget, set <- then(#(
    budget,
    require_set(context, zone, wire.type_dnskey, ZoneKeys),
  ))
  let keys = usable_keys(set.data)
  use budget, anchored <- then(anchored_keys(context, budget, known, zone, keys))

  // Only a key the DS or an anchor names may sign the DNSKEY RRset; the
  // other keys it lists are trusted by this signature, not before it.
  let #(budget, outcome) =
    verify_set(context, budget, ZoneKeys, set, fn(_) { Ok(anchored) })

  #(budget, result.map(outcome, fn(_) { keys }))
}

/// The zone's keys that a trusted DS record names: the anchors at the
/// root, otherwise the DS RRset of the parent side, verified first against
/// the zones already settled.
fn anchored_keys(
  context: Context,
  budget: Int,
  known: Zones,
  zone: Name,
  keys: List(Key),
) -> Step(List(Key)) {
  // The root is the one zone with no parent, so it is the one zone
  // anchored by the shipped anchors and not by a DS.
  case wire.name_labels(zone) {
    [] -> {
      // No key the anchors name means the root DNSKEY RRset is not the
      // root's.
      let named =
        list.filter(keys, matches_any(context, zone, _, context.anchors))

      // Anchored keys are the ones the DNSKEY RRset must be signed by.
      case named {
        [] -> #(budget, Error(AnchorMismatch))
        anchored -> #(budget, Ok(anchored))
      }
    }

    [_, ..] -> {
      use budget, set <- then(#(
        budget,
        require_set(context, zone, wire.type_ds, Delegation),
      ))
      let #(budget, outcome) =
        verify_set(context, budget, Delegation, set, keys_in(known))
      use budget, Nil <- then(#(budget, outcome))

      // The DS names the zone's keys; none matching means the DNSKEY RRset
      // is not the one the parent delegated to.
      let named =
        list.filter(keys, matches_any(context, zone, _, ds_anchors(set.data)))

      // Keys the parent's DS names are the ones the DNSKEY RRset must be
      // signed by.
      case named {
        [] -> #(budget, Error(DsMismatch))
        anchored -> #(budget, Ok(anchored))
      }
    }
  }
}

/// The DS records of an RRset in the shape anchors have.
fn ds_anchors(data: List(Rdata)) -> List(Anchor) {
  list.filter_map(data, fn(item) {
    case item {
      Ds(key_tag:, algorithm:, digest_type:, digest:) ->
        Ok(Anchor(key_tag:, algorithm:, digest_type:, digest:))
      Alias(..) | Dnskey(..) | Rrsig(..) | Txt(..) -> Error(Nil)
    }
  })
}

/// Whether some DS record names the key (RFC 4034 section 5.1.4): equal
/// key tag and algorithm, and a digest of the owner and the key that the
/// DS holds. A digest type the verifier lacks never matches.
///
/// Hashing is the one per-record cost that is not a signature check, so it
/// is bounded here instead of by the budget: only DS records that already
/// name the key's tag and algorithm are looked at, and the key is hashed
/// at most once per digest type however many of them there are.
fn matches_any(
  context: Context,
  zone: Name,
  key: Key,
  records: List(Anchor),
) -> Bool {
  let named =
    list.filter(records, fn(record) {
      record.key_tag == key.tag && record.algorithm == key.algorithm
    })
  let input = canonical.ds_digest_input(zone, key.rdata)
  let uses = fn(digest_type) {
    list.any(named, fn(record) { record.digest_type == digest_type })
  }

  // SHA-256 and SHA-384 are the two digests ADR-017 admits; a digest is
  // computed only if some DS of that type names this key.

  // SHA-256 digest, if wanted.
  let sha256 = case uses(2) {
    True -> context.verifier.sha256(input)
    False -> <<>>
  }

  // SHA-384 digest, if wanted.
  let sha384 = case uses(4) {
    True -> context.verifier.sha384(input)
    False -> <<>>
  }

  list.any(named, fn(record) {
    case record.digest_type {
      2 -> sha256 == record.digest
      4 -> sha384 == record.digest
      _ -> False
    }
  })
}

/// The DNSKEYs that may be used at all: protocol 3, the zone-key flag set
/// and the revoke flag clear (RFC 4034 section 2.1, RFC 5011 section 2.1).
fn usable_keys(data: List(Rdata)) -> List(Key) {
  list.filter_map(data, fn(item) {
    case item {
      Dnskey(flags:, protocol: 3, algorithm:, public_key:) as dnskey ->
        case
          int.bitwise_and(flags, zone_key_flag) != 0
          && int.bitwise_and(flags, revoke_flag) == 0
        {
          True -> {
            let rdata = wire.rdata_bytes(dnskey)

            Ok(Key(
              tag: canonical.key_tag(rdata),
              algorithm:,
              public_key:,
              rdata:,
            ))
          }
          False -> Error(Nil)
        }
      Alias(..) | Dnskey(..) | Ds(..) | Rrsig(..) | Txt(..) -> Error(Nil)
    }
  })
}

/// Succeeds when at least one RRSIG of the set verifies. `keys_for` gives
/// the keys a signature may be checked against, and is what differs by
/// role: the settled keys of the signer's zone for an answer or a DS
/// RRset, the DS-named keys for a DNSKEY RRset.
///
/// Every RRSIG is tried, because a zone legitimately publishes several
/// (a rollover, or two algorithms) and a verifier that stopped at the
/// first would fail a good chain. On failure the error is the one from
/// the signature that got furthest, so a tampered signature reports
/// `BadSignature` and not the `UnsupportedAlgorithm` of its neighbour.
/// The exception is `TooMuchWork`: when the budget runs out the whole
/// verification ends on the spot, with no further signature looked at.
fn verify_set(
  context: Context,
  budget: Int,
  role: Role,
  set: RrSet,
  keys_for: fn(RrsigFields) -> Result(List(Key), ChainError),
) -> Step(Nil) {
  try_signatures(
    context,
    budget,
    role,
    set,
    keys_for,
    set.signatures,
    Rejected(role, NoSignature),
  )
}

/// Tries each signature in turn, remembering the failure that got
/// furthest.
fn try_signatures(
  context: Context,
  budget: Int,
  role: Role,
  set: RrSet,
  keys_for: fn(RrsigFields) -> Result(List(Key), ChainError),
  signatures: List(RrsigFields),
  best: ChainError,
) -> Step(Nil) {
  // No signatures left means none verified, and `best` says why.
  case signatures {
    [] -> #(budget, Error(best))
    [signature, ..rest] -> {
      let #(budget, outcome) =
        verify_signature(context, budget, role, set, signature, keys_for)

      // A success ends the search, and so does the budget: neither looks
      // at another signature.
      case outcome {
        Ok(Nil) -> #(budget, Ok(Nil))
        Error(TooMuchWork) -> #(budget, Error(TooMuchWork))
        Error(next) ->
          try_signatures(
            context,
            budget,
            role,
            set,
            keys_for,
            rest,
            furthest(best, next),
          )
      }
    }
  }
}

/// Checks one RRSIG against its RRset, cheapest test first so a chain of
/// junk signatures costs the verifier little: structure, algorithm and
/// clock (`preflight`), then the signer's keys (a lookup), then the
/// signature itself, which is the only step that spends budget.
fn verify_signature(
  context: Context,
  budget: Int,
  role: Role,
  set: RrSet,
  signature: RrsigFields,
  keys_for: fn(RrsigFields) -> Result(List(Key), ChainError),
) -> Step(Nil) {
  let checked =
    preflight(context.now, role, set.owner, signature)
    |> result.map_error(fn(reason) { Rejected(role, reason) })
  use budget, algorithm <- then(#(budget, checked))

  // Errors before this point are all `Rejected`. From here a failure may
  // instead be the signer zone's own stored one.
  use budget, keys <- then(#(budget, keys_for(signature)))

  check_signature(context, budget, role, set, algorithm, keys, signature)
}

/// The tests that need no key: who signed, how many labels, which
/// algorithm and whether the clock is inside the validity window.
fn preflight(
  now: Instant,
  role: Role,
  owner: Name,
  signature: RrsigFields,
) -> Result(Algorithm, RejectReason) {
  use Nil <- result.try(check_signer(role, owner, signature.signer))
  use Nil <- result.try(check_labels(owner, signature))
  use algorithm <- result.try(algorithm_of(signature.algorithm))
  use Nil <- result.try(check_window(now, signature))

  Ok(algorithm)
}

/// The signer must be the zone allowed to sign an RRset in this role. A
/// DNSKEY RRset is signed at its own apex. A DS RRset belongs to the
/// parent side of a zone cut, so its signer must be a proper ancestor of
/// the owner: if the child could sign its own DS, a zone would vouch for
/// itself. An answer may be signed by its own zone or any zone above it
/// (a parent can always re-delegate, so authority over a subtree never
/// needs a closer signer).
fn check_signer(
  role: Role,
  owner: Name,
  signer: Name,
) -> Result(Nil, RejectReason) {
  let same = canonical.name_wire(signer) == canonical.name_wire(owner)
  let ancestor = canonical.is_ancestor_or_self(signer, owner)

  // What counts as an allowed signer depends only on the role.
  let allowed = case role {
    ZoneKeys -> same
    Delegation -> ancestor && !same
    Answer -> ancestor
  }

  // A signer outside its role is refused whatever its signature says.
  case allowed {
    True -> Ok(Nil)
    False -> Error(SignerNotAncestor)
  }
}

/// The RRSIG's label count must equal the owner's. Fewer is a wildcard
/// expansion, which v1 refuses (see the module doc); more is nonsense.
fn check_labels(
  owner: Name,
  signature: RrsigFields,
) -> Result(Nil, RejectReason) {
  case int.compare(signature.labels, canonical.label_count(owner)) {
    order.Eq -> Ok(Nil)
    order.Lt -> Error(WildcardRefused)
    order.Gt -> Error(LabelsExceedOwner)
  }
}

/// The algorithms of ADR-017's list by their RFC 8624 numbers; any other
/// number makes the signature unverifiable (RFC 4035 section 5.2).
fn algorithm_of(number: Int) -> Result(Algorithm, RejectReason) {
  case number {
    // RSA/SHA-256 (RFC 5702).
    8 -> Ok(RsaSha256)

    // ECDSA P-256 with SHA-256 (RFC 6605).
    13 -> Ok(EcdsaP256Sha256)

    // Ed25519 (RFC 8080).
    15 -> Ok(Ed25519)

    _ -> Error(UnsupportedAlgorithm)
  }
}

/// Inception no later than now and expiration no earlier, in RFC 1982
/// serial arithmetic modulo 2^32 (RFC 4034 section 3.1.5). Both ends are
/// inclusive.
fn check_window(
  now: Instant,
  signature: RrsigFields,
) -> Result(Nil, RejectReason) {
  let second = int.bitwise_and(now.unix_seconds, 0xffffffff)

  // Not-yet-valid is judged first, so a signature that is both reports
  // the earlier fault.
  case
    canonical.serial_at_or_before(signature.inception, second),
    canonical.serial_at_or_before(second, signature.expiration)
  {
    True, True -> Ok(Nil)
    False, _ -> Error(NotYetValid)
    True, False -> Error(Expired)
  }
}

/// Whether some key with the signature's tag and algorithm verifies it.
/// Tags are a 16-bit checksum, so more than one key can match and every
/// one is tried, each costing one unit of budget.
///
/// A key whose shape the algorithm refuses (a short RSA modulus, a wrong
/// signature length) never reaches the primitive and costs nothing, and
/// the signed data is built only once some key will actually be tried, so
/// the sorting and encoding it needs happen at most as often as the budget
/// allows.
fn check_signature(
  context: Context,
  budget: Int,
  role: Role,
  set: RrSet,
  algorithm: Algorithm,
  keys: List(Key),
  signature: RrsigFields,
) -> Step(Nil) {
  let candidates =
    list.filter(keys, fn(key) {
      key.tag == signature.key_tag && key.algorithm == signature.algorithm
    })
  let attempts =
    list.filter_map(candidates, fn(key) {
      prepare(context.verifier, algorithm, key.public_key, signature.signature)
    })

  // No candidate means the key tag and algorithm named nothing trusted;
  // candidates that cannot be tried, or fail, are a bad signature.
  case candidates, attempts {
    [], _ -> #(budget, Error(Rejected(role, NoMatchingKey)))
    _, [] -> #(budget, Error(Rejected(role, BadSignature)))
    _, _ -> {
      let covered = list.map(set.data, wire.rdata_bytes)
      let data = canonical.signed_data(signature, set.owner, covered)
      let #(budget, verdict) = run_attempts(budget, attempts, data)

      // The verdict of the attempts is the verdict on the signature,
      // except that running out of budget is the whole chain's failure.
      case verdict {
        Verified -> #(budget, Ok(Nil))
        NotVerified -> #(budget, Error(Rejected(role, BadSignature)))
        OutOfWork -> #(budget, Error(TooMuchWork))
      }
    }
  }
}

/// How a run of verification attempts ended.
type Verdict {
  /// One attempt verified.
  Verified

  /// Every attempt ran and none verified.
  NotVerified

  /// An attempt was needed and the budget was spent.
  OutOfWork
}

/// Runs attempts in order until one verifies. Each call to a signature
/// primitive spends one unit of `budget`, and an attempt that would spend
/// a unit that is not there ends the run unmade, so the primitive is
/// called at most `limits.max_dnssec_verifications` times in one `verify`.
fn run_attempts(
  budget: Int,
  attempts: List(fn(BitArray) -> Bool),
  data: BitArray,
) -> #(Int, Verdict) {
  case attempts {
    [] -> #(budget, NotVerified)
    [attempt, ..rest] ->
      case budget <= 0 {
        True -> #(budget, OutOfWork)
        False ->
          case attempt(data) {
            True -> #(budget - 1, Verified)
            False -> run_attempts(budget - 1, rest, data)
          }
      }
  }
}

/// Checks that a key and signature are the right shape for the algorithm
/// and, if so, returns the call to make with the signed data. A shape the
/// algorithm refuses is `Error(Nil)`: that key simply does not verify.
fn prepare(
  verifier: Verifier,
  algorithm: Algorithm,
  public_key: BitArray,
  signature: BitArray,
) -> Result(fn(BitArray) -> Bool, Nil) {
  let signature_size = bit_array.byte_size(signature)
  let key_size = bit_array.byte_size(public_key)

  let rsa = verifier.rsa_sha256_verify
  let ecdsa = verifier.ecdsa_p256_sha256_verify
  let ed25519 = verifier.ed25519_verify

  // Each algorithm's key and signature have one size (RSA's depends on
  // the modulus), and anything else cannot be a signature of it.
  case algorithm {
    RsaSha256 -> {
      use #(exponent, modulus) <- result.try(rsa_key(public_key))

      // The signature of an RSA key is as long as its modulus.
      case signature_size == bit_array.byte_size(modulus) {
        True -> Ok(fn(data) { rsa(exponent, modulus, data, signature) })
        False -> Error(Nil)
      }
    }

    EcdsaP256Sha256 ->
      case key_size == 64 && signature_size == 64 {
        True -> Ok(fn(data) { ecdsa(public_key, data, signature) })
        False -> Error(Nil)
      }

    Ed25519 ->
      case key_size == 32 && signature_size == 64 {
        True -> Ok(fn(data) { ed25519(public_key, data, signature) })
        False -> Error(Nil)
      }
  }
}

/// Splits an RSA DNSKEY into exponent and modulus (RFC 3110 section 2): a
/// one-octet exponent length, or a zero octet and a two-octet length,
/// then the exponent, then the modulus to the end. The key is refused
/// unless both numbers are in minimal form, the exponent is an odd number
/// of at most 32 bits other than 1 (so a pathological exponent cannot cost
/// the verifier time), and the modulus is 1024 to 4096 bits wide.
/// RFC 5702 section 2.1 allows 512-bit keys, which are within reach of
/// factoring and are not accepted here.
fn rsa_key(public_key: BitArray) -> Result(#(BitArray, BitArray), Nil) {
  // A zero first octet means the exponent length is in the next two.
  use #(exponent, modulus) <- result.try(case public_key {
    <<0, length:size(16), exponent:bytes-size(length), modulus:bytes>> ->
      Ok(#(exponent, modulus))
    <<length, exponent:bytes-size(length), modulus:bytes>> ->
      Ok(#(exponent, modulus))
    _ -> Error(Nil)
  })

  let exponent_size = bit_array.byte_size(exponent)
  let modulus_size = bit_array.byte_size(modulus)

  // Both numbers must be present and in minimal form before their sizes
  // and parity are looked at.
  case exponent, modulus {
    <<first, _:bytes>>, <<lead, _:bytes>> ->
      // The width and parity rules of the doc comment, all at once.
      case
        first != 0
        && lead != 0
        && exponent_size <= 4
        && exponent != <<1>>
        && is_odd(exponent)
        && modulus_size >= 128
        && modulus_size <= 512
      {
        True -> Ok(#(exponent, modulus))
        False -> Error(Nil)
      }
    _, _ -> Error(Nil)
  }
}

/// Whether a big-endian number is odd, from its last octet.
fn is_odd(number: BitArray) -> Bool {
  // The low bit lives in the last octet.
  case bit_array.slice(number, bit_array.byte_size(number) - 1, 1) {
    Ok(<<last>>) -> int.is_odd(last)
    _ -> False
  }
}

/// The error that got further, for reporting when no signature verified.
/// The ranking is `rank`'s.
fn furthest(first: ChainError, second: ChainError) -> ChainError {
  case rank(second) > rank(first) {
    True -> second
    False -> first
  }
}

/// How far a signature got before failing, as a number: the checks run
/// cheapest first, so a higher rank means more of the verification
/// succeeded. A failure of the chain walk itself ranks highest.
fn rank(error: ChainError) -> Int {
  case error {
    Rejected(reason: NoSignature, ..) -> 0
    Rejected(reason: SignerNotAncestor, ..) -> 1
    Rejected(reason: WildcardRefused, ..) -> 2
    Rejected(reason: LabelsExceedOwner, ..) -> 2
    Rejected(reason: UnsupportedAlgorithm, ..) -> 3
    Rejected(reason: NotYetValid, ..) -> 4
    Rejected(reason: Expired, ..) -> 4
    Rejected(reason: NoMatchingKey, ..) -> 5
    Rejected(reason: BadSignature, ..) -> 6
    Malformed(..)
    | InvalidName
    | AliasRefused
    | MissingRecordSet(..)
    | AnchorMismatch
    | DsMismatch
    | TooManyZones -> 7

    // Never hidden by another failure.
    TooMuchWork -> 8
  }
}

/// The TXT records of an RRset: one entry per record, the record's
/// character-strings joined, in canonical record order with exact
/// duplicates (equal data) dropped. Nothing is dropped for its content.
fn txt_records(data: List(Rdata)) -> List(BitArray) {
  data
  |> list.map(fn(item) { #(wire.rdata_bytes(item), joined(item)) })
  |> list.sort(fn(left, right) { canonical.compare_bytes(left.0, right.0) })
  |> list.unique
  |> list.map(fn(pair) { pair.1 })
}

fn joined(data: Rdata) -> BitArray {
  case data {
    Txt(strings:) -> bit_array.concat(strings)
    Alias(..) | Dnskey(..) | Ds(..) | Rrsig(..) -> <<>>
  }
}
