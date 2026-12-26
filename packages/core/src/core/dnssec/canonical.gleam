//// The canonical forms of RFC 4034 section 6, and the byte string a DNSSEC
//// signature is made over.
////
//// A DNSSEC signature covers an RRset, and the same RRset reaches a
//// verifier in whatever order and letter case the resolver chose. So the
//// signer and the verifier must agree, byte for byte, on one rendering of
//// it, and every disagreement is either a spurious failure or, worse, two
//// RRsets that verify against one signature. This module is that
//// agreement, and it is the part of the verifier a real zone can check:
//// the captured chains in `test/core/dnssec/fixtures` were signed by real
//// zones, so a mistake here fails every one of them.
////
//// The rules this module implements, each of which `canonical_test` has a
//// case for:
////
//// - Owner names and the signer's name are written in lowercase (RFC 4034
////   section 6.2). Only the ASCII letters A to Z fold, as the RFC says.
//// - The records of an RRset are sorted by their data, treated as
////   left-justified unsigned octet strings, a missing octet sorting before
////   any present one (section 6.3), and a duplicate is kept once.
//// - Every record is written with the RRSIG's original TTL, not its own.
//// - The signed data is the RRSIG's data without the signature, then the
////   sorted records (RFC 4034 section 3.1.8.1).
////
//// TXT, DNSKEY and DS data contain no domain names, so the RFC's rule
//// that names inside data are lowercased has nothing to apply to for the
//// types the verifier models.

import core/dnssec/wire.{type Name, type RrsigFields}
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/order.{type Order}

/// Lowercases the ASCII letters of some bytes and leaves every other octet
/// alone (RFC 4034 section 6.2, item 1).
///
/// ## Examples
///
/// ```gleam
/// assert canonical.lowercase(<<"AbC-é":utf8>>) == <<"abc-é":utf8>>
/// ```
pub fn lowercase(bytes: BitArray) -> BitArray {
  lowercase_loop(bytes, <<>>)
}

/// Walks the bytes once, appending each to `folded` with A to Z folded.
fn lowercase_loop(bytes: BitArray, folded: BitArray) -> BitArray {
  case bytes {
    <<byte, rest:bytes>> if byte >= 0x41 && byte <= 0x5a ->
      lowercase_loop(rest, <<folded:bits, { byte + 32 }:size(8)>>)
    <<byte, rest:bytes>> -> lowercase_loop(rest, <<folded:bits, byte>>)
    _ -> folded
  }
}

/// A name in canonical wire format: uncompressed and lowercase. Two names
/// are the same DNS name exactly when their canonical forms are equal, so
/// this is also the key the verifier groups records by.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = wire.parse_name("Example.COM")
/// assert canonical.name_wire(name) == <<7, "example":utf8, 3, "com":utf8, 0>>
/// ```
pub fn name_wire(name: Name) -> BitArray {
  lowercase(wire.name_wire(name))
}

/// The number of labels in a name, the root not counted: the figure an
/// RRSIG's `labels` field is compared with (RFC 4034 section 3.1.3).
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = wire.parse_name("a.example.com")
/// assert canonical.label_count(name) == 3
/// ```
pub fn label_count(name: Name) -> Int {
  list.length(wire.name_labels(name))
}

/// Whether `zone` is `name` itself or one of its ancestors, comparing the
/// canonical labels from the right. Every name is below the root.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(zone) = wire.parse_name("EXAMPLE.com")
/// let assert Ok(name) = wire.parse_name("a.example.com")
/// assert canonical.is_ancestor_or_self(zone, name)
/// assert !canonical.is_ancestor_or_self(name, zone)
/// ```
pub fn is_ancestor_or_self(zone: Name, name: Name) -> Bool {
  let zone_labels = canonical_labels(zone) |> list.reverse
  let name_labels = canonical_labels(name) |> list.reverse

  list.length(zone_labels) <= list.length(name_labels)
  && list.zip(zone_labels, name_labels)
  |> list.all(fn(pair) { pair.0 == pair.1 })
}

fn canonical_labels(name: Name) -> List(BitArray) {
  list.map(wire.name_labels(name), lowercase)
}

/// Orders two octet strings as RFC 4034 section 6.3 does: byte by byte
/// from the left as unsigned values, and a string that is a prefix of the
/// other sorts first.
///
/// ## Examples
///
/// ```gleam
/// assert canonical.compare_bytes(<<1>>, <<1, 0>>) == order.Lt
/// ```
///
/// ```gleam
/// assert canonical.compare_bytes(<<2>>, <<1, 255>>) == order.Gt
/// ```
pub fn compare_bytes(left: BitArray, right: BitArray) -> Order {
  case left, right {
    <<>>, <<>> -> order.Eq
    <<>>, _ -> order.Lt
    _, <<>> -> order.Gt
    <<a, left_rest:bytes>>, <<b, right_rest:bytes>> ->
      case int.compare(a, b) {
        order.Eq -> compare_bytes(left_rest, right_rest)
        different -> different
      }
    _, _ -> order.Eq
  }
}

/// The data of an RRset in canonical order, each record once. This is the
/// order the signed data lists the records in, whatever order they arrived
/// in.
///
/// ## Examples
///
/// ```gleam
/// assert canonical.sort_rdata([<<2>>, <<1>>, <<2>>]) == [<<1>>, <<2>>]
/// ```
pub fn sort_rdata(rdata: List(BitArray)) -> List(BitArray) {
  rdata
  |> list.sort(compare_bytes)
  |> list.fold([], fn(kept, next) {
    case kept {
      [previous, ..] if previous == next -> kept
      _ -> [next, ..kept]
    }
  })
  |> list.reverse
}

/// The byte string a signature covers: the RRSIG's data without the
/// signature, with the signer lowercased, followed by each record of the
/// RRset in canonical order as owner, type, class IN, the signature's
/// original TTL, data length and data (RFC 4034 section 3.1.8.1).
///
/// `rdata` is the RRset's data, one entry per record, in any order. A
/// wildcard expansion would need the owner rewritten to `*.` and the
/// rightmost labels, and the verifier refuses wildcards instead, so the
/// owner here is always the owner as it stands.
///
/// ## Examples
///
/// ```gleam
/// // For an RRSIG over one TXT record "x" at the root with original TTL 60,
/// // the tail of the result is
/// // <<0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, "x":utf8>>.
/// ```
pub fn signed_data(
  fields: RrsigFields,
  owner: Name,
  rdata: List(BitArray),
) -> BitArray {
  let prefix = wire.rrsig_prefix(fields, name_wire(fields.signer))
  let owner_wire = name_wire(owner)
  let records =
    rdata
    |> sort_rdata
    |> list.map(fn(data) {
      <<
        owner_wire:bits,
        fields.covered:size(16),
        wire.class_in:size(16),
        fields.original_ttl:size(32),
        bit_array.byte_size(data):size(16),
        data:bits,
      >>
    })

  bit_array.concat([prefix, ..records])
}

/// The key tag of a DNSKEY, from its data (RFC 4034 appendix B). It is a
/// 16-bit checksum, not an identifier: two keys can share one, so a
/// verifier uses it only to pick candidates.
///
/// ## Examples
///
/// ```gleam
/// assert canonical.key_tag(<<1, 1, 3, 8, 0, 0, 0, 0>>) == 0
/// ```
pub fn key_tag(dnskey_rdata: BitArray) -> Int {
  let sum = tag_sum(dnskey_rdata, 0, 0)
  int.bitwise_and(
    sum + int.bitwise_and(int.bitwise_shift_right(sum, 16), 0xffff),
    0xffff,
  )
}

/// The running sum of RFC 4034 appendix B: even-indexed octets are the
/// high half of a 16-bit word, odd-indexed the low half.
fn tag_sum(bytes: BitArray, index: Int, sum: Int) -> Int {
  case bytes {
    <<byte, rest:bytes>> ->
      case int.is_even(index) {
        True -> tag_sum(rest, index + 1, sum + byte * 256)
        False -> tag_sum(rest, index + 1, sum + byte)
      }
    _ -> sum
  }
}

/// The input of a DS digest: the DNSKEY's owner name in canonical wire
/// format followed by the DNSKEY data (RFC 4034 section 5.1.4). The
/// caller hashes it.
///
/// ## Examples
///
/// ```gleam
/// assert canonical.ds_digest_input(wire.root(), <<1>>) == <<0, 1>>
/// ```
pub fn ds_digest_input(owner: Name, dnskey_rdata: BitArray) -> BitArray {
  <<name_wire(owner):bits, dnskey_rdata:bits>>
}

/// Whether a 32-bit serial number is at or before another in RFC 1982
/// serial arithmetic. Signature times are such serial numbers, so a
/// signature made near 2106 compares correctly when the clock has wrapped.
/// A distance of exactly 2^31 is undefined by the RFC and is refused here
/// as not before.
///
/// ## Examples
///
/// ```gleam
/// assert canonical.serial_at_or_before(5, 5)
/// assert canonical.serial_at_or_before(4_294_967_295, 3)
/// assert !canonical.serial_at_or_before(3, 4_294_967_295)
/// ```
pub fn serial_at_or_before(first: Int, second: Int) -> Bool {
  // Masking to 32 bits is the modulus 2^32, and is total for negative
  // differences because Erlang integers use two's complement semantics.
  let distance = int.bitwise_and(second - first, 0xffffffff)

  distance < 2_147_483_648
}
