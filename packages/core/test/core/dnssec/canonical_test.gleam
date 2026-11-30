//// The canonical forms of RFC 4034 section 6, against hand-computed bytes
//// and against the key tags of the real root keys.

import core/dnssec/canonical
import core/dnssec/support
import core/dnssec/wire
import gleam/list
import gleam/order

pub fn lowercase_folds_only_ascii_letters_test() {
  assert canonical.lowercase(<<"AZaz@[`{":utf8>>) == <<"azaz@[`{":utf8>>
  assert canonical.lowercase(<<0xc3, 0x89>>) == <<0xc3, 0x89>>
}

pub fn canonical_names_ignore_case_test() {
  assert canonical.name_wire(support.name("Example.COM"))
    == canonical.name_wire(support.name("example.com."))
}

pub fn comparison_is_by_octets_with_prefix_first_test() {
  assert canonical.compare_bytes(<<1>>, <<1, 0>>) == order.Lt
  assert canonical.compare_bytes(<<2>>, <<1, 255>>) == order.Gt
  assert canonical.compare_bytes(<<9, 9>>, <<9, 9>>) == order.Eq
  assert canonical.compare_bytes(<<>>, <<0>>) == order.Lt
  assert canonical.compare_bytes(<<128>>, <<127>>) == order.Gt
}

pub fn sorting_orders_and_drops_duplicates_test() {
  assert canonical.sort_rdata([<<3>>, <<1, 5>>, <<1>>, <<3>>, <<1, 5>>])
    == [<<1>>, <<1, 5>>, <<3>>]
}

/// The whole of the signed data for one tiny RRset, written out by hand
/// from RFC 4034 section 3.1.8.1: the RRSIG data without the signature
/// (the signer lowercased), then each record with the original TTL, in
/// canonical order.
pub fn signed_data_is_laid_out_as_the_rfc_says_test() {
  let fields =
    wire.RrsigFields(
      covered: 16,
      algorithm: 15,
      labels: 1,
      original_ttl: 300,
      expiration: 2000,
      inception: 1000,
      key_tag: 7,
      signer: support.name("EX"),
      signature: <<9, 9>>,
    )
  let owner = support.name("Ex")

  assert canonical.signed_data(fields, owner, [<<1, 66>>, <<1, 65>>])
    == <<
      0, 16, 15, 1, 0, 0, 1, 44, 0, 0, 7, 208, 0, 0, 3, 232, 0, 7, 2, 101, 120,
      0, 2, 101, 120, 0, 0, 16, 0, 1, 0, 0, 1, 44, 0, 2, 1, 65, 2, 101, 120, 0,
      0, 16, 0, 1, 0, 0, 1, 44, 0, 2, 1, 66,
    >>
}

pub fn serial_arithmetic_wraps_test() {
  assert canonical.serial_at_or_before(5, 5)
  assert canonical.serial_at_or_before(5, 6)
  assert !canonical.serial_at_or_before(6, 5)
  assert canonical.serial_at_or_before(4_294_967_295, 3)
  assert !canonical.serial_at_or_before(3, 4_294_967_295)
  assert !canonical.serial_at_or_before(0, 2_147_483_648)
}

pub fn ancestry_compares_labels_from_the_right_test() {
  let zone = support.name("EXAMPLE.com")
  let name = support.name("a.example.com")

  assert canonical.is_ancestor_or_self(zone, name)
  assert canonical.is_ancestor_or_self(zone, zone)
  assert canonical.is_ancestor_or_self(wire.root(), name)
  assert !canonical.is_ancestor_or_self(name, zone)
  assert !canonical.is_ancestor_or_self(support.name("ample.com"), name)
}

/// RFC 4034 appendix B against real keys: the tags IANA publishes for the
/// two root KSKs, computed from the DNSKEY records of a captured chain.
pub fn root_key_tags_match_the_published_ones_test() {
  let tags =
    support.capture("torproject_org_rsa.chain").bytes
    |> support.records
    |> list.filter(fn(record) { support.is_data(record, wire.type_dnskey, ".") })
    |> list.map(fn(record) { canonical.key_tag(wire.rdata_bytes(record.data)) })

  assert list.contains(tags, 20_326)
  assert list.contains(tags, 38_696)
}
