//// The wire decoder: what it refuses, and that decode and encode are
//// inverse on every captured chain.

import core/dnssec/support
import core/dnssec/wire
import gleam/bit_array
import gleam/list

const root_txt: BitArray = <<0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 120>>

fn decoded(bytes: BitArray) {
  wire.decode(bytes)
}

pub fn captured_chains_round_trip_test() {
  list.each(
    [
      "torproject_org_rsa.chain", "cloudflare_com_ecdsa.chain",
      "ietf_org_mixed.chain", "ed25519_nl_zone.chain",
    ],
    fn(file) {
      let bytes = support.capture(file).bytes

      assert wire.encode(support.records(bytes)) == bytes
    },
  )
}

pub fn a_minimal_record_decodes_test() {
  assert decoded(root_txt)
    == Ok([wire.Record(wire.root(), 60, wire.Txt([<<"x":utf8>>]))])
}

pub fn an_empty_chain_is_no_records_test() {
  assert decoded(<<>>) == Ok([])
}

pub fn a_compression_pointer_is_refused_test() {
  assert decoded(<<0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 120>>)
    == Error(wire.NameCompressed)
}

pub fn a_reserved_label_type_is_refused_test() {
  assert decoded(<<0x40, 1, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 120>>)
    == Error(wire.LabelTypeReserved)
}

pub fn a_truncated_record_is_refused_test() {
  let assert Ok(shorter) =
    bit_array.slice(root_txt, 0, bit_array.byte_size(root_txt) - 1)

  assert decoded(shorter) == Error(wire.Truncated)
}

pub fn a_class_other_than_in_is_refused_test() {
  assert decoded(<<0, 0, 16, 0, 3, 0, 0, 0, 60, 0, 2, 1, 120>>)
    == Error(wire.ClassNotIn)
}

pub fn an_unmodelled_type_is_refused_test() {
  // An A record: legal DNS, not part of any chain the verifier accepts.
  assert decoded(<<0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4>>)
    == Error(wire.TypeUnsupported)
}

pub fn txt_must_hold_a_string_test() {
  assert decoded(<<0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 0>>)
    == Error(wire.TxtMalformed)
}

pub fn a_txt_string_may_not_overrun_its_data_test() {
  assert decoded(<<0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 5, 120>>)
    == Error(wire.TxtMalformed)
}

pub fn a_short_dnskey_is_refused_test() {
  assert decoded(<<0, 0, 48, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, 3, 15>>)
    == Error(wire.DnskeyMalformed)
}

pub fn a_ds_without_a_digest_is_refused_test() {
  assert decoded(<<0, 0, 43, 0, 1, 0, 0, 0, 60, 0, 4, 0, 1, 15, 2>>)
    == Error(wire.DsMalformed)
}

pub fn an_rrsig_without_a_signature_is_refused_test() {
  let fixed = <<
    0:size(16),
    15,
    0,
    0:size(32),
    0:size(32),
    0:size(32),
    0:size(16),
    0,
  >>

  assert decoded(<<0, 0, 46, 0, 1, 0, 0, 0, 60, 0, 19, fixed:bits>>)
    == Error(wire.RrsigMalformed)
}

pub fn an_unprintable_label_is_refused_test() {
  assert decoded(<<1, 32, 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 120>>)
    == Error(wire.NameInvalid)
}

pub fn a_name_over_255_octets_is_refused_test() {
  let label = <<63, 97:size(504)>>
  let name = bit_array.concat([label, label, label, label, <<0>>])

  assert decoded(<<name:bits, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, 120>>)
    == Error(wire.NameInvalid)
}

/// The limit is on length, not content: a chain of exactly the limit is
/// read (and here fails on its class), one byte over is refused unread.
pub fn the_size_limit_is_exact_test() {
  assert decoded(<<0:size(32_768 * 8)>>) == Error(wire.ClassNotIn)
  assert decoded(<<0:size(32_769 * 8)>>) == Error(wire.TooLarge)
}

pub fn text_names_parse_one_way_test() {
  assert wire.parse_name("a.b.") == wire.parse_name("a.b")
  assert wire.parse_name(".") == Ok(wire.root())
  assert wire.parse_name("a..b") == Error(wire.NameInvalid)
  assert wire.parse_name("a\\.b") == Error(wire.NameInvalid)
  assert wire.parse_name("a b") == Error(wire.NameInvalid)
}
