//// The shipped anchors against the root DNSKEY of a captured chain.
////
//// The digests in `core/dnssec/anchors` were copied from IANA's published
//// list. This recomputes each from the key itself (SHA-256 over the root
//// name and the DNSKEY data), so a transcription slip fails here.

import core/dnssec/anchors
import core/dnssec/canonical
import core/dnssec/support
import core/dnssec/wire
import gleam/list

pub fn each_anchor_is_the_digest_of_a_published_root_key_test() {
  let verifier = support.verifier()
  let keys =
    support.capture("torproject_org_rsa.chain").bytes
    |> support.records
    |> list.filter(fn(record) { support.is_data(record, wire.type_dnskey, ".") })
    |> list.map(fn(record) { wire.rdata_bytes(record.data) })

  list.each(anchors.root(), fn(anchor) {
    let assert Ok(key) =
      list.find(keys, fn(key) { canonical.key_tag(key) == anchor.key_tag })
    let digest = verifier.sha256(canonical.ds_digest_input(wire.root(), key))

    assert digest == anchor.digest
    assert anchor.algorithm == 8
    assert anchor.digest_type == 2
  })
}

pub fn there_are_exactly_two_anchors_test() {
  assert list.map(anchors.root(), fn(anchor) { anchor.key_tag })
    == [20_326, 38_696]
}
