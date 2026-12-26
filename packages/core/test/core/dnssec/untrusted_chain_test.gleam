//// The chain that the release smoke test expects to be refused.
////
//// `scripts/release-smoke.sh` gives a packaged daemon
//// `scripts/smoke/untrusted.chain` and expects it to be refused. That
//// proves something only if the root is all that is wrong with the chain. A
//// chain that was malformed, expired or for another name would be refused
//// by a release that trusted every root. These tests check that each part
//// is valid, and that the root is the only thing the release's anchors
//// refuse. `scripts/smoke/untrusted_chain.py` makes the chain and shares no
//// code with the verifier.

import core/dnssec/anchors.{type Anchor, Anchor}
import core/dnssec/canonical
import core/dnssec/chain.{AnchorMismatch}
import core/dnssec/support
import core/dnssec/wire
import core/name_record
import core/time.{Instant}
import gleam/list

/// The first and last seconds the chain's signatures are valid. They are
/// 2026-01-01 and 2056-01-01.
const inception = 1_767_225_600

const expiration = 2_713_910_400

fn chain_bytes() -> BitArray {
  support.file("../../scripts/smoke/untrusted.chain")
}

/// The name the smoke test asks for.
fn owner() -> String {
  let assert Ok(name) = name_record.parse_name("smoke@example.com")
  name_record.owner_name(name)
}

/// An anchor for the chain's own root key, worked out from that key.
fn own_anchor() -> Anchor {
  let assert Ok(root) =
    support.records(chain_bytes())
    |> list.find(support.is_data(_, wire.type_dnskey, "."))
  let key = wire.rdata_bytes(root.data)

  Anchor(
    key_tag: canonical.key_tag(key),
    algorithm: 15,
    digest_type: 2,
    digest: support.verifier().sha256(canonical.ds_digest_input(
      wire.root(),
      key,
    )),
  )
}

fn verify(
  anchors: List(Anchor),
  at: Int,
) -> Result(List(BitArray), chain.ChainError) {
  chain.verify(support.verifier(), anchors, chain_bytes(), owner(), Instant(at))
}

/// With its own root trusted, the chain is valid for its whole window and
/// gives a usable record.
pub fn only_its_root_is_wrong_test() {
  list.each([inception, expiration], fn(at) {
    let assert Ok(strings) = verify([own_anchor()], at)
    let assert Ok(_) = name_record.from_txt_strings(strings)
  })
}

/// The release's anchors refuse it because of the root, at both ends of the
/// same window.
pub fn the_release_refuses_its_root_test() {
  list.each([inception, expiration], fn(at) {
    assert verify(anchors.root(), at) == Error(AnchorMismatch)
  })
}
