//// The DNSSEC root trust anchors the release ships (ADR-017, "The
//// verifier's algorithms"): the DS records of the root zone's key-signing
//// keys.
////
//// A chain proves nothing until it reaches a key the verifier already
//// trusts, and the root zone's KSKs are the only such keys Pondline has.
//// They are held as DS records (a key tag, an algorithm, a digest type and
//// the digest of the key) and not as the keys themselves, so the check is
//// the same digest comparison every other zone cut gets: the root DNSKEY
//// RRset a chain carries must contain a key whose digest equals an anchor.
////
//// There are two anchors because the root zone is mid-rollover. KSK-2017
//// (key tag 20326) is still published, and KSK-2024 (38696) took over
//// signing in October 2026, so a chain captured today is signed by 38696
//// alone while one captured last year is signed by 20326. A rollover to a
//// third key needs a release that carries its DS here; nothing fetches
//// an anchor at run time (RFC 5011 automated updates are deliberately not
//// implemented, because a verifier that moves its own anchor on the word of
//// a chain is trusting the chain).
////
//// The digests are the SHA-256 digests IANA publishes at
//// `https://data.iana.org/root-anchors/root-anchors.xml`, copied on
//// 2026-11-29. `anchors_test` recomputes each from the root DNSKEY in a
//// captured chain, so a transcription error here cannot pass the suite.
//// The retired KSK-2010 (19036) is deliberately absent.

/// A trust anchor in DS form (RFC 4034 section 5.1). The anchored zone is
/// always the root, so the owner name is not stored.
pub type Anchor {
  Anchor(
    /// The key tag of the anchored DNSKEY.
    key_tag: Int,
    /// The anchored key's algorithm number.
    algorithm: Int,
    /// The digest algorithm: 2 is SHA-256, 4 is SHA-384.
    digest_type: Int,
    /// The digest of the root name and the DNSKEY data.
    digest: BitArray,
  )
}

/// KSK-2017, key tag 20326, RSA/SHA-256, digest SHA-256.
pub const ksk_2017: Anchor =
  Anchor(
    20_326,
    8,
    2,
    <<
      0xe0,
      0x6d,
      0x44,
      0xb8,
      0x0b,
      0x8f,
      0x1d,
      0x39,
      0xa9,
      0x5c,
      0x0b,
      0x0d,
      0x7c,
      0x65,
      0xd0,
      0x84,
      0x58,
      0xe8,
      0x80,
      0x40,
      0x9b,
      0xbc,
      0x68,
      0x34,
      0x57,
      0x10,
      0x42,
      0x37,
      0xc7,
      0xf8,
      0xec,
      0x8d,
    >>,
  )

/// KSK-2024, key tag 38696, RSA/SHA-256, digest SHA-256.
pub const ksk_2024: Anchor =
  Anchor(
    38_696,
    8,
    2,
    <<
      0x68,
      0x3d,
      0x2d,
      0x0a,
      0xcb,
      0x8c,
      0x9b,
      0x71,
      0x2a,
      0x19,
      0x48,
      0xb2,
      0x7f,
      0x74,
      0x12,
      0x19,
      0x29,
      0x8d,
      0x0a,
      0x45,
      0x0d,
      0x61,
      0x2c,
      0x48,
      0x3a,
      0xf4,
      0x44,
      0xa4,
      0xc0,
      0xfb,
      0x2b,
      0x16,
    >>,
  )

/// Every root anchor this release trusts.
///
/// ## Examples
///
/// ```gleam
/// assert list.map(anchors.root(), fn(anchor) { anchor.key_tag })
///   == [20326, 38696]
/// ```
pub fn root() -> List(Anchor) {
  [ksk_2017, ksk_2024]
}
