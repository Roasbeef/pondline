//// The production `Verifier` for the DNSSEC chain verifier in `core`
//// (`core/dnssec/chain`), built over OTP's `crypto`.
////
//// `core` is pure and holds no foreign code, so the signature checks it
//// needs arrive as a record of functions, the way `core/crypto/suite.Suite`
//// carries the protocol's keys. This module is where that record is made.
//// Four of its five functions are direct calls: SHA-256 is the package's
//// existing primitive (`primitives.sha256`), and RSA, Ed25519 and SHA-384 go
//// through one shim each. The fifth, ECDSA, needs a translation, which is
//// the only logic here.
////
//// Ed25519 is here because the owner of a zone chooses its algorithm, not
//// Pondline (RFC 8080). It is checked and never used to sign, and no
//// Pondline identity has such a key (ADR-021).
////
//// DNSSEC writes an ECDSA signature as the 64 octets `r || s` (RFC 6605
//// section 4) and a public key as `x || y` (section 4). OpenSSL, and so
//// `crypto:verify/5`, wants the signature as a DER `SEQUENCE { INTEGER r,
//// INTEGER s }` and the key as an uncompressed SEC1 point `0x04 || x || y`.
//// `der_signature` and `point` make those, and the DER is built canonically
//// (minimal-length integers, a zero octet only where the top bit would
//// read as a sign), so a signature that differs from the canonical encoding
//// of the same `(r, s)` cannot be produced from 64 raw octets: the raw
//// form has exactly one DER image.
////
//// Every verification returns `False` for any malformed input, including a
//// key not on the curve and a wrong-sized signature; the shim catches what
//// OpenSSL raises.

import core/dnssec/chain.{type Verifier, Verifier}
import gleam/bit_array
import primitives
import primitives/internal/ffi_dnssec

/// The verifier the daemon passes to `chain.verify`.
///
/// ## Examples
///
/// ```gleam
/// let verifier = dnssec_verifier.new()
/// assert verifier.sha256(<<>>) == primitives.sha256(<<>>)
/// ```
pub fn new() -> Verifier {
  Verifier(
    rsa_sha256_verify: ffi_dnssec.rsa_sha256_verify,
    ecdsa_p256_sha256_verify: ecdsa_p256_sha256_verify,
    ed25519_verify: ffi_dnssec.ed25519_verify,
    sha256: primitives.sha256,
    sha384: ffi_dnssec.sha384,
  )
}

/// ECDSA P-256 with SHA-256 over DNSSEC's raw encodings: a 64-octet key
/// `x || y`, the signed data, and a 64-octet signature `r || s`. Any other
/// size is `False`.
///
/// ## Examples
///
/// ```gleam
/// assert !dnssec_verifier.ecdsa_p256_sha256_verify(<<0:512>>, <<>>, <<0:512>>)
/// ```
pub fn ecdsa_p256_sha256_verify(
  public_key: BitArray,
  data: BitArray,
  signature: BitArray,
) -> Bool {
  case public_key, signature {
    <<xy:bytes-size(64)>>, <<r:bytes-size(32), s:bytes-size(32)>> ->
      ffi_dnssec.ecdsa_p256_sha256_verify(
        <<4, xy:bits>>,
        data,
        der_signature(r, s),
      )
    _, _ -> False
  }
}

/// The DER `SEQUENCE { INTEGER r, INTEGER s }` of two 32-octet unsigned
/// values (RFC 3279 section 2.2.3). The body is at most 70 octets, so
/// every length fits in one octet.
///
/// ## Examples
///
/// ```gleam
/// assert dnssec_verifier.der_signature(<<1:256>>, <<2:256>>)
///   == <<0x30, 6, 2, 1, 1, 2, 1, 2>>
/// ```
pub fn der_signature(r: BitArray, s: BitArray) -> BitArray {
  let body = bit_array.concat([der_integer(r), der_integer(s)])

  <<0x30, bit_array.byte_size(body):size(8), body:bits>>
}

/// One unsigned big-endian value as a DER INTEGER: leading zero octets
/// stripped down to a single octet at least, and a zero octet put back in
/// front when the first octet would otherwise read as a negative sign.
fn der_integer(value: BitArray) -> BitArray {
  let minimal = strip_zeros(value)

  // A set top bit would read as a negative number, so a zero octet goes
  // in front of it.
  let content = case minimal {
    <<first, _:bytes>> if first >= 0x80 -> <<0, minimal:bits>>
    _ -> minimal
  }

  <<2, bit_array.byte_size(content):size(8), content:bits>>
}

/// Drops leading zero octets, leaving one if the value is all zeros.
fn strip_zeros(value: BitArray) -> BitArray {
  case value {
    <<0, rest:bytes>> if rest != <<>> -> strip_zeros(rest)
    _ -> value
  }
}
