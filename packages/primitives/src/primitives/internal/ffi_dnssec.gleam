//// The foreign bindings behind `primitives/dnssec_verifier`, confined here
//// by the FFI rule (`docs/gleam-style.md` Part IV §4).
////
//// No pure alternative exists: RSA, ECDSA, Ed25519 and SHA-384 must
//// come from a reviewed implementation, and on the BEAM that is OTP's
//// `crypto` over OpenSSL. `primitives_ffi` already holds the package's
//// other bindings, but it is a flat module for the protocol's own
//// primitives; these four serve the DNSSEC verifier alone and carry their
//// own shim, `primitives_dnssec_ffi`, which turns every exception into
//// `False` so that a malformed key from a chain cannot crash the caller.

/// `crypto:verify(rsa, sha256, Data, Signature, [E, N])` with `E` and `N`
/// given as big-endian octets.
@external(erlang, "primitives_dnssec_ffi", "rsa_sha256_verify")
pub fn rsa_sha256_verify(
  exponent: BitArray,
  modulus: BitArray,
  data: BitArray,
  signature: BitArray,
) -> Bool

/// `crypto:verify(ecdsa, sha256, Data, DerSignature, [Point, secp256r1])`
/// with the point as `0x04 || x || y`.
@external(erlang, "primitives_dnssec_ffi", "ecdsa_p256_sha256_verify")
pub fn ecdsa_p256_sha256_verify(
  point: BitArray,
  data: BitArray,
  der_signature: BitArray,
) -> Bool

/// `crypto:verify(eddsa, none, Data, Signature, [Public, ed25519])`.
@external(erlang, "primitives_dnssec_ffi", "ed25519_verify")
pub fn ed25519_verify(
  public: BitArray,
  data: BitArray,
  signature: BitArray,
) -> Bool

/// `crypto:hash(sha384, _)`.
@external(erlang, "primitives_dnssec_ffi", "sha384")
pub fn sha384(data: BitArray) -> BitArray
