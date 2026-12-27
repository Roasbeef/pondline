//// The deterministic P-256 signer behind `sim/zone`, confined here by the
//// FFI rule (`docs/gleam-style.md` Part IV §4).
////
//// A pure alternative would be curve arithmetic written for a test zone.
//// OTP's `crypto` has the arithmetic, but its ECDSA signer draws a random
//// nonce, and a run must replay byte for byte. `sim_zone_ffi` says how the
//// nonce is fixed and why that is safe only for keys that protect nothing.

/// The 64-byte public key, `x` then `y`, of a 32-byte secret.
@external(erlang, "sim_zone_ffi", "p256_public")
pub fn p256_public(secret: BitArray) -> BitArray

/// The 64-byte ECDSA P-256 with SHA-256 signature, `r` then `s`. The same
/// secret and data always give the same signature.
@external(erlang, "sim_zone_ffi", "p256_sign")
pub fn p256_sign(secret: BitArray, data: BitArray) -> BitArray
