//// The foreign bindings behind `primitives`, confined here by the FFI rule
//// (`docs/gleam-style.md` Part IV §4).
////
//// No pure alternative exists for any of these: X25519, P-521, ML-KEM,
//// ML-DSA, ChaCha20-Poly1305 and HMAC must come from a reviewed
//// constant-time implementation, and on the BEAM that is OTP's `crypto`
//// application over OpenSSL. `crypto` has no Schnorr signature, so that one
//// comes from libsecp256k1 through the package's own NIF (ADR-021). Each
//// binding goes through `primitives_ffi`, which catches every exception so
//// that no error, and with it no key material, reaches a crash report.

/// `crypto:strong_rand_bytes/1`, the OS CSPRNG.
@external(erlang, "primitives_ffi", "random_bytes")
pub fn random_bytes(count: Int) -> BitArray

/// `crypto:hash(sha256, _)`.
@external(erlang, "primitives_ffi", "sha256")
pub fn sha256(data: BitArray) -> BitArray

/// `crypto:hash(sha512, _)`.
@external(erlang, "primitives_ffi", "sha512")
pub fn sha512(data: BitArray) -> BitArray

/// `crypto:mac(hmac, sha256, _, _)`.
@external(erlang, "primitives_ffi", "hmac_sha256")
pub fn hmac_sha256(key: BitArray, data: BitArray) -> BitArray

/// `crypto:hash_equals/2`, false on a length mismatch.
@external(erlang, "primitives_ffi", "equal")
pub fn equal(left: BitArray, right: BitArray) -> Bool

/// `crypto:generate_key(ecdh, x25519)`, returned secret first.
@external(erlang, "primitives_ffi", "x25519_keypair")
pub fn x25519_keypair() -> #(BitArray, BitArray)

/// `crypto:generate_key(ecdh, x25519, Secret)`.
@external(erlang, "primitives_ffi", "x25519_public")
pub fn x25519_public(secret: BitArray) -> Result(BitArray, Nil)

/// `crypto:compute_key(ecdh, Public, Secret, x25519)`.
@external(erlang, "primitives_ffi", "x25519")
pub fn x25519(secret: BitArray, public: BitArray) -> Result(BitArray, Nil)

/// `crypto:generate_key(ecdh, secp521r1)`, returned secret first, the
/// public key packed into 66 bytes.
@external(erlang, "primitives_ffi", "p521_keypair")
pub fn p521_keypair() -> #(BitArray, BitArray)

/// `crypto:generate_key(ecdh, secp521r1, Secret)`, packed the same way.
@external(erlang, "primitives_ffi", "p521_public")
pub fn p521_public(secret: BitArray) -> Result(BitArray, Nil)

/// `crypto:compute_key(ecdh, Public, Secret, secp521r1)` on a packed key.
@external(erlang, "primitives_ffi", "p521_agree")
pub fn p521_agree(secret: BitArray, public: BitArray) -> Result(BitArray, Nil)

/// BIP 340 `PubKey`: the 32-byte x-only public key of a secret.
@external(erlang, "primitives_ffi", "schnorr_public")
pub fn schnorr_public(secret: BitArray) -> Result(BitArray, Nil)

/// BIP 340 `Sign`, with the 32 bytes of auxiliary randomness given.
@external(erlang, "primitives_ffi", "schnorr_sign")
pub fn schnorr_sign(
  secret: BitArray,
  message: BitArray,
  aux: BitArray,
) -> Result(BitArray, Nil)

/// BIP 340 `Verify`.
@external(erlang, "primitives_ffi", "schnorr_verify")
pub fn schnorr_verify(
  public: BitArray,
  message: BitArray,
  signature: BitArray,
) -> Bool

/// `crypto:generate_key(mlkem1024, [])`, returned secret first.
@external(erlang, "primitives_ffi", "mlkem1024_keypair")
pub fn mlkem1024_keypair() -> #(BitArray, BitArray)

/// `crypto:encapsulate_key(mlkem1024, Public)`: `#(secret, ciphertext)`.
@external(erlang, "primitives_ffi", "mlkem1024_encapsulate")
pub fn mlkem1024_encapsulate(
  public: BitArray,
) -> Result(#(BitArray, BitArray), Nil)

/// `crypto:decapsulate_key(mlkem1024, Secret, Ciphertext)`.
@external(erlang, "primitives_ffi", "mlkem1024_decapsulate")
pub fn mlkem1024_decapsulate(
  secret: BitArray,
  ciphertext: BitArray,
) -> Result(BitArray, Nil)

/// `crypto:generate_key(mldsa65, [])`, returned secret first.
@external(erlang, "primitives_ffi", "mldsa65_keypair")
pub fn mldsa65_keypair() -> #(BitArray, BitArray)

/// `crypto:sign(mldsa65, none, Message, Secret)`.
@external(erlang, "primitives_ffi", "mldsa65_sign")
pub fn mldsa65_sign(
  secret: BitArray,
  message: BitArray,
) -> Result(BitArray, Nil)

/// `crypto:verify(mldsa65, none, Message, Signature, Public)`.
@external(erlang, "primitives_ffi", "mldsa65_verify")
pub fn mldsa65_verify(
  public: BitArray,
  message: BitArray,
  signature: BitArray,
) -> Bool

/// `crypto:crypto_one_time_aead(chacha20_poly1305, ..., true)`, tag appended.
@external(erlang, "primitives_ffi", "aead_seal")
pub fn aead_seal(
  key: BitArray,
  nonce: BitArray,
  aad: BitArray,
  plaintext: BitArray,
) -> Result(BitArray, Nil)

/// `crypto:crypto_one_time_aead(chacha20_poly1305, ..., false)`.
@external(erlang, "primitives_ffi", "aead_open")
pub fn aead_open(
  key: BitArray,
  nonce: BitArray,
  aad: BitArray,
  sealed: BitArray,
) -> Result(BitArray, Nil)

/// `crypto:info_lib/0`'s first entry, the linked OpenSSL version string.
@external(erlang, "primitives_ffi", "openssl_version")
pub fn openssl_version() -> String
