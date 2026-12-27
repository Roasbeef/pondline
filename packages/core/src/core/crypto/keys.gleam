//// Typed keys: the layer that stops a P-521 agreement key being passed as a Schnorr
//// key and a secret key being printed.
////
//// `suite` is byte-level on purpose, so that a test can substitute a
//// deterministic one. This module wraps its bytes in distinct opaque types,
//// each constructed only through a function that checks the size, so a value
//// of type `P521Public` is always 66 bytes and never an ML-KEM key. Every
//// secret key is held as a `core/secret.Secret`, which keeps it out of logs
//// and crash reports; the bytes come out only through the `expose_*`
//// functions, and each call site of those is a place a reviewer should read.
////
//// The operations here (agreement, signing, encapsulation) are thin: they
//// call the suite and translate its `Error(Nil)` into the shared `Error`,
//// which carries no key material.
////
//// ## P-521 public keys
////
//// A public key is packed as libp521 and the encrypted rooms pack theirs
//// (ADR-020): 66 bytes, big-endian, with the parity of y in the top bit,
//// six zero bits, and the 521 bits of x. Not every such string is a point.
//// `core` has no curve arithmetic, so `p521_public` checks the size alone,
//// and `dh` is where a key that names no point is refused. That is early
//// enough: a public key has no other use than an agreement.
////
//// The shared secret is the x coordinate of the shared point. A key and its
//// negation, which differ only in the parity bit, therefore agree on the same
//// secret, so a protocol must authenticate the keys it used as well as the
//// secret. All of them here do: the handshake signs them, the ratchet has
//// them in its associated data, and the intro seal hashes them into its keys.
////
//// ## Hybrid signatures
////
//// Every authentication step in `CryptoProfileV1` is hybrid
//// (`docs/adr/005-hybrid-authentication.md`): a Schnorr signature and an
//// ML-DSA-65 signature over the same message, by the two signing keys of
//// one identity. `HybridSignature` holds the pair, and `hybrid_verify`
//// accepts it only when both halves verify, so forging one needs both
//// Schnorr and ML-DSA-65 broken. There is deliberately no function that
//// verifies one half alone: a caller cannot fall back to the classical
//// signature by choosing the wrong verifier.

import core/crypto/error.{
  type Error, KeyAgreementFailed, Malformed, PrimitiveFailed,
}
import core/crypto/suite.{type Suite}
import core/secret.{type Secret}
import gleam/bit_array
import gleam/result

/// The size of a P-521 public key (packed), of a secret key, and of the
/// shared secret.
pub const p521_bytes = 66

/// The size of a Schnorr key.
pub const schnorr_key_bytes = 32

/// The size of a Schnorr signature.
pub const schnorr_signature_bytes = 64

/// The size of an ML-KEM-1024 encapsulation key.
pub const kem_public_size = 1568

/// The size of an ML-KEM-1024 decapsulation key.
pub const kem_secret_size = 3168

/// The size of an ML-KEM-1024 ciphertext.
pub const kem_ciphertext_size = 1568

/// The size of the shared secret ML-KEM produces.
pub const kem_shared_secret_bytes = 32

/// The size of an ML-DSA-65 public key.
pub const mldsa_public_size = 1952

/// The size of an ML-DSA-65 secret key, in OpenSSL's expanded form.
pub const mldsa_secret_size = 4032

/// The size of an ML-DSA-65 signature.
pub const mldsa_signature_size = 3309

/// The size of a hybrid signature: the Schnorr signature (64) followed by
/// the ML-DSA-65 signature (3309).
pub const hybrid_signature_size = 3373

/// A P-521 public key for key agreement: exactly 66 bytes, packed.
pub opaque type P521Public {
  P521Public(bytes: BitArray)
}

/// A P-521 secret key for key agreement: exactly 66 bytes, held as a `Secret`.
pub opaque type P521Secret {
  P521Secret(secret: Secret)
}

/// A Schnorr public key: exactly 32 bytes.
pub opaque type SchnorrPublic {
  SchnorrPublic(bytes: BitArray)
}

/// A Schnorr secret key: exactly 32 bytes, held as a `Secret`.
pub opaque type SchnorrSecret {
  SchnorrSecret(secret: Secret)
}

/// A Schnorr signature: exactly 64 bytes.
pub opaque type Signature {
  Signature(bytes: BitArray)
}

/// An ML-KEM-1024 encapsulation key: exactly 1568 bytes.
pub opaque type KemPublic {
  KemPublic(bytes: BitArray)
}

/// An ML-KEM-1024 decapsulation key: exactly 3168 bytes, held as a `Secret`.
pub opaque type KemSecret {
  KemSecret(secret: Secret)
}

/// An ML-KEM-1024 ciphertext: exactly 1568 bytes.
pub opaque type KemCiphertext {
  KemCiphertext(bytes: BitArray)
}

/// An ML-DSA-65 public key: exactly 1952 bytes.
pub opaque type MldsaPublic {
  MldsaPublic(bytes: BitArray)
}

/// An ML-DSA-65 secret key: exactly 4032 bytes, held as a `Secret`.
pub opaque type MldsaSecret {
  MldsaSecret(secret: Secret)
}

/// A hybrid signature: a Schnorr signature and an ML-DSA-65 signature over
/// one message. Built only by `hybrid_sign` or by `hybrid_signature`, which
/// checks both sizes; neither half is reachable alone, so no caller can
/// verify one and skip the other.
pub opaque type HybridSignature {
  HybridSignature(classical: Signature, post_quantum: BitArray)
}

fn sized(bytes: BitArray, size: Int, what: String) -> Result(BitArray, Error) {
  case bit_array.byte_size(bytes) == size {
    True -> Ok(bytes)
    False -> Error(Malformed(what))
  }
}

/// A P-521 public key from 66 bytes. Only the size is checked; a key that
/// is no point of the curve fails in `dh`.
///
/// ## Examples
///
/// ```gleam
/// keys.p521_public(<<1, 2>>)
/// // -> Error(Malformed("p-521 public key"))
/// ```
pub fn p521_public(bytes: BitArray) -> Result(P521Public, Error) {
  sized(bytes, p521_bytes, "p-521 public key")
  |> result.map(P521Public)
}

/// The bytes of a P-521 public key.
///
/// ## Examples
///
/// ```gleam
/// keys.p521_public_bytes(public)
/// // -> <<_:528>>
/// ```
pub fn p521_public_bytes(key: P521Public) -> BitArray {
  key.bytes
}

/// A P-521 secret key from 66 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.p521_secret(<<1, 2>>)
/// // -> Error(Malformed("p-521 secret key"))
/// ```
pub fn p521_secret(bytes: BitArray) -> Result(P521Secret, Error) {
  sized(bytes, p521_bytes, "p-521 secret key")
  |> result.map(fn(valid) { P521Secret(secret.new(valid)) })
}

/// The bytes of a P-521 secret key. The caller is handling key material
/// and should say why.
///
/// ## Examples
///
/// ```gleam
/// keys.expose_p521_secret(key)
/// // -> <<_:528>>
/// ```
pub fn expose_p521_secret(key: P521Secret) -> BitArray {
  secret.expose(key.secret)
}

/// A Schnorr public key from 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.schnorr_public(<<1, 2>>)
/// // -> Error(Malformed("schnorr public key"))
/// ```
pub fn schnorr_public(bytes: BitArray) -> Result(SchnorrPublic, Error) {
  sized(bytes, schnorr_key_bytes, "schnorr public key")
  |> result.map(SchnorrPublic)
}

/// The bytes of a Schnorr public key.
///
/// ## Examples
///
/// ```gleam
/// keys.schnorr_public_bytes(public)
/// // -> <<_:256>>
/// ```
pub fn schnorr_public_bytes(key: SchnorrPublic) -> BitArray {
  key.bytes
}

/// A Schnorr secret key from 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.schnorr_secret(<<1, 2>>)
/// // -> Error(Malformed("schnorr secret key"))
/// ```
pub fn schnorr_secret(bytes: BitArray) -> Result(SchnorrSecret, Error) {
  sized(bytes, schnorr_key_bytes, "schnorr secret key")
  |> result.map(fn(valid) { SchnorrSecret(secret.new(valid)) })
}

/// The bytes of a Schnorr secret key. The caller is handling key material
/// and should say why.
///
/// ## Examples
///
/// ```gleam
/// keys.expose_schnorr_secret(key)
/// // -> <<_:256>>
/// ```
pub fn expose_schnorr_secret(key: SchnorrSecret) -> BitArray {
  secret.expose(key.secret)
}

/// A signature from 64 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.signature(<<1, 2>>)
/// // -> Error(Malformed("signature"))
/// ```
pub fn signature(bytes: BitArray) -> Result(Signature, Error) {
  sized(bytes, schnorr_signature_bytes, "signature")
  |> result.map(Signature)
}

/// The bytes of a signature.
///
/// ## Examples
///
/// ```gleam
/// keys.signature_bytes(signature)
/// // -> <<_:512>>
/// ```
pub fn signature_bytes(signature: Signature) -> BitArray {
  signature.bytes
}

/// An ML-KEM-1024 encapsulation key from 1568 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.kem_public(<<1, 2>>)
/// // -> Error(Malformed("ml-kem public key"))
/// ```
pub fn kem_public(bytes: BitArray) -> Result(KemPublic, Error) {
  sized(bytes, kem_public_size, "ml-kem public key")
  |> result.map(KemPublic)
}

/// The bytes of an ML-KEM-1024 encapsulation key.
///
/// ## Examples
///
/// ```gleam
/// keys.kem_public_bytes(public)
/// // -> <<_:12544>>
/// ```
pub fn kem_public_bytes(key: KemPublic) -> BitArray {
  key.bytes
}

/// An ML-KEM-1024 decapsulation key from 3168 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.kem_secret(<<1, 2>>)
/// // -> Error(Malformed("ml-kem secret key"))
/// ```
pub fn kem_secret(bytes: BitArray) -> Result(KemSecret, Error) {
  sized(bytes, kem_secret_size, "ml-kem secret key")
  |> result.map(fn(valid) { KemSecret(secret.new(valid)) })
}

/// The bytes of an ML-KEM-1024 decapsulation key. The caller is handling
/// key material and should say why.
///
/// ## Examples
///
/// ```gleam
/// keys.expose_kem_secret(key)
/// // -> <<_:25344>>
/// ```
pub fn expose_kem_secret(key: KemSecret) -> BitArray {
  secret.expose(key.secret)
}

/// An ML-KEM-1024 ciphertext from 1568 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.kem_ciphertext(<<1, 2>>)
/// // -> Error(Malformed("ml-kem ciphertext"))
/// ```
pub fn kem_ciphertext(bytes: BitArray) -> Result(KemCiphertext, Error) {
  sized(bytes, kem_ciphertext_size, "ml-kem ciphertext")
  |> result.map(KemCiphertext)
}

/// The bytes of an ML-KEM-1024 ciphertext.
///
/// ## Examples
///
/// ```gleam
/// keys.kem_ciphertext_bytes(ciphertext)
/// // -> <<_:12544>>
/// ```
pub fn kem_ciphertext_bytes(ciphertext: KemCiphertext) -> BitArray {
  ciphertext.bytes
}

/// An ML-DSA-65 public key from 1952 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.mldsa_public(<<1, 2>>)
/// // -> Error(Malformed("ml-dsa public key"))
/// ```
pub fn mldsa_public(bytes: BitArray) -> Result(MldsaPublic, Error) {
  sized(bytes, mldsa_public_size, "ml-dsa public key")
  |> result.map(MldsaPublic)
}

/// The bytes of an ML-DSA-65 public key.
///
/// ## Examples
///
/// ```gleam
/// keys.mldsa_public_bytes(public)
/// // -> <<_:15_616>>
/// ```
pub fn mldsa_public_bytes(key: MldsaPublic) -> BitArray {
  key.bytes
}

/// An ML-DSA-65 secret key from 4032 bytes.
///
/// ## Examples
///
/// ```gleam
/// keys.mldsa_secret(<<1, 2>>)
/// // -> Error(Malformed("ml-dsa secret key"))
/// ```
pub fn mldsa_secret(bytes: BitArray) -> Result(MldsaSecret, Error) {
  sized(bytes, mldsa_secret_size, "ml-dsa secret key")
  |> result.map(fn(valid) { MldsaSecret(secret.new(valid)) })
}

/// The bytes of an ML-DSA-65 secret key. The caller is handling key
/// material and should say why.
///
/// ## Examples
///
/// ```gleam
/// keys.expose_mldsa_secret(key)
/// // -> <<_:32_256>>
/// ```
pub fn expose_mldsa_secret(key: MldsaSecret) -> BitArray {
  secret.expose(key.secret)
}

/// A hybrid signature from its 3373-byte encoding: the Schnorr signature,
/// then the ML-DSA-65 signature.
///
/// ## Examples
///
/// ```gleam
/// keys.hybrid_signature(<<1, 2>>)
/// // -> Error(Malformed("hybrid signature"))
/// ```
pub fn hybrid_signature(bytes: BitArray) -> Result(HybridSignature, Error) {
  case bytes {
    <<
      classical:bytes-size(schnorr_signature_bytes),
      post_quantum:bytes-size(mldsa_signature_size),
    >> -> Ok(HybridSignature(Signature(classical), post_quantum))

    _ -> Error(Malformed("hybrid signature"))
  }
}

/// The encoding of a hybrid signature: the Schnorr signature (64 bytes)
/// followed by the ML-DSA-65 signature (3309 bytes).
///
/// ## Examples
///
/// ```gleam
/// keys.hybrid_signature_bytes(signature)
/// // -> <<_:26_984>>
/// ```
pub fn hybrid_signature_bytes(signature: HybridSignature) -> BitArray {
  <<signature.classical.bytes:bits, signature.post_quantum:bits>>
}

/// A fresh P-521 key pair from the suite, as `#(secret, public)`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(#(secret, public)) = keys.generate_p521(suite)
/// ```
pub fn generate_p521(suite: Suite) -> Result(#(P521Secret, P521Public), Error) {
  let #(secret_bytes, public_bytes) = suite.p521_keypair()
  use secret <- result.try(p521_secret(secret_bytes))
  use public <- result.try(p521_public(public_bytes))
  Ok(#(secret, public))
}

/// A fresh Schnorr key pair from the suite, as `#(secret, public)`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(#(secret, public)) = keys.generate_schnorr(suite)
/// ```
pub fn generate_schnorr(
  suite: Suite,
) -> Result(#(SchnorrSecret, SchnorrPublic), Error) {
  let #(secret_bytes, public_bytes) = suite.schnorr_keypair()
  use secret <- result.try(schnorr_secret(secret_bytes))
  use public <- result.try(schnorr_public(public_bytes))
  Ok(#(secret, public))
}

/// A fresh ML-KEM-1024 key pair from the suite, as `#(secret, public)`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(#(secret, public)) = keys.generate_kem(suite)
/// ```
pub fn generate_kem(suite: Suite) -> Result(#(KemSecret, KemPublic), Error) {
  let #(secret_bytes, public_bytes) = suite.kem_keypair()
  use secret <- result.try(kem_secret(secret_bytes))
  use public <- result.try(kem_public(public_bytes))
  Ok(#(secret, public))
}

/// A fresh ML-DSA-65 key pair from the suite, as `#(secret, public)`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(#(secret, public)) = keys.generate_mldsa(suite)
/// ```
pub fn generate_mldsa(
  suite: Suite,
) -> Result(#(MldsaSecret, MldsaPublic), Error) {
  let #(secret_bytes, public_bytes) = suite.mldsa_keypair()
  use secret <- result.try(mldsa_secret(secret_bytes))
  use public <- result.try(mldsa_public(public_bytes))

  Ok(#(secret, public))
}

/// The P-521 shared secret of `secret` and `public`: the x coordinate of the
/// shared point, 66 bytes. A public key that is no point of the curve, or not
/// in its one packed form, is `KeyAgreementFailed`.
///
/// ## Examples
///
/// ```gleam
/// keys.dh(suite, alice_secret, bob_public)
/// // == keys.dh(suite, bob_secret, alice_public)
/// ```
pub fn dh(
  suite: Suite,
  secret: P521Secret,
  public: P521Public,
) -> Result(BitArray, Error) {
  // The secret key is the input of the agreement and goes no further.
  suite.p521_agree(expose_p521_secret(secret), public.bytes)
  |> result.replace_error(KeyAgreementFailed)
}

/// A Schnorr signature over `message`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(sig) = keys.sign(suite, secret, <<"m">>)
/// ```
fn sign(
  suite: Suite,
  secret: SchnorrSecret,
  message: BitArray,
) -> Result(Signature, Error) {
  // The secret key is the input of the signature and goes no further.
  use bytes <- result.try(
    suite.schnorr_sign(expose_schnorr_secret(secret), message)
    |> result.replace_error(PrimitiveFailed),
  )

  signature(bytes)
}

/// Whether `signature` is a valid Schnorr signature over `message` by
/// `public`. Private on purpose: the only verifier a caller can reach is
/// `hybrid_verify`, so no code path can accept the classical half alone.
///
/// ## Examples
///
/// ```gleam
/// keys.verify(suite, public, <<"m">>, sig)
/// // -> True
/// ```
fn verify(
  suite: Suite,
  public: SchnorrPublic,
  message: BitArray,
  signature: Signature,
) -> Bool {
  suite.schnorr_verify(public.bytes, message, signature.bytes)
}

/// A hybrid signature over `message`: Schnorr under `classical` and
/// ML-DSA-65 under `post_quantum`, both over the same bytes. The message
/// is expected to begin with a domain-separation label, which is what
/// keeps a signature made for one purpose from verifying for another.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(signature) =
///   keys.hybrid_sign(suite, schnorr_secret, mldsa_secret, <<"m">>)
/// ```
pub fn hybrid_sign(
  suite: Suite,
  classical: SchnorrSecret,
  post_quantum: MldsaSecret,
  message: BitArray,
) -> Result(HybridSignature, Error) {
  use classical_signature <- result.try(sign(suite, classical, message))

  // The secret key is the input of the signature and goes no further.
  use post_quantum_signature <- result.try(
    suite.mldsa_sign(expose_mldsa_secret(post_quantum), message)
    |> result.replace_error(PrimitiveFailed),
  )
  use post_quantum_signature <- result.try(sized(
    post_quantum_signature,
    mldsa_signature_size,
    "ml-dsa signature",
  ))

  Ok(HybridSignature(classical_signature, post_quantum_signature))
}

/// Whether `signature` is a valid hybrid signature over `message` by the
/// two public keys: true only when the Schnorr half verifies under
/// `classical` and the ML-DSA-65 half under `post_quantum`. A signature
/// whose classical half alone is valid is refused, which is the whole
/// point of the pair.
///
/// ## Examples
///
/// ```gleam
/// keys.hybrid_verify(suite, schnorr_public, mldsa_public, <<"m">>, sig)
/// // -> True
/// ```
pub fn hybrid_verify(
  suite: Suite,
  classical: SchnorrPublic,
  post_quantum: MldsaPublic,
  message: BitArray,
  signature: HybridSignature,
) -> Bool {
  verify(suite, classical, message, signature.classical)
  && suite.mldsa_verify(post_quantum.bytes, message, signature.post_quantum)
}

/// Encapsulates a fresh shared secret to `public`, returning
/// `#(shared_secret, ciphertext)`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(#(shared, ciphertext)) = keys.kem_encapsulate(suite, public)
/// ```
pub fn kem_encapsulate(
  suite: Suite,
  public: KemPublic,
) -> Result(#(BitArray, KemCiphertext), Error) {
  use #(shared, ciphertext_bytes) <- result.try(
    suite.kem_encapsulate(public.bytes)
    |> result.replace_error(PrimitiveFailed),
  )
  use shared <- result.try(sized(
    shared,
    kem_shared_secret_bytes,
    "ml-kem shared secret",
  ))
  use ciphertext <- result.try(kem_ciphertext(ciphertext_bytes))

  Ok(#(shared, ciphertext))
}

/// Recovers the shared secret from a ciphertext. ML-KEM rejects implicitly,
/// so a forged ciphertext yields an unrelated secret rather than an error;
/// whatever the secret keys must therefore fail to authenticate.
///
/// ## Examples
///
/// ```gleam
/// keys.kem_decapsulate(suite, secret, ciphertext)
/// // -> Ok(shared)
/// ```
pub fn kem_decapsulate(
  suite: Suite,
  secret: KemSecret,
  ciphertext: KemCiphertext,
) -> Result(BitArray, Error) {
  // The secret key is the input of the decapsulation and goes no further.
  use shared <- result.try(
    suite.kem_decapsulate(expose_kem_secret(secret), ciphertext.bytes)
    |> result.replace_error(PrimitiveFailed),
  )

  sized(shared, kem_shared_secret_bytes, "ml-kem shared secret")
}
