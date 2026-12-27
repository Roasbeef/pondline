//// The intro key: the long-term hybrid key a named daemon publishes so a
//// stranger can seal a ticket to it (ADR-017, crypto profile §13).
////
//// A name resolves to a place to ask for pairing, and the asking must not
//// reintroduce a prekey directory (spec §4.1). So the named daemon holds
//// one static hybrid key per name, a P-521 pair and an ML-KEM-1024 pair,
//// and a requester seals to it with `core/intro_seal`. The key is used only
//// to open requests: it enters no session key and signs nothing, so its
//// compromise exposes the requests an attacker also obtains and nothing
//// else (ADR-017, Security analysis).
////
//// ## Two types, because the halves differ
////
//// The **document**, `IntroKey`, is public. It is what the mailbox serves
//// to anyone who calls `GetIntroKey`, and it is checked against the hash in
//// the verified name record, which is why the record can carry a 32-byte
//// hash instead of 1635 bytes of key:
////
//// ```text
//// IntroKey = 0x01 || p521_public (66) || mlkem1024_ek (1568)     1635 bytes
//// key_hash = SHA-256(IntroKey)                       the record's `ik`
//// prefix   = key_hash[0:8]
//// ```
////
//// The **pair**, `IntroKeyPair`, is the document plus the two private
//// halves. The private halves are `Secret`s inside the typed keys of
//// `core/crypto/keys`, so a pair that reaches a log or a crash report
//// prints the public document and closures. `to_secret` and `from_secret`
//// carry a pair to and from the daemon's store as one `Secret`.
////
//// ## What decode does not check
////
//// A P-521 half that is no point of the curve is accepted here and refused
//// by the agreement (`core/crypto/keys`), at the first seal.
////
//// FIPS 203 §7.2 requires the encapsulation key's coefficients to be
//// reduced before use. `decode` checks the length and the version and
//// nothing inside the ML-KEM half, because `core` has no ML-KEM and the
//// suite does: `Suite.kem_encapsulate` is OpenSSL's, which performs that
//// check on import and refuses an unreduced key, and `intro_seal.seal`
//// reports the refusal. A document that decodes but cannot be sealed to is
//// therefore refused at the first seal, never used.

import core/crypto/keys.{
  type KemPublic, type KemSecret, type P521Public, type P521Secret,
}
import core/crypto/suite.{type Suite}
import core/limits
import core/secret.{type Secret}
import gleam/bit_array
import gleam/result
import gleam/string

/// The version byte a document starts with, and the only one this build
/// reads.
pub const version = 1

/// The length of a key hash, and of the SHA-256 digest it is.
pub const hash_bytes = 32

/// The length of the key hash prefix a request carries (profile §13). It
/// names nothing beyond what the record already publishes.
pub const prefix_bytes = 8

/// The public intro key document: a P-521 public key and an ML-KEM-1024
/// encapsulation key. Built by `decode` or `generate`; both halves have
/// their exact sizes.
pub opaque type IntroKey {
  IntroKey(p521: P521Public, kem: KemPublic)
}

/// A named daemon's intro key with its private halves. Opaque, and the
/// private halves are secrets, so the pair prints without them.
pub opaque type IntroKeyPair {
  IntroKeyPair(public: IntroKey, p521: P521Secret, kem: KemSecret)
}

/// The SHA-256 of an intro key document: what the name record's `ik`
/// carries and what a requester compares the fetched document against. It
/// is always 32 bytes.
pub opaque type KeyHash {
  KeyHash(bytes: BitArray)
}

/// Why bytes are not an intro key document. No variant carries any bytes.
pub type DecodeError {
  /// The document is not exactly `limits.intro_key_bytes` long.
  WrongLength

  /// The first byte is not `version`. A later version is a different
  /// document, so it fails closed instead of being read as this one.
  UnknownVersion

  /// A half did not have its type's exact size. Unreachable for a document
  /// of the right length, and kept so no `let assert` hides it.
  BadHalf
}

/// A fresh intro key pair: both key pairs drawn through the suite, as the
/// profile asks (§13).
///
/// ## Examples
///
/// ```gleam
/// intro_key.generate(suite)
/// // -> Ok(pair)
/// ```
pub fn generate(suite: Suite) -> Result(IntroKeyPair, Nil) {
  use #(p521_secret, p521_public) <- result.try(
    keys.generate_p521(suite) |> result.replace_error(Nil),
  )
  use #(kem_secret, kem_public) <- result.try(
    keys.generate_kem(suite) |> result.replace_error(Nil),
  )

  Ok(IntroKeyPair(
    public: IntroKey(p521: p521_public, kem: kem_public),
    p521: p521_secret,
    kem: kem_secret,
  ))
}

/// The public document of a pair.
///
/// ## Examples
///
/// ```gleam
/// intro_key.public(pair)
/// // -> IntroKey(..)
/// ```
pub fn public(pair: IntroKeyPair) -> IntroKey {
  pair.public
}

/// The document's `limits.intro_key_bytes` bytes: the version, the P-521
/// public key and the encapsulation key.
///
/// ## Examples
///
/// ```gleam
/// bit_array.byte_size(intro_key.encode(key))
/// // -> 1635
/// ```
pub fn encode(key: IntroKey) -> BitArray {
  <<
    version,
    keys.p521_public_bytes(key.p521):bits,
    keys.kem_public_bytes(key.kem):bits,
  >>
}

/// Reads a document. Total and strict: the exact length, then the version;
/// whatever it accepts re-encodes to the same bytes.
///
/// ## Examples
///
/// ```gleam
/// intro_key.decode(<<1>>)
/// // -> Error(WrongLength)
/// ```
pub fn decode(bytes: BitArray) -> Result(IntroKey, DecodeError) {
  // The length is checked before anything is read, so a document of
  // another size never reaches the version test.
  case bit_array.byte_size(bytes) == limits.intro_key_bytes {
    True -> decode_fields(bytes)
    False -> Error(WrongLength)
  }
}

/// The hash of a document, `SHA-256(IntroKey)`.
///
/// ## Examples
///
/// ```gleam
/// intro_key.key_hash(suite, key)
/// // -> KeyHash(..)
/// ```
pub fn key_hash(suite: Suite, key: IntroKey) -> KeyHash {
  KeyHash(suite.sha256(encode(key)))
}

/// A key hash from its 32 bytes, as the name record carries it.
///
/// ## Examples
///
/// ```gleam
/// intro_key.hash_from_bytes(<<1, 2>>)
/// // -> Error(Nil)
/// ```
pub fn hash_from_bytes(bytes: BitArray) -> Result(KeyHash, Nil) {
  case bit_array.byte_size(bytes) == hash_bytes {
    True -> Ok(KeyHash(bytes:))
    False -> Error(Nil)
  }
}

/// The hash's 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// bit_array.byte_size(intro_key.hash_to_bytes(hash))
/// // -> 32
/// ```
pub fn hash_to_bytes(hash: KeyHash) -> BitArray {
  hash.bytes
}

/// The hash as lowercase hex, the spelling the record and the operator's
/// display use.
///
/// ## Examples
///
/// ```gleam
/// string.length(intro_key.hash_to_hex(hash))
/// // -> 64
/// ```
pub fn hash_to_hex(hash: KeyHash) -> String {
  bit_array.base16_encode(hash.bytes) |> string.lowercase
}

/// The first `prefix_bytes` of the hash: what a request carries so the
/// named daemon can pick between its current and previous key.
///
/// ## Examples
///
/// ```gleam
/// bit_array.byte_size(intro_key.prefix(hash))
/// // -> 8
/// ```
pub fn prefix(hash: KeyHash) -> BitArray {
  case hash.bytes {
    <<head:bytes-size(prefix_bytes), _:bytes>> -> head

    // A `KeyHash` always has 32 bytes, so this arm is the type's, not a
    // reachable state.
    other -> other
  }
}

/// The pair's private halves, for `core/intro_seal.open`. The caller is
/// handling key material and should say why.
///
/// ## Examples
///
/// ```gleam
/// let #(p521_secret, kem_secret) = intro_key.private_halves(pair)
/// ```
pub fn private_halves(pair: IntroKeyPair) -> #(P521Secret, KemSecret) {
  #(pair.p521, pair.kem)
}

/// The pair as one secret, for the daemon's store: the document, then the
/// P-521 secret key (66 bytes), then the ML-KEM-1024 decapsulation key
/// (3168 bytes).
///
/// ## Examples
///
/// ```gleam
/// secret.byte_size(intro_key.to_secret(pair))
/// // -> 4869
/// ```
pub fn to_secret(pair: IntroKeyPair) -> Secret {
  // Both private halves are exposed only to be concatenated into the one
  // secret this function returns.
  secret.new(<<
    encode(pair.public):bits,
    keys.expose_p521_secret(pair.p521):bits,
    keys.expose_kem_secret(pair.kem):bits,
  >>)
}

/// Reads a pair back from `to_secret`'s bytes. Total: the exact length, the
/// document's own checks, and the two secret keys' sizes.
///
/// ## Examples
///
/// ```gleam
/// intro_key.from_secret(intro_key.to_secret(pair))
/// // -> Ok(pair)
/// ```
pub fn from_secret(stored: Secret) -> Result(IntroKeyPair, Nil) {
  let document_size = limits.intro_key_bytes
  let p521_size = keys.p521_bytes
  let kem_size = keys.kem_secret_size

  // The stored bytes are exposed only to be split into their three parts.
  case secret.expose(stored) {
    <<
      document:bytes-size(document_size),
      p521_secret:bytes-size(p521_size),
      kem_secret:bytes-size(kem_size),
    >> -> {
      use public <- result.try(decode(document) |> result.replace_error(Nil))
      use p521 <- result.try(
        keys.p521_secret(p521_secret) |> result.replace_error(Nil),
      )
      use kem <- result.try(
        keys.kem_secret(kem_secret) |> result.replace_error(Nil),
      )

      Ok(IntroKeyPair(public:, p521:, kem:))
    }

    _ -> Error(Nil)
  }
}

/// The document's P-521 public key, for `core/intro_seal`.
///
/// ## Examples
///
/// ```gleam
/// keys.p521_public_bytes(intro_key.p521_public(key))
/// // -> <<_:528>>
/// ```
pub fn p521_public(key: IntroKey) -> P521Public {
  key.p521
}

/// The document's ML-KEM-1024 encapsulation key, for `core/intro_seal`.
///
/// ## Examples
///
/// ```gleam
/// keys.kem_public_bytes(intro_key.kem_public(key))
/// // -> <<_:12544>>
/// ```
pub fn kem_public(key: IntroKey) -> KemPublic {
  key.kem
}

/// Splits a document of the right length into its two halves.
fn decode_fields(bytes: BitArray) -> Result(IntroKey, DecodeError) {
  let p521_size = keys.p521_bytes
  let kem_size = keys.kem_public_size

  // The length is already right, so the version byte decides: this
  // build's version is read, any other fails closed.
  case bytes {
    <<document_version, p521:bytes-size(p521_size), kem:bytes-size(kem_size)>>
      if document_version == version
    -> {
      use p521 <- result.try(
        keys.p521_public(p521) |> result.replace_error(BadHalf),
      )
      use kem <- result.try(
        keys.kem_public(kem) |> result.replace_error(BadHalf),
      )

      Ok(IntroKey(p521:, kem:))
    }

    // Another version byte on a document of the right length.
    <<_, _:bytes>> -> Error(UnknownVersion)

    _ -> Error(WrongLength)
  }
}
