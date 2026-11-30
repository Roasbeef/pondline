//// The intro request seal: a stranger's ticket, sealed to a named daemon's
//// published intro key (ADR-017, crypto profile §13).
////
//// A name resolves to a place to ask, never to an invitation (spec §4.1).
//// The requester mints its own invitation and ticket, then seals
//// `{ticket, deadline, description}` to the named daemon's `IntroKey`, so
//// that only the holder of the key's private halves can open it. This is
//// the suite's one seal to a static published key. It is a KEM-then-AEAD
//// box of the HPKE family in base mode: no sender authentication, because
//// the requester is a stranger and the ticket is a bearer credential
//// anyway.
////
//// ## Shape
////
//// ```text
//// ss_x         = X25519(e, x25519_public)             abort if all zero
//// (ct_m, ss_m) = ML-KEM-1024.Encaps(mlkem1024_ek)
//// PRK          = HKDF-Extract("Pondline_IntroSeal_v1",
////                  ss_m || ss_x || E || ct_m || key_hash)
//// key, nonce   = HKDF-Expand(PRK, "Pondline_IntroSealKey_v1", 44)
//// commit_key   = HKDF-Expand(PRK, "Pondline_IntroSealCommitment_v1", 32)
////
//// header       = 0x01 || prefix (8) || E (32) || ct_m (1568)
//// request      = header || HMAC(commit_key, plaintext)
////                       || ChaCha20-Poly1305(key, nonce,
////                            "Pondline_IntroRequest_v1" || header, plaintext)
//// ```
////
//// Both shared secrets, the ephemeral key, the whole ciphertext and the
//// recipient's key hash enter one extract. PQXDH can leave the ciphertext
//// and the recipient key out of its HKDF because a signature binds them
//// there; a stranger's seal has no signature, so the KDF binds them. The
//// DEM is the ticket's (`core/ticket`): an AEAD plus an HMAC commitment to
//// the plaintext, which makes the request key-committing.
////
//// ## Open order
////
//// `open` refuses, returning nothing and saying nothing about why, unless
//// each check passes in the profile's order: the exact length, the version,
//// a key prefix the daemon holds, a nonzero X25519 result, the
//// decapsulation, the AEAD, the commitment in constant time, the plaintext's
//// lengths, and zero padding. The error is `Nil` on purpose: a mailbox or a
//// stranger that can submit requests must not learn how far one got, and
//// the named daemon has nothing to do with a reason beyond dropping the
//// request. ML-KEM rejects implicitly, so a damaged ciphertext reaches the
//// AEAD with a wrong secret and fails there.
////
//// ## One request, one seal
////
//// A seal draws a fresh ephemeral key and fresh encapsulation randomness,
//// so sealing twice gives two different requests. The requester must seal
//// once, store the bytes, and resend exactly those on a retry: a second
//// seal would be a different request under the same envelope identifier
//// and a `Conflict` at the mailbox (ADR-017, spec §6.4).

import core/crypto/hkdf
import core/crypto/keys
import core/crypto/suite.{type Suite}
import core/intro_key.{type IntroKey, type IntroKeyPair, type KeyHash}
import core/limits
import core/secret.{type Secret}
import core/time.{type Instant, Instant}
import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result

/// The version byte a request starts with, and the only one this build
/// reads.
pub const request_version = 1

/// What a request carries: the requester's ticket, the deadline it chose
/// for its invitation, and a description for the named party's operator.
pub type Fields {
  Fields(
    /// The ticket's text, at most `limits.max_ticket_bytes`. A `Secret`: it
    /// is a bearer credential until its deadline. The seal does not read
    /// it as a `pl1` ticket; the named daemon does that when its operator
    /// approves.
    ticket: Secret,
    /// The invitation's acceptance deadline, whole unix seconds from 0 up
    /// to 2^64 - 1. It travels inside the seal, and the mailbox's
    /// retention for the append is capped by the same bound.
    deadline: Instant,
    /// The requester's own words about itself, at most
    /// `limits.max_description_bytes`. Unverified (spec §4.2) and readable
    /// by whoever holds the intro key, so it is not a secret from the
    /// operator it is shown to, but it is never trusted.
    description: BitArray,
  )
}

/// The intro keys a named daemon holds: the current one and, during a
/// rotation, its predecessor (`limits.max_intro_keys` in all). A request
/// opens under whichever one its prefix names.
pub type Held {
  Held(current: IntroKeyPair, previous: Option(IntroKeyPair))
}

/// Why a request could not be sealed. No variant carries any bytes.
pub type SealError {
  /// The ticket is longer than `limits.max_ticket_bytes`.
  TicketTooLong

  /// The description is longer than `limits.max_description_bytes`.
  DescriptionTooLong

  /// The deadline is negative or does not fit eight bytes.
  DeadlineOutOfRange

  /// The plaintext is not `limits.intro_plaintext_bytes` long. Only
  /// `seal_plaintext` can report it.
  PlaintextLength

  /// The X25519 agreement failed or gave all zeros, which for the real
  /// primitive means the key's X25519 half is a low-order point.
  KeyAgreementFailed

  /// The suite's ML-KEM encapsulation refused the key. For the real
  /// primitive that includes FIPS 203 §7.2's check of the encapsulation
  /// key, so an unreduced key is refused here.
  EncapsulationFailed

  /// A primitive refused well-formed input, which a correct suite never
  /// does.
  PrimitiveFailed
}

/// The request for `fields`, sealed to `key`. The result is exactly
/// `limits.intro_request_bytes` long.
///
/// ## Examples
///
/// ```gleam
/// intro_seal.seal(suite, key, Fields(ticket:, deadline:, description:))
/// // -> Ok(<<1, ...>>)
/// ```
pub fn seal(
  suite: Suite,
  key: IntroKey,
  fields: Fields,
) -> Result(BitArray, SealError) {
  use plaintext <- result.try(encode_plaintext(fields))

  seal_plaintext(suite, key, plaintext)
}

/// The lower layer of `seal`: seals a ready plaintext of exactly
/// `limits.intro_plaintext_bytes`. `seal` is the one a caller wants. This
/// exists so the opener's refusals of a validly sealed but ill-formed
/// plaintext, nonzero padding and over-long lengths, can be tested through
/// the real seal instead of a copy of it.
///
/// ## Examples
///
/// ```gleam
/// intro_seal.seal_plaintext(suite, key, <<0:4096>>)
/// // -> Ok(<<1, ...>>)
/// ```
pub fn seal_plaintext(
  suite: Suite,
  key: IntroKey,
  plaintext: BitArray,
) -> Result(BitArray, SealError) {
  use <- bool.guard(
    bit_array.byte_size(plaintext) != limits.intro_plaintext_bytes,
    Error(PlaintextLength),
  )

  // The ephemeral secret is the input of the one agreement it exists for.
  use #(ephemeral_secret, ephemeral_public) <- result.try(
    keys.generate_x25519(suite) |> result.replace_error(PrimitiveFailed),
  )
  use shared_x <- result.try(
    keys.dh(suite, ephemeral_secret, intro_key.x25519_public(key))
    |> result.replace_error(KeyAgreementFailed),
  )

  // An all-zero result means the key's X25519 half is a low-order point,
  // and the profile aborts on it even if the suite did not.
  use <- bool.guard(is_zero(shared_x), Error(KeyAgreementFailed))
  use #(shared_m, kem_ciphertext) <- result.try(
    keys.kem_encapsulate(suite, intro_key.kem_public(key))
    |> result.replace_error(EncapsulationFailed),
  )

  let hash = intro_key.key_hash(suite, key)
  let ephemeral = keys.x25519_public_bytes(ephemeral_public)
  let ciphertext = keys.kem_ciphertext_bytes(kem_ciphertext)
  let header = <<
    request_version,
    intro_key.prefix(hash):bits,
    ephemeral:bits,
    ciphertext:bits,
  >>

  use schedule <- result.try(
    key_schedule(suite, shared_m, shared_x, ephemeral, ciphertext, hash)
    |> result.replace_error(PrimitiveFailed),
  )
  use sealed <- result.try(
    suite.aead_seal(
      secret.expose(schedule.key),
      schedule.nonce,
      associated_data(header),
      plaintext,
    )
    |> result.replace_error(PrimitiveFailed),
  )

  // The commitment is to the plaintext, so one request opens to one
  // plaintext under every key.
  let commitment =
    suite.hmac_sha256(secret.expose(schedule.commit_key), plaintext)

  Ok(<<header:bits, commitment:bits, sealed:bits>>)
}

/// Opens a request under the keys the named daemon holds, or returns
/// nothing. Every refusal is the same `Error(Nil)`; the order of the
/// checks is the module doc's.
///
/// ## Examples
///
/// ```gleam
/// intro_seal.open(suite, Held(current: pair, previous: None), request)
/// // -> Ok(Fields(..))
/// ```
pub fn open(
  suite: Suite,
  held: Held,
  request: BitArray,
) -> Result(Fields, Nil) {
  // The length and the version, before any key is touched.
  use parts <- result.try(request_parts(request))

  // The prefix names the held key to try, so a rotation costs one
  // decapsulation and not one per key.
  use #(pair, hash) <- result.try(holder_of(suite, held, parts.prefix))
  use plaintext <- result.try(open_sealed(suite, pair, hash, parts))

  decode_plaintext(plaintext)
}

/// The plaintext for `fields`: the ticket with its length byte, the
/// deadline, the description with its two-byte length, and zeros up to
/// `limits.intro_plaintext_bytes`. Every request is that one length, so
/// the mailbox does not learn the description's.
///
/// ## Examples
///
/// ```gleam
/// intro_seal.encode_plaintext(Fields(ticket:, deadline:, description: <<>>))
/// // -> Ok(<<_:4096>>)
/// ```
pub fn encode_plaintext(fields: Fields) -> Result(BitArray, SealError) {
  // The ticket is exposed only to be copied into the plaintext that is
  // then sealed.
  let ticket = secret.expose(fields.ticket)
  let ticket_size = bit_array.byte_size(ticket)
  let description_size = bit_array.byte_size(fields.description)
  let Instant(unix_seconds: deadline) = fields.deadline

  use <- bool.guard(ticket_size > limits.max_ticket_bytes, Error(TicketTooLong))
  use <- bool.guard(
    description_size > limits.max_description_bytes,
    Error(DescriptionTooLong),
  )
  use <- bool.guard(
    deadline < 0 || deadline > max_deadline,
    Error(DeadlineOutOfRange),
  )

  let body = <<
    ticket_size,
    ticket:bits,
    deadline:size(64),
    description_size:size(16),
    fields.description:bits,
  >>
  let padding = { limits.intro_plaintext_bytes - bit_array.byte_size(body) } * 8

  Ok(<<body:bits, 0:size(padding)>>)
}

/// Reads a plaintext back into its fields, or returns nothing. Strict: the
/// exact padded length, both lengths within their limits, and every
/// padding byte zero, so a plaintext it accepts is the only spelling of
/// its fields.
///
/// ## Examples
///
/// ```gleam
/// intro_seal.decode_plaintext(<<255, 0:4088>>)
/// // -> Error(Nil)
/// ```
pub fn decode_plaintext(plaintext: BitArray) -> Result(Fields, Nil) {
  use <- bool.guard(
    bit_array.byte_size(plaintext) != limits.intro_plaintext_bytes,
    Error(Nil),
  )

  // The ticket's length byte is checked against its limit before the
  // ticket is cut, so a length past the limit is refused even when the
  // bytes it claims are there.
  use #(ticket_size, rest) <- result.try(case plaintext {
    <<size, rest:bytes>> if size <= limits.max_ticket_bytes -> Ok(#(size, rest))

    _ -> Error(Nil)
  })

  // The same for the description's length, which follows the deadline.
  use #(ticket, deadline, description_size, rest) <- result.try(case rest {
    <<
      ticket:bytes-size(ticket_size),
      deadline:size(64),
      size:size(16),
      rest:bytes,
    >>
      if size <= limits.max_description_bytes
    -> Ok(#(ticket, deadline, size, rest))

    _ -> Error(Nil)
  })

  // What follows the description is the padding, however long it is.
  use #(description, padding) <- result.try(case rest {
    <<description:bytes-size(description_size), padding:bytes>> ->
      Ok(#(description, padding))

    _ -> Error(Nil)
  })

  // Padding is not free space: any nonzero byte would let one request
  // carry bits the operator never sees.
  use <- bool.guard(!is_zero(padding), Error(Nil))

  Ok(Fields(
    ticket: secret.new(ticket),
    deadline: Instant(unix_seconds: deadline),
    description:,
  ))
}

// ---------------------------------------------------------- open's steps

/// A request cut at its fixed offsets. `header` is the associated data
/// whole (version, prefix, ephemeral key, ciphertext), and the other fields
/// are the pieces the key schedule and the checks take from it.
type Parts {
  Parts(
    header: BitArray,
    prefix: BitArray,
    ephemeral: BitArray,
    ciphertext: BitArray,
    commitment: BitArray,
    sealed: BitArray,
  )
}

/// The request's exact length, then its version, then its fields. The
/// length is first, so a request of another size is refused before a byte
/// of it is interpreted.
fn request_parts(request: BitArray) -> Result(Parts, Nil) {
  let prefix_size = intro_key.prefix_bytes
  let ephemeral_size = keys.x25519_bytes
  let ciphertext_size = keys.kem_ciphertext_size
  let commitment_size = hkdf.hash_bytes

  use <- bool.guard(
    bit_array.byte_size(request) != limits.intro_request_bytes,
    Error(Nil),
  )

  // A version byte other than this build's is refused here, before any
  // key is tried; a later version is a different layout.
  case request {
    <<
      version,
      prefix:bytes-size(prefix_size),
      ephemeral:bytes-size(ephemeral_size),
      ciphertext:bytes-size(ciphertext_size),
      commitment:bytes-size(commitment_size),
      sealed:bytes,
    >>
      if version == request_version
    ->
      Ok(Parts(
        header: <<version, prefix:bits, ephemeral:bits, ciphertext:bits>>,
        prefix:,
        ephemeral:,
        ciphertext:,
        commitment:,
        sealed:,
      ))

    _ -> Error(Nil)
  }
}

/// The held key whose hash prefix is the request's, with that hash. The
/// current key is tried first; a rotation's predecessor second. A prefix
/// that names neither refuses the request.
fn holder_of(
  suite: Suite,
  held: Held,
  prefix: BitArray,
) -> Result(#(IntroKeyPair, KeyHash), Nil) {
  // Outside a rotation there is one key to try; during one, two.
  let candidates = case held.previous {
    Some(previous) -> [held.current, previous]
    None -> [held.current]
  }

  list.find_map(candidates, fn(pair) {
    let hash = intro_key.key_hash(suite, intro_key.public(pair))

    // A key whose hash prefix is not the request's is not its recipient.
    case intro_key.prefix(hash) == prefix {
      True -> Ok(#(pair, hash))
      False -> Error(Nil)
    }
  })
}

/// The plaintext of a request whose holder is known: the X25519
/// agreement (nonzero), the decapsulation, the AEAD, and the commitment in
/// constant time, each refusing before the next runs.
fn open_sealed(
  suite: Suite,
  pair: IntroKeyPair,
  hash: KeyHash,
  parts: Parts,
) -> Result(BitArray, Nil) {
  // The private halves are the inputs of the agreement and the
  // decapsulation and go no further.
  let #(x25519_secret, kem_secret) = intro_key.private_halves(pair)

  use ephemeral <- result.try(
    keys.x25519_public(parts.ephemeral) |> result.replace_error(Nil),
  )
  use shared_x <- result.try(
    keys.dh(suite, x25519_secret, ephemeral) |> result.replace_error(Nil),
  )
  use <- bool.guard(is_zero(shared_x), Error(Nil))
  use ciphertext <- result.try(
    keys.kem_ciphertext(parts.ciphertext) |> result.replace_error(Nil),
  )

  // ML-KEM rejects implicitly, so a damaged ciphertext gives a wrong
  // secret and not an error; the AEAD below is what refuses it.
  use shared_m <- result.try(
    keys.kem_decapsulate(suite, kem_secret, ciphertext)
    |> result.replace_error(Nil),
  )
  use schedule <- result.try(key_schedule(
    suite,
    shared_m,
    shared_x,
    parts.ephemeral,
    parts.ciphertext,
    hash,
  ))
  use plaintext <- result.try(suite.aead_open(
    secret.expose(schedule.key),
    schedule.nonce,
    associated_data(parts.header),
    parts.sealed,
  ))

  // The AEAD alone does not commit to one plaintext; the HMAC does.
  let expected =
    suite.hmac_sha256(secret.expose(schedule.commit_key), plaintext)

  // Only a plaintext whose commitment matches leaves this function.
  case suite.constant_time_equal(expected, parts.commitment) {
    True -> Ok(plaintext)
    False -> Error(Nil)
  }
}

// ------------------------------------------------------------ derivation

const extract_salt = "Pondline_IntroSeal_v1"

const key_label = "Pondline_IntroSealKey_v1"

const commitment_label = "Pondline_IntroSealCommitment_v1"

const request_label = "Pondline_IntroRequest_v1"

const aead_key_bytes = 32

const nonce_bytes = 12

const commit_key_bytes = 32

/// The largest deadline eight bytes can carry.
const max_deadline = 0xFFFFFFFFFFFFFFFF

/// What the key schedule yields: the AEAD key and nonce, used once, and
/// the commitment's key.
type Schedule {
  Schedule(key: Secret, nonce: BitArray, commit_key: Secret)
}

/// The key schedule of profile §13, shared by `seal` and `open` so the two
/// cannot drift. `ss_m` comes first because ML-KEM is the half that must
/// hold against a quantum adversary, and every field has a fixed length,
/// so the concatenation needs no framing.
fn key_schedule(
  suite: Suite,
  shared_m: BitArray,
  shared_x: BitArray,
  ephemeral: BitArray,
  ciphertext: BitArray,
  hash: KeyHash,
) -> Result(Schedule, Nil) {
  let prk =
    hkdf.extract(suite, <<extract_salt:utf8>>, <<
      shared_m:bits,
      shared_x:bits,
      ephemeral:bits,
      ciphertext:bits,
      intro_key.hash_to_bytes(hash):bits,
    >>)
  let expand = fn(label: String, length: Int) {
    hkdf.expand(suite, prk, <<label:utf8>>, length) |> result.replace_error(Nil)
  }

  use sealing <- result.try(expand(key_label, aead_key_bytes + nonce_bytes))
  use commit_key <- result.try(expand(commitment_label, commit_key_bytes))

  // HKDF returned exactly the 44 bytes asked for, so the split always
  // matches; the other arm is the type's, not a reachable state.
  case sealing {
    <<key:bytes-size(aead_key_bytes), nonce:bytes-size(nonce_bytes)>> ->
      Ok(Schedule(
        key: secret.new(key),
        nonce:,
        commit_key: secret.new(commit_key),
      ))

    _ -> Error(Nil)
  }
}

/// The AEAD's associated data: a domain label and the whole header, so the
/// version, the prefix, the ephemeral key and the ciphertext are all
/// authenticated.
fn associated_data(header: BitArray) -> BitArray {
  <<request_label:utf8, header:bits>>
}

/// Whether every byte is zero. Used on the X25519 result and the padding,
/// neither of which is a secret compared against another value.
fn is_zero(bytes: BitArray) -> Bool {
  let size = bit_array.byte_size(bytes) * 8

  bytes == <<0:size(size)>>
}
