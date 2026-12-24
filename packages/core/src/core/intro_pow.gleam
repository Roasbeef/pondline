//// The proof of work that admits an append to an intro queue (ADR-017,
//// crypto profile §13).
////
//// An intro queue has no secret append capability, because a capability
//// published in DNS would be no capability. Admission is postage instead,
//// and in v1 the postage is hashcash over SHA-256. The per-name rate limit
//// is what bounds a flood; the proof only prices a slot. A proof is an
//// 8-byte nonce such that
////
//// ```text
//// SHA-256("Pondline_IntroPow_v1" || queue_id (16) || challenge (32)
////         || SHA-256(request) || nonce (8))
//// ```
////
//// has at least `difficulty` leading zero bits, counted from the most
//// significant bit of the first byte. The input binds the queue, a
//// mailbox-issued challenge and the request's exact bytes, so work cannot
//// be precomputed before the challenge exists, moved to another queue, or
//// reused for another request.
////
//// ## The envelope's identifier is the request's
////
//// A proof binds the request and no envelope identifier, so an identifier
//// the client chose would let one proof admit the same bytes many times.
//// The client therefore sends none. `envelope_id` derives it from the
//// request's digest, here because the mailbox that stores the envelope and
//// the daemon that checks the receipt must agree on it.
////
//// ## The challenge is stateless
////
//// ```text
//// challenge = HMAC-SHA-256(mailbox_secret, "Pondline_IntroChallenge_v1"
////                          || queue_id (16) || epoch (8, big-endian))
//// epoch     = floor(unix seconds / intro_challenge_seconds)
//// ```
////
//// The mailbox keeps no per-challenge state: it recomputes the challenge for
//// the current epoch and the previous one when a proof arrives, so handing
//// challenges out costs one HMAC and cannot fill a table.
////
//// ## Bounded difficulty
////
//// A difficulty outside `limits.min_intro_pow_bits` to
//// `limits.max_intro_pow_bits` is refused by `verify` and `solve` alike. The
//// upper bound is what stops a mailbox from demanding unbounded work from a
//// requester; the lower is what keeps a mailbox from admitting free appends.
////
//// The hash and the HMAC arrive as functions, not as a `Suite`, because this
//// module needs two of the suite's fields and a mailbox, which has no
//// suite of its own to hand around, needs only the same two.

import core/id.{type Envelope, type Id, type Queue}
import core/limits
import core/secret.{type Secret}
import core/time.{type Instant}
import gleam/bit_array
import gleam/int
import gleam/result

/// The length of a proof's nonce.
pub const nonce_bytes = 8

/// The length of a challenge, an HMAC-SHA-256 output.
pub const challenge_bytes = 32

/// The length of a request's digest, a SHA-256 output.
pub const digest_bytes = 32

/// Why a proof was refused or could not be searched for. No variant carries
/// any bytes.
pub type PowError {
  /// The difficulty is outside `limits.min_intro_pow_bits` to
  /// `limits.max_intro_pow_bits`.
  DifficultyOutOfRange

  /// The challenge, the request digest or the nonce has the wrong length.
  MalformedInput

  /// The hash has fewer leading zero bits than the difficulty asks.
  InsufficientWork

  /// `solve` tried `max_tries` nonces and found none.
  Exhausted
}

/// The epoch an instant falls in, `floor(unix seconds / 600)`. An instant
/// before the epoch of the clock counts as epoch 0, so the result never
/// needs a sign.
///
/// ## Examples
///
/// ```gleam
/// assert intro_pow.epoch(Instant(1_800_000_000)) == 3_000_000
/// ```
pub fn epoch(now: Instant) -> Int {
  int.max(now.unix_seconds, 0) / limits.intro_challenge_seconds
}

/// The challenge for a queue in an epoch.
///
/// ## Examples
///
/// ```gleam
/// intro_pow.challenge(suite.hmac_sha256, mailbox_secret, queue, 3_000_000)
/// // -> <<_:256>>
/// ```
pub fn challenge(
  hmac: fn(BitArray, BitArray) -> BitArray,
  mailbox_secret: Secret,
  queue_id: Id(Queue),
  epoch: Int,
) -> BitArray {
  // The mailbox's secret is the HMAC key and goes no further.
  hmac(secret.expose(mailbox_secret), <<
    challenge_label:utf8,
    id.to_bytes(queue_id):bits,
    epoch:size(64),
  >>)
}

/// Checks a proof: the difficulty is in range, the inputs have their
/// lengths, and the hash has at least `difficulty` leading zero bits.
///
/// ## Examples
///
/// ```gleam
/// intro_pow.verify(suite.sha256, queue, challenge, digest, nonce, 16)
/// // -> Ok(Nil)
/// ```
pub fn verify(
  sha256: fn(BitArray) -> BitArray,
  queue_id: Id(Queue),
  challenge: BitArray,
  request_digest: BitArray,
  nonce: BitArray,
  difficulty: Int,
) -> Result(Nil, PowError) {
  use Nil <- result.try(check_inputs(
    challenge,
    request_digest,
    nonce,
    difficulty,
  ))

  // The hash is judged against the difficulty, counted from the most
  // significant bit.
  case
    leading_zeros_at_least(
      work(sha256, queue_id, challenge, request_digest, nonce),
      difficulty,
    )
  {
    True -> Ok(Nil)
    False -> Error(InsufficientWork)
  }
}

/// The identifier a request is stored under: the first 16 bytes of its
/// SHA-256, given here as the whole digest. Anything but a whole digest is
/// an error, so passing the request itself in its place cannot quietly name
/// another envelope.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(envelope) = intro_pow.envelope_id(suite.sha256(request))
/// ```
pub fn envelope_id(request_digest: BitArray) -> Result(Id(Envelope), Nil) {
  let kept = id.id_bytes
  let dropped = digest_bytes - id.id_bytes

  // The pattern's two parts add up to exactly one digest.
  case request_digest {
    <<head:bytes-size(kept), _:bytes-size(dropped)>> -> id.from_bytes(head)
    _ -> Error(Nil)
  }
}

/// Searches for a proof, trying `max_tries` nonces counting up from
/// `start_nonce`; the nonce is the counter's low 64 bits, so it wraps at
/// 2^64 and a negative start is a valid one. The nonce found is the first that
/// passes, as eight bytes. A requester picks the start at random and the
/// bound from how long it will spend.
///
/// ## Examples
///
/// ```gleam
/// intro_pow.solve(suite.sha256, queue, challenge, digest, 16, 0, 1_000_000)
/// // -> Ok(<<_:64>>)
/// ```
pub fn solve(
  sha256: fn(BitArray) -> BitArray,
  queue_id: Id(Queue),
  challenge: BitArray,
  request_digest: BitArray,
  difficulty: Int,
  start_nonce: Int,
  max_tries: Int,
) -> Result(BitArray, PowError) {
  // The inputs are checked once here, with a placeholder nonce, so the
  // search loop below can assume them.
  use Nil <- result.try(check_inputs(
    challenge,
    request_digest,
    <<0:64>>,
    difficulty,
  ))

  // The counter is an `Int` and the candidate keeps its low 64 bits, so a
  // start past 2^64, a negative one, and a counter that runs over all wrap
  // to the same nonces without any code to say so.
  search(
    sha256,
    queue_id,
    challenge,
    request_digest,
    difficulty,
    start_nonce,
    max_tries,
  )
}

// ---------------------------------------------------------------- internals

const pow_label = "Pondline_IntroPow_v1"

const challenge_label = "Pondline_IntroChallenge_v1"

/// The input lengths and the difficulty, in the order `verify` and `solve`
/// both refuse them.
fn check_inputs(
  challenge: BitArray,
  request_digest: BitArray,
  nonce: BitArray,
  difficulty: Int,
) -> Result(Nil, PowError) {
  let in_range =
    difficulty >= limits.min_intro_pow_bits
    && difficulty <= limits.max_intro_pow_bits
  let shaped =
    bit_array.byte_size(challenge) == challenge_bytes
    && bit_array.byte_size(request_digest) == challenge_bytes
    && bit_array.byte_size(nonce) == nonce_bytes

  // The difficulty is judged first: a proof asked for at an unaffordable or
  // free difficulty is refused whatever its inputs look like.
  case in_range, shaped {
    False, _ -> Error(DifficultyOutOfRange)
    True, False -> Error(MalformedInput)
    True, True -> Ok(Nil)
  }
}

/// The hash a proof is judged by.
fn work(
  sha256: fn(BitArray) -> BitArray,
  queue_id: Id(Queue),
  challenge: BitArray,
  request_digest: BitArray,
  nonce: BitArray,
) -> BitArray {
  sha256(<<
    pow_label:utf8,
    id.to_bytes(queue_id):bits,
    challenge:bits,
    request_digest:bits,
    nonce:bits,
  >>)
}

/// Tries nonces from `nonce` for `tries` more steps. Tail recursive, so a
/// long search holds no stack.
fn search(
  sha256: fn(BitArray) -> BitArray,
  queue_id: Id(Queue),
  challenge: BitArray,
  request_digest: BitArray,
  difficulty: Int,
  nonce: Int,
  tries: Int,
) -> Result(BitArray, PowError) {
  // The search ends when the tries are spent or a nonce passes.
  case tries <= 0 {
    True -> Error(Exhausted)

    False -> {
      let candidate = <<nonce:size(64)>>
      let hash = work(sha256, queue_id, challenge, request_digest, candidate)

      // The first nonce that passes ends the search.
      case leading_zeros_at_least(hash, difficulty) {
        True -> Ok(candidate)

        False ->
          search(
            sha256,
            queue_id,
            challenge,
            request_digest,
            difficulty,
            nonce + 1,
            tries - 1,
          )
      }
    }
  }
}

/// Whether the first `bits` bits of the hash are all zero, counting from
/// the most significant bit of the first byte. A pattern over the leading
/// bits reads exactly that order.
fn leading_zeros_at_least(hash: BitArray, bits: Int) -> Bool {
  case hash {
    <<leading:size(bits), _:bits>> -> leading == 0
    _ -> False
  }
}
