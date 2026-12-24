//// The postage an intro queue accepts: what it offers a stranger, and
//// whether what the stranger sends admits a request (ADR-017, "Postage is
//// an interface").
////
//// This is the only module in the package that names a postage method. A
//// `Policy` is opaque, so the compiler holds the rest of the package to
//// that: `mailbox/store` keeps a policy and `mailbox/service` passes it
//// here, and neither can look inside. The variants are the interface. A
//// new method is another one, and every `case` below must then handle it.
////
//// Proof of work is the only method. Its offer is the current epoch's
//// challenge and the queue's difficulty, and its admission is a nonce that
//// solves either the current or the previous epoch's challenge. The proof
//// itself is `core/intro_pow`'s.
////
//// ## Why this module is pure
////
//// The service judges an admission inside the append's transaction, while
//// it holds the mailbox's one write lock, and only after the queue's limits
//// and the deadline have passed. A network call there would stop every
//// other request until it returned. So each function here depends only on
//// its arguments. It reads no store, calls no network and starts no
//// process.
////
//// The time is `store.intro_time`, never the clock. The rule that an
//// admission row outlives its proof holds only if the challenges and the
//// hourly window read the same time.

import core/id.{type Id, type Queue}
import core/intro_pow
import core/limits
import core/mailbox/protocol.{type Admission, type Offer}
import core/secret.{type Secret}
import core/time.{type Instant}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import primitives

/// What an intro queue accepts. Every policy accepts something, so every
/// queue has an offer to make.
pub opaque type Policy {
  /// A proof of work with at least this many leading zero bits.
  ProofOfWork(difficulty: Int)
}

/// The policy of every intro queue this build creates.
///
/// ## Examples
///
/// ```gleam
/// postage.to_stored(postage.default_policy())
/// // -> Some(22)
/// ```
pub fn default_policy() -> Policy {
  ProofOfWork(difficulty: limits.intro_pow_bits)
}

/// The policy that a stored intro queue's proof-of-work difficulty means,
/// or an error if it is not one the mailbox could have stored. Proof of
/// work is the only method, so a queue without a difficulty would accept
/// nothing. Reading it as free or as the default would change what its
/// stranger has to pay, so it is an error. So is a difficulty that
/// `intro_pow` refuses, because no proof could meet the offer. A build that
/// narrows the allowed range must first migrate the queues outside it.
///
/// ## Examples
///
/// ```gleam
/// assert postage.from_stored(None) == Error(Nil)
/// ```
pub fn from_stored(difficulty: Option(Int)) -> Result(Policy, Nil) {
  // A difficulty must be present and in range.
  case difficulty {
    Some(bits)
      if bits >= limits.min_intro_pow_bits && bits <= limits.max_intro_pow_bits
    -> Ok(ProofOfWork(difficulty: bits))

    Some(_) | None -> Error(Nil)
  }
}

/// The proof-of-work difficulty to store for this policy. It is optional
/// because a policy without proof of work would store none.
///
/// ## Examples
///
/// ```gleam
/// assert postage.to_stored(postage.default_policy()) == Some(22)
/// ```
pub fn to_stored(policy: Policy) -> Option(Int) {
  case policy {
    ProofOfWork(difficulty:) -> Some(difficulty)
  }
}

/// What the queue offers at `at`, with at most one offer of each kind.
/// `GetIntroKey` answers this to anyone, so it has to stay cheap: a proof of
/// work costs one HMAC.
///
/// ## Examples
///
/// ```gleam
/// postage.offers(policy, mailbox_secret, queue, at)
/// // -> [ProofOfWorkOffer(challenge: <<_:256>>, difficulty: 22)]
/// ```
pub fn offers(
  policy: Policy,
  mailbox_secret: Secret,
  queue: Id(Queue),
  at: Instant,
) -> List(Offer) {
  case policy {
    ProofOfWork(difficulty:) -> [
      protocol.ProofOfWorkOffer(
        challenge: challenge(mailbox_secret, queue, intro_pow.epoch(at)),
        difficulty:,
      ),
    ]
  }
}

/// Whether the admission admits the request with this digest to the queue
/// at `at`. Only a method the policy offers can. An admission of an unknown
/// kind is refused before anything is computed, and a proof of work costs
/// at most two HMACs and two hashes.
///
/// Why an admission failed is dropped. Whatever the reason, its sender's
/// next step is to fetch the offers again.
///
/// ## Examples
///
/// ```gleam
/// postage.admits(policy, secret, queue, at, digest, UnknownAdmission)
/// // -> False
/// ```
pub fn admits(
  policy: Policy,
  mailbox_secret: Secret,
  queue: Id(Queue),
  at: Instant,
  request_digest: BitArray,
  admission: Admission,
) -> Bool {
  // The policy and the admission are matched together, so an admission can
  // only be judged by a method the queue offers.
  case policy, admission {
    ProofOfWork(difficulty:), protocol.ProofOfWork(nonce:) ->
      // The nonce names no epoch, so this tries each in turn and stops at
      // the first that the proof passes.
      list.any(accepted_epochs(at), fn(epoch) {
        intro_pow.verify(
          primitives.sha256,
          queue,
          challenge(mailbox_secret, queue, epoch),
          request_digest,
          nonce,
          difficulty,
        )
        |> result.is_ok
      })

    ProofOfWork(..), protocol.UnknownAdmission -> False
  }
}

/// The epochs whose challenges are accepted, the current one first. Epoch 0
/// has none before it.
fn accepted_epochs(at: Instant) -> List(Int) {
  case intro_pow.epoch(at) {
    0 -> [0]
    epoch -> [epoch, epoch - 1]
  }
}

/// The queue's challenge for an epoch, under this mailbox's secret.
fn challenge(mailbox_secret: Secret, queue: Id(Queue), epoch: Int) -> BitArray {
  intro_pow.challenge(primitives.hmac_sha256, mailbox_secret, queue, epoch)
}
