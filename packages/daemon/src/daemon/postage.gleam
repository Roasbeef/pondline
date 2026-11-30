//// The postage this daemon pays for an intro request: from a mailbox's
//// offers and the operator's policy to an admission (ADR-017, "Postage is
//// an interface").
////
//// This is the only module of the daemon that names a postage method. Its
//// types are opaque, so the compiler holds the rest of the package to that.
//// `daemon/intro_sender` passes them from one function to the next and
//// cannot look inside. The variants are the interface. A new method, such
//// as L402 or MPP, is:
////
//// - another variant of `Policy`'s methods, with what it may spend on one
////   request, so that nothing is spent unless the operator turned it on;
//// - another variant of `Chosen`, made by `choose` from its own offer;
//// - another arm of `pay`, which turns that choice into an admission.
////
//// Every `case` below then has to handle it. None of that exists today.
//// Proof of work is the only method, and `default_policy` allows nothing
//// else, so nothing costs money.
////
//// ## Flow
////
//// `present` → `choose` → `pay` → `present`
////
//// 1. `present` is the admission for an append. With nothing paid yet, it
////    gives one that is not valid. A mailbox that already knows the request
////    answers whatever its admission is. Otherwise the rate, the room and
////    the deadline are all checked before the postage. So a proof is needed
////    only when the answer says that the postage is all that is missing.
//// 2. `choose` picks the one offer that this build has and the policy
////    allows. Others are skipped and grant nothing. If there is none, it
////    gives their kinds. A difficulty outside the limits is refused here,
////    before anything is hashed.
//// 3. `pay` makes the admission. It hashes in the solver, a piece at a
////    time, and before each piece asks whether to go on.
////
//// ## When a proof stops being worth looking for
////
//// The mailbox accepts the current epoch's challenge and the one before
//// it. A challenge is therefore refused at the latest two epochs
//// (`proof_life_ms`, 20 minutes) after it was served. The offers were asked
//// for before they were served, so `pay` counts from when they were asked
//// for. It uses the monotonic clock, which nobody sets. A paid admission is
//// presented again only within the same time.
////
//// ## Where the search starts
////
//// The search starts at a random nonce, for two reasons. If it always
//// started at zero, the nonce would tell the mailbox how many hashes the
//// search took. With the time between the two calls, that shows how fast
//// this machine is, which helps to tell one requester from another. And a
//// search that was interrupted would try all the same nonces again.

import core/crypto/suite.{type Suite}
import core/id.{type Id, type Queue}
import core/intro_pow
import core/limits
import core/mailbox/protocol.{type Admission, type Offer}
import daemon/mail.{type Handle}
import daemon/solver
import gleam/bool
import gleam/list
import gleam/option.{type Option, None, Some}

/// How long after a challenge was asked for it may still be accepted, in
/// milliseconds: two epochs.
pub const proof_life_ms = 1_200_000

/// How many nonces one piece of work tries. At about two million hashes a
/// second it takes less than a tenth of a second. That is how long another
/// request's proof waits for its turn, and how soon a search that should
/// stop does.
pub const piece_tries = 131_072

/// What the operator allows this daemon to pay with.
pub opaque type Policy {
  /// Proof of work, which costs no money, and nothing else.
  ProofOfWorkOnly
}

/// The offer that will be paid. It was in the mailbox's list, its method is
/// allowed, and its terms are within the limits.
pub opaque type Chosen {
  ChosenProof(challenge: BitArray, difficulty: Int, asked_at: Int)
}

/// An admission that was paid for, and when it stops being any use. The
/// admission is behind a function, so a value that holds one can be printed
/// or be in a crash report without showing it. That matters most for a paid
/// method, whose credential is a secret.
pub opaque type Paid {
  Paid(admission: fn() -> Admission, until: Int)
}

/// Why no offer was chosen.
pub type NoOffer {
  /// There is no offer of a kind that this build has and the policy allows.
  /// These are the kinds of those that were there.
  NothingUsable(kinds: List(Int))

  /// The offer asks for a proof of work outside the limits.
  DifficultyOutOfRange(difficulty: Int)

  /// Two offers are of one kind, and nothing says which to use. The codec
  /// refuses such a list first.
  AmbiguousOffers
}

/// Why no admission was made.
pub type NotPaid {
  /// The challenge could no longer be accepted.
  OutOfTime

  /// `go_on` said to stop.
  Stopped

  /// The solver did not answer.
  SolverLost

  /// The offer's challenge, or the request's digest, is not one a proof can
  /// be made for. The codec and `choose` rule this out.
  BadInput
}

/// What making a proof needs.
pub type Payer {
  Payer(
    /// The hash, and the randomness the search starts from.
    suite: Suite,
    /// Where the hashing is done.
    solver: Handle(solver.Message),
    /// The monotonic clock, in milliseconds.
    now: fn() -> Int,
    /// Asked before each piece of work. It says whether the request may
    /// still be sent.
    go_on: fn() -> Bool,
  )
}

/// The policy of a daemon whose operator has not chosen one: proof of work
/// alone.
///
/// ## Examples
///
/// ```gleam
/// postage.choose(postage.default_policy(), offers, asked_at)
/// ```
pub fn default_policy() -> Policy {
  ProofOfWorkOnly
}

/// Picks the offer to pay. `asked_at` is the monotonic time just before the
/// offers were asked for.
///
/// ## Examples
///
/// ```gleam
/// postage.choose(policy, [protocol.UnknownOffer(7)], 0)
/// // -> Error(NothingUsable([7]))
/// ```
pub fn choose(
  policy: Policy,
  offers: List(Offer),
  asked_at: Int,
) -> Result(Chosen, NoOffer) {
  // The policy and each offer are matched together, so an offer is usable
  // only by a method that the policy names.
  let #(usable, kinds) =
    list.fold(offers, #([], []), fn(found, offer) {
      case policy, offer {
        ProofOfWorkOnly, protocol.ProofOfWorkOffer(challenge:, difficulty:) -> #(
          [ChosenProof(challenge:, difficulty:, asked_at:), ..found.0],
          found.1,
        )

        ProofOfWorkOnly, protocol.UnknownOffer(kind:) -> #(found.0, [
          kind,
          ..found.1
        ])
      }
    })

  // Exactly one offer can be paid.
  case usable {
    [] -> Error(NothingUsable(list.reverse(kinds)))
    [only] -> within_limits(only)
    [_, _, ..] -> Error(AmbiguousOffers)
  }
}

/// Refuses terms outside the limits before any work is done for them.
fn within_limits(chosen: Chosen) -> Result(Chosen, NoOffer) {
  let ChosenProof(difficulty:, ..) = chosen

  use <- bool.lazy_guard(
    difficulty < limits.min_intro_pow_bits
      || difficulty > limits.max_intro_pow_bits,
    fn() { Error(DifficultyOutOfRange(difficulty)) },
  )

  Ok(chosen)
}

/// Makes the admission for a request with this digest. It blocks the
/// calling process, and never the solver for longer than one piece. It ends
/// when a proof is found, the challenge is out of time, `go_on` says no or
/// the solver is lost. The work dies with the calling process.
///
/// ## Examples
///
/// ```gleam
/// postage.pay(payer, chosen, queue, digest)
/// // -> Ok(Paid(..))
/// ```
pub fn pay(
  payer: Payer,
  chosen: Chosen,
  queue: Id(Queue),
  digest: BitArray,
) -> Result(Paid, NotPaid) {
  // Any eight bytes are a start. A randomness source that gives another
  // number of them is broken, and nothing is made with it.
  case payer.suite.random(intro_pow.nonce_bytes) {
    <<start:size(64)>> -> search(payer, chosen, queue, digest, start)
    _ -> Error(BadInput)
  }
}

/// Looks for a proof from `start`, one piece at a time.
fn search(
  payer: Payer,
  chosen: Chosen,
  queue: Id(Queue),
  digest: BitArray,
  start: Int,
) -> Result(Paid, NotPaid) {
  let ChosenProof(challenge:, difficulty:, asked_at:) = chosen
  let until = asked_at + proof_life_ms

  // Both reasons to stop are looked at before any more is hashed.
  use <- bool.guard(payer.now() >= until, Error(OutOfTime))
  use <- bool.lazy_guard(!payer.go_on(), fn() { Error(Stopped) })

  let sha256 = payer.suite.sha256
  let piece = fn() {
    intro_pow.solve(
      sha256,
      queue,
      challenge,
      digest,
      difficulty,
      start,
      piece_tries,
    )
  }

  // A piece that finds nothing is followed by the next one. The core keeps
  // the low 64 bits of a nonce, so the start may grow past them.
  case solver.run(payer.solver, piece) {
    Ok(Ok(nonce)) ->
      Ok(Paid(admission: fn() { protocol.ProofOfWork(nonce:) }, until:))
    Ok(Error(intro_pow.Exhausted)) ->
      search(payer, chosen, queue, digest, start + piece_tries)

    Ok(Error(intro_pow.DifficultyOutOfRange))
    | Ok(Error(intro_pow.MalformedInput))
    | Ok(Error(intro_pow.InsufficientWork)) -> Error(BadInput)

    Error(Nil) -> Error(SolverLost)
  }
}

/// The admission to append with at `now`, on the monotonic clock: the one
/// that was paid for while it may still be accepted, and otherwise one that
/// is not valid (the module doc says what that is for).
///
/// ## Examples
///
/// ```gleam
/// postage.present(None, now)
/// // -> protocol.ProofOfWork(<<0:64>>)
/// ```
pub fn present(paid: Option(Paid), now: Int) -> Admission {
  case paid {
    Some(Paid(admission:, until:)) if now < until -> admission()
    Some(Paid(..)) | None -> protocol.ProofOfWork(nonce: <<0:64>>)
  }
}
