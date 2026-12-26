//// The rules of a request this daemon sends to a published name (ADR-017):
//// the requester's side, as pure functions.
////
//// `daemon/api` starts a request, `daemon/store` keeps it, and
//// `daemon/intro_sender` sends it. They all take their decisions from here.
////
//// ## Flow
////
//// `new` → `transition` → `key_for` → `retentions` → `judge_append`
////
//// 1. `new` is a request that was just committed, and `contact_name` is
////    what its contact will be called. `arguments_digest` is what an
////    idempotency key stands for.
//// 2. `transition` is every change of state.
//// 3. `judge_blob` reads the requester's own mailbox's answer. `judge_keys`
////    reads the intro mailbox's, and `key_for` picks the one document that
////    the request may be sealed to.
//// 4. `retentions` gives the retention deadlines to ask for, and
////    `judge_append` reads the answer to each append. An acceptance counts
////    only with a receipt that matches.
//// 5. `trouble_to_text`, `trouble_from_text` and `describe_trouble` store
////    and show why a request has not been delivered yet.
////
//// ## The states
////
//// A request and its ticket are one commit. That commit also makes the
//// offer, so no crash leaves an offer that no request owns, or a second
//// ticket. The ticket and the description are kept until the request is
//// sealed. The sealed bytes are kept until it is delivered, connected or
//// over. Each is erased in the commit that ends its use.
////
//// <!-- transitions: intro_send.State -->
////
//// | state | Seal | BeginAppend | Store | Connect | Tick at the deadline |
//// | --- | --- | --- | --- | --- | --- |
//// | `Preparing` | `Sealed` | refused | refused | `Connected` | `Expired` |
//// | `Sealed` | unchanged, and the new bytes are dropped | `Sending` before the deadline, then refused | refused | `Connected` | `Expired` |
//// | `Sending` | unchanged, and the new bytes are dropped | unchanged before the deadline, then refused | `Delivered` | `Connected` | `Unconfirmed` |
//// | `Delivered` | refused | refused | unchanged | `Connected` | unchanged |
//// | `Connected` | refused | refused | unchanged | unchanged | unchanged |
//// | `Expired` | refused | refused | refused | `Connected` | unchanged |
//// | `Unconfirmed` | refused | refused | `Delivered` | `Connected` | unchanged |
////
//// `Sending` commits before the first append. It is what separates a
//// request that cannot have been delivered, which ends as `Expired`, from
//// one that may have been, which ends as `Unconfirmed`. No error, no
//// refusal and no lost answer ever moves a request out of `Sending`. Only a
//// matching receipt, the stranger's `Hello` or the deadline does. The
//// mailbox is not trusted, and an earlier append may still be on its way.
////
//// ## The deadline
////
//// The invitation, the sealed deadline and the request share one deadline,
//// `limits.intro_request_seconds` (23 hours) after the commit by the
//// requester's clock. Write `f` for how far that clock is ahead of another.
////
//// - The intro mailbox allows at most 24 hours ahead. It accepts the whole
////   deadline when `f` is at most 1 hour.
//// - The named daemon allows at most 25 hours ahead (`intro.is_timely`). It
////   accepts the sealed deadline when `f` is at most 2 hours.
////
//// The retention deadline is not sealed, so a shorter one can be offered
//// without changing the request. `retentions` offers the whole deadline
//// and then one exactly 1 hour shorter. When the mailbox accepts the
//// shorter one, the sealed deadline is at most 25 hours ahead of the
//// mailbox's clock. A named daemon whose clock agrees with its mailbox's
//// accepts it too. Anything shorter could be stored by the mailbox and
//// then dropped by the named daemon without a word, so the halving offers
//// of `core/retention` are not used here.
////
//// If both are refused, the request waits. The deadline does not move, so
//// time alone brings it inside the limit for a requester whose clock is
//// less than a day ahead. A clock more than 23 hours slow never gets one
//// accepted, and the request ends at its deadline.

import core/crypto/suite.{type Suite}
import core/id.{type Blob, type Envelope, type Id, type Queue}
import core/intro_key.{type IntroKey}
import core/intro_pow
import core/limits
import core/mailbox/protocol
import core/name_record.{type Name, type Record}
import core/offer.{type Approval, AutoApprove, OperatorApproves}
import core/secret.{type Secret}
import core/time.{type Instant}
import daemon/intro
import daemon/mailbox_client.{type ClientError}
import gleam/bool
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string

/// The kind of an outgoing request's identifier, which this daemon draws.
/// It never leaves the daemon.
pub type Outgoing

/// Where a request is.
pub type State {
  /// Committed with its ticket. Its invitation may not be stored yet.
  Preparing

  /// Its sealed bytes are stored, and no append has begun.
  Sealed

  /// An append has begun, so the request may have been delivered.
  Sending

  /// The mailbox gave a matching receipt. Nothing is known of what the
  /// named party did with it.
  Delivered

  /// The named party's `Hello` arrived, and the contact exists.
  Connected

  /// The deadline came before any append began. It was never delivered.
  Expired

  /// The deadline came after an append began, and no answer settled
  /// whether the mailbox stored it.
  Unconfirmed
}

/// What happens to a request.
pub type Event {
  /// Its sealed bytes are ready to be stored.
  Seal

  /// An append is about to be made.
  BeginAppend(now: Instant)

  /// The mailbox gave a matching receipt.
  Store

  /// The named party's `Hello` consumed the request's offer.
  Connect

  /// The clock moved to `now`.
  Tick(now: Instant)
}

/// A request's state and its one deadline.
pub type Model {
  Model(state: State, deadline: Instant)
}

/// Why an event was refused. The model is unchanged.
pub type Refusal {
  /// The request has not been sealed.
  NotSealed

  /// No append has begun, so no receipt can be for this request.
  NotSending

  /// The deadline has come, so nothing may be sent.
  DeadlineReached

  /// The request is over.
  Over
}

/// Why a request has not been delivered yet. It is stored and shown to the
/// operator, and never ends a request. Numbers are the only values that a
/// mailbox chooses.
pub type Trouble {
  /// The requester's own mailbox could not be reached, or was busy.
  HomeUnavailable

  /// The requester's own mailbox refused the invitation's deadline.
  HomeRefusedDeadline

  /// The requester's own mailbox has no room for the invitation.
  HomeFull

  /// The requester's own mailbox refused the invitation in another way.
  HomeRefused

  /// The intro mailbox could not be reached, or was busy, or its answer
  /// was lost.
  MailboxUnavailable

  /// The intro mailbox has no such queue, or the queue has no key.
  NoIntroQueue

  /// The intro mailbox does not serve the key that the accepted record
  /// names. The mailbox may be wrong, or the record out of date. Neither
  /// changes the pin.
  AnotherKey

  /// The document matches the record, but nothing can be sealed to it.
  UnusableKey

  /// The mailbox offers no postage that this daemon has and its policy
  /// allows. These are the kinds it offered, as numbers.
  NoUsablePostage(kinds: List(Int))

  /// The mailbox asks for a proof of work outside the limits. Nothing was
  /// hashed for it.
  DifficultyRefused(difficulty: Int)

  /// No proof was found while the challenge could still be accepted.
  ProofNotFound

  /// The request has had `limits.max_intro_proofs` proofs, and no more
  /// will be made for it.
  ProofsSpent

  /// The mailbox refused postage that this daemon had just made.
  PostageRefused

  /// The name has had all the requests it may take for now. Postage does
  /// not change that.
  QueueFull

  /// The mailbox refused every safe deadline, so the two clocks disagree.
  DeadlineRefused

  /// The mailbox holds another request under this one's identifier.
  RequestConflict

  /// The mailbox's receipt is for something else.
  WrongReceipt

  /// The mailbox answered in a way this build does not understand, or did
  /// not understand the request.
  MailboxIncompatible

  /// The carrier policy does not permit the mailbox.
  CarrierForbids
}

/// What an append's answer means.
pub type Answer {
  /// The mailbox stored this request, now or before.
  Accepted

  /// Everything else was in order, and the postage was not. The mailbox
  /// does not know the request.
  PostageNeeded

  /// The mailbox refused this retention deadline, before it looked at the
  /// postage.
  DeadlineTooFar

  /// Anything else. Whether the request was stored may be unknown.
  Failed(trouble: Trouble)
}

/// How much of a request's lifetime to ask the mailbox to keep it for.
pub type Retention {
  /// Until the sealed deadline.
  Whole

  /// Until one hour before it, the shortest that is safe.
  HourShorter
}

// ------------------------------------------------------------- the request

/// A request that was just committed.
///
/// ## Examples
///
/// ```gleam
/// intro_send.new(Instant(1_800_082_800))
/// // -> Model(Preparing, Instant(1_800_082_800))
/// ```
pub fn new(deadline: Instant) -> Model {
  Model(state: Preparing, deadline:)
}

/// Applies an event, by the table in the module doc.
///
/// ## Examples
///
/// ```gleam
/// assert intro_send.transition(Model(Sealed, Instant(10)), BeginAppend(Instant(10)))
///   == Error(DeadlineReached)
/// ```
pub fn transition(model: Model, event: Event) -> Result(Model, Refusal) {
  let to = fn(state) { Ok(Model(..model, state:)) }

  // Every state meets every event. The stranger's `Hello` is proof of
  // delivery wherever the request was.
  case model.state, event {
    _, Connect -> to(Connected)

    Preparing, Seal -> to(Sealed)
    Sealed, Seal | Sending, Seal -> Ok(model)
    Delivered, Seal | Connected, Seal | Expired, Seal | Unconfirmed, Seal ->
      Error(Over)

    Preparing, BeginAppend(_) -> Error(NotSealed)
    Sealed, BeginAppend(now:) | Sending, BeginAppend(now:) ->
      case is_over(model.deadline, now) {
        True -> Error(DeadlineReached)
        False -> to(Sending)
      }

    Delivered, BeginAppend(_)
    | Connected, BeginAppend(_)
    | Expired, BeginAppend(_)
    | Unconfirmed, BeginAppend(_)
    -> Error(Over)

    Sending, Store | Unconfirmed, Store | Delivered, Store -> to(Delivered)
    Connected, Store -> Ok(model)
    Preparing, Store | Sealed, Store | Expired, Store -> Error(NotSending)

    Preparing, Tick(now:) | Sealed, Tick(now:) ->
      case is_over(model.deadline, now) {
        True -> to(Expired)
        False -> Ok(model)
      }

    Sending, Tick(now:) ->
      case is_over(model.deadline, now) {
        True -> to(Unconfirmed)
        False -> Ok(model)
      }

    Delivered, Tick(_)
    | Connected, Tick(_)
    | Expired, Tick(_)
    | Unconfirmed, Tick(_)
    -> Ok(model)
  }
}

/// Whether nothing may be sent any more. The deadline itself counts as
/// over, because a mailbox accepts only a retention deadline after its own
/// time.
///
/// ## Examples
///
/// ```gleam
/// assert intro_send.is_over(Instant(10), Instant(10))
/// ```
pub fn is_over(deadline: Instant, now: Instant) -> Bool {
  now.unix_seconds >= deadline.unix_seconds
}

/// What the contact of a request will be called: the name the operator
/// typed. If something already has that name, the first eight hex digits of
/// the request's identifier follow it. Nothing here comes from the named
/// party or from the description that was sent to it.
///
/// ## Examples
///
/// ```gleam
/// intro_send.contact_name(name, request, [])
/// // -> "agents@example.com"
/// ```
pub fn contact_name(
  name: Name,
  request: Id(Outgoing),
  in_use: List(String),
) -> String {
  let wanted = name_record.name_to_string(name)

  // Two contacts with one name would make it refer to neither.
  case intro.is_taken(wanted, in_use) {
    False -> wanted
    True -> wanted <> "-" <> string.slice(id.to_hex(request), 0, 8)
  }
}

/// SHA-256 over what an idempotency key stands for: the name, the budget,
/// who approves the `Hello`, and the description. Each part has one
/// encoding, so no two requests share one.
///
/// How the name is looked up is not part of it. Those options say which
/// evidence the operator accepts and not what is sent, and once a request
/// is committed nothing is looked up for it. A repeat may therefore leave
/// out an approval, or bring a fresh chain file.
///
/// ## Examples
///
/// ```gleam
/// intro_send.arguments_digest(suite, name, AutoApprove, 10, description)
/// // -> <<_:256>>
/// ```
pub fn arguments_digest(
  suite: Suite,
  name: Name,
  approval: Approval,
  budget: Int,
  description: Secret,
) -> BitArray {
  let text = name_record.name_to_string(name)

  // Each approver has its own byte.
  let approver = case approval {
    AutoApprove -> 1
    OperatorApproves -> 0
  }

  // The description is exposed only to be hashed, and comes last, so it
  // needs no length.
  suite.sha256(<<
    "pondline-intro-send-v1":utf8,
    string.byte_size(text):size(16),
    text:utf8,
    approver:size(8),
    budget:size(64),
    secret.expose(description):bits,
  >>)
}

// ------------------------------------------------------- the mailboxes

/// Whether the requester's own mailbox stored the invitation under
/// `locator`.
///
/// ## Examples
///
/// ```gleam
/// intro_send.judge_blob(locator, Ok(protocol.BlobStored(locator)))
/// // -> Ok(Nil)
/// ```
pub fn judge_blob(
  locator: Id(Blob),
  answer: Result(protocol.Response, ClientError),
) -> Result(Nil, Trouble) {
  case answer {
    Ok(protocol.BlobStored(blob:)) if blob == locator -> Ok(Nil)
    Ok(protocol.BlobStored(_)) -> Error(HomeRefused)

    Ok(protocol.Refused(reason:)) ->
      case reason {
        protocol.Unavailable -> Error(HomeUnavailable)
        protocol.BadDeadline -> Error(HomeRefusedDeadline)
        protocol.QuotaExceeded -> Error(HomeFull)

        protocol.Unauthorized
        | protocol.Conflict
        | protocol.TooLarge
        | protocol.Malformed
        | protocol.UnsupportedVersion
        | protocol.BadAdmission -> Error(HomeRefused)
      }

    Ok(protocol.QueueCreated(_))
    | Ok(protocol.Appended(_))
    | Ok(protocol.Batch(_))
    | Ok(protocol.Acked)
    | Ok(protocol.QueueDeleted)
    | Ok(protocol.SealedBlob(_))
    | Ok(protocol.RendezvousOpened(..))
    | Ok(protocol.RendezvousClaimed(..))
    | Ok(protocol.RendezvousSent)
    | Ok(protocol.RendezvousMessages(_))
    | Ok(protocol.RendezvousClosed)
    | Ok(protocol.IntroKeyStored)
    | Ok(protocol.IntroKeyServed(..)) -> Error(HomeRefused)

    // Storing the same bytes again is safe, so an unknown result is only a
    // reason to try again.
    Error(error) ->
      case error {
        mailbox_client.CarrierRefused -> Error(CarrierForbids)

        mailbox_client.DialFailed
        | mailbox_client.TimedOut
        | mailbox_client.ConnectionClosedEarly -> Error(HomeUnavailable)

        mailbox_client.HttpStatus(_)
        | mailbox_client.MalformedHttp(_)
        | mailbox_client.MalformedBody(_) -> Error(HomeRefused)
      }
  }
}

/// The documents and offers in the answer to a `GetIntroKey`. They are
/// untrusted until `key_for` has matched a document to the record.
///
/// ## Examples
///
/// ```gleam
/// intro_send.judge_keys(Ok(protocol.Refused(protocol.Unauthorized)))
/// // -> Error(NoIntroQueue)
/// ```
pub fn judge_keys(
  answer: Result(protocol.Response, ClientError),
) -> Result(#(protocol.IntroKeys, List(protocol.Offer)), Trouble) {
  case answer {
    Ok(protocol.IntroKeyServed(keys:, offers:)) -> Ok(#(keys, offers))

    Ok(protocol.Refused(reason:)) ->
      case reason {
        protocol.Unauthorized -> Error(NoIntroQueue)
        protocol.Unavailable -> Error(MailboxUnavailable)

        // None of these belongs to this request.
        protocol.Conflict
        | protocol.QuotaExceeded
        | protocol.TooLarge
        | protocol.BadDeadline
        | protocol.Malformed
        | protocol.UnsupportedVersion
        | protocol.BadAdmission -> Error(MailboxIncompatible)
      }

    Ok(protocol.QueueCreated(_))
    | Ok(protocol.Appended(_))
    | Ok(protocol.Batch(_))
    | Ok(protocol.Acked)
    | Ok(protocol.QueueDeleted)
    | Ok(protocol.BlobStored(_))
    | Ok(protocol.SealedBlob(_))
    | Ok(protocol.RendezvousOpened(..))
    | Ok(protocol.RendezvousClaimed(..))
    | Ok(protocol.RendezvousSent)
    | Ok(protocol.RendezvousMessages(_))
    | Ok(protocol.RendezvousClosed)
    | Ok(protocol.IntroKeyStored) -> Error(MailboxIncompatible)

    Error(error) -> Error(client_trouble(error))
  }
}

/// The one document a request may be sealed to: the one whose hash is the
/// `ik` of the record that was committed with it. The mailbox's other
/// documents, and their order, mean nothing.
///
/// ## Examples
///
/// ```gleam
/// intro_send.key_for(suite, record, keys)
/// // -> Error(AnotherKey)
/// ```
pub fn key_for(
  suite: Suite,
  record: Record,
  keys: protocol.IntroKeys,
) -> Result(IntroKey, Trouble) {
  let served = [keys.current, ..option.values([keys.previous])]

  list.find(served, fn(key) {
    intro_key.key_hash(suite, key) == name_record.key_hash(record)
  })
  |> result.replace_error(AnotherKey)
}

/// The retention deadlines to offer, in order. Each is later than `now`.
/// The module doc says why there are two and no more.
///
/// ## Examples
///
/// ```gleam
/// assert intro_send.retentions(Instant(100), Instant(10)) == [Whole]
/// ```
pub fn retentions(deadline: Instant, now: Instant) -> List(Retention) {
  list.filter([Whole, HourShorter], fn(retention) {
    !is_over(retention_deadline(deadline, retention), now)
  })
}

/// The instant a retention means for a request with this deadline.
///
/// ## Examples
///
/// ```gleam
/// assert intro_send.retention_deadline(Instant(7200), HourShorter)
///   == Instant(3600)
/// ```
pub fn retention_deadline(deadline: Instant, retention: Retention) -> Instant {
  case retention {
    Whole -> deadline
    HourShorter -> time.add(deadline, 0 - limits.retention_slack_seconds)
  }
}

/// What the answer to an append of `sealed` means. `deadline` is the
/// request's own.
///
/// The mailbox keeps the first deadline it accepted for a request, so a
/// receipt may hold either of the two this daemon ever offers, whichever
/// was offered this time.
///
/// ## Examples
///
/// ```gleam
/// intro_send.judge_append(suite, queue, sealed, deadline, answer)
/// // -> Accepted
/// ```
pub fn judge_append(
  suite: Suite,
  queue: Id(Queue),
  sealed: Secret,
  deadline: Instant,
  answer: Result(protocol.Response, ClientError),
) -> Answer {
  // Every answer, and every way of getting none, has its own meaning.
  case answer {
    Ok(protocol.Appended(receipt:)) -> {
      // The bytes are exposed only to be hashed.
      let digest = suite.sha256(secret.expose(sealed))

      // A receipt for anything else accepts nothing of ours.
      case is_receipt_for(receipt, queue, digest, deadline) {
        True -> Accepted
        False -> Failed(WrongReceipt)
      }
    }

    Ok(protocol.Refused(reason:)) ->
      case reason {
        protocol.BadAdmission -> PostageNeeded
        protocol.BadDeadline -> DeadlineTooFar

        protocol.QuotaExceeded -> Failed(QueueFull)
        protocol.Unauthorized -> Failed(NoIntroQueue)
        protocol.Conflict -> Failed(RequestConflict)
        protocol.Unavailable -> Failed(MailboxUnavailable)

        protocol.TooLarge | protocol.Malformed | protocol.UnsupportedVersion ->
          Failed(MailboxIncompatible)
      }

    Ok(protocol.QueueCreated(_))
    | Ok(protocol.Batch(_))
    | Ok(protocol.Acked)
    | Ok(protocol.QueueDeleted)
    | Ok(protocol.BlobStored(_))
    | Ok(protocol.SealedBlob(_))
    | Ok(protocol.RendezvousOpened(..))
    | Ok(protocol.RendezvousClaimed(..))
    | Ok(protocol.RendezvousSent)
    | Ok(protocol.RendezvousMessages(_))
    | Ok(protocol.RendezvousClosed)
    | Ok(protocol.IntroKeyStored)
    | Ok(protocol.IntroKeyServed(..)) -> Failed(MailboxIncompatible)

    Error(error) -> Failed(client_trouble(error))
  }
}

/// Whether a receipt names exactly this request, its queue and one of the
/// two deadlines this daemon offers for it.
fn is_receipt_for(
  receipt: protocol.AppendReceipt,
  queue: Id(Queue),
  digest: BitArray,
  deadline: Instant,
) -> Bool {
  let envelope: Result(Id(Envelope), Nil) = intro_pow.envelope_id(digest)
  let offered = list.map([Whole, HourShorter], retention_deadline(deadline, _))

  receipt.queue == queue
  && Ok(receipt.envelope) == envelope
  && receipt.digest == digest
  && list.contains(offered, receipt.retention_deadline)
}

/// A call that got no answer this build can read. For an append, whether
/// the mailbox stored the request is unknown after every one of these but
/// the first two.
fn client_trouble(error: ClientError) -> Trouble {
  case error {
    mailbox_client.CarrierRefused -> CarrierForbids

    mailbox_client.DialFailed
    | mailbox_client.TimedOut
    | mailbox_client.ConnectionClosedEarly -> MailboxUnavailable

    mailbox_client.HttpStatus(_)
    | mailbox_client.MalformedHttp(_)
    | mailbox_client.MalformedBody(_) -> MailboxIncompatible
  }
}

// --------------------------------------------------------------- troubles

/// A trouble as the store keeps it and the local API names it: a word, and
/// for two of them numbers after a colon.
///
/// ## Examples
///
/// ```gleam
/// assert intro_send.trouble_to_text(NoUsablePostage([2, 7]))
///   == "no_usable_postage:2,7"
/// ```
pub fn trouble_to_text(trouble: Trouble) -> String {
  case trouble {
    NoUsablePostage(kinds:) ->
      "no_usable_postage:" <> string.join(list.map(kinds, int.to_string), ",")

    DifficultyRefused(difficulty:) ->
      "difficulty_refused:" <> int.to_string(difficulty)

    HomeUnavailable -> "home_unavailable"
    HomeRefusedDeadline -> "home_refused_deadline"
    HomeFull -> "home_full"
    HomeRefused -> "home_refused"
    MailboxUnavailable -> "mailbox_unavailable"
    NoIntroQueue -> "no_intro_queue"
    AnotherKey -> "another_key"
    UnusableKey -> "unusable_key"
    ProofNotFound -> "proof_not_found"
    ProofsSpent -> "proofs_spent"
    PostageRefused -> "postage_refused"
    QueueFull -> "queue_full"
    DeadlineRefused -> "deadline_refused"
    RequestConflict -> "request_conflict"
    WrongReceipt -> "wrong_receipt"
    MailboxIncompatible -> "mailbox_incompatible"
    CarrierForbids -> "carrier_forbids"
  }
}

/// Every trouble that has no numbers, for reading one back.
const plain_troubles = [
  HomeUnavailable,
  HomeRefusedDeadline,
  HomeFull,
  HomeRefused,
  MailboxUnavailable,
  NoIntroQueue,
  AnotherKey,
  UnusableKey,
  ProofNotFound,
  ProofsSpent,
  PostageRefused,
  QueueFull,
  DeadlineRefused,
  RequestConflict,
  WrongReceipt,
  MailboxIncompatible,
  CarrierForbids,
]

/// Reads a stored trouble back. Only what `trouble_to_text` writes is read.
///
/// ## Examples
///
/// ```gleam
/// assert intro_send.trouble_from_text("queue_full") == Ok(QueueFull)
/// ```
pub fn trouble_from_text(text: String) -> Result(Trouble, Nil) {
  // Two carry numbers after a colon, and the rest are one word.
  use found <- result.try(case text {
    "no_usable_postage:" -> Ok(NoUsablePostage([]))
    "no_usable_postage:" <> kinds ->
      string.split(kinds, ",")
      |> list.try_map(int.parse)
      |> result.map(NoUsablePostage)

    "difficulty_refused:" <> bits ->
      int.parse(bits) |> result.map(DifficultyRefused)

    _ -> list.find(plain_troubles, fn(one) { trouble_to_text(one) == text })
  })

  // `int.parse` reads more spellings than are ever written.
  use <- bool.guard(trouble_to_text(found) != text, Error(Nil))
  Ok(found)
}

/// A trouble in words for the operator, with what to do when there is
/// something. The only values are numbers.
///
/// ## Examples
///
/// ```gleam
/// intro_send.describe_trouble(DifficultyRefused(40))
/// // -> "the mailbox asks for a proof of 40 bits, ..."
/// ```
pub fn describe_trouble(trouble: Trouble) -> String {
  case trouble {
    HomeUnavailable ->
      "this daemon's own mailbox could not be reached; it will try again"

    HomeRefusedDeadline ->
      "this daemon's own mailbox refused the deadline; check this machine's clock"

    HomeFull -> "this daemon's own mailbox has no room for the invitation"
    HomeRefused -> "this daemon's own mailbox refused the invitation"

    MailboxUnavailable ->
      "the name's mailbox could not be reached, or its answer was lost; it will try again"

    NoIntroQueue ->
      "the name's mailbox takes no requests for this name; the record may be out of date"

    AnotherKey ->
      "the name's mailbox does not serve the key that the accepted record names; the mailbox may be wrong or the record out of date, so nothing is sealed, the pin has not changed, and it will look again until the deadline"

    UnusableKey ->
      "nothing can be sealed to the key that the record names; ask the name's owner"

    NoUsablePostage(kinds:) ->
      "the name's mailbox offers no postage this daemon can use (it offers kinds "
      <> kinds_text(kinds)
      <> ")"

    DifficultyRefused(difficulty:) ->
      "the name's mailbox asks for a proof of "
      <> int.to_string(difficulty)
      <> " bits, and this daemon makes proofs only of "
      <> int.to_string(limits.min_intro_pow_bits)
      <> " to "
      <> int.to_string(limits.max_intro_pow_bits)

    ProofNotFound ->
      "no proof of work was found while the challenge was good; it will try again"

    ProofsSpent ->
      "the request has used its "
      <> int.to_string(limits.max_intro_proofs)
      <> " proofs of work, and no more will be made for it"

    PostageRefused ->
      "the name's mailbox refused the postage; it will try again"

    QueueFull ->
      "the name has all the requests it takes for now; more postage would not help, and it will try again"

    DeadlineRefused ->
      "the name's mailbox refused the deadline; check this machine's clock"

    RequestConflict ->
      "the name's mailbox holds another request under this one's identifier"

    WrongReceipt -> "the name's mailbox gave a receipt for something else"

    MailboxIncompatible ->
      "the name's mailbox and this build do not understand each other"

    CarrierForbids -> "the carrier policy does not permit the mailbox"
  }
}

/// The offered kinds as numbers.
fn kinds_text(kinds: List(Int)) -> String {
  case kinds {
    [] -> "none"
    [_, ..] -> string.join(list.map(kinds, int.to_string), ", ")
  }
}

/// A trouble, or none, read back from its stored text. Text that is not a
/// trouble is an error, because it is a damaged row.
///
/// ## Examples
///
/// ```gleam
/// assert intro_send.stored_trouble(None) == Ok(None)
/// ```
pub fn stored_trouble(text: Option(String)) -> Result(Option(Trouble), Nil) {
  case text {
    None -> Ok(None)
    Some(text) -> trouble_from_text(text) |> result.map(Some)
  }
}
