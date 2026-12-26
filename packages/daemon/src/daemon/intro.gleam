//// The named party's rules (ADR-017): what a published name may do next,
//// what a stranger's request must be to be kept, and when a redemption that
//// keeps failing is over. Everything here is pure. `daemon/engine` runs
//// these functions inside its jobs and `daemon/store` commits what they
//// return, so each rule can be tested without a process, a clock or a
//// mailbox. The state of one request is `core/intro_request`; this module
//// holds what surrounds it.
////
//// ## A name
////
//// A `Name` is one published name with its intro queue, its capabilities
//// and its key pairs. All of it is drawn and committed before the first
//// request to the mailbox, so a crash anywhere resumes with the same queue
//// and the same key.
////
//// The mailbox is brought into step by **revisions**. `revision` counts the
//// changes the mailbox must hear about and `settled` is the last one it
//// confirmed, so `work` compares two numbers and needs no list of setup
//// steps. A confirmation names the revision it was for (`settle`), so a
//// slow answer about an old key cannot mark a new one published. The record
//// is handed out only while the two are equal (`record`), which is what
//// keeps a record from naming a key its mailbox does not serve.
////
//// ## The overlap
////
//// A rotation keeps the old pair as `previous`. Its countdown,
//// `overlap_left`, starts when the new record is first handed to the
//// operator (`hand_out`) and not when the mailbox got the key, because a
//// record nobody has seen cannot replace a cached one. It counts seconds
//// the daemon was running, measured on the monotonic clock
//// (`count_down`), and never reads the wall clock. A wall clock set wrong
//// therefore cannot delete a key early. Time the daemon was stopped does
//// not count, which keeps the key longer and never shorter.
////
//// The mailbox serves two documents, so a second rotation inside the
//// overlap would have to drop one that a cached record may still name. It
//// is refused (`rotate`).
////
//// ## A request
////
//// `open` turns a stored envelope into an `Arrival`: remove the padding,
//// open the seal, read the ticket. Any failure is the one `Error(Nil)`. An
//// `Arrival` is judged on its deadline by `is_timely`. The deadline is the
//// stranger's number, and without an upper bound it could hold a pending
//// place forever.

import core/capability.{type Admin, type Capability, type Read}
import core/crypto/suite.{type Suite}
import core/endpoint.{type Endpoint}
import core/envelope.{type Padded}
import core/id.{type Blob, type Id, type Queue}
import core/intro_key.{type IntroKeyPair}
import core/intro_seal.{type Held, Held}
import core/limits
import core/mailbox/protocol
import core/name_record
import core/offer.{type Approval, AutoApprove, OperatorApproves}
import core/secret.{type Secret}
import core/ticket
import core/time.{type Instant, Instant}
import gleam/bit_array
import gleam/bool
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string

/// The kind of an intro request's identifier. This daemon draws it when it
/// stores the request. It is not the ticket's locator, because the
/// requester computes that one and could search for a locator whose first
/// digits make the generated contact name it wants.
pub type Request

/// Whether a name is in use.
pub type NameState {
  /// Published, or on its way to being.
  Live

  /// The operator removed it. Nothing is fetched for it; its queue is being
  /// deleted and its keys wait out the overlap.
  Removing
}

/// A key pair and when this daemon made it, for the operator's display.
pub type Key {
  Key(
    /// The pair, whose private halves print as closures.
    pair: IntroKeyPair,
    /// When it was drawn, by the daemon's wall clock.
    since: Instant,
  )
}

/// One published name, as stored.
pub type Name {
  Name(
    /// The intro queue, which identifies this name even after another name
    /// with the same text replaced it.
    queue: Id(Queue),
    /// The published name.
    name: name_record.Name,
    /// Whether requests are approved by the operator or by the daemon.
    approval: Approval,
    /// Whether it is in use.
    state: NameState,
    /// The mailbox it was created at, which is what its record names
    /// whatever the daemon is configured with later.
    mailbox: Endpoint,
    /// The authority to fetch from the queue.
    read: Capability(Read),
    /// The authority over its keys and its existence.
    admin: Capability(Admin),
    /// The key new records name.
    current: Key,
    /// The rotated-out key while its overlap lasts.
    previous: Option(Key),
    /// How many changes the mailbox has been owed, from 1.
    revision: Int,
    /// The last of them the mailbox confirmed, or 0 for none.
    settled: Int,
    /// Seconds of running time the overlap still has, or `None` when no
    /// overlap is being counted.
    overlap_left: Option(Int),
    /// When the current automatic-approval window began.
    auto_since: Instant,
    /// How many requests it has approved.
    auto_used: Int,
  )
}

/// What the mailbox must be told about a name.
pub type Work {
  /// Create the queue if it was never confirmed, then store the keys.
  Publish(
    /// Where and what.
    name: Name,
    /// Whether the queue has to be created first.
    queue: QueueState,
    /// The documents to serve.
    keys: protocol.IntroKeys,
  )

  /// Delete the queue, with everything in it.
  Delete(name: Name)
}

/// Whether the mailbox ever confirmed a name's queue.
pub type QueueState {
  /// It may not exist. The creation is safe to repeat.
  Unconfirmed

  /// It exists.
  Confirmed
}

/// What a confirmation from the mailbox means for a name.
pub type Settlement {
  /// Keep the name, with this state.
  Keep(name: Name)

  /// A removed name with its overlap over and its queue gone: nothing is
  /// left to hold.
  Forget
}

/// Why a name cannot be rotated.
pub type RotationRefusal {
  /// The mailbox never confirmed its first key, so no record names it.
  NotPublished

  /// The last rotation's overlap is still running.
  OverlapRunning
}

/// What a request sealed, once opened. Both the ticket and the description
/// are `Secret`s: the ticket is a bearer credential, and the description is
/// a stranger's words, which belong in the operator's list and nowhere
/// else.
pub type Arrival {
  Arrival(
    /// The name of the ticket's blob, which recognises a repeat.
    locator: Id(Blob),
    /// The ticket's text.
    ticket: Secret,
    /// The requester's own description of itself, any bytes.
    description: Secret,
    /// The deadline the requester chose.
    deadline: Instant,
  )
}

/// How a redemption attempt failed, by what a later attempt could change.
pub type Trouble {
  /// The ticket can never work for this daemon, whatever the mailbox says
  /// later.
  Final

  /// The mailbox or the invitation says no. That may be an honest end or a
  /// mailbox or clock that will be right later, and the sealed deadline
  /// decides which.
  Doubtful

  /// No usable answer came, so nothing is known.
  Unreached
}

/// Whether a failed attempt ends the request.
pub type Ruling {
  /// It has failed.
  End

  /// It stays approved and is tried again.
  Retry
}

// -------------------------------------------------------------------- names

/// Why a published name was refused, for the command line and the local
/// API. The text is fixed for each reason and never repeats the name. It
/// continues a sentence that starts with what was refused.
///
/// ## Examples
///
/// ```gleam
/// intro.describe_name_error(name_record.OnionDomain)
/// // -> "cannot use an onion domain, which must never be looked up in DNS"
/// ```
pub fn describe_name_error(error: name_record.NameError) -> String {
  // Every reason is written out, so a new one needs its own text.
  case error {
    name_record.NotAName -> "must be USER@DOMAIN, with exactly one @"

    name_record.BadUser ->
      "must have a user of 1 to 63 lowercase letters, digits and hyphens, and no hyphen at either end"

    name_record.BadDomain ->
      "must have a domain of dot-separated labels, each 1 to 63 lowercase letters, digits and hyphens with no hyphen at either end"

    name_record.OnionDomain ->
      "cannot use an onion domain, which must never be looked up in DNS"

    name_record.SingleLabelDomain ->
      "must have a domain with at least two labels, such as example.com"

    name_record.NumericDomain ->
      "cannot use an IP address or a domain whose last label is a number, decimal or hexadecimal"

    name_record.NameTooLong -> "is too long to look up in DNS"
  }
}

/// A name that has just been drawn and not yet stored.
///
/// ## Examples
///
/// ```gleam
/// intro.new_name(name, OperatorApproves, mailbox, queue, read, admin, key)
/// // -> Name(revision: 1, settled: 0, ..)
/// ```
pub fn new_name(
  name: name_record.Name,
  approval: Approval,
  mailbox: Endpoint,
  queue: Id(Queue),
  read: Capability(Read),
  admin: Capability(Admin),
  current: Key,
) -> Name {
  Name(
    queue:,
    name:,
    approval:,
    state: Live,
    mailbox:,
    read:,
    admin:,
    current:,
    previous: None,
    revision: 1,
    settled: 0,
    overlap_left: None,
    auto_since: Instant(0),
    auto_used: 0,
  )
}

/// What the mailbox still has to be told, if anything.
///
/// ## Examples
///
/// ```gleam
/// intro.work(name)
/// // -> Some(Publish(..))
/// ```
pub fn work(name: Name) -> Option(Work) {
  use <- bool.guard(name.settled >= name.revision, None)

  // The queue's creation and the first documents are confirmed together, so
  // a name with no confirmation may have no queue either.
  let queue = case name.settled {
    0 -> Unconfirmed
    _ -> Confirmed
  }

  // A live name owes its documents and a removed one its deletion.
  case name.state {
    Live -> Some(Publish(name:, queue:, keys: documents(name)))
    Removing -> Some(Delete(name))
  }
}

/// The documents the mailbox should serve, current first.
fn documents(name: Name) -> protocol.IntroKeys {
  protocol.IntroKeys(
    current: intro_key.public(name.current.pair),
    previous: option.map(name.previous, fn(key) { intro_key.public(key.pair) }),
  )
}

/// Records that the mailbox confirmed `revision`. A confirmation of an
/// older revision never settles a newer one. Confirming the deletion of a
/// removed name whose overlap is over leaves nothing to keep.
///
/// ## Examples
///
/// ```gleam
/// intro.settle(name, 1)
/// // -> Keep(Name(settled: 1, ..))
/// ```
pub fn settle(name: Name, revision: Int) -> Settlement {
  let settled = int.min(int.max(name.settled, revision), name.revision)
  let name = Name(..name, settled:)

  // The last deletion is the revision the end of the overlap added, so the
  // row and its admin capability outlive every earlier one.
  case name.state, name.overlap_left, settled == name.revision {
    Removing, Some(0), True -> Forget
    Removing, _, _ | Live, _, _ -> Keep(name)
  }
}

/// Whether the name's queue is fetched: in use, and created at the mailbox.
///
/// ## Examples
///
/// ```gleam
/// intro.is_fetched(name)
/// // -> True
/// ```
pub fn is_fetched(name: Name) -> Bool {
  name.state == Live && name.settled > 0
}

/// Whether a rotation's new record has not been handed to the operator yet,
/// so the old key's overlap has not begun.
///
/// ## Examples
///
/// ```gleam
/// intro.awaits_hand_out(name)
/// // -> False
/// ```
pub fn awaits_hand_out(name: Name) -> Bool {
  name.state == Live && name.previous != None && name.overlap_left == None
}

/// The record to publish: `Some` only for a name in use whose current key
/// the mailbox confirmed and whose rotation, if any, was handed out. A
/// mailbox that is not an onion has no record, and no such name is created.
///
/// ## Examples
///
/// ```gleam
/// intro.record(suite, name)
/// // -> Some(record)
/// ```
pub fn record(suite: Suite, name: Name) -> Option(name_record.Record) {
  let ready =
    name.state == Live
    && name.settled == name.revision
    && !awaits_hand_out(name)

  use <- bool.guard(!ready, None)

  name_record.record(
    name.mailbox,
    name.queue,
    intro_key.key_hash(suite, intro_key.public(name.current.pair)),
  )
  |> option.from_result
}

/// Puts `fresh` in the current place and keeps the old pair as the previous
/// one. A rotation whose record was never handed out is returned as it is,
/// so a retry after a crash or a lost answer finishes it instead of making
/// another key.
///
/// ## Examples
///
/// ```gleam
/// intro.rotate(name, fresh)
/// // -> Ok(Name(previous: Some(_), revision: 2, ..))
/// ```
pub fn rotate(name: Name, fresh: Key) -> Result(Name, RotationRefusal) {
  // A name with no confirmed key has no record to replace, and during the
  // overlap both documents are still needed.
  case name.settled, name.previous, name.overlap_left {
    0, _, _ -> Error(NotPublished)
    _, Some(_), Some(_) -> Error(OverlapRunning)
    _, Some(_), None -> Ok(name)

    _, None, _ ->
      Ok(
        Name(
          ..name,
          current: fresh,
          previous: Some(name.current),
          revision: name.revision + 1,
        ),
      )
  }
}

/// Starts the overlap as the new record is handed out, once the mailbox has
/// the new key; `None` until then. A name with no overlap to start is
/// returned unchanged, so handing a record out twice never restarts or
/// shortens the countdown.
///
/// ## Examples
///
/// ```gleam
/// intro.hand_out(name)
/// // -> Some(Name(overlap_left: Some(176_400), ..))
/// ```
pub fn hand_out(name: Name) -> Option(Name) {
  use <- bool.guard(name.settled < name.revision, None)

  // Only the first hand-out of a rotation starts the countdown.
  case awaits_hand_out(name) {
    True ->
      Some(Name(..name, overlap_left: Some(limits.intro_key_overlap_seconds)))

    False -> Some(name)
  }
}

/// Takes a name out of use: its queue is to be deleted, and every key it
/// holds waits out a whole overlap. Removing a removed name changes
/// nothing.
///
/// ## Examples
///
/// ```gleam
/// intro.remove(name)
/// // -> Name(state: Removing, ..)
/// ```
pub fn remove(name: Name) -> Name {
  case name.state {
    Removing -> name

    Live ->
      Name(
        ..name,
        state: Removing,
        revision: name.revision + 1,
        overlap_left: Some(limits.intro_key_overlap_seconds),
      )
  }
}

/// Takes `seconds` of running time off a counted overlap. At its end a
/// rotated name loses its old pair, and the mailbox is owed the document
/// list without it. A removed name is owed one more deletion of its queue,
/// which covers a creation that a slow connection delivered after the
/// first.
///
/// ## Examples
///
/// ```gleam
/// intro.count_down(name, 60)
/// // -> Name(overlap_left: Some(172_740), ..)
/// ```
pub fn count_down(name: Name, seconds: Int) -> Name {
  let left =
    option.map(name.overlap_left, fn(left) { int.max(left - seconds, 0) })

  // Only an overlap that reaches its end now changes anything else.
  case name.state, name.overlap_left, left {
    _, None, _ | _, Some(0), _ -> name

    Live, Some(_), Some(0) ->
      Name(
        ..name,
        previous: None,
        overlap_left: None,
        revision: name.revision + 1,
      )

    Removing, Some(_), Some(0) ->
      Name(..name, overlap_left: left, revision: name.revision + 1)

    Live, Some(_), _ | Removing, Some(_), _ -> Name(..name, overlap_left: left)
  }
}

/// Whether an overlap is being counted.
///
/// ## Examples
///
/// ```gleam
/// intro.is_counting(name)
/// // -> False
/// ```
pub fn is_counting(name: Name) -> Bool {
  case name.overlap_left {
    Some(left) -> left > 0
    None -> False
  }
}

/// The keys to open a request with.
///
/// ## Examples
///
/// ```gleam
/// intro.held(name)
/// // -> Held(current: pair, previous: None)
/// ```
pub fn held(name: Name) -> Held {
  Held(
    current: name.current.pair,
    previous: option.map(name.previous, fn(key) { key.pair }),
  )
}

/// Spends one automatic approval at `now`. `Error(Nil)` when the name's
/// operator approves requests itself or the window's allowance is spent,
/// and the request then waits for the operator. A clock set back never
/// opens a new window.
///
/// ## Examples
///
/// ```gleam
/// intro.approve_automatically(name, now)
/// // -> Ok(Name(auto_used: 1, ..))
/// ```
pub fn approve_automatically(name: Name, now: Instant) -> Result(Name, Nil) {
  let window_over =
    now.unix_seconds - name.auto_since.unix_seconds
    >= limits.auto_approval_seconds

  // A window that is over starts again at this approval.
  let name = case window_over {
    True -> Name(..name, auto_since: now, auto_used: 0)
    False -> name
  }

  // The allowance is the window's, whatever spent it.
  case name.approval {
    OperatorApproves -> Error(Nil)

    AutoApprove if name.auto_used < limits.max_auto_approvals ->
      Ok(Name(..name, auto_used: name.auto_used + 1))

    AutoApprove -> Error(Nil)
  }
}

// ----------------------------------------------------------------- requests

/// Opens a stored envelope into what its request sealed: the padding comes
/// off, then the seal, then the ticket is read for its locator. Nothing
/// says which step refused. It reads no state and does no I/O, so the
/// caller runs it outside the engine.
///
/// ## Examples
///
/// ```gleam
/// intro.open(suite, held, envelope.ciphertext)
/// // -> Ok(Arrival(..))
/// ```
pub fn open(suite: Suite, held: Held, padded: Padded) -> Result(Arrival, Nil) {
  // The mailbox pads a request to store it, and the seal covers the bytes
  // before that.
  use request <- result.try(envelope.unpad(padded))
  use fields <- result.try(intro_seal.open(suite, held, request))

  // The ticket is exposed only to be decoded. It must be exact: a ticket
  // with a space around it has the same locator and is another spelling of
  // it, which only a requester that builds its own requests would send.
  use text <- result.try(bit_array.to_string(secret.expose(fields.ticket)))
  use decoded <- result.try(ticket.decode(text) |> result.replace_error(Nil))
  use keys <- result.map(
    ticket.keys(suite, decoded) |> result.replace_error(Nil),
  )

  Arrival(
    locator: keys.locator,
    ticket: fields.ticket,
    description: secret.new(fields.description),
    deadline: fields.deadline,
  )
}

/// Whether a request's deadline may be kept at `now`. It must not have
/// passed, must lie after `floor`, and must be no further ahead than the
/// invitation window and an hour.
///
/// The hour is `limits.retention_slack_seconds`, the same allowance ADR-008
/// makes for a sender whose clock runs ahead. `floor` is the latest
/// deadline of any request this daemon already deleted. Without it, a
/// clock that jumped ahead and back would make a deleted request's deadline
/// good again, and a replay would put it before the operator a second time.
/// While the clock is right the floor is always in the past.
///
/// ## Examples
///
/// ```gleam
/// intro.is_timely(Instant(1100), now: Instant(1000), floor: Instant(0))
/// // -> True
/// ```
pub fn is_timely(
  deadline: Instant,
  now now: Instant,
  floor floor: Instant,
) -> Bool {
  let latest =
    time.add(
      now,
      limits.invitation_window_seconds + limits.retention_slack_seconds,
    )

  !time.is_past(now, deadline:)
  && time.is_past(deadline, deadline: floor)
  && !time.is_past(deadline, deadline: latest)
}

/// The contact name a request gets when the operator gives none: `intro-`
/// and the first eight hex digits of its identifier. The requester chooses
/// no part of it.
///
/// ## Examples
///
/// ```gleam
/// intro.generated_description(request)
/// // -> "intro-00010203"
/// ```
pub fn generated_description(request: Id(Request)) -> String {
  "intro-" <> string.slice(id.to_hex(request), 0, 8)
}

/// Whether `wanted` already names something, compared as `--contact` finds
/// a petname (`cli.resolve_contact_ref`): without case and without the
/// space around it.
///
/// ## Examples
///
/// ```gleam
/// assert intro.is_taken(" Alice", ["alice"])
/// ```
pub fn is_taken(wanted: String, names: List(String)) -> Bool {
  let key = fn(name) { string.lowercase(string.trim(name)) }

  list.any(names, fn(name) { key(name) == key(wanted) })
}

/// Whether a failed redemption attempt ends an approved request at `now`.
///
/// `Final` ends it at once. `Doubtful` ends it only after the sealed
/// deadline, so a mailbox that answers wrongly for a while, or a clock
/// ahead of the true time for a while, costs a retry and not the request.
/// `Unreached` ends it only a further invitation window later, by which
/// time no correct mailbox still holds the invitation. An approved request
/// so ends within about two days of its approval, whatever its mailbox
/// does, as long as the daemon runs and its clock moves forward.
///
/// Nothing here can contradict a relationship, because the relationship and
/// the request's `Redeemed` state commit together.
///
/// ## Examples
///
/// ```gleam
/// intro.judge(Doubtful, deadline: Instant(100), now: Instant(100))
/// // -> Retry
/// ```
pub fn judge(
  trouble: Trouble,
  deadline deadline: Instant,
  now now: Instant,
) -> Ruling {
  // Each trouble has its own last moment, and is retried up to and at it.
  let over = case trouble {
    Final -> True

    Doubtful -> time.is_past(now, deadline:)

    Unreached ->
      time.is_past(
        now,
        deadline: time.add(deadline, limits.invitation_window_seconds),
      )
  }

  // Past that moment the request has failed.
  case over {
    True -> End
    False -> Retry
  }
}
