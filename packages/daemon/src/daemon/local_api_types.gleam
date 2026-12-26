//// The vocabulary the local API server shares with the daemon runtime.
////
//// The server does not call the runtime directly. It calls a `Backend`, a
//// record of one function per operation, so a test can serve the same
//// protocol over a fake and the real wiring is one function in
//// `daemon/local_api_backend`. The types here mirror the runtime's own API
//// types (`daemon/api`) field for field; when the runtime's shapes change,
//// the mapping in that one module changes with them and the server does
//// not.
////
//// The requests that this daemon sends to published names (ADR-017) are the
//// exception. `SendAsk`, `Evidence`, `IntroRequested`, `SendView` and `Live`
//// are the runtime's own types. They are plain values, and a copy of each
//// would add a second place for a new `check_pin` result or pin cause to
//// be forgotten.

import core/endpoint.{type Endpoint}
import core/id.{type Contact, type Id, type Message, type Queue, type Rendezvous}
import core/intro_key.{type KeyHash}
import core/intro_request
import core/name_record
import core/offer.{type Approval}
import core/secret.{type Secret}
import core/time.{type Instant}
import daemon/api.{type Evidence, type IntroRequested, type Live, type SendView}
import daemon/engine.{type SendAsk}
import daemon/intro
import daemon/name_trouble
import gleam/erlang/process.{type Subject}
import gleam/option.{type Option}

/// Why an operation failed, in terms an API client can act on.
pub type ApiError {
  /// The contact or message does not exist.
  NotFound

  /// The invitation file could not be redeemed.
  InvalidInvitation(reason: String)

  /// The operation is valid but not allowed now, such as sending past the
  /// budget. The reason is safe to show.
  Refused(reason: String)

  /// The runtime cannot serve the call right now.
  Unavailable
}

/// Where a relationship is in its life.
pub type PhaseName {
  Joining
  AwaitingAccept
  PendingApproval
  Active
  Closed
}

/// What is wrong with a contact that its phase does not show.
pub type ContactTrouble {
  /// The message that opens the pairing was given up on. It may have
  /// arrived even so, and an answer still makes the contact active.
  HelloFailed
}

/// What the operator or an agent sees of one contact.
pub type ContactView {
  ContactView(
    contact: Id(Contact),
    phase: PhaseName,
    description: String,
    peer_fingerprint: Option(String),
    /// Messages the peer may send in all, ever.
    budget_granted: Int,
    /// Messages already spent from that grant.
    budget_used: Int,
    /// Messages received and not yet acknowledged.
    held: Int,
    /// What is wrong with the contact, if anything is known to be.
    trouble: Option(ContactTrouble),
  )
}

/// A received message waiting to be acknowledged.
pub type Delivery {
  Delivery(
    message: Id(Message),
    contact: Id(Contact),
    content_type: String,
    payload: Secret,
    in_reply_to: Option(Id(Message)),
    received_at: Instant,
  )
}

/// How far an outbound message has got.
pub type MessageState {
  LocallyQueued
  StoredByMailbox
  ReceivedByPeer
  Failed
}

/// Which way a message went.
pub type Direction {
  Inbound
  Outbound
}

/// One line of the operator's plaintext audit log.
pub type AuditEntry {
  AuditEntry(
    contact: Id(Contact),
    direction: Direction,
    message: Id(Message),
    content_type: String,
    payload: Secret,
    at: Instant,
  )
}

/// Why the daemon set an inbound envelope aside (ADR-010).
pub type IncidentKind {
  /// An authenticated peer reused a message identifier; it was ignored.
  RepeatedMessageId

  /// An envelope that failed to process too often was dropped and
  /// acknowledged.
  QuarantinedEnvelope
}

/// One inbound envelope the daemon set aside without delivering it. It
/// carries identifiers and a count, never a payload.
pub type Incident {
  Incident(
    kind: IncidentKind,
    contact: Option(Id(Contact)),
    message: Option(Id(Message)),
    attempts: Option(Int),
    at: Instant,
  )
}

/// What `invite_code` answers: the run to wait for, the spoken code, and
/// the slot's expiry by the mailbox's clock (ADR-016). The code is a
/// `Secret`; its words are the run's password.
pub type CodeInvite {
  CodeInvite(run: Id(Rendezvous), code: Secret, expires_at: Instant)
}

/// How a pairing by spoken code ended, as `daemon/api` names it.
pub type PairingOutcome {
  /// The hand-off completed; the joiner's contact, when this side is the
  /// joiner.
  Paired(contact: Option(Id(Contact)))

  /// The inviter's code expired with nobody using it.
  NeverClaimed

  /// The exchange stopped before any confirmation verdict, or the run's
  /// guess was refused at the cap. Counted when it came after the run
  /// reserved its guess.
  Stalled

  /// The code did not match, or the exchange was interrupted after the
  /// joiner's confirmation. Always counted against the rendezvous.
  ConfirmationFailed
}

/// Where a published name stands (ADR-017).
pub type NameStatus {
  /// The mailbox has not confirmed the current keys yet.
  Publishing

  /// The mailbox serves the current keys.
  Published

  /// A rotation's new record was never handed out.
  Rotating

  /// The name was removed and its overlap is running.
  Removing
}

/// One key of a name, without any private part.
pub type KeyView {
  KeyView(hash: KeyHash, created_at: Instant, age_seconds: Int)
}

/// A published name, from the daemon's own state. Nothing was resolved.
pub type NameView {
  NameView(
    name: name_record.Name,
    status: NameStatus,
    approval: Approval,
    mailbox: Endpoint,
    queue: Id(Queue),
    current: KeyView,
    previous: Option(KeyView),
    /// Seconds of running time before the overlap ends, when one is being
    /// counted.
    overlap_left: Option(Int),
    /// The record to publish, only while the mailbox serves its key.
    record: Option(name_record.Record),
    /// Why the mailbox has not confirmed what it is still owed.
    trouble: Option(name_trouble.Trouble),
  )
}

/// A stranger's request, for the operator alone.
pub type IntroView {
  IntroView(
    request: Id(intro.Request),
    name: name_record.Name,
    state: intro_request.State,
    deadline: Instant,
    received_at: Instant,
    /// A stranger's bytes, vouched for by nobody, until the request ends.
    unverified_description: Option(Secret),
    contact_description: Option(String),
    budget: Option(Int),
    contact: Option(Id(Contact)),
  )
}

/// What approving a request did.
pub type IntroApproval {
  /// The approval took effect.
  IntroApproved(request: IntroView)

  /// It was approved before, and its first choices stand.
  IntroAlreadyApproved(request: IntroView)
}

/// What the runtime tells subscribers.
pub type Event {
  /// A delivery for this contact is ready to receive.
  MessagesReady(contact: Id(Contact))

  /// The contact's phase or budget changed.
  ContactChanged(contact: Id(Contact))
}

/// A summary of the runtime's state as named fields, such as
/// `#("mailbox", "reachable")`. Every value is safe to print.
pub type Health {
  Health(fields: List(#(String, String)))
}

/// One function per API operation. `invite_ticket` returns the invitation
/// file and the ticket's text, and `accept_ticket` takes the text, both as
/// in `daemon/api` (ADR-009); the text is a `Secret` either way. The three
/// code operations are ADR-016's: `invite_code` opens a run and answers its
/// code, `await_code` waits for that run, and `accept_code` takes a code, an
/// optional rendezvous `HOST:PORT`, a description and a budget. The `name_`
/// and `intro_` operations are ADR-017's: `intro_list` and `intro_sent` take
/// how many to skip and how many to return, and `intro_approve` an optional
/// contact description and budget. `name_live` compares the given names
/// and records with what is published, in the same order. `intro_request` takes what is
/// asked, how the record is to be found, and the operator's identifier for
/// a pin change.
pub type Backend {
  Backend(
    invite: fn(String, Approval, Int) -> Result(BitArray, ApiError),
    invite_ticket: fn(String, Approval, Int) ->
      Result(#(BitArray, Secret), ApiError),
    accept: fn(BitArray, String, Option(Int)) -> Result(Id(Contact), ApiError),
    accept_ticket: fn(Secret, String, Option(Int)) ->
      Result(Id(Contact), ApiError),
    invite_code: fn(String, Approval, Int) -> Result(CodeInvite, ApiError),
    await_code: fn(Id(Rendezvous)) -> Result(PairingOutcome, ApiError),
    accept_code: fn(Secret, Option(String), String, Option(Int)) ->
      Result(PairingOutcome, ApiError),
    contacts: fn() -> Result(List(ContactView), ApiError),
    approve: fn(Id(Contact)) -> Result(Nil, ApiError),
    decline: fn(Id(Contact)) -> Result(Nil, ApiError),
    close: fn(Id(Contact)) -> Result(Nil, ApiError),
    raise_budget: fn(Id(Contact), Int) -> Result(Nil, ApiError),
    rename: fn(Id(Contact), String) -> Result(Nil, ApiError),
    send: fn(Id(Contact), Option(String), String, Secret, Option(Id(Message))) ->
      Result(Id(Message), ApiError),
    receive: fn(Option(Id(Contact)), Int) -> Result(List(Delivery), ApiError),
    acknowledge: fn(Id(Message)) -> Result(Nil, ApiError),
    status: fn(Id(Message)) -> Result(MessageState, ApiError),
    audit: fn(Option(Id(Contact)), Int) -> Result(List(AuditEntry), ApiError),
    incidents: fn(Int) -> Result(List(Incident), ApiError),
    name_create: fn(name_record.Name, Approval) -> Result(NameView, ApiError),
    name_show: fn(Option(name_record.Name)) -> Result(List(NameView), ApiError),
    name_rotate: fn(name_record.Name) -> Result(NameView, ApiError),
    name_remove: fn(name_record.Name) -> Result(Nil, ApiError),
    intro_list: fn(Int, Int) -> Result(List(IntroView), ApiError),
    intro_approve: fn(Id(intro.Request), Option(String), Option(Int)) ->
      Result(IntroApproval, ApiError),
    intro_decline: fn(Id(intro.Request)) -> Result(Nil, ApiError),
    name_live: fn(List(#(name_record.Name, Option(name_record.Record)))) ->
      List(Live),
    intro_request: fn(SendAsk, Evidence, Option(name_record.ChangeId)) ->
      Result(IntroRequested, ApiError),
    intro_sent: fn(Int, Int) -> Result(List(SendView), ApiError),
    subscribe: fn(Subject(Event)) -> Nil,
    health: fn() -> Health,
  )
}
