//// The single writer: the one process that holds the store connection and
//// runs every transition (spec §8.4, §10.2).
////
//// The core's state machines are pure and fast, so serializing all of them
//// through one actor costs little and removes a class of bugs: no two
//// transitions of one relationship can interleave, and a transition always
//// starts from the state the previous one committed. The store's version
//// column stays as the backstop.
////
//// Each operation is one job the actor runs to the end: load the state, run
//// the pure transition with the real `Suite` and the injected clock, commit
//// the whole `Plan` through `store.commit`, tell the shell about the
//// committed effects, and reply. A job is a closure over its arguments,
//// executed against the actor's own state, so the connection never leaves
//// this process and no transaction spans a message. Callers use the typed
//// functions below and never see the job.
////
//// ## Why a `weft/actor`, and why the store opens in the initialiser
////
//// The engine is a `weft/actor` that traps exits, and `on_shutdown` closes
//// the store (`close_store`), so a supervisor's orderly stop checkpoints and releases the
//// database file instead of leaving it to garbage collection. The shutdown
//// callback is best effort (it cannot run on a brutal kill), which is
//// enough here: nothing is lost by a missed close, because every commit is
//// already durable under `synchronous=FULL`.
////
//// The first work, opening and migrating the store and writing the agent
//// identifier, stays in the initialiser and is not a `continuing` message.
//// `continuing` exists so that `start` can return before slow first work
//// and still have it ordered ahead of the first request. The engine wants
//// the opposite: a database that cannot be opened must fail the start, and
//// the supervisor with it, so that a daemon that cannot reach its state
//// never accepts a command (`node.start` relies on this). Failing in a
//// continue message would instead start an engine that has nothing to serve.
////
//// ## What the engine never does
////
//// It never touches the network. It does not send, fetch, acknowledge or
//// create a queue; it only commits the records those workers act on and
//// nudges them afterwards through `notify`. That is what makes "no send
//// before commit" and "no ack before commit" structural: the workers read
//// committed rows back through the engine's read functions and receive no
//// bytes from a plan (spec §13.1).
////
//// ## Processing an envelope
////
//// `process` follows the simulation's honest shell (`core/test/world`): an
//// envelope counts as already processed only if both its identifier and its
//// digest match the `Processed` record, because a mailbox can replay a
//// ciphertext under a fresh identifier and a different ciphertext under an
//// old one. Anything else is opened as a frame and routed by its tag: an
//// `Initial` frame to the offer that owns the queue, a `Ratchet` frame to the
//// relationship that owns it. Whatever the core refuses is committed as
//// processed-and-dropped, so the mailbox can still be acknowledged once the
//// drop is durable.
////
//// An envelope that is not a repeat is counted before it is processed
//// (`store.count_attempt`, its own transaction). One that has failed
//// `limits.max_process_attempts` times is quarantined instead (ADR-010):
//// recorded as dropped, so the fetcher acknowledges it, and written as an
//// incident for the operator, so one envelope that cannot be processed
//// cannot block its queue. The count survives a crash of the engine, which
//// is what makes a crash loop end too.
////
//// A `Ratchet` frame is first looked up by its fingerprint
//// (`relationship.fingerprint`, `store.fingerprint`). A ciphertext the
//// relationship already stored a message from is a sender's retransmit or a
//// mailbox's replay: its key is spent, so it goes to
//// `relationship.resend_receipt`, which queues the same logical receipt
//// again and delivers nothing (ADR-006, spec §7.3).
////
//// Any other ratchet message is received in two steps (ADR-010):
//// `relationship.open` decrypts it, the engine reads whether the
//// relationship already stored a message under its identifier
//// (`store.message_history`), and `relationship.receive` decides with that
//// answer. A repeated identifier is ignored by the core and recorded as an
//// incident for the operator, so a forging peer cannot make the commit fail
//// on the deliveries' uniqueness and wedge its queue. A history that
//// cannot be read is `Unavailable`, never a guess.
////
//// ## Retransmitting
////
//// `retransmit` is the sending half of ADR-006, run by the scheduler on
//// every tick. It reads the stored rows whose receipt window has passed
//// (`store.due_retransmits`), asks `retransmit.retransmit` about each
//// against the relationship as it is now, and commits either a copy of the
//// row under a fresh envelope (`store.Retransmitted`, whose `Transmit`
//// effect wakes the scheduler) or the end of its schedule
//// (`store.RetransmitStopped`). The copy's bytes come from the committed
//// row inside the store, so a retransmit never re-encrypts.
////
//// ## Names and intro requests
////
//// The named party's jobs (ADR-017) follow the same rule as the rest: a
//// decision commits here and a worker acts on it afterwards. `daemon/intro`
//// and `core/intro_request` make the decisions. The key pair and queue of
//// a new name commit before `daemon/name_keeper` speaks to the mailbox, and
//// an approval commits before `daemon/redeemer` can read the ticket.
////
//// Opening a request costs a decapsulation, so it is not done here.
//// `daemon/intro_fetcher` opens each one in its own process, with the keys
//// `intro_intake` gave it, and hands over an `intro.Arrival`. What a
//// stranger can make the single writer do for one proof of work is a few
//// indexed reads and one insert.
////
//// `redeem_intro` is `accept` for a request. It joins and ends the request
//// as redeemed in one commit, so no crash leaves a relationship whose
//// request is still open. An invitation that already has an open contact
//// ends the request with that contact, and this is checked before the
//// invitation's deadline is.
////
//// ## Requests this daemon sends
////
//// `start_intro_send` is the first durable step of a request to a published
//// name. One commit compares and replaces the pin, and makes the offer, the
//// ticket and the request. Nothing exists before it, and nothing of it has
//// to be made again after a crash.
////
//// `daemon/intro_sender` then takes the steps, and each is decided here.
//// `seal_intro_send` stores the sealed bytes once. `begin_intro_append`
//// runs before every append. It refuses one at or after the deadline,
//// commits that the request may have been delivered, and hands out the
//// stored bytes, which no other function gives. `reserve_intro_proof`
//// counts each proof of work before it starts, so a restart cannot reset
//// the count.
////
//// The stranger's `Hello` connects its contact to the request in the
//// commit that consumes the offer (`store.Redeemed`), so there is no job
//// for it.
////
//// ## Job kinds and the fault hook
////
//// Every job is labelled with a `JobKind`, one per public function, which
//// names the job to a mail interceptor (`kind_label`) and to an optional
//// fault hook. `handle` asks the hook for the job's `JobFate` (`fate`), and
//// `run`'s closure applies it (`answer`): `FailBeforeApply` answers
//// `Unavailable` without running the job, and `ApplyThenFail` runs it, commit
//// and notices included, then answers `Unavailable`, the ask that applied
//// and then errored. Only a simulation sets the hook; without one every job
//// applies.
////
//// ## Flow
////
//// 1. `start` opens the store and runs `ensure_agent_id`.
//// 2. Every public operation goes through `run`, which hands a job to
////    `handle` and waits for its reply.
//// 3. Jobs commit through `commit_change`, which tells the shell the effects
////    only after `store.commit` returned.
//// 4. `handle_envelope` is the inbound path, and `open_session` the
////    outbound one for a joiner whose queue just came up.
//// 5. `retransmit` sends stored rows again whose receipt never came.
//// 6. `create_name`, `rotate_name`, `hand_out_name` and `remove_name` change
////    a name, and `name_work`, `name_settled` and `count_overlaps` are its
////    keeper's.
//// 7. `receive_intro` stores a request, `approve_intro` and `decline_intro`
////    decide it, and `redeem_intro` or `fail_intro` ends an approved one.
//// 8. For a request this daemon sends, `earlier_intro_send` and
////    `start_intro_send` are the command's. The sender's are
////    `intro_send_step`, `seal_intro_send`, `begin_intro_append`,
////    `reserve_intro_proof` and `deliver_intro_send`.

import core/capability.{type Capability, type Read}
import core/crypto/pqxdh
import core/crypto/suite.{type Suite}
import core/endpoint.{type CarrierPolicy, type Endpoint}
import core/envelope.{type Padded}
import core/field
import core/frame
import core/id.{
  type Contact, type Envelope, type Id, type Invitation as InvitationKind,
  type Message as MessageKind, type Queue,
}
import core/intro_key
import core/intro_request
import core/intro_seal.{type Held}
import core/invitation
import core/limits
import core/message
import core/name_record
import core/offer.{type Approval}
import core/plan.{type EnvelopeRef, type Plan, EnvelopeRef}
import core/relationship.{type Relationship}
import core/retransmit
import core/route.{type Inbox}
import core/secret.{type Secret}
import core/ticket
import core/time.{type Instant}
import daemon/intro
import daemon/intro_send
import daemon/mail.{type Handle}
import daemon/store.{type Store}
import gleam/bool
import gleam/erlang/process.{type Name, type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/supervision
import gleam/result
import gleam/string
import telemetry/field as log_field
import telemetry/log
import weft/actor

/// How long a caller waits for the engine before the call is reported
/// `Unavailable`. A job runs after every earlier one, and a commit can wait
/// out the store's busy timeout, so this is longer than that.
const call_timeout_ms = 30_000

/// Why an operation did not happen.
pub type Failure {
  /// There is no such contact, message or invitation.
  NotFound

  /// The invitation file is not usable: malformed or expired.
  InvalidInvitation(reason: String)

  /// The core refused the transition. The reason is a fixed phrase, never a
  /// value.
  Refused(reason: String)

  /// The store or the engine could not serve the call. Nothing changed.
  Unavailable
}

/// What `process` found.
pub type Handled {
  /// The envelope was new and its outcome is now committed.
  Fresh

  /// The envelope was already processed under the same identifier and
  /// digest. Nothing of the relationship changed; its processed row is
  /// marked unacknowledged again, so the fetcher's next round names it to
  /// the mailbox even if an earlier round already had.
  Repeat
}

/// Something the shell should hear about after a commit.
pub type Notice {
  /// An effect of the committed plan.
  Nudge(effect: plan.Effect)

  /// A relationship's state changed.
  Changed(contact: Id(Contact))

  /// An offer or relationship changed phase, so the set of queues to create
  /// or fetch may have changed.
  Topology

  /// A published name changed, so its mailbox may be owed something
  /// (ADR-017).
  NamesChanged

  /// An intro request was approved, so a redemption may be due (ADR-017).
  IntroApproved

  /// A request to a published name was committed, or its queue now exists,
  /// so it may have a step to take (ADR-017).
  IntroSending
}

/// Whether an intro queue may be fetched now.
pub type Intake {
  /// The name may take requests. These are the keys to open them with.
  Room(held: Held)

  /// The name holds `limits.max_pending_intro_requests` pending requests,
  /// so nothing is fetched until one is decided or expires.
  Full

  /// The name is gone or is being removed.
  Retired
}

/// What became of one opened request.
pub type Receipt {
  /// It is settled for good: stored, or a repeat, or refused for its
  /// deadline. The mailbox may delete it.
  Settled

  /// There is no room for it, so it stays at the mailbox.
  NoRoom

  /// The name was removed, so nothing is acknowledged.
  NameGone
}

/// What an operator's approval found.
pub type Approved {
  /// This approval took effect.
  ApprovedNow(request: store.IntroRecord)

  /// The request was approved before, and what was chosen then stands.
  ApprovedBefore(request: store.IntroRecord)
}

/// What a redemption attempt left.
pub type Redemption {
  /// The request is no longer waiting to be redeemed.
  Ended

  /// It is still approved, and to be tried again.
  StillApproved
}

/// What an operator asks for when it sends a request to a published name.
/// How the name was looked up is not part of it.
pub type SendAsk {
  SendAsk(
    /// The name.
    name: name_record.Name,
    /// What the named party will be shown, 1 to
    /// `limits.max_description_bytes` bytes. A `Secret`, because nobody
    /// else is.
    description: Secret,
    /// Whether the named party's `Hello` is accepted at once.
    approval: Approval,
    /// The inbound messages the contact may deliver.
    budget: Int,
    /// The operator's idempotency key, if any.
    key: Option(String),
  )
}

/// What `start_intro_send` found.
pub type SendStarted {
  /// The request is new, and it is committed.
  StartedSend(request: store.SendRecord)

  /// The idempotency key was used for this same request before. Nothing
  /// was written.
  StartedBefore(request: store.SendRecord)

  /// The stored pin is not the one that decided the request. Nothing was
  /// written, and `check_pin` must run again.
  PinChanged
}

/// What a request needs next.
pub type SendStep {
  /// Its invitation has to be stored, and it has to be sealed.
  Prepare(request: store.SendRecord, parts: store.SendParts)

  /// It is sealed, and has to be appended.
  Append(request: store.SendRecord)

  /// There is nothing to do. It is over, or its queue does not exist yet.
  NothingToDo
}

/// Permission for one append, with the only bytes it may carry.
pub type AppendPermit {
  AppendPermit(
    /// The request. Its `sealed` bytes are what was stored.
    request: store.SendRecord,
    /// The sealed bytes, as they were stored before the first append.
    sealed: Secret,
    /// The clock the permit was given by. A call must not outlast the time
    /// from here to the deadline.
    now: Instant,
  )
}

/// Where an intro queue is read. It is not a `route.Inbox`, so an intro
/// queue cannot be handed to a fetcher that processes frames, nor an inbox
/// to one that opens requests.
pub type IntroQueue {
  IntroQueue(
    /// The queue.
    queue: Id(Queue),
    /// The mailbox it was created at.
    mailbox: Endpoint,
    /// The authority to fetch from it and acknowledge in it.
    read: Capability(Read),
  )
}

/// What the engine is started with.
pub type Config {
  Config(
    /// The database file. The caller has created it `0600`.
    path: String,
    /// The cryptographic primitives.
    suite: Suite,
    /// The current time.
    clock: fn() -> Instant,
    /// Which carriers may be dialled; checked on every route read from an
    /// invitation or a `Hello`.
    policy: CarrierPolicy,
    /// Where this daemon creates its own queues.
    mailbox: Endpoint,
    /// The inbound budget `accept` grants.
    accept_budget: Int,
    /// Told what a commit made true, after the commit.
    notify: fn(Notice) -> Nil,
    /// A fault hook for the store's transactions, or `None` in production.
    store_faults: Option(store.Faults),
    /// A fault hook for the engine's jobs, or `None` in production.
    faults: Option(fn(JobKind) -> JobFate),
  )
}

/// Which operation a job is, one per public function below. It labels the
/// job for the fault hook and for a mail interceptor, and carries no
/// argument, so neither can see a value.
pub type JobKind {
  Invite
  InvitationFile
  Accept
  Provisioned
  Approve
  Decline
  Close
  RaiseBudget
  Rename
  Send
  Consume
  ExpireOffers
  Process
  Contacts
  FailedHellos
  Deliveries
  MessageState
  Audit
  LiveInboxes
  PendingInboxes
  DueOutbox
  RecordSend
  Unacked
  MarkAcked
  OutboxPending
  Retransmit
  Incidents
  IncidentCount
  DrainingInboxes
  RendezvousFailures
  ReserveRendezvousGuess
  ReleaseRendezvousGuess
  CreateName
  Names
  IntrosWaiting
  RotateName
  HandOutName
  RemoveName
  NameWork
  NameSettled
  CountOverlaps
  IntroQueues
  IntroIntake
  ReceiveIntro
  SweepIntros
  Intros
  ApproveIntro
  DeclineIntro
  ApprovedIntros
  IntroTicket
  RedeemIntro
  FailIntro
  EarlierIntroSend
  IntroPin
  StartIntroSend
  IntroSends
  SweepIntroSends
  OpenIntroSends
  IntroSendStep
  SealIntroSend
  BeginIntroAppend
  ReserveIntroProof
  MaySendIntro
  DeliverIntroSend
  NoteIntroTrouble
}

/// What the fault hook makes of one job. Only a simulation sets a hook; a
/// production engine applies every job.
pub type JobFate {
  /// Run the job and answer with its result.
  Apply

  /// Answer `Unavailable` without running the job: nothing changed.
  FailBeforeApply

  /// Run the job, commit and notify included, then answer `Unavailable`:
  /// the caller cannot tell this from `FailBeforeApply`.
  ApplyThenFail
}

/// The actor's mailbox protocol: one variant, a labelled job to run against
/// its own state under the fate the fault hook gives it. Public only because
/// the name's type mentions it.
pub opaque type Message {
  Run(kind: JobKind, job: fn(State, JobFate) -> Nil)
}

/// Everything a job may touch: the connection and the injected
/// dependencies.
type State {
  State(
    store: Store,
    suite: Suite,
    clock: fn() -> Instant,
    policy: CarrierPolicy,
    mailbox: Endpoint,
    accept_budget: Int,
    notify: fn(Notice) -> Nil,
    faults: Option(fn(JobKind) -> JobFate),
  )
}

/// Opens the store and starts the engine under `name`. Start fails, and the
/// supervisor with it, when the database cannot be opened or migrated: a
/// daemon that cannot reach its state must not accept commands.
///
/// ## Examples
///
/// ```gleam
/// let name = process.new_name("engine")
/// let assert Ok(_) = engine.start(name, config)
/// ```
pub fn start(
  name: Name(Message),
  config: Config,
) -> actor.StartResult(Subject(Message)) {
  actor.new_with_initialiser(5000, fn(subject) {
    case initial_state(config) {
      Ok(state) ->
        actor.initialised(state)
        |> actor.returning(subject)
        |> Ok

      Error(reason) -> Error(reason)
    }
  })
  |> actor.on_message(handle)
  |> actor.named(name)
  |> actor.trapping_exits(True)
  |> actor.on_shutdown(close_store)
  |> actor.start
}

/// The engine as a supervised child.
///
/// ## Examples
///
/// ```gleam
/// engine.supervised(name, config)
/// ```
pub fn supervised(
  name: Name(Message),
  config: Config,
) -> supervision.ChildSpecification(Subject(Message)) {
  supervision.worker(fn() { start(name, config) })
}

/// Opens the store and makes sure the daemon has an agent identifier.
fn initial_state(config: Config) -> Result(State, String) {
  use opened <- result.try(
    store.open_with(config.path, config.suite, config.store_faults)
    |> result.replace_error("the daemon database could not be opened"),
  )

  let state =
    State(
      store: opened,
      suite: config.suite,
      clock: config.clock,
      policy: config.policy,
      mailbox: config.mailbox,
      accept_budget: config.accept_budget,
      notify: config.notify,
      faults: config.faults,
    )

  use _ <- result.try(
    ensure_agent_id(state)
    |> result.replace_error("the agent identifier could not be stored"),
  )

  Ok(state)
}

/// Gives a fresh database its agent identifier (spec §3). One agent
/// principal per daemon in v1, so it is written once and never changed.
fn ensure_agent_id(state: State) -> Result(Nil, store.Error) {
  use existing <- result.try(store.meta_get(state.store, "agent_id"))

  // A database that already has an identifier keeps it.
  case existing {
    Some(_) -> Ok(Nil)

    None ->
      case field.fresh_id(state.suite) {
        Ok(agent) -> store.meta_put(state.store, "agent_id", id.to_bytes(agent))
        Error(Nil) -> Error(store.Corrupt("randomness source misbehaved"))
      }
  }
}

/// Closes the store when the engine stops in an orderly way. A close that
/// fails changes nothing: the commits it would flush are already durable.
fn close_store(state: State, _reason: process.ExitReason) -> Nil {
  let _ = store.close(state.store)
  Nil
}

/// Runs one job to completion before the next is read.
fn handle(state: State, message: Message) -> actor.Next(State, Message) {
  // One variant: run the job against the actor's own state, with the fate
  // the fault hook gives its kind. This is the one place every engine call
  // passes, so a hook here reaches all of them.
  case message {
    Run(kind:, job:) -> {
      job(state, fate(state, kind))
      actor.continue(state)
    }
  }
}

/// What the fault hook decides for one job. Without a hook every job
/// applies, which is production.
fn fate(state: State, kind: JobKind) -> JobFate {
  // The hook is consulted only when a simulation installed one.
  case state.faults {
    None -> Apply
    Some(decide) -> decide(kind)
  }
}

/// Hands a job to the engine and waits for its answer.
fn run(
  name: Handle(Message),
  kind: JobKind,
  job: fn(State) -> Result(a, Failure),
) -> Result(a, Failure) {
  let asked =
    mail.ask(name, kind_label(kind), call_timeout_ms, fn(reply_with) {
      Run(kind:, job: fn(state, fate) {
        process.send(reply_with, answer(state, fate, job))
      })
    })

  // An answer is the job's own result; no answer in time is `Unavailable`.
  case asked {
    Ok(answer) -> answer
    Error(Nil) -> Error(Unavailable)
  }
}

/// Runs a job under its fate and says what its caller hears. A job that
/// applies and then fails has committed and notified exactly as one that
/// succeeded; only the answer is lost, as when a reply misses its caller.
fn answer(
  state: State,
  fate: JobFate,
  job: fn(State) -> Result(a, Failure),
) -> Result(a, Failure) {
  // The fate decides whether the job runs and whether its answer survives.
  case fate {
    Apply -> job(state)

    FailBeforeApply -> Error(Unavailable)

    ApplyThenFail -> {
      let _ = job(state)
      Error(Unavailable)
    }
  }
}

// ------------------------------------------------------------- commands

/// Starts an offer: a fresh identity, prekeys and inbox, committed as
/// `Provisioning`. The invitation cannot be handed out until the provisioner
/// has created the queue, so the caller reads it back with
/// `invitation_file`.
///
/// ## Examples
///
/// ```gleam
/// engine.invite(name, "support", offer.OperatorApproves, 10)
/// // -> Ok(invitation_id)
/// ```
pub fn invite(
  name: Handle(Message),
  description: String,
  approval: Approval,
  budget: Int,
) -> Result(Id(InvitationKind), Failure) {
  run(name, Invite, fn(state) {
    use inbox <- result.try(new_inbox(state))

    let terms = relationship.Terms(inbox:, description:, budget:)
    use made <- result.try(
      offer.create(state.suite, terms, approval, state.clock())
      |> result.replace_error(Refused("the invitation could not be created")),
    )

    use _ <- result.try(commit_change(
      state,
      store.OfferStarted(made, description),
      None,
    ))

    Ok(made.state.id)
  })
}

/// The invitation file of an offer: `Some` once its queue exists, `None`
/// while it is still being created, `NotFound` once consumed or expired.
///
/// ## Examples
///
/// ```gleam
/// engine.invitation_file(name, invitation)
/// // -> Ok(Some(file))
/// ```
pub fn invitation_file(
  name: Handle(Message),
  invitation: Id(InvitationKind),
) -> Result(Option(Secret), Failure) {
  run(name, InvitationFile, fn(state) {
    use found <- result.try(
      fault(store.invitation_file(state.store, invitation)),
    )

    // The phase decides whether the file may leave the daemon. The file
    // holds the offer's append capability and prekeys, and this answer is
    // a message to another process, so it travels as a `Secret`
    // (ADR-012).
    case found {
      store.FileReady(bytes:) -> Ok(Some(secret.new(bytes)))
      store.FileNotYet -> Ok(None)
      store.FileGone -> Error(NotFound)
    }
  })
}

/// Imports an invitation file: validates it, makes a fresh identity and
/// inbox, and commits the relationship as `Joining`.
///
/// ## Examples
///
/// ```gleam
/// engine.accept(name, file_bytes, "vendor support")
/// // -> Ok(contact)
/// ```
pub fn accept(
  name: Handle(Message),
  file: BitArray,
  description: String,
) -> Result(Id(Contact), Failure) {
  accept_with_budget(name, file, description, None)
}

/// `accept` with an explicit inbound message budget override (`None` uses `state.accept_budget`).
///
/// ## Examples
///
/// ```gleam
/// engine.accept_with_budget(name, file, "alice", Some(50))
/// // -> Ok(contact)
/// ```
pub fn accept_with_budget(
  name: Handle(Message),
  file: BitArray,
  description: String,
  budget: Option(Int),
) -> Result(Id(Contact), Failure) {
  run(name, Accept, fn(state) {
    use invite <- result.try(
      invitation.decode(state.suite, file)
      |> result.replace_error(InvalidInvitation(
        "the file is not a valid invitation",
      )),
    )
    use earlier <- result.try(
      fault(store.contact_by_invitation(state.store, invite.id)),
    )

    // An invitation is redeemed once (ADR-011): accepting it again, as a
    // caller retrying an answer it never saw does, returns the relationship
    // it started and starts no second joiner, until that one is closed.
    case earlier {
      Some(contact) -> Ok(contact)
      None -> join(state, invite, description, budget)
    }
  })
}

/// Starts a joiner for an invitation not redeemed before: a fresh identity
/// and inbox, committed as `Joining`.
fn join(
  state: State,
  invite: invitation.Invitation,
  description: String,
  budget: Option(Int),
) -> Result(Id(Contact), Failure) {
  use inbox <- result.try(new_inbox(state))
  let inbound_budget = option.unwrap(budget, state.accept_budget)
  let terms = relationship.Terms(inbox:, description:, budget: inbound_budget)
  use made <- result.try(
    relationship.join(state.suite, invite, state.policy, terms, state.clock())
    |> result.map_error(join_failure),
  )

  use _ <- result.try(commit_change(
    state,
    store.Started(made, description),
    Some(made.state.contact),
  ))

  Ok(made.state.contact)
}

/// The mailbox created this queue. An offer opens, or a joiner's session
/// starts. Idempotent: a queue whose offer or relationship has moved on is
/// left alone.
///
/// ## Examples
///
/// ```gleam
/// engine.provisioned(name, queue)
/// // -> Ok(Nil)
/// ```
pub fn provisioned(
  name: Handle(Message),
  queue: Id(Queue),
) -> Result(Nil, Failure) {
  run(name, Provisioned, fn(state) {
    use offered <- result.try(fault(store.offer_by_queue(state.store, queue)))

    // The queue belongs to an offer or to a joining relationship; a queue
    // that belongs to neither has nothing waiting on it.
    case offered {
      Some(record) -> open_offer(state, record)

      None -> {
        use joining <- result.try(
          fault(store.relationship_by_queue(state.store, queue)),
        )

        // The queue belongs to an offer or to a joining relationship; a queue that belongs to neither has nothing waiting on it.
        case joining {
          Some(record) -> open_session(state, record)
          None -> Ok(Nil)
        }
      }
    }
  })
}

/// Opens a `Provisioning` offer, and leaves any other phase as it is.
fn open_offer(state: State, record: store.OfferRecord) -> Result(Nil, Failure) {
  // Only a provisioning offer has an opening to make.
  case record.offer.phase {
    offer.Provisioning(_) -> {
      use Nil <- result.map(commit_change(
        state,
        store.OfferRevised(offer.provisioned(record.offer), record.version),
        None,
      ))

      // The offer may be behind a request that was waiting for its queue.
      state.notify(IntroSending)
    }

    offer.Open(_) | offer.Consumed(..) | offer.Expired -> Ok(Nil)
  }
}

/// Starts the session of a `Joining` relationship: the `Initial` frame is
/// encrypted and committed with the new phase. A joiner that can no longer
/// start, because the invitation expired while its queue was being created,
/// is closed locally, since nothing will ever move it forward.
fn open_session(
  state: State,
  record: store.ContactRecord,
) -> Result(Nil, Failure) {
  let current = record.relationship

  // Only a joining relationship has a session to open.
  case current.phase {
    relationship.Joining(..) -> {
      let started = relationship.joined(state.suite, current, state.clock())

      // A refusal here cannot be retried into success, so the relationship
      // ends instead of retrying forever.
      case started {
        Ok(made) -> revise_with(state, made, record.version)

        Error(_) -> {
          let closed =
            relationship.close(state.suite, current, state.clock())
            |> result.replace_error(Refused("the relationship cannot start"))

          use made <- result.try(closed)
          revise_with(state, made, record.version)
        }
      }
    }

    relationship.AwaitingAccept(_)
    | relationship.PendingApproval(_)
    | relationship.Active(_)
    | relationship.Closed(_) -> Ok(Nil)
  }
}

/// Commits a relationship plan computed from `version`.
fn revise_with(
  state: State,
  made: Plan(Relationship),
  version: Int,
) -> Result(Nil, Failure) {
  commit_change(state, store.Revised(made, version), Some(made.state.contact))
}

/// The operator approves a pending relationship.
///
/// ## Examples
///
/// ```gleam
/// engine.approve(name, contact)
/// // -> Ok(Nil)
/// ```
pub fn approve(
  name: Handle(Message),
  contact: Id(Contact),
) -> Result(Nil, Failure) {
  run(name, Approve, fn(state) {
    use _ <- result.try(
      revise(state, contact, fn(current) {
        relationship.approve(state.suite, current, state.clock())
      }),
    )

    Ok(Nil)
  })
}

/// The operator declines a pending relationship.
///
/// ## Examples
///
/// ```gleam
/// engine.decline(name, contact)
/// // -> Ok(Nil)
/// ```
pub fn decline(
  name: Handle(Message),
  contact: Id(Contact),
) -> Result(Nil, Failure) {
  run(name, Decline, fn(state) {
    use _ <- result.try(
      revise(state, contact, fn(current) {
        relationship.decline(state.suite, current, state.clock())
      }),
    )

    Ok(Nil)
  })
}

/// Closes a relationship from our side.
///
/// ## Examples
///
/// ```gleam
/// engine.close(name, contact)
/// // -> Ok(Nil)
/// ```
pub fn close(
  name: Handle(Message),
  contact: Id(Contact),
) -> Result(Nil, Failure) {
  run(name, Close, fn(state) {
    use _ <- result.try(
      revise(state, contact, fn(current) {
        relationship.close(state.suite, current, state.clock())
      }),
    )

    Ok(Nil)
  })
}

/// Raises a relationship's inbound budget, releasing held messages.
///
/// ## Examples
///
/// ```gleam
/// engine.raise_budget(name, contact, 5)
/// // -> Ok(Nil)
/// ```
pub fn raise_budget(
  name: Handle(Message),
  contact: Id(Contact),
  by: Int,
) -> Result(Nil, Failure) {
  run(name, RaiseBudget, fn(state) {
    use _ <- result.try(
      revise(state, contact, fn(current) {
        relationship.raise_budget(current, by)
      }),
    )

    Ok(Nil)
  })
}

/// Gives a contact a new description, the name the operator types to find it
/// by. It changes one column and no relationship state, so it needs no version
/// check and cannot race a transition. An empty name, one over
/// `message.max_description_bytes` or one with a control character is
/// refused, because the name is printed on a single line and typed back.
///
/// ## Examples
///
/// ```gleam
/// engine.rename(name, contact, "kevin")
/// // -> Ok(Nil)
/// ```
pub fn rename(
  name: Handle(Message),
  contact: Id(Contact),
  description: String,
) -> Result(Nil, Failure) {
  run(name, Rename, fn(state) {
    use _ <- result.try(check_description(description))
    use renamed <- result.try(
      fault(store.rename_contact(state.store, contact, description)),
    )

    // The store answers `False` when no contact has that identifier.
    case renamed {
      True -> Ok(Nil)
      False -> Error(NotFound)
    }
  })
}

/// Refuses a name that is empty, too long or holds a control character.
fn check_description(description: String) -> Result(Nil, Failure) {
  let has_control =
    string.to_utf_codepoints(description)
    |> list.any(fn(point) {
      let code = string.utf_codepoint_to_int(point)

      code < 32 || code == 127 || { code >= 128 && code <= 159 }
    })

  // Each refusal is a fixed phrase, never the value.
  case description == "", message.description_fits(description), has_control {
    True, _, _ -> Error(Refused("the name is empty"))
    _, False, _ -> Error(Refused("the name is too long"))
    _, _, True -> Error(Refused("the name has a control character"))
    False, True, False -> Ok(Nil)
  }
}

/// Sends an application message: the ciphertext and the advanced session
/// commit together, and the message identifier is returned. Nothing has been
/// sent when this returns; the scheduler transmits the committed row.
///
/// With a caller's idempotency `key` (ADR-011) a send is safe to retry
/// after an answer the caller never saw: a key already used on this
/// relationship for the same request answers with the first message and
/// queues nothing, and one used for a different request is refused. The key
/// commits in the send's own transaction, so it exists exactly when the
/// message does. Without a key every call is a new message.
///
/// ## Examples
///
/// ```gleam
/// engine.send(name, contact, Some("order-17"), "text/plain", <<"hi">>, None)
/// // -> Ok(message_id)
/// ```
pub fn send(
  name: Handle(Message),
  contact: Id(Contact),
  key: Option(String),
  content_type: String,
  payload: Secret,
  in_reply_to: Option(Id(MessageKind)),
) -> Result(Id(MessageKind), Failure) {
  run(name, Send, fn(state) {
    let suite = state.suite
    let clock = state.clock

    // The plaintext leaves its `Secret` only here, inside the job, for the
    // core to seal and to digest; it never rides in a message or a state
    // a crash report could print (ADR-012).
    let step = fn(current) {
      relationship.send(
        suite,
        current,
        clock(),
        content_type,
        secret.expose(payload),
        in_reply_to,
        None,
      )
    }

    // An unkeyed send is always new; a keyed one may be a retry.
    case key {
      None -> {
        use made <- result.try(revise(state, contact, step))

        // The message identifier exists only inside the outbox record the
        // plan carries.
        sent_message(made.records)
      }

      Some(key) -> {
        let digest =
          request_digest(
            state.suite,
            content_type,
            secret.expose(payload),
            in_reply_to,
          )
        keyed_send(state, contact, key, digest, step)
      }
    }
  })
}

/// A send under an idempotency key: the first message under the key on this
/// relationship, a refusal for a key reused on another request, or a new
/// send that commits the key with it.
fn keyed_send(
  state: State,
  contact: Id(Contact),
  key: String,
  digest: BitArray,
  step: fn(Relationship) -> Result(Plan(Relationship), relationship.Refusal),
) -> Result(Id(MessageKind), Failure) {
  use Nil <- result.try(check_send_key(key))
  use prior <- result.try(
    fault(store.send_by_key(state.store, contact, key, state.clock())),
  )

  // A remembered key answers for its first message, and only for it.
  case prior {
    Some(found) ->
      case state.suite.constant_time_equal(found.digest, digest) {
        True -> Ok(found.message)
        False ->
          Error(Refused("the idempotency key was used for a different message"))
      }

    None -> {
      use found <- result.try(
        fault(store.relationship_by_contact(state.store, contact)),
      )
      use record <- result.try(option.to_result(found, NotFound))
      use made <- result.try(
        step(record.relationship) |> result.map_error(refused),
      )
      use message <- result.try(sent_message(made.records))

      let change =
        store.KeyedSend(
          plan: made,
          version: record.version,
          key: store.SendKey(key:, message:, digest:),
        )
      use _ <- result.try(commit_change(state, change, Some(contact)))

      Ok(message)
    }
  }
}

/// Refuses an idempotency key that is empty or longer than
/// `limits.max_send_key_bytes`.
fn check_send_key(key: String) -> Result(Nil, Failure) {
  let size = string.byte_size(key)

  // The bound is in bytes, as the store and the wire count them.
  case size >= 1 && size <= limits.max_send_key_bytes {
    True -> Ok(Nil)
    False -> Error(Refused("the idempotency key is empty or too long"))
  }
}

/// SHA-256 over what a send asks for, each field framed so no two requests
/// share an encoding: the content type with its length, whether a reply
/// target follows and the target, then the payload.
fn request_digest(
  suite: Suite,
  content_type: String,
  payload: BitArray,
  in_reply_to: Option(Id(MessageKind)),
) -> BitArray {
  // A tag byte says whether a reply target follows, so no request without
  // one encodes like a request with one.
  let reply = case in_reply_to {
    Some(target) -> <<1, id.to_bytes(target):bits>>
    None -> <<0>>
  }

  suite.sha256(<<
    string.byte_size(content_type):32,
    content_type:utf8,
    reply:bits,
    payload:bits,
  >>)
}

/// The identifier of the application message a plan queued.
fn sent_message(
  records: List(plan.Record),
) -> Result(Id(MessageKind), Failure) {
  let queued =
    list.find_map(records, fn(record) {
      case record {
        plan.Outbound(kind: plan.ApplicationOut(message:), ..) -> Ok(message)
        plan.Outbound(..)
        | plan.Processed(..)
        | plan.Delivered(..)
        | plan.Released(..)
        | plan.PeerReceived(..)
        | plan.Remembered(..)
        | plan.RepeatedMessage(..)
        | plan.Audit(..) -> Error(Nil)
      }
    })

  result.replace_error(queued, Unavailable)
}

/// Loads a relationship, runs a transition and commits its plan.
fn revise(
  state: State,
  contact: Id(Contact),
  step: fn(Relationship) -> Result(Plan(Relationship), relationship.Refusal),
) -> Result(Plan(Relationship), Failure) {
  use found <- result.try(
    fault(store.relationship_by_contact(state.store, contact)),
  )
  use record <- result.try(option.to_result(found, NotFound))
  use made <- result.try(step(record.relationship) |> result.map_error(refused))
  use _ <- result.try(revise_with(state, made, record.version))

  Ok(made)
}

/// The agent consumed a delivery.
///
/// ## Examples
///
/// ```gleam
/// engine.consume(name, message)
/// // -> Ok(Nil)
/// ```
pub fn consume(
  name: Handle(Message),
  message: Id(MessageKind),
) -> Result(Nil, Failure) {
  run(name, Consume, fn(state) {
    use consumed <- result.try(fault(store.consume(state.store, message)))

    // A message that is not ready, held ones included, cannot be consumed.
    case consumed {
      True -> Ok(Nil)
      False -> Error(NotFound)
    }
  })
}

/// Retires offers whose acceptance deadline passed unused, dropping their
/// prekey secrets, so no fetcher polls a queue nobody can redeem.
///
/// ## Examples
///
/// ```gleam
/// engine.expire_offers(name)
/// // -> Ok(Nil)
/// ```
pub fn expire_offers(name: Handle(Message)) -> Result(Nil, Failure) {
  run(name, ExpireOffers, fn(state) {
    let now = state.clock()

    use due <- result.try(fault(store.expirable_offers(state.store, now)))

    list.try_each(due, fn(record) {
      commit_change(
        state,
        store.OfferRevised(offer.expire(record.offer, now), record.version),
        None,
      )
    })
  })
}

// ------------------------------------------------------------- inbound

/// Processes one fetched envelope and commits its outcome.
///
/// An envelope already processed under the same identifier and digest is a
/// `Repeat`, and is owed an acknowledgement again. Everything else runs
/// through the core, and whatever the core refuses is committed as dropped.
/// `Ok` means the outcome is durable and the fetcher may acknowledge it; an
/// error means nothing was committed.
///
/// ## Examples
///
/// ```gleam
/// engine.process(name, queue, envelope, padded)
/// // -> Ok(engine.Fresh)
/// ```
pub fn process(
  name: Handle(Message),
  queue: Id(Queue),
  envelope: Id(Envelope),
  padded: Padded,
) -> Result(Handled, Failure) {
  run(name, Process, fn(state) {
    handle_envelope(state, queue, envelope, padded)
  })
}

/// The inbound path: the duplicate check, then the frame.
fn handle_envelope(
  state: State,
  queue: Id(Queue),
  envelope: Id(Envelope),
  padded: Padded,
) -> Result(Handled, Failure) {
  let digest = state.suite.sha256(envelope.to_wire(padded))
  let ref = EnvelopeRef(queue:, envelope:, digest:)

  use known <- result.try(
    fault(store.processed_digest(state.store, queue, envelope)),
  )

  // Both the identifier and the digest must match: a replayed ciphertext
  // under a new identifier, or new bytes under an old one, is new work.
  case known {
    Some(stored) ->
      case state.suite.constant_time_equal(stored, digest) {
        True -> repeat(state, ref)
        False -> attempt(state, ref, padded)
      }

    None -> attempt(state, ref, padded)
  }
}

/// Answers an envelope the store already processed by owing the mailbox
/// its acknowledgement again (ADR-010, addendum).
///
/// A mailbox serves a processed envelope in two ways. Before the
/// acknowledgement, it is the batch the next round acknowledges anyway,
/// and the row is still unacknowledged. After it, the mailbox brought the
/// envelope back: restored from a backup taken before the acknowledgement,
/// or stored again by the sender's retry once the tombstone's retention
/// deadline passed, which can be up to `limits.retention_slack_seconds`
/// before the sender stops retrying. The fetcher acknowledges only what
/// `store.unacked` lists, so an envelope whose row stayed acknowledged was
/// never named again: it sat at the head of the queue until retention, and
/// a queue of them hid every envelope behind it.
///
/// Marking the row unacknowledged keeps the fetcher's one rule, acknowledge
/// exactly what the store says is committed and unacknowledged, and covers
/// both cases. The row and its digest stay, so the envelope is never
/// processed or delivered twice; no attempt is counted, since nothing
/// failed; and a queue that retires before the next round still has an
/// unacknowledged row, so the fetch manager drains it.
fn repeat(state: State, ref: EnvelopeRef) -> Result(Handled, Failure) {
  use _ <- result.try(
    fault(store.mark_unacked(state.store, ref.queue, ref.envelope)),
  )

  Ok(Repeat)
}

/// Counts this attempt durably, then processes the envelope, or quarantines
/// it once it has failed `limits.max_process_attempts` times (ADR-010).
///
/// The count commits before the core sees the envelope, so an attempt that
/// crashes the engine or fails its commit has counted, and a crash loop
/// ends in quarantine like any other failure. An attempt whose commit
/// landed is never counted again: its `Processed` row clears the count,
/// and a redelivery of it is a `Repeat` above, which is how an ask that
/// applied and then failed escapes being blamed on the envelope.
fn attempt(
  state: State,
  ref: EnvelopeRef,
  padded: Padded,
) -> Result(Handled, Failure) {
  use count <- result.try(
    fault(store.count_attempt(state.store, ref.queue, ref.envelope)),
  )

  // Within the bound the envelope is processed; past it, set aside.
  case count > limits.max_process_attempts {
    False -> new_envelope(state, ref, padded)
    True -> quarantine(state, ref, count - 1)
  }
}

/// Drops and records an envelope that failed `failures` times, so the
/// fetcher acknowledges it and the queue behind it moves. Nothing of the
/// relationship changes: an honest message set aside this way is still
/// unreceipted at its sender, whose retransmit is processed fresh.
fn quarantine(
  state: State,
  ref: EnvelopeRef,
  failures: Int,
) -> Result(Handled, Failure) {
  use owner <- result.try(
    fault(store.relationship_by_queue(state.store, ref.queue)),
  )

  let contact = option.map(owner, fn(record) { record.relationship.contact })
  let change = store.Quarantined(ref:, contact:, attempts: failures)
  use _ <- result.try(commit_change(state, change, None))

  Ok(Fresh)
}

/// Opens the frame and routes it by its tag.
fn new_envelope(
  state: State,
  ref: EnvelopeRef,
  padded: Padded,
) -> Result(Handled, Failure) {
  // An unreadable frame is dropped durably, and the mailbox is then
  // acknowledged.
  case frame.open(state.suite, padded) {
    Ok(frame.Initial(initial)) -> redeem(state, ref, initial)
    Ok(frame.Ratchet(bytes)) -> receive(state, ref, bytes)
    Error(_) -> drop(state, ref)
  }
}

/// Commits the `Processed` record of an envelope the core refused.
fn drop(state: State, ref: EnvelopeRef) -> Result(Handled, Failure) {
  use _ <- result.try(commit_change(state, store.Dropped(ref), None))
  Ok(Fresh)
}

/// An `Initial` frame goes to the offer that owns the queue.
fn redeem(
  state: State,
  ref: EnvelopeRef,
  initial: pqxdh.InitialMessage,
) -> Result(Handled, Failure) {
  use found <- result.try(fault(store.offer_by_queue(state.store, ref.queue)))

  // A queue with no offer, a duplicate of the consuming message and every
  // refusal leave the offer as it was and drop the envelope.
  case found {
    None -> drop(state, ref)

    Some(record) ->
      case
        offer.redeem(
          state.suite,
          record.offer,
          state.policy,
          ref,
          initial,
          state.clock(),
        )
      {
        Ok(offer.Redeemed(offer: consumed, plan: made)) ->
          commit_change(
            state,
            store.Redeemed(
              offer: consumed,
              offer_version: record.version,
              description: record.description,
              plan: made,
            ),
            Some(made.state.contact),
          )
          |> result.replace(Fresh)

        Ok(offer.Duplicate) | Error(_) -> drop(state, ref)
      }
  }
}

/// A `Ratchet` frame goes to the relationship that owns the queue.
fn receive(
  state: State,
  ref: EnvelopeRef,
  bytes: BitArray,
) -> Result(Handled, Failure) {
  use found <- result.try(
    fault(store.relationship_by_queue(state.store, ref.queue)),
  )

  // A queue with no relationship, or a message the session refuses, is
  // dropped without touching any state.
  case found {
    None -> drop(state, ref)

    Some(record) -> {
      let current = record.relationship

      use known <- result.try(
        fault(store.fingerprint(
          state.store,
          current.contact,
          relationship.fingerprint(state.suite, bytes),
        )),
      )

      // A ciphertext a message was already stored from is answered with its
      // receipt again and never decrypted; anything else goes through the
      // session.
      use outcome <- result.try(case known {
        Some(fingerprint) ->
          Ok(relationship.resend_receipt(
            state.suite,
            current,
            state.clock(),
            ref,
            fingerprint,
          ))

        None -> open_and_receive(state, current, ref, bytes)
      })

      // A plan commits with the relationship's new state; a refusal is
      // committed as a drop so the mailbox can still be acknowledged.
      case outcome {
        Ok(made) ->
          revise_with(state, made, record.version)
          |> result.replace(Fresh)

        Error(_) -> drop(state, ref)
      }
    }
  }
}

/// Opens a ratchet message and receives it with its identifier's history
/// read from the deliveries (ADR-010). The outer `Result` is the store's:
/// a history that cannot be read is `Unavailable` and commits nothing,
/// because guessing it either way could deliver a message twice or lose
/// one. The inner one is the core's, where a refusal becomes a drop.
fn open_and_receive(
  state: State,
  current: Relationship,
  ref: EnvelopeRef,
  bytes: BitArray,
) -> Result(Result(Plan(Relationship), relationship.Refusal), Failure) {
  let opened =
    relationship.open(state.suite, current, state.clock(), ref, bytes)

  // Only a message the session opened has an identifier to look up.
  case opened {
    Error(refusal) -> Ok(Error(refusal))

    Ok(opened) -> {
      use history <- result.try(
        fault(store.message_history(
          state.store,
          current.contact,
          relationship.opened_message(opened),
        )),
      )

      Ok(relationship.receive(opened, history))
    }
  }
}

// -------------------------------------------------------------- reads

/// Every relationship, oldest first.
///
/// ## Examples
///
/// ```gleam
/// engine.contacts(name)
/// // -> Ok([record])
/// ```
pub fn contacts(
  name: Handle(Message),
) -> Result(List(store.ContactRecord), Failure) {
  run(name, Contacts, fn(state) { fault(store.contacts(state.store)) })
}

/// The contacts whose `Hello` was given up on (`store.failed_hellos`),
/// whatever their phase is now.
///
/// ## Examples
///
/// ```gleam
/// engine.failed_hellos(name)
/// // -> Ok([contact])
/// ```
pub fn failed_hellos(
  name: Handle(Message),
) -> Result(List(Id(Contact)), Failure) {
  run(name, FailedHellos, fn(state) { fault(store.failed_hellos(state.store)) })
}

/// Ready deliveries, oldest first.
///
/// ## Examples
///
/// ```gleam
/// engine.deliveries(name, None, 10)
/// // -> Ok([record])
/// ```
pub fn deliveries(
  name: Handle(Message),
  contact: Option(Id(Contact)),
  max: Int,
) -> Result(List(store.DeliveryRecord), Failure) {
  run(name, Deliveries, fn(state) {
    fault(store.ready_deliveries(state.store, contact, max))
  })
}

/// Where an outbound message stands.
///
/// ## Examples
///
/// ```gleam
/// engine.message_state(name, message)
/// // -> Ok(store.StoredByMailbox)
/// ```
pub fn message_state(
  name: Handle(Message),
  message: Id(MessageKind),
) -> Result(store.SentState, Failure) {
  run(name, MessageState, fn(state) {
    use found <- result.try(fault(store.sent_state(state.store, message)))
    option.to_result(found, NotFound)
  })
}

/// The most recent audit entries, newest first.
///
/// ## Examples
///
/// ```gleam
/// engine.audit(name, None, 20)
/// // -> Ok([entry])
/// ```
pub fn audit(
  name: Handle(Message),
  contact: Option(Id(Contact)),
  limit: Int,
) -> Result(List(store.AuditRecord), Failure) {
  run(name, Audit, fn(state) { fault(store.audit(state.store, contact, limit)) })
}

/// The most recent incidents, newest first: envelopes the daemon set aside
/// without delivering them (ADR-010).
///
/// ## Examples
///
/// ```gleam
/// engine.incidents(name, 20)
/// // -> Ok([record])
/// ```
pub fn incidents(
  name: Handle(Message),
  limit: Int,
) -> Result(List(store.IncidentRecord), Failure) {
  run(name, Incidents, fn(state) { fault(store.incidents(state.store, limit)) })
}

/// How many incidents were ever recorded.
///
/// ## Examples
///
/// ```gleam
/// engine.incident_count(name)
/// // -> Ok(0)
/// ```
pub fn incident_count(name: Handle(Message)) -> Result(Int, Failure) {
  run(name, IncidentCount, fn(state) {
    fault(store.incident_count(state.store))
  })
}

/// How many spoken-code guesses stand at a rendezvous endpoint inside
/// `limits.rendezvous_failure_window_seconds` of the engine's clock
/// (ADR-016): every reservation no verified success released. The endpoint
/// is its text, `endpoint.to_string`.
///
/// ## Examples
///
/// ```gleam
/// engine.rendezvous_failures(name, "127.0.0.1:4000")
/// // -> Ok(0)
/// ```
pub fn rendezvous_failures(
  name: Handle(Message),
  endpoint: String,
) -> Result(Int, Failure) {
  run(name, RendezvousFailures, fn(state) {
    fault(store.rendezvous_failures(state.store, endpoint, state.clock()))
  })
}

/// Reserves one spoken-code guess at a rendezvous endpoint at the engine's
/// clock, or answers `store.CapReached` (ADR-016, addendum of 2026-11-28). The
/// pairing drivers call it before a guess can be spent, through the
/// function `daemon/api` hands them; the store's one transaction makes the
/// check and the insert atomic. A caller must read any `Error` as a
/// refusal: under a fault the row may have been written, and spending the
/// guess on an unknown answer could pass the cap.
///
/// ## Examples
///
/// ```gleam
/// engine.reserve_rendezvous_guess(name, "127.0.0.1:4000")
/// // -> Ok(store.Reserved(reservation))
/// ```
pub fn reserve_rendezvous_guess(
  name: Handle(Message),
  endpoint: String,
) -> Result(store.Guess, Failure) {
  run(name, ReserveRendezvousGuess, fn(state) {
    fault(store.reserve_rendezvous_guess(state.store, endpoint, state.clock()))
  })
}

/// Releases a reserved guess once the run proved the other side held the
/// words. An `Error` leaves the row counted, which is the safe direction.
///
/// ## Examples
///
/// ```gleam
/// engine.release_rendezvous_guess(name, reservation)
/// // -> Ok(Nil)
/// ```
pub fn release_rendezvous_guess(
  name: Handle(Message),
  reservation: store.Reservation,
) -> Result(Nil, Failure) {
  run(name, ReleaseRendezvousGuess, fn(state) {
    fault(store.release_rendezvous_guess(state.store, reservation))
  })
}

/// The inboxes to fetch from.
///
/// ## Examples
///
/// ```gleam
/// engine.live_inboxes(name)
/// // -> Ok([inbox])
/// ```
pub fn live_inboxes(name: Handle(Message)) -> Result(List(Inbox), Failure) {
  run(name, LiveInboxes, fn(state) { fault(store.live_inboxes(state.store)) })
}

/// The retired inboxes that still owe the mailbox an acknowledgement.
///
/// ## Examples
///
/// ```gleam
/// engine.draining_inboxes(name)
/// // -> Ok([])
/// ```
pub fn draining_inboxes(name: Handle(Message)) -> Result(List(Inbox), Failure) {
  run(name, DrainingInboxes, fn(state) {
    fault(store.draining_inboxes(state.store))
  })
}

/// The inboxes whose queue the mailbox must still be asked to create.
///
/// ## Examples
///
/// ```gleam
/// engine.pending_inboxes(name)
/// // -> Ok([inbox])
/// ```
pub fn pending_inboxes(name: Handle(Message)) -> Result(List(Inbox), Failure) {
  run(name, PendingInboxes, fn(state) {
    fault(store.pending_inboxes(state.store))
  })
}

/// The committed outbox rows that are due.
///
/// ## Examples
///
/// ```gleam
/// engine.due_outbox(name, 8)
/// // -> Ok([row])
/// ```
pub fn due_outbox(
  name: Handle(Message),
  limit: Int,
) -> Result(List(store.OutboxRow), Failure) {
  run(name, DueOutbox, fn(state) {
    fault(store.due(state.store, state.clock(), limit))
  })
}

/// Records the scheduler's report on one outbox row.
///
/// ## Examples
///
/// ```gleam
/// engine.record_send(name, envelope, store.Rejected)
/// // -> Ok(Nil)
/// ```
pub fn record_send(
  name: Handle(Message),
  envelope: Id(Envelope),
  outcome: store.SendOutcome,
) -> Result(Nil, Failure) {
  run(name, RecordSend, fn(state) {
    fault(store.record_send(state.store, state.clock(), envelope, outcome))
  })
}

/// The envelopes of a queue that are committed as processed and not yet
/// acknowledged.
///
/// ## Examples
///
/// ```gleam
/// engine.unacked(name, queue)
/// // -> Ok([envelope])
/// ```
pub fn unacked(
  name: Handle(Message),
  queue: Id(Queue),
) -> Result(List(Id(Envelope)), Failure) {
  run(name, Unacked, fn(state) { fault(store.unacked(state.store, queue)) })
}

/// Records that the mailbox acknowledged these envelopes.
///
/// ## Examples
///
/// ```gleam
/// engine.mark_acked(name, queue, [envelope])
/// // -> Ok(Nil)
/// ```
pub fn mark_acked(
  name: Handle(Message),
  queue: Id(Queue),
  envelopes: List(Id(Envelope)),
) -> Result(Nil, Failure) {
  run(name, MarkAcked, fn(state) {
    fault(store.mark_acked(state.store, queue, envelopes))
  })
}

/// How many outbox rows still wait for a mailbox.
///
/// ## Examples
///
/// ```gleam
/// engine.outbox_pending(name)
/// // -> Ok(0)
/// ```
pub fn outbox_pending(name: Handle(Message)) -> Result(Int, Failure) {
  run(name, OutboxPending, fn(state) { fault(store.pending_count(state.store)) })
}

// ---------------------------------------------------------- retransmit

/// The most due rows one `retransmit` job considers; the rest wait for the
/// scheduler's next tick.
const retransmit_batch = 16

/// Sends again every stored row whose receipt window has passed, up to
/// `retransmit_batch`, and ends the schedule of each row the core says will
/// never be sent again. Nothing is sent here: each copy is an outbox row the
/// scheduler sends like any other.
///
/// ## Examples
///
/// ```gleam
/// engine.retransmit(name)
/// // -> Ok(Nil)
/// ```
pub fn retransmit(name: Handle(Message)) -> Result(Nil, Failure) {
  run(name, Retransmit, fn(state) {
    let now = state.clock()

    use due <- result.try(
      fault(store.due_retransmits(state.store, now, retransmit_batch)),
    )

    list.try_each(due, fn(entry) { retransmit_one(state, now, entry) })
  })
}

/// Decides one due row against its relationship as it is now, and commits
/// the decision.
fn retransmit_one(
  state: State,
  now: Instant,
  entry: store.DueRetransmit,
) -> Result(Nil, Failure) {
  use found <- result.try(
    fault(store.relationship_by_contact(state.store, entry.contact)),
  )

  // A row whose relationship is gone can never be receipted.
  let decided = case found {
    Some(record) ->
      retransmit.retransmit(state.suite, record.relationship, entry.row, now)

    None -> Error(retransmit.NotActive)
  }

  // A copy is committed; a misbehaving randomness source leaves the row due;
  // every other refusal is final.
  case decided {
    Ok(made) -> {
      use _ <- result.try(commit_change(state, store.Retransmitted(made), None))
      Ok(Nil)
    }

    Error(retransmit.NoRandomness) -> Ok(Nil)

    Error(retransmit.NotRetransmitted)
    | Error(retransmit.NotActive)
    | Error(retransmit.Exhausted)
    | Error(retransmit.Expired) -> {
      use _ <- result.try(commit_change(
        state,
        store.RetransmitStopped(entry.row.envelope),
        None,
      ))
      Ok(Nil)
    }
  }
}

// -------------------------------------------------------------- names

/// Makes a published name: its queue, capabilities and key pair are drawn
/// and committed here, before the mailbox hears of any of them. Creating a
/// name this daemon already has, with the same approval and at the same
/// mailbox, changes nothing and succeeds, so a retry is safe. Any
/// difference is refused.
///
/// ## Examples
///
/// ```gleam
/// engine.create_name(engine, name, offer.OperatorApproves)
/// // -> Ok(Nil)
/// ```
pub fn create_name(
  name: Handle(Message),
  wanted: name_record.Name,
  approval: Approval,
) -> Result(Nil, Failure) {
  run(name, CreateName, fn(state) {
    use names <- result.try(fault(store.intro_names(state.store)))

    // A name in use decides this. A removed one with the same text does
    // not, since it has another queue and other keys.
    case find_live(names, wanted) {
      Some(held) -> check_same_name(state, held, approval)
      None -> draw_name(state, names, wanted, approval)
    }
  })
}

/// Whether creating a name again asks for what it already is. During a
/// rotation that was never handed out, the record a retry would be owed is
/// `rotate`'s to give, so the operator is sent there.
fn check_same_name(
  state: State,
  held: intro.Name,
  approval: Approval,
) -> Result(Nil, Failure) {
  use <- bool.guard(
    held.approval != approval,
    Error(Refused("the name exists with another approval setting")),
  )
  use <- bool.guard(
    held.mailbox != state.mailbox,
    Error(Refused("the name exists at another mailbox")),
  )
  use <- bool.guard(
    intro.awaits_hand_out(held),
    Error(Refused("the name is being rotated; rotate it again to finish")),
  )

  Ok(Nil)
}

/// Draws and commits everything a new name needs. The mailbox must be an
/// onion, because a record can name nothing else.
fn draw_name(
  state: State,
  names: List(intro.Name),
  wanted: name_record.Name,
  approval: Approval,
) -> Result(Nil, Failure) {
  // Checked before anything is drawn, so a daemon whose mailbox cannot be
  // published never holds a name that will never have a record.
  use Nil <- result.try(case state.mailbox {
    endpoint.Onion(..) -> Ok(Nil)
    endpoint.Loopback(..) ->
      Error(Refused("a published name needs an onion mailbox"))
  })

  // Names still being removed count, so creating and removing in a loop
  // cannot collect keys.
  let full = list.drop(names, limits.max_published_names - 1) != []
  use <- bool.guard(
    full,
    Error(Refused("the daemon holds as many published names as it may")),
  )

  use queue <- result.try(
    field.fresh_id(state.suite) |> result.replace_error(Unavailable),
  )
  use read <- result.try(
    field.fresh_capability(state.suite) |> result.replace_error(Unavailable),
  )
  use admin <- result.try(
    field.fresh_capability(state.suite) |> result.replace_error(Unavailable),
  )
  use key <- result.try(fresh_key(state))

  let made =
    intro.new_name(wanted, approval, state.mailbox, queue, read, admin, key)
  use Nil <- result.map(fault(store.insert_intro_name(state.store, made)))

  state.notify(NamesChanged)
}

/// A fresh intro key pair, dated now.
fn fresh_key(state: State) -> Result(intro.Key, Failure) {
  intro_key.generate(state.suite)
  |> result.map(intro.Key(_, state.clock()))
  |> result.replace_error(Unavailable)
}

/// Every name this daemon holds, oldest first, those being removed
/// included.
///
/// ## Examples
///
/// ```gleam
/// engine.names(engine)
/// // -> Ok([name])
/// ```
pub fn names(name: Handle(Message)) -> Result(List(intro.Name), Failure) {
  run(name, Names, fn(state) { fault(store.intro_names(state.store)) })
}

/// How many strangers' requests wait for the operator, over every name this
/// daemon holds, for the daemon's health. It is a number alone, so it can be
/// shown where the requests' own words may not be.
///
/// ## Examples
///
/// ```gleam
/// engine.intros_waiting(engine)
/// // -> Ok(0)
/// ```
pub fn intros_waiting(name: Handle(Message)) -> Result(Int, Failure) {
  run(name, IntrosWaiting, fn(state) {
    use names <- result.try(fault(store.intro_names(state.store)))

    list.try_fold(names, 0, fn(total, held) {
      store.pending_intro_count(state.store, held.queue)
      |> fault
      |> result.map(int.add(total, _))
    })
  })
}

/// Starts a rotation: a new pair becomes current and the old one is kept
/// beside it, in one commit. `hand_out_name` finishes it. Calling this
/// again before that finishes the same rotation, and calling it during the
/// overlap is refused.
///
/// ## Examples
///
/// ```gleam
/// engine.rotate_name(engine, name)
/// // -> Ok(Nil)
/// ```
pub fn rotate_name(
  name: Handle(Message),
  wanted: name_record.Name,
) -> Result(Nil, Failure) {
  run(name, RotateName, fn(state) {
    use held <- result.try(live_name(state, wanted))
    use fresh <- result.try(fresh_key(state))
    use rotated <- result.try(
      intro.rotate(held, fresh) |> result.map_error(rotation_failure),
    )

    update_names(state, [rotated])
  })
}

/// A refused rotation in the contract's words.
fn rotation_failure(refusal: intro.RotationRefusal) -> Failure {
  Refused(case refusal {
    intro.NotPublished ->
      "the mailbox has not confirmed the name's first key yet"

    intro.OverlapRunning ->
      "the previous key is still kept for the last rotation; name show gives the current record"
  })
}

/// Hands out a live name's record: `Some` with the name once the mailbox
/// has its current keys, and `None` until then. For a rotation, the first
/// hand-out commits the start of the overlap before the record leaves the
/// daemon.
///
/// ## Examples
///
/// ```gleam
/// engine.hand_out_name(engine, name)
/// // -> Ok(Some(name))
/// ```
pub fn hand_out_name(
  name: Handle(Message),
  wanted: name_record.Name,
) -> Result(Option(intro.Name), Failure) {
  run(name, HandOutName, fn(state) {
    use held <- result.try(live_name(state, wanted))

    // Only a hand-out that starts an overlap has anything to write.
    case intro.hand_out(held) {
      None -> Ok(None)
      Some(handed) if handed == held -> Ok(Some(handed))
      Some(handed) ->
        update_names(state, [handed]) |> result.replace(Some(handed))
    }
  })
}

/// Takes a name out of use. One commit stops its fetching, declines its
/// pending requests and starts the overlap. Its approved requests are not
/// touched, since a redemption needs nothing from the name. The keeper then
/// deletes the queue, and the row keeps its admin capability until that is
/// confirmed. Removing a name already being removed succeeds.
///
/// ## Examples
///
/// ```gleam
/// engine.remove_name(engine, name)
/// // -> Ok(Nil)
/// ```
pub fn remove_name(
  name: Handle(Message),
  wanted: name_record.Name,
) -> Result(Nil, Failure) {
  run(name, RemoveName, fn(state) {
    use names <- result.try(fault(store.intro_names(state.store)))

    let known = list.any(names, fn(held) { held.name == wanted })

    // A live name is removed. Without one, a name still being removed is
    // the retry of a removal whose answer was lost.
    case find_live(names, wanted), known {
      Some(held), _ -> update_names(state, [intro.remove(held)])
      None, True -> Ok(Nil)
      None, False -> Error(NotFound)
    }
  })
}

/// What the mailbox still has to be told about the names.
///
/// ## Examples
///
/// ```gleam
/// engine.name_work(engine)
/// // -> Ok([intro.Publish(..)])
/// ```
pub fn name_work(name: Handle(Message)) -> Result(List(intro.Work), Failure) {
  run(name, NameWork, fn(state) {
    use names <- result.map(fault(store.intro_names(state.store)))

    list.filter_map(names, fn(held) {
      intro.work(held) |> option.to_result(Nil)
    })
  })
}

/// Records that the mailbox confirmed a name's `revision`. A removed name
/// whose overlap is over is deleted by its last one. A queue no name has
/// any more is ignored.
///
/// ## Examples
///
/// ```gleam
/// engine.name_settled(engine, queue, 1)
/// // -> Ok(Nil)
/// ```
pub fn name_settled(
  name: Handle(Message),
  queue: Id(Queue),
  revision: Int,
) -> Result(Nil, Failure) {
  run(name, NameSettled, fn(state) {
    use names <- result.try(fault(store.intro_names(state.store)))

    // The first confirmation is what opens the queue to its fetcher.
    case find_queue(names, queue) {
      None -> Ok(Nil)

      Some(held) ->
        case intro.settle(held, revision) {
          intro.Keep(settled) -> update_names(state, [settled])
          intro.Forget -> fault(store.forget_intro_name(state.store, queue))
        }
    }
  })
}

/// Takes `seconds` of running time off the overlap of each of `observed`,
/// and returns the overlaps counting afterwards, each as a queue and its
/// revision. Only an overlap the caller saw counting for that whole time is
/// named, so it never pays for time before it began. The revision keeps
/// time seen for one overlap from counting towards another that the same
/// name started since. After an error the caller must not give the same
/// seconds again, because they may have been counted.
///
/// ## Examples
///
/// ```gleam
/// engine.count_overlaps(engine, [#(queue, 2)], 60)
/// // -> Ok([#(queue, 2)])
/// ```
pub fn count_overlaps(
  name: Handle(Message),
  observed: List(#(Id(Queue), Int)),
  seconds: Int,
) -> Result(List(#(Id(Queue), Int)), Failure) {
  run(name, CountOverlaps, fn(state) {
    use names <- result.try(fault(store.intro_names(state.store)))

    let counted =
      list.map(names, fn(held) {
        case list.contains(observed, #(held.queue, held.revision)) {
          True -> intro.count_down(held, seconds)
          False -> held
        }
      })
    let changed = list.filter(counted, fn(held) { !list.contains(names, held) })

    // A pass that counted nothing writes nothing.
    use Nil <- result.map(case changed {
      [] -> Ok(Nil)
      [_, ..] -> update_names(state, changed)
    })

    counted
    |> list.filter(intro.is_counting)
    |> list.map(fn(held) { #(held.queue, held.revision) })
  })
}

/// The intro queues to fetch from.
///
/// ## Examples
///
/// ```gleam
/// engine.intro_queues(engine)
/// // -> Ok([IntroQueue(..)])
/// ```
pub fn intro_queues(
  name: Handle(Message),
) -> Result(List(IntroQueue), Failure) {
  run(name, IntroQueues, fn(state) {
    use names <- result.map(fault(store.intro_names(state.store)))

    names
    |> list.filter(intro.is_fetched)
    |> list.map(fn(held) {
      IntroQueue(queue: held.queue, mailbox: held.mailbox, read: held.read)
    })
  })
}

/// Commits changed names and tells the workers: the keeper, which may owe
/// the mailbox something, and the fetch manager, whose set of queues may
/// have changed.
fn update_names(state: State, names: List(intro.Name)) -> Result(Nil, Failure) {
  use Nil <- result.map(fault(store.update_intro_names(state.store, names)))

  state.notify(NamesChanged)
  state.notify(Topology)
}

/// The name in use with this text.
fn live_name(
  state: State,
  wanted: name_record.Name,
) -> Result(intro.Name, Failure) {
  use names <- result.try(fault(store.intro_names(state.store)))

  find_live(names, wanted) |> option.to_result(NotFound)
}

/// The one name in use with this text, of which the schema allows no two.
fn find_live(
  names: List(intro.Name),
  wanted: name_record.Name,
) -> Option(intro.Name) {
  list.find(names, fn(held) { held.name == wanted && held.state == intro.Live })
  |> option.from_result
}

/// The name that has this queue.
fn find_queue(names: List(intro.Name), queue: Id(Queue)) -> Option(intro.Name) {
  list.find(names, fn(held) { held.queue == queue }) |> option.from_result
}

// ----------------------------------------------------- intro requests

/// Whether an intro queue may be fetched, and the keys to open what it
/// holds. A fetcher asks before it polls, and again once it has a batch. A
/// request sealed to a new key cannot exist before that key committed, so
/// keys read after the batch arrived open everything in it. Keys read
/// before might not, and a request they do not open would be dropped.
///
/// ## Examples
///
/// ```gleam
/// engine.intro_intake(engine, queue)
/// // -> Ok(Room(held))
/// ```
pub fn intro_intake(
  name: Handle(Message),
  queue: Id(Queue),
) -> Result(Intake, Failure) {
  run(name, IntroIntake, fn(state) {
    use held <- result.try(receiving(state, queue))

    // A name that stopped receiving ends its fetcher, whatever it holds.
    case held {
      None -> Ok(Retired)

      Some(held) -> {
        use room <- result.map(has_room(state, queue))

        // The keys are given only with the room to use them.
        case room {
          True -> Room(intro.held(held))
          False -> Full
        }
      }
    }
  })
}

/// The name that takes requests from this queue, if it still does.
fn receiving(
  state: State,
  queue: Id(Queue),
) -> Result(Option(intro.Name), Failure) {
  use names <- result.map(fault(store.intro_names(state.store)))

  find_queue(list.filter(names, intro.is_fetched), queue)
}

/// Whether a name may hold another pending request.
fn has_room(state: State, queue: Id(Queue)) -> Result(Bool, Failure) {
  use pending <- result.map(
    fault(store.pending_intro_count(state.store, queue)),
  )

  pending < limits.max_pending_intro_requests
}

/// Stores one opened request, and says whether the mailbox may delete its
/// envelope. The order decides what a repeat means:
///
/// 1. A name that stopped receiving stores nothing, even from a batch that
///    was fetched before it was removed.
/// 2. A locator already held, for any name and in any state, is a repeat.
///    The request it belongs to does not change, whatever the copy says
///    about itself. If the copy is timely, the request's locator is also
///    kept for as long as that copy could still be accepted. An untimely
///    one keeps nothing, because a stranger chose its deadline, and a
///    distant one would keep the locator and then raise the floor over
///    every later request. It can be stored as new if it comes again after
///    the request was deleted.
/// 3. A deadline that has passed, or is too far ahead, is refused and
///    nothing is stored (`intro.is_timely`).
/// 4. With no room, the request is left where it is.
/// 5. Otherwise it is stored in one commit, pending or already approved.
///
/// An `Error` says nothing about the request, and it must stay at the
/// mailbox.
///
/// ## Examples
///
/// ```gleam
/// engine.receive_intro(engine, queue, arrival)
/// // -> Ok(Settled)
/// ```
pub fn receive_intro(
  name: Handle(Message),
  queue: Id(Queue),
  arrival: intro.Arrival,
) -> Result(Receipt, Failure) {
  run(name, ReceiveIntro, fn(state) {
    use held <- result.try(receiving(state, queue))

    // A batch can outlive its name, and nothing of it may be stored then.
    case held {
      None -> Ok(NameGone)
      Some(held) -> file_intro(state, held, arrival)
    }
  })
}

/// Steps 2 to 4 of `receive_intro`.
fn file_intro(
  state: State,
  held: intro.Name,
  arrival: intro.Arrival,
) -> Result(Receipt, Failure) {
  let now = state.clock()

  use floor <- result.try(fault(store.intro_floor(state.store)))
  use known <- result.try(
    fault(store.intro_request_by_locator(state.store, arrival.locator)),
  )
  use room <- result.try(has_room(state, held.queue))

  let timely = intro.is_timely(arrival.deadline, now:, floor:)

  // A repeat is settled before anything else, so that a full list cannot
  // keep one at the mailbox. A bad deadline is settled before room is
  // looked at, for the same reason.
  case known, timely, room {
    Some(record), True, _ ->
      keep_longer(state, record, arrival) |> result.replace(Settled)

    Some(_), False, _ | None, False, _ -> Ok(Settled)
    None, True, False -> Ok(NoRoom)

    None, True, True ->
      store_intro(state, now, held, arrival) |> result.replace(Settled)
  }
}

/// Keeps a held request's locator for as long as this copy of it could
/// still be accepted. The copy changes nothing else.
fn keep_longer(
  state: State,
  record: store.IntroRecord,
  arrival: intro.Arrival,
) -> Result(Nil, Failure) {
  case time.is_past(arrival.deadline, deadline: record.keep_until) {
    False -> Ok(Nil)

    True ->
      fault(store.keep_intro_request(
        state.store,
        arrival.locator,
        arrival.deadline,
      ))
  }
}

/// Step 5 of `receive_intro`. An automatic approval makes the same choices
/// an operator's default does, except for a smaller budget. If the name's
/// allowance is spent, or a contact already has the generated name, the
/// request waits for the operator instead. Nothing of the requester's
/// enters either choice.
fn store_intro(
  state: State,
  now: Instant,
  held: intro.Name,
  arrival: intro.Arrival,
) -> Result(Nil, Failure) {
  use request <- result.try(
    field.fresh_id(state.suite) |> result.replace_error(Unavailable),
  )
  use in_use <- result.try(fault(store.contact_names_in_use(state.store)))

  let description = intro.generated_description(request)
  let pending = intro_request.pending(arrival.deadline)

  // The approval is the machine's own transition, so a request is never
  // stored as approved past its deadline.
  let approved = {
    use spent <- result.try(intro.approve_automatically(held, now))
    use _ <- result.try(
      intro_request.transition(pending, intro_request.Approve(now))
      |> result.replace_error(Nil),
    )

    // Two contacts with one name would make it refer to neither.
    case intro.is_taken(description, in_use) {
      True -> Error(Nil)
      False -> Ok(spent)
    }
  }

  // One insert either way, and only an approved request has work due.
  case approved {
    Error(Nil) ->
      fault(store.insert_intro_request(
        state.store,
        now,
        request,
        held,
        arrival,
        None,
      ))

    Ok(spent) -> {
      let choices =
        store.IntroChoices(description:, budget: limits.auto_approval_budget)
      use Nil <- result.map(
        fault(store.insert_intro_request(
          state.store,
          now,
          request,
          spent,
          arrival,
          Some(choices),
        )),
      )

      state.notify(IntroApproved)
    }
  }
}

/// Expires the pending requests whose deadline has passed, and deletes the
/// finished ones no copy of which could still be accepted
/// (`store.sweep_intro_requests`). Approved requests are never expired by
/// the clock.
///
/// ## Examples
///
/// ```gleam
/// engine.sweep_intros(engine)
/// // -> Ok(Nil)
/// ```
pub fn sweep_intros(name: Handle(Message)) -> Result(Nil, Failure) {
  run(name, SweepIntros, fn(state) {
    fault(store.sweep_intro_requests(state.store, state.clock()))
  })
}

/// The stored request, or `NotFound`.
fn intro_record(
  state: State,
  request: Id(intro.Request),
) -> Result(store.IntroRecord, Failure) {
  use found <- result.try(
    fault(store.intro_request_by_id(state.store, request)),
  )

  option.to_result(found, NotFound)
}

/// A refused event in the contract's words.
fn intro_refusal(refusal: intro_request.Refusal) -> Failure {
  Refused(case refusal {
    intro_request.DeadlinePassed -> "the request's deadline has passed"
    intro_request.AlreadyExpired -> "the request has expired"
    intro_request.AlreadyDeclined -> "the request was declined"
    intro_request.NotApproved -> "the request was not approved"
    intro_request.AlreadyApproved -> "the request was already approved"
    intro_request.AlreadyFailed -> "the request was approved and failed"
    intro_request.AlreadyRedeemed -> "the request was already redeemed"
  })
}

/// The requests this daemon holds, the open ones first.
///
/// ## Examples
///
/// ```gleam
/// engine.intros(engine, 0, 50)
/// // -> Ok([record])
/// ```
pub fn intros(
  name: Handle(Message),
  skip: Int,
  max: Int,
) -> Result(List(store.IntroRecord), Failure) {
  run(name, Intros, fn(state) {
    fault(store.intro_requests(state.store, skip, max))
  })
}

/// Approves a request for its operator, and commits what its contact will
/// be called and its budget before anything is contacted. `None` is the
/// generated name and this daemon's default budget. A name is checked as
/// `rename` checks one, and refused if an open contact or another approved
/// request already has it. Approving again changes nothing and answers with
/// the first choices.
///
/// ## Examples
///
/// ```gleam
/// engine.approve_intro(engine, request, Some("bob"), None)
/// // -> Ok(ApprovedNow(record))
/// ```
pub fn approve_intro(
  name: Handle(Message),
  request: Id(intro.Request),
  description: Option(String),
  budget: Option(Int),
) -> Result(Approved, Failure) {
  run(name, ApproveIntro, fn(state) {
    use record <- result.try(intro_record(state, request))
    use next <- result.try(
      intro_request.transition(
        record.model,
        intro_request.Approve(state.clock()),
      )
      |> result.map_error(intro_refusal),
    )

    // An approval that holds already changes nothing, so its choices stand
    // and the new ones are not even checked.
    case next == record.model {
      True -> Ok(ApprovedBefore(record))

      False -> {
        use choices <- result.try(intro_choices(
          state,
          request,
          description,
          budget,
        ))
        use Nil <- result.map(
          fault(store.approve_intro_request(state.store, request, choices)),
        )

        state.notify(IntroApproved)
        ApprovedNow(
          store.IntroRecord(
            ..record,
            model: next,
            contact_description: Some(choices.description),
            budget: Some(choices.budget),
          ),
        )
      }
    }
  })
}

/// The choices an approval commits, from what the operator gave.
fn intro_choices(
  state: State,
  request: Id(intro.Request),
  description: Option(String),
  budget: Option(Int),
) -> Result(store.IntroChoices, Failure) {
  // Only the operator or the request's own identifier names a contact.
  let description = case description {
    Some(given) -> given
    None -> intro.generated_description(request)
  }

  use Nil <- result.try(check_description(description))
  use in_use <- result.try(fault(store.contact_names_in_use(state.store)))

  // Two contacts with one name would make the name refer to neither.
  use <- bool.guard(
    intro.is_taken(description, in_use),
    Error(Refused("another contact already has that name")),
  )

  Ok(store.IntroChoices(
    description:,
    budget: option.unwrap(budget, state.accept_budget),
  ))
}

/// Declines a pending request. Declining a declined one succeeds, and
/// declining an approved one is refused, because redeeming it may already
/// have begun.
///
/// ## Examples
///
/// ```gleam
/// engine.decline_intro(engine, request)
/// // -> Ok(Nil)
/// ```
pub fn decline_intro(
  name: Handle(Message),
  request: Id(intro.Request),
) -> Result(Nil, Failure) {
  run(name, DeclineIntro, fn(state) {
    use record <- result.try(intro_record(state, request))
    use next <- result.try(
      intro_request.transition(record.model, intro_request.Decline)
      |> result.map_error(intro_refusal),
    )

    // A decline that holds already writes nothing.
    case next == record.model {
      True -> Ok(Nil)

      False ->
        fault(store.end_intro_request(state.store, request, next.state, None))
    }
  })
}

/// The approved requests, for the redeemer.
///
/// ## Examples
///
/// ```gleam
/// engine.approved_intros(engine)
/// // -> Ok([request])
/// ```
pub fn approved_intros(
  name: Handle(Message),
) -> Result(List(Id(intro.Request)), Failure) {
  run(name, ApprovedIntros, fn(state) {
    fault(store.approved_intro_requests(state.store))
  })
}

/// The ticket of an approved request, and `None` for any other, so a
/// redemption cannot start before the approval has committed.
///
/// ## Examples
///
/// ```gleam
/// engine.intro_ticket(engine, request)
/// // -> Ok(Some(secret))
/// ```
pub fn intro_ticket(
  name: Handle(Message),
  request: Id(intro.Request),
) -> Result(Option(Secret), Failure) {
  run(name, IntroTicket, fn(state) {
    fault(store.approved_intro_ticket(state.store, request))
  })
}

/// Redeems an approved request with the invitation its ticket named.
///
/// The contact's name and budget are read from the request's own row, where
/// the approval stored them. The caller passes neither, so a resumed
/// redemption cannot use different ones, and the requester's text cannot
/// reach either. The requester is told no description in the `Hello`,
/// because the name an operator gives a stranger is for the operator.
///
/// An invitation with an open contact ends the request with that contact,
/// before its deadline is looked at. That contact may have come from the
/// same invitation accepted by hand. Otherwise no contact is made after the
/// sealed deadline, even if the invitation is still valid. The relationship
/// and the end of the request are one commit. A request in any other state needs
/// nothing, which is what a retry after a lost answer finds.
///
/// ## Examples
///
/// ```gleam
/// engine.redeem_intro(engine, request, file)
/// // -> Ok(Ended)
/// ```
pub fn redeem_intro(
  name: Handle(Message),
  request: Id(intro.Request),
  file: Secret,
) -> Result(Redemption, Failure) {
  run(name, RedeemIntro, fn(state) {
    use record <- result.try(intro_record(state, request))

    // The machine's own answer says whether a relationship may follow.
    case
      intro_request.transition(record.model, intro_request.Redeem),
      record.contact_description,
      record.budget
    {
      Ok(next), Some(description), Some(budget) if next != record.model ->
        redeem_approved(
          state,
          record,
          file,
          store.IntroChoices(description:, budget:),
        )

      Ok(_), _, _ | Error(_), _, _ -> Ok(Ended)
    }
  })
}

/// Redeems a request already known to be approved.
fn redeem_approved(
  state: State,
  record: store.IntroRecord,
  file: Secret,
  choices: store.IntroChoices,
) -> Result(Redemption, Failure) {
  // The file is exposed only to be decoded, as `accept` decodes one.
  case invitation.decode(state.suite, secret.expose(file)) {
    Error(_) -> settle_trouble(state, record, intro.Final)

    Ok(invite) -> {
      use earlier <- result.try(
        fault(store.contact_by_invitation(state.store, invite.id)),
      )

      // Looking before joining is what keeps an invitation to one contact
      // (ADR-011), and looking before its deadline is checked is what keeps
      // a live contact from being called a failure.
      case earlier {
        Some(contact) ->
          fault(store.end_intro_request(
            state.store,
            record.request,
            intro_request.Redeemed,
            Some(contact),
          ))
          |> result.replace(Ended)

        None -> join_in_time(state, record, invite, choices)
      }
    }
  }
}

/// Makes a contact only up to the sealed deadline, which is the one the
/// operator saw. The requester chose it apart from the invitation's own, so
/// a custom requester's invitation can outlast it. Both are checked against
/// one reading of the clock.
fn join_in_time(
  state: State,
  record: store.IntroRecord,
  invite: invitation.Invitation,
  choices: store.IntroChoices,
) -> Result(Redemption, Failure) {
  let now = state.clock()

  // It is in doubt and not final, as an expired invitation is, because a
  // clock that was ahead may be corrected.
  case time.is_past(now, deadline: record.model.deadline) {
    True -> settle_trouble(state, record, intro.Doubtful)
    False -> join_intro(state, record, invite, choices, now)
  }
}

/// Starts the relationship and ends the request, in one commit.
fn join_intro(
  state: State,
  record: store.IntroRecord,
  invite: invitation.Invitation,
  choices: store.IntroChoices,
  now: Instant,
) -> Result(Redemption, Failure) {
  use inbox <- result.try(new_inbox(state))

  let terms =
    relationship.Terms(inbox:, description: "", budget: choices.budget)
  let joined = relationship.join(state.suite, invite, state.policy, terms, now)

  // A refused join made nothing, so it can only be a trouble to judge.
  case joined {
    Error(refusal) -> settle_trouble(state, record, join_trouble(refusal))

    Ok(made) ->
      commit_change(
        state,
        store.IntroRedeemed(made, choices.description, record.request),
        Some(made.state.contact),
      )
      |> result.replace(Ended)
  }
}

/// What a refused join says about a later attempt. An expired invitation is
/// in doubt and not final, because this daemon's clock may be ahead. A
/// carrier the policy forbids is this daemon's own setting. A join refuses
/// for nothing else but a failed draw or a failed step of the cryptography,
/// which another attempt may not meet. The other refusals belong to
/// transitions that a join never makes, so they prove nothing about the
/// ticket and are retried.
fn join_trouble(refusal: relationship.Refusal) -> intro.Trouble {
  case refusal {
    relationship.Carrier(_) -> intro.Final
    relationship.InvitationExpired -> intro.Doubtful

    relationship.CryptoFailed(_)
    | relationship.NoRandomness
    | relationship.DescriptionTooLong
    | relationship.WrongPhase
    | relationship.NotActive
    | relationship.NoSession
    | relationship.Undecryptable(_)
    | relationship.MalformedMessage(_)
    | relationship.TooLarge
    | relationship.PayloadTooLarge
    | relationship.ContentTypeTooLong
    | relationship.NotPositive
    | relationship.HeldFull
    | relationship.DuplicateIgnored -> intro.Unreached
  }
}

/// Reports a redemption attempt that failed. `intro.judge` says whether that
/// ends the request, against its sealed deadline and this engine's clock.
/// Only an approved request can end this way: a redeemed one has its
/// relationship from the commit that ended it, and stays redeemed.
///
/// ## Examples
///
/// ```gleam
/// engine.fail_intro(engine, request, intro.Doubtful)
/// // -> Ok(StillApproved)
/// ```
pub fn fail_intro(
  name: Handle(Message),
  request: Id(intro.Request),
  trouble: intro.Trouble,
) -> Result(Redemption, Failure) {
  run(name, FailIntro, fn(state) {
    use record <- result.try(intro_record(state, request))

    settle_trouble(state, record, trouble)
  })
}

/// Ends a request as failed if this trouble ends it.
fn settle_trouble(
  state: State,
  record: store.IntroRecord,
  trouble: intro.Trouble,
) -> Result(Redemption, Failure) {
  let ruling =
    intro.judge(trouble, deadline: record.model.deadline, now: state.clock())

  // A request that is no longer approved refuses the event or is already
  // failed, and has nothing left to fail.
  case
    intro_request.transition(record.model, intro_request.RedemptionFailed),
    ruling
  {
    Error(_), _ -> Ok(Ended)
    Ok(next), _ if next == record.model -> Ok(Ended)
    Ok(_), intro.Retry -> Ok(StillApproved)

    Ok(next), intro.End ->
      fault(store.end_intro_request(
        state.store,
        record.request,
        next.state,
        None,
      ))
      |> result.replace(Ended)
  }
}

// ---------------------------------------------------- outgoing requests

/// Checks what the operator asked for, and looks for an earlier request
/// that answers instead, before anything is looked up. `None` means that a
/// new request may go on. The checks run again in `start_intro_send`,
/// because another request may be committed in between.
///
/// ## Examples
///
/// ```gleam
/// engine.earlier_intro_send(engine, ask)
/// // -> Ok(None)
/// ```
pub fn earlier_intro_send(
  name: Handle(Message),
  ask: SendAsk,
) -> Result(Option(store.SendRecord), Failure) {
  run(name, EarlierIntroSend, fn(state) {
    use Nil <- result.try(check_ask(state, ask))

    // A key names one request. Without one, a request to the same name that
    // has not reached its deadline may be this one, so it is refused.
    case ask.key {
      Some(key) -> {
        use found <- result.try(
          fault(store.intro_send_by_key(state.store, key)),
        )

        // A key that was never used says nothing about this request.
        case found {
          None -> Ok(None)
          Some(record) -> same_ask(state, ask, record) |> result.map(Some)
        }
      }

      None -> {
        use live <- result.try(
          fault(store.has_live_intro_send(state.store, ask.name, state.clock())),
        )

        // Only a name with no live request may go on.
        case live {
          True -> Error(name_busy())
          False -> Ok(None)
        }
      }
    }
  })
}

/// Refuses a request that could never be made. The daemon's own mailbox
/// must be an onion, because the ticket names it and the named party has
/// to reach it.
fn check_ask(state: State, ask: SendAsk) -> Result(Nil, Failure) {
  let size = secret.byte_size(ask.description)

  // Checked first, because no change to the request would help.
  use Nil <- result.try(case state.mailbox {
    endpoint.Onion(..) -> Ok(Nil)
    endpoint.Loopback(..) ->
      Error(Refused(
        "a request to a published name needs an onion mailbox, because the ticket it carries names this daemon's own",
      ))
  })

  use <- bool.guard(
    size < 1 || size > limits.max_description_bytes,
    Error(Refused("the description is empty or too long")),
  )
  use <- bool.guard(
    ask.budget < 1 || ask.budget > limits.max_budget_messages,
    Error(Refused("the budget is out of range")),
  )

  // A key has the same bounds as a send's.
  case ask.key {
    None -> Ok(Nil)
    Some(key) -> check_send_key(key)
  }
}

/// The earlier request, if it was asked for with the same arguments.
fn same_ask(
  state: State,
  ask: SendAsk,
  record: store.SendRecord,
) -> Result(store.SendRecord, Failure) {
  case record.digest == Some(ask_digest(state, ask)) {
    True -> Ok(record)
    False ->
      Error(Refused("the idempotency key was used for a different request"))
  }
}

/// The digest an idempotency key is kept with.
fn ask_digest(state: State, ask: SendAsk) -> BitArray {
  intro_send.arguments_digest(
    state.suite,
    ask.name,
    ask.approval,
    ask.budget,
    ask.description,
  )
}

/// The refusal of a repeat that has no key. It tells the operator where to
/// look, because the request it repeats may be the one that was wanted.
fn name_busy() -> Failure {
  Refused(
    "a request to this name is already saved and its deadline has not come, so nothing new was sent; look at it with pondline intro sent, and to send another one on purpose give it an --idempotency-key",
  )
}

/// The pin stored for a name.
///
/// ## Examples
///
/// ```gleam
/// engine.intro_pin(engine, name)
/// // -> Ok(None)
/// ```
pub fn intro_pin(
  name: Handle(Message),
  wanted: name_record.Name,
) -> Result(Option(name_record.Pin), Failure) {
  run(name, IntroPin, fn(state) { fault(store.intro_pin(state.store, wanted)) })
}

/// Makes a request: its identifier, its inbox, its offer and its ticket,
/// all committed with the pin that decided it (`store.start_intro_send`).
/// Nothing that was drawn here is kept if that commit does not happen.
///
/// `offer.create` gives an invitation the whole window from the time it is
/// told. It is told a time `limits.retention_slack_seconds` ago. The
/// deadline is then `limits.intro_request_seconds` from now, which leaves
/// room for a clock that runs ahead (`daemon/intro_send`). The request's
/// deadline is read from the invitation, so there is only one.
///
/// The invitation itself holds no description. The named party is told the
/// operator's words by the sealed request alone. What the contact is called
/// here stays here.
///
/// An `Error` of `Unavailable` says nothing about whether the request was
/// committed. Asking again is safe. With a key it finds the request, and
/// without one it is refused if the request exists.
///
/// ## Examples
///
/// ```gleam
/// engine.start_intro_send(engine, ask, store.WritePin(write))
/// // -> Ok(StartedSend(record))
/// ```
pub fn start_intro_send(
  name: Handle(Message),
  ask: SendAsk,
  pin: store.SendPin,
) -> Result(SendStarted, Failure) {
  run(name, StartIntroSend, fn(state) {
    use Nil <- result.try(check_ask(state, ask))
    use start <- result.try(draw_send(state, ask, pin))
    use started <- result.try(
      fault(store.start_intro_send(state.store, state.clock(), start)),
    )

    // Only a committed request has work due.
    case started {
      store.SendCommitted(record:, effects:) -> {
        list.each(effects, fn(effect) { state.notify(Nudge(effect)) })
        state.notify(Topology)
        state.notify(IntroSending)
        Ok(StartedSend(record))
      }

      store.PinMoved -> Ok(PinChanged)

      store.KeyUsed(record:) ->
        same_ask(state, ask, record) |> result.map(StartedBefore)

      store.NameBusy -> Error(name_busy())
    }
  })
}

/// Draws everything a new request needs, and writes nothing.
fn draw_send(
  state: State,
  ask: SendAsk,
  pin: store.SendPin,
) -> Result(store.SendStart, Failure) {
  use request <- result.try(
    field.fresh_id(state.suite) |> result.replace_error(Unavailable),
  )
  use inbox <- result.try(new_inbox(state))
  use made <- result.try(
    ticket.generate(state.suite, state.mailbox)
    |> result.replace_error(Unavailable),
  )
  use in_use <- result.try(fault(store.contact_names_in_use(state.store)))

  let terms = relationship.Terms(inbox:, description: "", budget: ask.budget)
  let dated = time.add(state.clock(), 0 - limits.retention_slack_seconds)
  use offer <- result.map(
    offer.create(state.suite, terms, ask.approval, dated)
    |> result.replace_error(Unavailable),
  )

  store.SendStart(
    request:,
    offer:,
    pin:,
    contact_name: intro_send.contact_name(ask.name, request, in_use),
    ticket: ticket.encode(made),
    description: ask.description,
    key: option.map(ask.key, fn(key) { #(key, ask_digest(state, ask)) }),
  )
}

/// The requests this daemon sent, the unfinished ones first and then the
/// newest.
///
/// ## Examples
///
/// ```gleam
/// engine.intro_sends(engine, 0, 50)
/// // -> Ok([record])
/// ```
pub fn intro_sends(
  name: Handle(Message),
  skip: Int,
  max: Int,
) -> Result(List(store.SendRecord), Failure) {
  run(name, IntroSends, fn(state) {
    fault(store.intro_sends(state.store, skip, max))
  })
}

/// Ends the requests whose deadline has come, and forgets the old ones
/// (`store.sweep_intro_sends`).
///
/// ## Examples
///
/// ```gleam
/// engine.sweep_intro_sends(engine)
/// // -> Ok(Nil)
/// ```
pub fn sweep_intro_sends(name: Handle(Message)) -> Result(Nil, Failure) {
  run(name, SweepIntroSends, fn(state) {
    fault(store.sweep_intro_sends(state.store, state.clock()))
  })
}

/// The requests that have a step to take.
///
/// ## Examples
///
/// ```gleam
/// engine.open_intro_sends(engine)
/// // -> Ok([request])
/// ```
pub fn open_intro_sends(
  name: Handle(Message),
) -> Result(List(Id(intro_send.Outgoing)), Failure) {
  run(name, OpenIntroSends, fn(state) {
    fault(store.open_intro_sends(state.store))
  })
}

/// What a request needs next, and everything it needs for that. A request
/// that is not kept any more needs nothing.
///
/// ## Examples
///
/// ```gleam
/// engine.intro_send_step(engine, request)
/// // -> Ok(Append(record))
/// ```
pub fn intro_send_step(
  name: Handle(Message),
  request: Id(intro_send.Outgoing),
) -> Result(SendStep, Failure) {
  run(name, IntroSendStep, fn(state) {
    use found <- result.try(fault(store.intro_send_by_id(state.store, request)))
    use <- bool.guard(found == None, Ok(NothingToDo))
    use record <- result.try(option.to_result(found, NotFound))

    // A request at its deadline gets no more steps, whether or not a sweep
    // has ended it yet.
    let over = intro_send.is_over(record.model.deadline, state.clock())

    // Only the three unfinished states have a step, and only before then.
    case record.model.state, over {
      intro_send.Preparing, False -> {
        use parts <- result.map(
          fault(store.intro_send_parts(state.store, request)),
        )

        // Without parts, its queue does not exist yet.
        case parts {
          Some(parts) -> Prepare(record, parts)
          None -> NothingToDo
        }
      }

      intro_send.Sealed, False | intro_send.Sending, False -> Ok(Append(record))

      intro_send.Preparing, True
      | intro_send.Sealed, True
      | intro_send.Sending, True
      | intro_send.Delivered, _
      | intro_send.Connected, _
      | intro_send.Expired, _
      | intro_send.Unconfirmed, _
      -> Ok(NothingToDo)
    }
  })
}

/// Stores a request's sealed bytes and erases its ticket and description,
/// in one commit. A request that is already sealed keeps the bytes it has,
/// and these are dropped. A retry after a lost answer therefore succeeds
/// and changes nothing.
///
/// ## Examples
///
/// ```gleam
/// engine.seal_intro_send(engine, request, sealed)
/// // -> Ok(Nil)
/// ```
pub fn seal_intro_send(
  name: Handle(Message),
  request: Id(intro_send.Outgoing),
  sealed: Secret,
) -> Result(Nil, Failure) {
  run(name, SealIntroSend, fn(state) {
    use record <- result.try(send_by_id(state, request))
    use next <- result.try(
      intro_send.transition(record.model, intro_send.Seal)
      |> result.map_error(send_refusal),
    )

    use <- bool.guard(next == record.model, Ok(Nil))
    fault(store.seal_intro_send(state.store, request, sealed))
  })
}

/// Permits one append. This runs before every one of them, retries
/// included. `None` means that nothing may be sent, because the deadline
/// has come or the request is over. Otherwise the state says `Sending`
/// before this returns, so whatever happens to the append, a crash leaves a
/// request that knows it may have been delivered.
///
/// An error permits nothing.
///
/// ## Examples
///
/// ```gleam
/// engine.begin_intro_append(engine, request)
/// // -> Ok(Some(permit))
/// ```
pub fn begin_intro_append(
  name: Handle(Message),
  request: Id(intro_send.Outgoing),
) -> Result(Option(AppendPermit), Failure) {
  run(name, BeginIntroAppend, fn(state) {
    use record <- result.try(send_by_id(state, request))
    let now = state.clock()

    // The machine decides, and a first append is committed before its
    // bytes can be had.
    case intro_send.transition(record.model, intro_send.BeginAppend(now)) {
      Error(_) -> Ok(None)

      Ok(next) -> {
        // Only a request's first append changes its state.
        use Nil <- result.try(case next == record.model {
          True -> Ok(Nil)
          False -> fault(store.begin_intro_send(state.store, request))
        })

        use sealed <- result.map(
          fault(store.intro_send_sealed(state.store, request)),
        )

        option.map(sealed, fn(sealed) {
          AppendPermit(
            request: store.SendRecord(..record, model: next),
            sealed:,
            now:,
          )
        })
      }
    }
  })
}

/// Whether a request may still be sent. The sender asks between pieces of a
/// proof of work, and stops the proof if not.
///
/// ## Examples
///
/// ```gleam
/// engine.may_send_intro(engine, request)
/// // -> Ok(True)
/// ```
pub fn may_send_intro(
  name: Handle(Message),
  request: Id(intro_send.Outgoing),
) -> Result(Bool, Failure) {
  run(name, MaySendIntro, fn(state) {
    use record <- result.map(send_by_id(state, request))

    intro_send.transition(record.model, intro_send.BeginAppend(state.clock()))
    |> result.is_ok
  })
}

/// Counts one more proof of work for a request, before it starts. `False`
/// means that no more may be made for it. An error may have counted one
/// that is never made, which costs the request a proof and nobody any work.
///
/// ## Examples
///
/// ```gleam
/// engine.reserve_intro_proof(engine, request)
/// // -> Ok(True)
/// ```
pub fn reserve_intro_proof(
  name: Handle(Message),
  request: Id(intro_send.Outgoing),
) -> Result(Bool, Failure) {
  run(name, ReserveIntroProof, fn(state) {
    fault(store.count_intro_proof(state.store, request, limits.max_intro_proofs))
  })
}

/// Ends a request as delivered, after a matching receipt, and erases its
/// sealed bytes in the same commit. A request that has ended otherwise
/// keeps its end, except that an unconfirmed one is now settled.
///
/// ## Examples
///
/// ```gleam
/// engine.deliver_intro_send(engine, request)
/// // -> Ok(Nil)
/// ```
pub fn deliver_intro_send(
  name: Handle(Message),
  request: Id(intro_send.Outgoing),
) -> Result(Nil, Failure) {
  run(name, DeliverIntroSend, fn(state) {
    use record <- result.try(send_by_id(state, request))
    use next <- result.try(
      intro_send.transition(record.model, intro_send.Store)
      |> result.map_error(send_refusal),
    )

    use <- bool.guard(next == record.model, Ok(Nil))
    fault(store.deliver_intro_send(state.store, request))
  })
}

/// Records why a request has not been delivered yet, for the operator. The
/// same reason again writes nothing, so a mailbox that keeps giving it
/// costs no commits.
///
/// ## Examples
///
/// ```gleam
/// engine.note_intro_trouble(engine, request, intro_send.QueueFull)
/// // -> Ok(Nil)
/// ```
pub fn note_intro_trouble(
  name: Handle(Message),
  request: Id(intro_send.Outgoing),
  trouble: intro_send.Trouble,
) -> Result(Nil, Failure) {
  run(name, NoteIntroTrouble, fn(state) {
    use record <- result.try(send_by_id(state, request))

    use <- bool.guard(record.trouble == Some(trouble), Ok(Nil))
    fault(store.note_intro_send_trouble(state.store, request, trouble))
  })
}

/// The stored outgoing request, or `NotFound`.
fn send_by_id(
  state: State,
  request: Id(intro_send.Outgoing),
) -> Result(store.SendRecord, Failure) {
  use found <- result.try(fault(store.intro_send_by_id(state.store, request)))

  option.to_result(found, NotFound)
}

/// A refused event in the contract's words.
fn send_refusal(refusal: intro_send.Refusal) -> Failure {
  Refused(case refusal {
    intro_send.NotSealed -> "the request is not sealed"
    intro_send.NotSending -> "the request is not being sent"
    intro_send.DeadlineReached -> "the request's deadline has come"
    intro_send.Over -> "the request is over"
  })
}

// ------------------------------------------------------------- helpers

/// Writes one commit and, only after it returned, tells the shell. The
/// notices follow the transaction, so a worker nudged by them finds the
/// committed rows.
fn commit_change(
  state: State,
  change: store.Commit,
  contact: Option(Id(Contact)),
) -> Result(Nil, Failure) {
  use committed <- result.try(
    fault(store.commit(state.store, state.clock(), change)),
  )

  list.each(store.effects(committed), fn(effect) { state.notify(Nudge(effect)) })

  // Topology first, so a fetcher for a new queue starts before the adapter
  // hears the relationship changed.
  state.notify(Topology)

  // A commit that names a contact also announces that its relationship changed.
  case contact {
    Some(contact) -> state.notify(Changed(contact))
    None -> Nil
  }

  Ok(Nil)
}

/// A fresh inbox at this daemon's own mailbox.
fn new_inbox(state: State) -> Result(Inbox, Failure) {
  route.new_inbox(state.suite, state.mailbox)
  |> result.replace_error(Unavailable)
}

/// Reports a storage error without its detail and answers `Unavailable`.
fn fault(outcome: Result(a, store.Error)) -> Result(a, Failure) {
  // A version conflict and every other storage error answer `Unavailable`; only the log line differs.
  case outcome {
    Ok(value) -> Ok(value)

    Error(store.Conflict) -> {
      log.warning("engine", "version_conflict", [])
      Error(Unavailable)
    }

    // SQLite's error code is an enum (`busy`, `constraint`, `ioerr`), so
    // its tag says what failed; the message beside it is not read.
    Error(store.Sql(error)) -> {
      log.warning("engine", "storage_failed", [
        log_field.tag("reason", store.Sql(error)),
        log_field.tag("code", error.code),
      ])
      Error(Unavailable)
    }

    Error(store.FutureSchema(..) as error)
    | Error(store.OlderState as error)
    | Error(store.Corrupt(_) as error) -> {
      log.warning("engine", "storage_failed", [log_field.tag("reason", error)])
      Error(Unavailable)
    }
  }
}

/// A refusal of `join`, in the words the contract's errors use.
fn join_failure(refusal: relationship.Refusal) -> Failure {
  case refusal {
    relationship.InvitationExpired ->
      InvalidInvitation("the invitation has expired")

    relationship.Carrier(_) ->
      Refused("the carrier policy does not permit this invitation")

    relationship.WrongPhase
    | relationship.NotActive
    | relationship.NoSession
    | relationship.Undecryptable(_)
    | relationship.MalformedMessage(_)
    | relationship.CryptoFailed(_)
    | relationship.NoRandomness
    | relationship.TooLarge
    | relationship.PayloadTooLarge
    | relationship.ContentTypeTooLong
    | relationship.NotPositive
    | relationship.HeldFull
    | relationship.DescriptionTooLong
    | relationship.DuplicateIgnored -> refused(refusal)
  }
}

/// A core refusal as a fixed phrase. No refusal's payload is rendered: some
/// carry a typed crypto error, which holds no bytes, but a phrase per variant
/// keeps that true by construction.
fn refused(refusal: relationship.Refusal) -> Failure {
  Refused(case refusal {
    relationship.WrongPhase -> "not valid in the relationship's current phase"
    relationship.NotActive -> "the relationship is not active"
    relationship.NoSession -> "the relationship has no session"
    relationship.Undecryptable(_) -> "the message could not be decrypted"
    relationship.MalformedMessage(_) -> "the message is malformed"
    relationship.CryptoFailed(_) -> "a cryptographic step failed"
    relationship.NoRandomness -> "the randomness source failed"
    relationship.InvitationExpired -> "the invitation has expired"
    relationship.Carrier(_) -> "the carrier policy does not permit this"
    relationship.TooLarge -> "the message is too large to send"
    relationship.PayloadTooLarge -> "the payload is too large"
    relationship.ContentTypeTooLong -> "the content type is too long"
    relationship.NotPositive -> "the amount must be positive"
    relationship.HeldFull -> "too many messages are held"
    relationship.DescriptionTooLong -> "the description is too long"
    relationship.DuplicateIgnored -> "a repeated message was ignored"
  })
}

/// The fixed word a job kind is labelled with in an intercepted parcel.
///
/// ## Examples
///
/// ```gleam
/// engine.kind_label(engine.RecordSend)
/// // -> "record_send"
/// ```
pub fn kind_label(kind: JobKind) -> String {
  case kind {
    Invite -> "invite"
    InvitationFile -> "invitation_file"
    Accept -> "accept"
    Provisioned -> "provisioned"
    Approve -> "approve"
    Decline -> "decline"
    Close -> "close"
    RaiseBudget -> "raise_budget"
    Rename -> "rename"
    Send -> "send"
    Consume -> "consume"
    ExpireOffers -> "expire_offers"
    Process -> "process"
    Contacts -> "contacts"
    FailedHellos -> "failed_hellos"
    Deliveries -> "deliveries"
    MessageState -> "message_state"
    Audit -> "audit"
    LiveInboxes -> "live_inboxes"
    PendingInboxes -> "pending_inboxes"
    DueOutbox -> "due_outbox"
    RecordSend -> "record_send"
    Unacked -> "unacked"
    MarkAcked -> "mark_acked"
    OutboxPending -> "outbox_pending"
    Retransmit -> "retransmit"
    Incidents -> "incidents"
    IncidentCount -> "incident_count"
    DrainingInboxes -> "draining_inboxes"
    RendezvousFailures -> "rendezvous_failures"
    ReserveRendezvousGuess -> "reserve_rendezvous_guess"
    ReleaseRendezvousGuess -> "release_rendezvous_guess"
    CreateName -> "create_name"
    Names -> "names"
    IntrosWaiting -> "intros_waiting"
    RotateName -> "rotate_name"
    HandOutName -> "hand_out_name"
    RemoveName -> "remove_name"
    NameWork -> "name_work"
    NameSettled -> "name_settled"
    CountOverlaps -> "count_overlaps"
    IntroQueues -> "intro_queues"
    IntroIntake -> "intro_intake"
    ReceiveIntro -> "receive_intro"
    SweepIntros -> "sweep_intros"
    Intros -> "intros"
    ApproveIntro -> "approve_intro"
    DeclineIntro -> "decline_intro"
    ApprovedIntros -> "approved_intros"
    IntroTicket -> "intro_ticket"
    RedeemIntro -> "redeem_intro"
    FailIntro -> "fail_intro"
    EarlierIntroSend -> "earlier_intro_send"
    IntroPin -> "intro_pin"
    StartIntroSend -> "start_intro_send"
    IntroSends -> "intro_sends"
    SweepIntroSends -> "sweep_intro_sends"
    OpenIntroSends -> "open_intro_sends"
    IntroSendStep -> "intro_send_step"
    SealIntroSend -> "seal_intro_send"
    BeginIntroAppend -> "begin_intro_append"
    ReserveIntroProof -> "reserve_intro_proof"
    MaySendIntro -> "may_send_intro"
    DeliverIntroSend -> "deliver_intro_send"
    NoteIntroTrouble -> "note_intro_trouble"
  }
}
