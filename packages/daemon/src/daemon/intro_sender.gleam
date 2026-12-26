//// The sender takes each request to a published name from its commit to
//// its delivery (ADR-017), a bounded number at a time, until it is
//// delivered or its deadline comes.
////
//// It keeps no state that matters. Which requests have a step to take is
//// read from the engine on every pass, so a restart resumes each one where
//// its last commit left it, and a lost nudge costs one tick. What it does
//// keep is pacing, and a proof of work that has not been accepted yet. Both
//// are lost in a restart. The number of proofs a request has had is not.
////
//// ## Flow
////
//// `attempt` → `prepare` → `deliver` → `append` → `pay` → `append`
////
//// 1. `attempt` asks the engine what the request needs next.
//// 2. `prepare` stores the invitation at this daemon's own mailbox. The
////    ticket, the file and the keys come from the store, so a retry sends
////    the same bytes. It then asks the intro mailbox for its key documents,
////    and seals only to the one that the committed record names. The
////    sealed bytes are committed before anything else happens, and that
////    commit erases the ticket. If the commit did not happen, the bytes are
////    lost with this process, and nobody has seen them.
//// 3. `deliver` makes one `append`, with a proof it already has or with an
////    admission that is not valid (`postage.present`). The answer says
////    which of these the request needs, before any work is done:
////    - A request the mailbox already knows is accepted whatever its
////      admission is. A lost answer therefore costs no proof.
////    - A full queue or a refused deadline is told first. Neither is
////      helped by a proof, so none is made.
////    - Only `BadAdmission` means that the postage is all that is missing.
//// 4. `pay` then asks for fresh offers, has the proof counted in the store,
////    and looks for it. An attempt makes at most one proof, and a request
////    at most 8, which `engine.reserve_intro_proof` enforces.
//// 5. The proof is sent with the same bytes. If the mailbox still says
////    `BadAdmission`, the attempt has failed and the next one waits.
////
//// Every append starts with `engine.begin_intro_append`. It gives out the
//// stored bytes, and nothing at or after the deadline. The call's own limit
//// is never longer than the time left, so a request that has waited for a
//// circuit is not sent late.
////
//// ## What ends a request
////
//// Only a matching receipt, the stranger's `Hello` or the deadline. Every
//// other answer is a `Trouble`. It is stored for the operator to see, and
//// the request is tried again. A mailbox is not trusted, and can change its
//// answer.
////
//// ## Pacing
////
//// At most `max_attempts` run at once. A request whose attempt did not end
//// it waits for `scheduler.backoff_seconds` on the monotonic clock, at most
//// 5 minutes. Those with the fewest failures go first, so a new request
//// does not wait behind one whose mailbox never answers for longer than a
//// running attempt takes. `reconnected`, sent when Tor comes up, ends the
//// waits. All hashing is done by `daemon/solver`, on one scheduler.
////
//// Each run pushes to a subject of its own, as in `daemon/redeemer`.

import core/crypto/suite.{type Suite}
import core/endpoint.{type Endpoint}
import core/id.{type Id}
import core/intro_seal.{Fields}
import core/mailbox/protocol
import core/name_record
import core/secret
import core/ticket
import core/time.{type Instant}
import daemon/engine
import daemon/intro_send.{type Outgoing, type Retention, type Trouble}
import daemon/mail.{type Handle}
import daemon/mailbox_client.{type ClientError}
import daemon/postage.{type Paid}
import daemon/scheduler
import daemon/solver
import daemon/store
import daemon/transport.{type Dialer}
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Name, type Selector, type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor as otp_actor
import gleam/otp/supervision
import gleam/result
import weft
import weft/actor
import weft/timer

/// Milliseconds between passes.
pub const tick_ms = 1000

/// The most attempts that run at once.
pub const max_attempts = 4

/// The budget of one mailbox call, dial included. The time left before the
/// request's deadline can make it shorter.
pub const call_ms = 120_000

/// How long one attempt may take. Its calls are the blob, the documents,
/// two appends, the offers and two more appends. With them it may make one
/// proof and about ten calls to the engine. Each has its own limit, and
/// this is longer than their sum.
pub const attempt_deadline_ms = 2_400_000

/// What the sender needs to run.
pub type Config {
  Config(
    /// How to reach mailboxes, under the daemon's policy.
    dialer: Dialer,
    /// The writer that holds the requests.
    engine: Handle(engine.Message),
    /// Where proofs of work are made.
    solver: Handle(solver.Message),
    /// The primitives that requests are sealed and checked with.
    suite: Suite,
    /// What the operator allows this daemon to pay with.
    postage: postage.Policy,
    /// The wall clock, which a call's limit is measured against.
    clock: fn() -> Instant,
    /// The monotonic clock, in milliseconds, for waits and challenges.
    now: fn() -> Int,
    /// Where the tick and each attempt's deadline are armed.
    timer: timer.Source,
  )
}

/// What an attempt leaves.
pub type Attempt {
  /// The request has nothing more to do.
  Finished

  /// It is to be tried again, with the proof that may still be accepted.
  Again(paid: Option(Paid))
}

/// What an attempt's run reports.
type Pulled =
  weft.Pulled(Attempt, Nil)

/// The sender's mailbox protocol.
pub opaque type Message {
  /// Look for work: a request was committed, or the period passed.
  Scan

  /// Tor came up, so every wait that a failed dial caused is over.
  Reconnected

  /// An attempt's run pushed something.
  Settled(run: Run, pulled: Pulled)
}

/// One attempt's run: its request, and the subject it pushes to.
pub opaque type Run {
  Run(request: Id(Outgoing), sink: Subject(Pulled))
}

/// Where a request stands with this process.
type Progress {
  /// An attempt is running.
  Running(failures: Int)

  /// The next attempt may start at `until`, on the monotonic clock. `paid`
  /// is the proof it may start with.
  Waiting(until: Int, failures: Int, paid: Option(Paid))
}

type State {
  State(
    config: Config,
    self: Subject(Message),
    progress: Dict(BitArray, Progress),
    runs: List(Run),
  )
}

/// Starts the sender under `name`, scanning before anything else.
///
/// ## Examples
///
/// ```gleam
/// intro_sender.start(name, config)
/// // -> Ok(started)
/// ```
pub fn start(
  name: Name(Message),
  config: Config,
) -> otp_actor.StartResult(Subject(Message)) {
  actor.start(builder(name, config))
}

/// The sender as a supervised child.
///
/// ## Examples
///
/// ```gleam
/// intro_sender.supervised(name, config)
/// ```
pub fn supervised(
  name: Name(Message),
  config: Config,
) -> supervision.ChildSpecification(Subject(Message)) {
  actor.supervised(builder(name, config))
}

/// The sender's actor: named, scanning first, then every `tick_ms`.
fn builder(
  name: Name(Message),
  config: Config,
) -> actor.Builder(State, Message, Subject(Message)) {
  actor.new_with_initialiser(5000, fn(subject) {
    let state = State(config:, self: subject, progress: dict.new(), runs: [])

    actor.initialised(state)
    |> actor.returning(subject)
    |> actor.continuing(Scan)
    |> Ok
  })
  |> actor.on_message(handle)
  |> actor.named(name)
  |> actor.periodic(every: tick_ms, sending: Scan)
  |> actor.with_timer_source(config.timer)
}

/// Tells the sender a request may have a step to take. Safe to lose.
///
/// ## Examples
///
/// ```gleam
/// intro_sender.nudge(name)
/// // -> Nil
/// ```
pub fn nudge(name: Handle(Message)) -> Nil {
  mail.tell(name, "nudge", Scan)
}

/// Tells the sender that Tor came up, so it retries at once. Safe to lose.
///
/// ## Examples
///
/// ```gleam
/// intro_sender.reconnected(name)
/// // -> Nil
/// ```
pub fn reconnected(name: Handle(Message)) -> Nil {
  mail.tell(name, "reconnected", Reconnected)
}

/// Handles one message, then listens to every run still pushing.
fn handle(state: State, message: Message) -> actor.Next(State, Message) {
  // Every message but an end marker ends in a pass over the store.
  let after = case message {
    Scan -> dispatch(state)
    Reconnected -> state |> end_waits |> dispatch
    Settled(run:, pulled:) -> settle(state, run, pulled)
  }

  actor.continue(after) |> actor.with_selector(listening(after))
}

/// What the redeemer receives: its own mailbox, and one subject per run
/// that has not yet said it is over.
fn listening(state: State) -> Selector(Message) {
  let base = process.new_selector() |> process.select(state.self)

  list.fold(state.runs, base, fn(selector, run) {
    process.select_map(selector, run.sink, fn(pulled) { Settled(run:, pulled:) })
  })
}

/// Ends what has reached its deadline, and starts attempts for the requests
/// that are due, up to `max_attempts` running, those with the fewest
/// failures first.
fn dispatch(state: State) -> State {
  // A sweep that fails is tried again on the next pass. Until then the
  // engine still gives a request at its deadline nothing to do.
  let _ = engine.sweep_intro_sends(state.config.engine)

  // An engine that does not answer is asked again on the next tick.
  case engine.open_intro_sends(state.config.engine) {
    Error(_) -> state

    Ok(open) -> {
      let state = forget_settled(state, open)
      let now = state.config.now()
      let running =
        list.fold(dict.values(state.progress), 0, fn(total, progress) {
          case progress {
            Running(_) -> total + 1
            Waiting(..) -> total
          }
        })

      open
      |> list.filter_map(fn(request) { due(state, request, now) })
      |> list.sort(fn(a, b) { int.compare(a.failures, b.failures) })
      |> list.take(max_attempts - running)
      |> list.fold(state, start_attempt)
    }
  }
}

/// Drops the pacing of requests with nothing left to do, so the table holds
/// no more than the open requests and the running attempts.
fn forget_settled(state: State, open: List(Id(Outgoing))) -> State {
  let open = list.map(open, id.to_bytes)

  let progress =
    dict.filter(state.progress, fn(key, progress) {
      case progress {
        Running(_) -> True
        Waiting(..) -> list.contains(open, key)
      }
    })

  State(..state, progress:)
}

/// A request that may be attempted now, how often it has failed, and the
/// proof it has.
type Due {
  Due(request: Id(Outgoing), failures: Int, paid: Option(Paid))
}

/// The request as due, unless it is running or waiting.
fn due(state: State, request: Id(Outgoing), now: Int) -> Result(Due, Nil) {
  case dict.get(state.progress, id.to_bytes(request)) {
    Error(Nil) -> Ok(Due(request, 0, None))
    Ok(Waiting(until:, failures:, paid:)) if until <= now ->
      Ok(Due(request, failures, paid))
    Ok(Waiting(..)) | Ok(Running(_)) -> Error(Nil)
  }
}

/// Starts one attempt as a relayed one-task run with a deadline. The relay
/// is linked to this process, so a sender that dies takes its attempts with
/// it, proofs included, and the next one starts them again from the store.
fn start_attempt(state: State, due: Due) -> State {
  let Due(request:, failures:, paid:) = due
  let config = state.config
  let sink = process.new_subject()

  let _relay =
    weft.new([fn() { Ok(attempt(config, request, paid)) }])
    |> weft.deadline(attempt_deadline_ms)
    |> weft.with_timer_source(config.timer)
    |> weft.start_relayed(sink)

  State(
    ..state,
    runs: [Run(request:, sink:), ..state.runs],
    progress: dict.insert(
      state.progress,
      id.to_bytes(request),
      Running(failures),
    ),
  )
}

/// Reads what a run pushed. An attempt that finished drops its request, and
/// any other outcome makes it wait. An attempt that was lost takes its
/// proof with it. The end marker stops the listening, and makes a request
/// wait if its run ended without an outcome.
fn settle(state: State, run: Run, pulled: Pulled) -> State {
  case pulled {
    weft.PulledOutcome(weft.Completed(value: Finished, ..)) ->
      dispatch(
        State(
          ..state,
          progress: dict.delete(state.progress, id.to_bytes(run.request)),
        ),
      )

    weft.PulledOutcome(weft.Completed(value: Again(paid:), ..)) ->
      state |> wait(run, paid) |> dispatch

    weft.PulledOutcome(weft.Failed(..))
    | weft.PulledOutcome(weft.Crashed(..))
    | weft.PulledOutcome(weft.Abandoned(..))
    | weft.PulledOutcome(weft.NeverStarted(..))
    | weft.PulledOutcome(weft.DrainProofLost(..))
    | weft.PulledOutcome(weft.CancellationUnconfirmed(..)) ->
      state |> wait(run, None) |> dispatch

    weft.AllDelivered -> close(state, run)
    weft.RunLost(..) -> state |> wait(run, None) |> close(run)

    // A relay never pushes this. It is what a pull that found nothing says.
    weft.NotYet -> state
  }
}

/// Makes a request whose attempt did not end it wait, longer after each
/// failure. Only a request still marked running is changed. Its wait is set
/// once, and a run's end marker cannot lengthen it.
fn wait(state: State, run: Run, paid: Option(Paid)) -> State {
  let key = id.to_bytes(run.request)

  // A request that is already waiting, or was settled, is left alone.
  case dict.get(state.progress, key) {
    Ok(Running(failures:)) -> {
      let failures = failures + 1
      let until =
        state.config.now() + scheduler.backoff_seconds(failures) * 1000

      State(
        ..state,
        progress: dict.insert(
          state.progress,
          key,
          Waiting(until:, failures:, paid:),
        ),
      )
    }

    Ok(Waiting(..)) | Error(Nil) -> state
  }
}

/// Stops listening to a run that is over.
fn close(state: State, run: Run) -> State {
  State(
    ..state,
    runs: list.filter(state.runs, fn(other) { other.sink != run.sink }),
  )
}

/// Ends every wait, and keeps the counts of failures.
fn end_waits(state: State) -> State {
  let now = state.config.now()

  let progress =
    dict.map_values(state.progress, fn(_, progress) {
      case progress {
        Running(_) -> progress
        Waiting(failures:, paid:, ..) -> Waiting(until: now, failures:, paid:)
      }
    })

  State(..state, progress:)
}

// ------------------------------------------------------------ one attempt

/// One attempt, run in its own process. Whatever goes wrong leaves the
/// request where its last commit put it.
///
/// ## Examples
///
/// ```gleam
/// intro_sender.attempt(config, request, None)
/// // -> Finished
/// ```
pub fn attempt(
  config: Config,
  request: Id(Outgoing),
  paid: Option(Paid),
) -> Attempt {
  case engine.intro_send_step(config.engine, request) {
    Error(_) -> Again(paid)
    Ok(engine.NothingToDo) -> Finished
    Ok(engine.Append(request: record)) -> deliver(config, record, paid)

    // A request that was just sealed goes on in the same attempt.
    Ok(engine.Prepare(request: record, parts:)) ->
      case prepare(config, record, parts) {
        Ok(Nil) -> deliver(config, record, None)
        Error(Stuck(trouble)) -> stuck(config, record, trouble, None)
        Error(Unheard) -> Again(None)
      }
  }
}

/// Why a step went no further.
type Halt {
  /// The request is in trouble, and the operator can be told.
  Stuck(trouble: Trouble)

  /// The engine did not answer, or refused. The next attempt asks again.
  Unheard
}

/// Records a trouble and ends the attempt. The record is for the operator
/// alone, so one that fails is not worth another try.
fn stuck(
  config: Config,
  record: store.SendRecord,
  trouble: Trouble,
  paid: Option(Paid),
) -> Attempt {
  let _ = engine.note_intro_trouble(config.engine, record.request, trouble)
  Again(paid)
}

/// Stores the invitation, seals the request and commits the sealed bytes,
/// in that order. The named party can fetch the invitation as soon as it
/// has the ticket, so it is stored before the ticket can go anywhere.
fn prepare(
  config: Config,
  record: store.SendRecord,
  parts: store.SendParts,
) -> Result(Nil, Halt) {
  use Nil <- result.try(
    store_invitation(config, record, parts) |> result.map_error(Stuck),
  )
  use #(keys, _offers) <- result.try(
    ask(config, record, protocol.GetIntroKey(name_record.queue(record.record)))
    |> intro_send.judge_keys
    |> result.map_error(Stuck),
  )
  use key <- result.try(
    intro_send.key_for(config.suite, record.record, keys)
    |> result.map_error(Stuck),
  )

  // The description is exposed only to be sealed. Its length and the
  // ticket's were checked before the request was committed, so only a key
  // that nothing can be sealed to fails here.
  let fields =
    Fields(
      ticket: parts.ticket,
      deadline: record.model.deadline,
      description: secret.expose(parts.description),
    )
  use sealed <- result.try(
    intro_seal.seal(config.suite, key, fields)
    |> result.replace_error(Stuck(intro_send.UnusableKey)),
  )

  engine.seal_intro_send(config.engine, record.request, secret.new(sealed))
  |> result.replace_error(Unheard)
}

/// Stores the sealed invitation at this daemon's own mailbox, under the
/// request's deadline. Every value in it is stored or derived from what is,
/// and the seal has no randomness. A repeat is the same request, and the
/// mailbox answers it as it did before.
fn store_invitation(
  config: Config,
  record: store.SendRecord,
  parts: store.SendParts,
) -> Result(Nil, Trouble) {
  // This daemon wrote the ticket, so none of these steps can fail.
  let blob = {
    use text <- result.try(bit_array.to_string(secret.expose(parts.ticket)))
    use made <- result.try(ticket.decode(text) |> result.replace_error(Nil))
    use keys <- result.try(ticket.keys(config.suite, made))
    use sealed <- result.map(ticket.seal(
      config.suite,
      keys,
      secret.expose(parts.file),
    ))

    #(keys, sealed)
  }
  use #(keys, sealed) <- result.try(
    blob |> result.replace_error(intro_send.HomeRefused),
  )

  call(
    config,
    parts.inbox.endpoint,
    mailbox_client.isolation_group(parts.inbox.queue),
    record.model.deadline,
    protocol.PutBlob(
      queue: parts.inbox.queue,
      admin: parts.inbox.admin,
      blob: keys.locator,
      retrieve: keys.retrieve,
      retention_deadline: record.model.deadline,
      sealed:,
    ),
  )
  |> intro_send.judge_blob(keys.locator, _)
}

/// Appends the request, and pays only if the answer says that postage is
/// all it needs.
fn deliver(
  config: Config,
  record: store.SendRecord,
  paid: Option(Paid),
) -> Attempt {
  case append(config, record, paid, intro_send.Whole) {
    Stored -> delivered(config, record)
    NothingSent -> Finished
    NoPermit -> Again(paid)
    Refused(trouble) -> stuck(config, record, trouble, paid)

    // Whatever proof was sent is no use now.
    PostageNeeded(digest:) ->
      case pay(config, record, digest) {
        Ok(paid) -> append_paid(config, record, paid)
        Error(Stuck(trouble)) -> stuck(config, record, trouble, None)
        Error(Unheard) -> Again(None)
      }
  }
}

/// Appends with a new proof. A mailbox that refuses it gets no other in
/// this attempt. A refusal for any other reason leaves the proof unused, so
/// it is kept.
fn append_paid(
  config: Config,
  record: store.SendRecord,
  paid: Paid,
) -> Attempt {
  case append(config, record, Some(paid), intro_send.Whole) {
    Stored -> delivered(config, record)
    NothingSent -> Finished
    NoPermit -> Again(Some(paid))
    Refused(trouble) -> stuck(config, record, trouble, Some(paid))
    PostageNeeded(_) -> stuck(config, record, intro_send.PostageRefused, None)
  }
}

/// Ends the request as delivered. If the engine does not answer, the next
/// attempt sends the same bytes again, and the mailbox answers with the
/// same receipt.
fn delivered(config: Config, record: store.SendRecord) -> Attempt {
  case engine.deliver_intro_send(config.engine, record.request) {
    Ok(Nil) -> Finished
    Error(_) -> Again(None)
  }
}

/// What came of one append.
type Sent {
  /// The mailbox has this request, and its receipt matches.
  Stored

  /// Only the postage was missing. `digest` is the request's.
  PostageNeeded(digest: BitArray)

  /// Something else is wrong, or the result is not known.
  Refused(trouble: Trouble)

  /// The deadline has come, or the request is over.
  NothingSent

  /// The engine did not answer.
  NoPermit
}

/// One append of the stored bytes, under a permit of its own. A refused
/// deadline is followed by the one shorter deadline that is safe. A
/// mailbox refuses a deadline before it looks at the postage, so no proof
/// is lost by that.
fn append(
  config: Config,
  record: store.SendRecord,
  paid: Option(Paid),
  retention: Retention,
) -> Sent {
  // Without a permit there are no bytes to send.
  case engine.begin_intro_append(config.engine, record.request) {
    Error(_) -> NoPermit
    Ok(None) -> NothingSent

    Ok(Some(permit)) -> {
      let queue = name_record.queue(permit.request.record)
      let deadline = permit.request.model.deadline

      // The sealed bytes are exposed to be sent, and to be hashed for the
      // proof that binds them.
      let sealed = secret.expose(permit.sealed)
      let answer =
        ask(
          config,
          permit.request,
          protocol.IntroAppend(
            queue:,
            request: sealed,
            retention_deadline: intro_send.retention_deadline(
              deadline,
              retention,
            ),
            admission: postage.present(paid, config.now()),
          ),
        )
        |> intro_send.judge_append(
          config.suite,
          queue,
          permit.sealed,
          deadline,
          _,
        )

      // Only an offer that is still in the future is made.
      let shorter =
        retention == intro_send.Whole
        && list.contains(
          intro_send.retentions(deadline, config.clock()),
          intro_send.HourShorter,
        )

      // A refused deadline is the one answer that another append may
      // change at once.
      case answer, shorter {
        intro_send.Accepted, _ -> Stored
        intro_send.PostageNeeded, _ ->
          PostageNeeded(config.suite.sha256(sealed))
        intro_send.Failed(trouble:), _ -> Refused(trouble)
        intro_send.DeadlineTooFar, False -> Refused(intro_send.DeadlineRefused)
        intro_send.DeadlineTooFar, True ->
          append(config, record, paid, intro_send.HourShorter)
      }
    }
  }
}

/// Makes one proof for the request, from offers that were just fetched. It
/// is counted in the store before the work starts. An offer that cannot be
/// used costs neither.
fn pay(
  config: Config,
  record: store.SendRecord,
  digest: BitArray,
) -> Result(Paid, Halt) {
  let queue = name_record.queue(record.record)
  let asked_at = config.now()

  use #(_keys, offers) <- result.try(
    ask(config, record, protocol.GetIntroKey(queue))
    |> intro_send.judge_keys
    |> result.map_error(Stuck),
  )
  use chosen <- result.try(
    postage.choose(config.postage, offers, asked_at)
    |> result.map_error(no_offer),
  )
  use counted <- result.try(
    engine.reserve_intro_proof(config.engine, record.request)
    |> result.replace_error(Unheard),
  )

  // Without a place in the count, nothing is hashed.
  case counted {
    False -> Error(Stuck(intro_send.ProofsSpent))
    True -> {
      let #(engine, request) = #(config.engine, record.request)
      let payer =
        postage.Payer(
          suite: config.suite,
          solver: config.solver,
          now: config.now,
          go_on: fn() { engine.may_send_intro(engine, request) == Ok(True) },
        )

      postage.pay(payer, chosen, queue, digest) |> result.map_error(not_paid)
    }
  }
}

/// Why no offer can be used, as a trouble.
fn no_offer(error: postage.NoOffer) -> Halt {
  Stuck(case error {
    postage.NothingUsable(kinds:) -> intro_send.NoUsablePostage(kinds)
    postage.DifficultyOutOfRange(difficulty:) ->
      intro_send.DifficultyRefused(difficulty)
    postage.AmbiguousOffers -> intro_send.MailboxIncompatible
  })
}

/// Why no proof was made. A stopped search says nothing new, because the
/// request is over or the engine is restarting.
fn not_paid(error: postage.NotPaid) -> Halt {
  case error {
    postage.OutOfTime -> Stuck(intro_send.ProofNotFound)
    postage.Stopped | postage.SolverLost -> Unheard
    postage.BadInput -> Stuck(intro_send.MailboxIncompatible)
  }
}

/// One call to the request's intro mailbox. The circuit group is the
/// request's own identifier. It stays in this daemon, so two requests to
/// one mailbox do not share a circuit.
fn ask(
  config: Config,
  record: store.SendRecord,
  request: protocol.Request,
) -> Result(protocol.Response, ClientError) {
  call(
    config,
    name_record.mailbox(record.record),
    id.to_hex(record.request),
    record.model.deadline,
    request,
  )
}

/// One mailbox call that cannot outlast the request. Its limit covers the
/// dial and is at most the time left, so nothing is sent after the
/// deadline.
fn call(
  config: Config,
  mailbox: Endpoint,
  group: String,
  deadline: Instant,
  request: protocol.Request,
) -> Result(protocol.Response, ClientError) {
  let left = { deadline.unix_seconds - config.clock().unix_seconds } * 1000

  // With no time left, nothing is dialled.
  case left > 0 {
    False -> Error(mailbox_client.TimedOut)
    True ->
      mailbox_client.call(
        config.dialer,
        mailbox,
        group,
        request,
        int.min(call_ms, left),
      )
  }
}
