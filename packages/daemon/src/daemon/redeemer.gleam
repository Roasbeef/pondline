//// The redeemer turns approved intro requests into relationships (ADR-017),
//// a bounded number at a time, until each one is redeemed or has failed for
//// good.
////
//// It keeps no state that matters. Which requests are approved is read from
//// the engine on every pass, so a restart resumes exactly what the operator
//// approved, and a nudge that is lost costs one tick. What it does keep,
//// the runs in progress and how long each failed request waits, is only
//// pacing.
////
//// ## One attempt
////
//// An attempt runs in its own process, under a deadline:
////
//// 1. It asks the engine for the ticket, which the engine gives only while
////    the request is approved. No mailbox can be contacted before that
////    commit, because nothing earlier can learn where the mailbox is.
//// 2. It fetches and checks the invitation as every ticket is checked
////    (`redemption.invitation_file`), with one call to the mailbox and no
////    retries. The wait between attempts is this module's, so a mailbox
////    that never answers holds a slot for one call only.
//// 3. It hands the invitation to `engine.redeem_intro`, which commits the
////    relationship and the request's end together, or reports why it could
////    not (`engine.fail_intro`), and the engine decides whether the request
////    is over.
////
//// A crash at any point leaves the request approved, or redeemed with its
//// relationship. Nothing is in between.
////
//// ## Pacing
////
//// At most `max_attempts` run at once. A request whose attempt did not end
//// it waits for `scheduler.backoff_seconds`, on the monotonic clock, and
//// requests that failed least are tried first. A stranger's dead mailbox
//// therefore cannot keep a newly approved request waiting behind its own
//// retries for longer than it takes a running attempt to end.
////
//// Every run pushes to a subject of its own, as in `daemon/pairing`,
//// because an outcome carries only its index. The selector is rebuilt from
//// the runs after every message.

import core/crypto/suite.{type Suite}
import core/endpoint.{type Endpoint}
import core/id.{type Id}
import core/ticket
import daemon/engine
import daemon/intro
import daemon/mail.{type Handle}
import daemon/mailbox_client
import daemon/redemption
import daemon/scheduler
import daemon/transport.{type Dialer}
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Name, type Selector, type Subject}
import gleam/int
import gleam/list
import gleam/option.{None, Some}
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

/// The budget of an attempt's one mailbox call, dial included.
pub const fetch_ms = 120_000

/// How long one attempt may take: its call, and the three calls it makes
/// to the engine.
pub const attempt_deadline_ms = 220_000

/// What the redeemer needs to run.
pub type Config {
  Config(
    /// How to reach the tickets' mailboxes, under the daemon's policy.
    dialer: Dialer,
    /// The writer that holds the requests.
    engine: Handle(engine.Message),
    /// The primitives tickets are opened with.
    suite: Suite,
    /// The monotonic clock, in milliseconds, that waits are measured on.
    now: fn() -> Int,
    /// Where the tick and each attempt's deadline are armed.
    timer: timer.Source,
  )
}

/// What an attempt's run reports.
type Pulled =
  weft.Pulled(engine.Redemption, Nil)

/// The redeemer's mailbox protocol.
pub opaque type Message {
  /// Look for work: a request was approved, or the period passed.
  Scan

  /// Tor came up, so every wait that a failed dial caused is over.
  Reconnected

  /// An attempt's run pushed something.
  Settled(run: Run, pulled: Pulled)
}

/// One attempt's run: its request, and the subject it pushes to.
pub opaque type Run {
  Run(request: Id(intro.Request), sink: Subject(Pulled))
}

/// Where an approved request stands with this process.
type Progress {
  /// An attempt is running.
  Running(failures: Int)

  /// The next attempt may start at `until`, on the monotonic clock.
  Waiting(until: Int, failures: Int)
}

type State {
  State(
    config: Config,
    self: Subject(Message),
    progress: Dict(BitArray, Progress),
    runs: List(Run),
  )
}

/// Starts the redeemer under `name`, scanning before anything else.
///
/// ## Examples
///
/// ```gleam
/// redeemer.start(name, config)
/// // -> Ok(started)
/// ```
pub fn start(
  name: Name(Message),
  config: Config,
) -> otp_actor.StartResult(Subject(Message)) {
  actor.start(builder(name, config))
}

/// The redeemer as a supervised child.
///
/// ## Examples
///
/// ```gleam
/// redeemer.supervised(name, config)
/// ```
pub fn supervised(
  name: Name(Message),
  config: Config,
) -> supervision.ChildSpecification(Subject(Message)) {
  actor.supervised(builder(name, config))
}

/// The redeemer's actor: named, scanning first, then every `tick_ms`.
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

/// Tells the redeemer a request was approved. Safe to lose.
///
/// ## Examples
///
/// ```gleam
/// redeemer.nudge(name)
/// // -> Nil
/// ```
pub fn nudge(name: Handle(Message)) -> Nil {
  mail.tell(name, "nudge", Scan)
}

/// Tells the redeemer that Tor came up, so it retries at once. Safe to
/// lose.
///
/// ## Examples
///
/// ```gleam
/// redeemer.reconnected(name)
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

/// Starts attempts for the approved requests that are due, up to
/// `max_attempts` running, those with the fewest failures first.
fn dispatch(state: State) -> State {
  case engine.approved_intros(state.config.engine) {
    // An engine that does not answer is asked again on the next tick.
    Error(_) -> state

    Ok(approved) -> {
      let state = forget_settled(state, approved)
      let now = state.config.now()
      let running =
        list.fold(dict.values(state.progress), 0, fn(total, progress) {
          case progress {
            Running(_) -> total + 1
            Waiting(..) -> total
          }
        })

      approved
      |> list.filter_map(fn(request) { due(state, request, now) })
      |> list.sort(fn(a, b) { int.compare(a.1, b.1) })
      |> list.take(max_attempts - running)
      |> list.fold(state, start_attempt)
    }
  }
}

/// Drops the pacing of requests that are no longer approved, so the table
/// holds no more than the approved requests and the running attempts.
fn forget_settled(state: State, approved: List(Id(intro.Request))) -> State {
  let open = list.map(approved, id.to_bytes)

  let progress =
    dict.filter(state.progress, fn(key, progress) {
      case progress {
        Running(_) -> True
        Waiting(..) -> list.contains(open, key)
      }
    })

  State(..state, progress:)
}

/// A request that may be attempted now, with how often it has failed.
fn due(
  state: State,
  request: Id(intro.Request),
  now: Int,
) -> Result(#(Id(intro.Request), Int), Nil) {
  case dict.get(state.progress, id.to_bytes(request)) {
    Error(Nil) -> Ok(#(request, 0))
    Ok(Waiting(until:, failures:)) if until <= now -> Ok(#(request, failures))
    Ok(Waiting(..)) | Ok(Running(_)) -> Error(Nil)
  }
}

/// Starts one attempt as a relayed one-task run with a deadline. The relay
/// is linked to this process, so a redeemer that dies takes its attempts
/// with it, and the next one starts them again from the store.
fn start_attempt(state: State, due: #(Id(intro.Request), Int)) -> State {
  let #(request, failures) = due
  let config = state.config
  let sink = process.new_subject()

  let _relay =
    weft.new([fn() { Ok(attempt(config, request)) }])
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

/// Reads what a run pushed. An outcome that ended the request drops it, and
/// any other outcome makes it wait. The end marker stops the listening, and
/// makes a request wait if its run ended without an outcome.
fn settle(state: State, run: Run, pulled: Pulled) -> State {
  case pulled {
    weft.PulledOutcome(weft.Completed(value: engine.Ended, ..)) ->
      dispatch(
        State(
          ..state,
          progress: dict.delete(state.progress, id.to_bytes(run.request)),
        ),
      )

    weft.PulledOutcome(weft.Completed(value: engine.StillApproved, ..))
    | weft.PulledOutcome(weft.Failed(..))
    | weft.PulledOutcome(weft.Crashed(..))
    | weft.PulledOutcome(weft.Abandoned(..))
    | weft.PulledOutcome(weft.NeverStarted(..))
    | weft.PulledOutcome(weft.DrainProofLost(..))
    | weft.PulledOutcome(weft.CancellationUnconfirmed(..)) ->
      state |> wait(run) |> dispatch

    weft.AllDelivered -> close(state, run)
    weft.RunLost(..) -> state |> wait(run) |> close(run)

    // A relay never pushes this. It is what a pull that found nothing says.
    weft.NotYet -> state
  }
}

/// Makes a request whose attempt did not end it wait, longer after each
/// failure. Only a request still marked running is changed. Its wait is set
/// once, and a run's end marker cannot lengthen it.
fn wait(state: State, run: Run) -> State {
  let key = id.to_bytes(run.request)

  // A request that is already waiting, or was settled, is left alone.
  case dict.get(state.progress, key) {
    Ok(Running(failures:)) -> {
      let failures = failures + 1
      let until =
        state.config.now() + scheduler.backoff_seconds(failures) * 1000

      State(
        ..state,
        progress: dict.insert(state.progress, key, Waiting(until:, failures:)),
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
        Waiting(failures:, ..) -> Waiting(until: now, failures:)
      }
    })

  State(..state, progress:)
}

/// One attempt, run in its own process. Every failure reaches the engine as
/// a `Trouble`, and an engine that does not answer leaves the request as it
/// is, to be read again on the next attempt.
///
/// ## Examples
///
/// ```gleam
/// redeemer.attempt(config, request)
/// // -> Ended
/// ```
pub fn attempt(
  config: Config,
  request: Id(intro.Request),
) -> engine.Redemption {
  case engine.intro_ticket(config.engine, request) {
    Error(_) -> engine.StillApproved

    // It ended after the pass that found it.
    Ok(None) -> engine.Ended

    Ok(Some(text)) -> {
      let fetched =
        redemption.invitation_file(
          config.suite,
          config.dialer.policy,
          text,
          fn(mailbox, keys) { fetch(config, mailbox, keys) },
        )

      // Either way the engine decides, and it answers for itself whether
      // the request is over.
      let outcome = case fetched {
        Ok(file) -> engine.redeem_intro(config.engine, request, file)

        Error(error) ->
          engine.fail_intro(config.engine, request, redemption.trouble(error))
      }

      result.unwrap(outcome, engine.StillApproved)
    }
  }
}

/// One call for the sealed invitation, on a circuit group named by its
/// locator, as `api.accept_ticket` uses.
fn fetch(
  config: Config,
  mailbox: Endpoint,
  keys: ticket.Keys,
) -> Result(BitArray, redemption.TicketError) {
  mailbox_client.call(
    config.dialer,
    mailbox,
    id.to_hex(keys.locator),
    redemption.request(keys),
    fetch_ms,
  )
  |> result.replace_error(redemption.Unreachable)
  |> result.try(redemption.read_answer)
}
