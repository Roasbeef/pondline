//// One fetcher per published name: long-polls its intro queue, opens each
//// request, hands it to the engine to commit, and only then acknowledges
//// it (ADR-017, spec §6.5).
////
//// This is not `daemon/fetcher` with another queue. An ordinary envelope
//// comes from a holder of the append capability. It is a frame, it gets a
//// `Processed` row, and it is acknowledged from those rows. A request comes
//// from anyone who paid the postage. It is sealed and not framed, and if it
//// cannot be opened nothing of it may be stored, not even a row that says
//// so, or strangers could grow the database without limit. So the two are
//// separate modules with separate queue types, and neither kind of envelope
//// can reach the other's path.
////
//// ## Commit, then acknowledge
////
//// The engine answers each request with `Settled` after its commit, and
//// this module acknowledges exactly the settled ones. A crash between the
//// two makes the mailbox serve the request again. Its locator is then
//// already stored, so it is settled again as a repeat. A request that does
//// not open needs no commit. It is settled because the same bytes will
//// never open, and serving it again reaches the same answer. An engine or
//// store that fails settles nothing: the round stops at that request,
//// acknowledges the ones before it, and is tried again after a backoff.
////
//// ## What a batch costs
////
//// A batch is at most `limits.fetch_batch_envelopes` requests. Opening one
//// costs at most one X25519 agreement and one ML-KEM decapsulation, and a
//// wrong key prefix or length costs neither. Each is opened here, in a
//// process of its own, so the single writer never waits for it. It is
//// opened just before it is committed, so a batch the daemon has no room
//// for is not opened. Every round is followed by a rest of `rest_ms`,
//// because the long poll is the mailbox's to keep short. Even one that
//// answers at once with endless requests, its own or the same one again,
//// causes at most sixteen decapsulations a second for each name.
////
//// ## A full name
////
//// The mailbox serves its oldest requests first. With no room for the first
//// of them, polling would return the same batch at once, for ever. So a
//// full name is not polled. The machine asks the engine again every
//// `full_ms`, without the network, and resumes when a decision or an
//// expiry has made room. A repeat, a bad request or one past its deadline
//// takes no room and is acknowledged. None of them can keep a good request
//// behind it at the mailbox while there is room here.
////
//// ## A request that breaks the opener
////
//// `intro.open` is total, so it should never crash. If a primitive raises
//// on some input anyway, only that request's process dies. The request is
//// left at the mailbox, and the others in the batch go on. After
//// `limits.max_process_attempts` rounds it is acknowledged and dropped, as
//// ADR-010's quarantine does. Only such crashes are counted. A storage
//// failure is not, so it can never use up a good request's attempts. The
//// count is held in memory, because a stranger must not be able to make the
//// daemon write rows. A restart starts it again.
////
//// ## A `weft/state_machine`
////
//// | State | What it is waiting for |
//// |---|---|
//// | `Working` | the run of one round |
//// | `Resting` | the rest to pass |
////
//// A round is a one-task relayed `weft` run with a deadline, so the machine
//// never blocks on the mailbox. Its result says what comes next.

import core/crypto/suite.{type Suite}
import core/envelope.{type StoredEnvelope}
import core/id.{type Envelope, type Id}
import core/intro_seal.{type Held}
import core/limits
import core/mailbox/protocol
import daemon/engine.{type IntroQueue}
import daemon/fetcher
import daemon/intro
import daemon/mail.{type Handle}
import daemon/mailbox_client
import daemon/status
import daemon/transport.{type Dialer}
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/list
import gleam/otp/actor as otp_actor
import gleam/result
import weft
import weft/state_machine as sm
import weft/timer

/// The rest after every round, in milliseconds. At most sixty requests an
/// hour are admitted to a name, so this delays nobody.
pub const rest_ms = 1000

/// How often a full name asks the engine whether there is room again, in
/// milliseconds.
pub const full_ms = 1000

/// How long opening one request may take. It is a few milliseconds of work,
/// so this only ends one that will never finish.
pub const open_deadline_ms = 10_000

/// How long one round may take: the poll and the acknowledgement at their
/// longest, and a minute to open and commit the batch between them.
pub const round_deadline_ms = 335_000

/// What an intro fetcher needs to run.
pub type Config {
  Config(
    /// How to reach the mailbox.
    dialer: Dialer,
    /// The writer that knows the name and commits its requests.
    engine: Handle(engine.Message),
    /// Told whether the mailbox answered.
    status: Handle(status.Message),
    /// The queue to read, with the capability to read it.
    queue: IntroQueue,
    /// The primitives requests are opened with.
    suite: Suite,
    /// Where the rests and the deadlines are armed.
    timer: timer.Source,
  )
}

/// How many rounds in a row each envelope crashed its opener in. Only
/// envelopes of the last round are in it, so it holds one batch at most.
pub type Suspects =
  Dict(BitArray, Int)

/// What a finished round asks for.
pub type Round {
  /// Rest, then poll again. Holds the suspects among what came, if anything
  /// did.
  Polled(suspects: Suspects)

  /// The name has no room, so ask again before polling.
  AtLimit

  /// The name no longer receives.
  Over
}

/// Why a round did not finish. The cause is not carried, because the
/// response to all of them is to wait and try again.
pub type RoundFailed {
  RoundFailed
}

/// What opening and committing one envelope decided about it.
type Verdict {
  /// Acknowledge it.
  Done(Id(Envelope))

  /// Leave it at the mailbox: opening it crashed.
  Crashed(Id(Envelope))
}

/// Why a batch stopped before its end.
type Stopped {
  /// Every envelope was handled.
  Finished

  /// The name has no more room.
  OutOfRoom

  /// The name stopped receiving, so nothing is acknowledged.
  Removed

  /// The engine could not answer.
  Unanswered
}

/// What the machine is waiting for.
type State {
  Working
  Resting
}

/// The machine's events.
pub opaque type Message {
  /// Start a round: the first one, and the end of a rest.
  Begin

  /// The round's run pushed something.
  Pulled(weft.Pulled(Round, RoundFailed))
}

/// What the machine keeps between rounds.
type Data {
  Data(
    config: Config,
    /// Rounds in a row that failed or had a suspect.
    failures: Int,
    suspects: Suspects,
    /// Where the rounds push.
    rounds: Subject(weft.Pulled(Round, RoundFailed)),
  )
}

/// Starts an intro fetcher, linked to the caller. It ends by itself once
/// its name is removed.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(started) = intro_fetcher.start(config)
/// started.pid
/// ```
pub fn start(config: Config) -> otp_actor.StartResult(Subject(Message)) {
  sm.new_with_initialiser(1000, fn(subject) {
    let rounds = process.new_subject()
    let selector =
      process.new_selector()
      |> process.select(subject)
      |> process.select_map(rounds, Pulled)

    let data = Data(config:, failures: 0, suspects: dict.new(), rounds:)
    sm.initialised(Resting, data)
    |> sm.selecting(selector)
    |> sm.returning(subject)
    |> sm.continuing(Begin)
    |> Ok
  })
  |> sm.on_event(handle)
  |> sm.with_timer_source(config.timer)
  |> sm.start
}

/// Handles one event. Every state and message pair is written.
fn handle(
  state: State,
  data: Data,
  message: Message,
) -> sm.Next(State, Data, Message) {
  case state, message {
    Resting, Begin -> begin_round(data)

    // Only a rest and the start send `Begin`, so this does not happen.
    Working, Begin -> sm.keep(data)

    Working, Pulled(pulled) -> finish_round(data, pulled)

    // The end marker of a round the machine has already left.
    Resting, Pulled(_) -> sm.keep(data)
  }
}

/// Starts one round as a relayed one-task run with a deadline. The relay is
/// linked to the machine, so a machine that dies takes the round with it.
fn begin_round(data: Data) -> sm.Next(State, Data, Message) {
  let config = data.config
  let suspects = data.suspects

  let _relay =
    weft.new([fn() { run_round(config, suspects) }])
    |> weft.deadline(round_deadline_ms)
    |> weft.with_timer_source(config.timer)
    |> weft.start_relayed(data.rounds)

  sm.transition(to: Working, data:)
}

/// Reads what a round's run pushed. Only a completed round says what comes
/// next. One that failed, crashed or was abandoned is tried again after a
/// backoff. An end marker usually finds the machine resting. One that comes
/// later finds it working on the next round, and is ignored there too.
fn finish_round(
  data: Data,
  pulled: weft.Pulled(Round, RoundFailed),
) -> sm.Next(State, Data, Message) {
  case pulled {
    weft.PulledOutcome(weft.Completed(value:, ..)) -> next_round(data, value)

    weft.PulledOutcome(weft.Failed(..))
    | weft.PulledOutcome(weft.Crashed(..))
    | weft.PulledOutcome(weft.Abandoned(..))
    | weft.PulledOutcome(weft.NeverStarted(..))
    | weft.PulledOutcome(weft.DrainProofLost(..))
    | weft.PulledOutcome(weft.CancellationUnconfirmed(..))
    | weft.RunLost(..) -> back_off(data)

    weft.AllDelivered | weft.NotYet -> sm.keep(data)
  }
}

/// Acts on a finished round.
fn next_round(data: Data, round: Round) -> sm.Next(State, Data, Message) {
  case round {
    AtLimit -> rest(Data(..data, failures: 0), full_ms)
    Over -> sm.stop()

    // A suspect paces the rounds as a failure would, so that its attempts
    // are spread out.
    Polled(suspects:) ->
      case dict.is_empty(suspects) {
        True -> rest(Data(..data, failures: 0, suspects:), rest_ms)
        False -> back_off(Data(..data, suspects:))
      }
  }
}

/// Waits out a failed round, longer after each one in a row.
fn back_off(data: Data) -> sm.Next(State, Data, Message) {
  let wait = int.max(rest_ms, fetcher.backoff_ms(data.failures))

  rest(Data(..data, failures: data.failures + 1), wait)
}

/// Rests, then begins a round.
fn rest(data: Data, wait_ms: Int) -> sm.Next(State, Data, Message) {
  sm.transition(to: Resting, data:)
  |> sm.with_state_timeout(wait_ms, Begin)
}

/// One round, run in its own process. It checks for room before the
/// network, polls, reads the keys again, handles the batch in order and
/// acknowledges what was settled. The keys are read after the batch
/// arrived because a rotation may have committed during the poll
/// (`engine.intro_intake`).
///
/// ## Examples
///
/// ```gleam
/// intro_fetcher.run_round(config, dict.new())
/// // -> Ok(Polled(dict.new()))
/// ```
pub fn run_round(
  config: Config,
  suspects: Suspects,
) -> Result(Round, RoundFailed) {
  use before <- result.try(intake(config))

  // The keys are not taken from this answer.
  case before {
    engine.Full -> Ok(AtLimit)
    engine.Retired -> Ok(Over)

    engine.Room(_) -> {
      use batch <- result.try(fetch_batch(config))

      // A poll that found nothing needs no keys.
      case batch {
        [] -> Ok(Polled(dict.new()))
        [_, ..] -> take_batch(config, suspects, batch)
      }
    }
  }
}

/// Asks the engine whether this queue may be fetched.
fn intake(config: Config) -> Result(engine.Intake, RoundFailed) {
  engine.intro_intake(config.engine, config.queue.queue)
  |> result.replace_error(RoundFailed)
}

/// Handles a fetched batch under the keys as they are now.
fn take_batch(
  config: Config,
  suspects: Suspects,
  batch: List(StoredEnvelope),
) -> Result(Round, RoundFailed) {
  use now <- result.try(intake(config))

  // With no room left, nothing in the batch is opened.
  case now {
    engine.Full -> Ok(AtLimit)
    engine.Retired -> Ok(Over)

    engine.Room(held) -> {
      let #(verdicts, stopped) = take_each(config, held, suspects, batch, [])

      // Everything settled before the batch stopped is committed, so it is
      // acknowledged however it stopped, except for a removed name, whose
      // queue is being deleted.
      use Nil <- result.try(case stopped {
        Removed -> Ok(Nil)
        Finished | OutOfRoom | Unanswered -> acknowledge(config, verdicts)
      })

      // Only an engine that did not answer makes this a failed round.
      case stopped {
        Finished -> Ok(Polled(count_crashes(suspects, verdicts)))
        OutOfRoom -> Ok(AtLimit)
        Removed -> Ok(Over)
        Unanswered -> Error(RoundFailed)
      }
    }
  }
}

/// Opens and commits each envelope in the mailbox's order, stopping at the
/// first with no room or no answer. Each is opened only when its turn
/// comes.
fn take_each(
  config: Config,
  held: Held,
  suspects: Suspects,
  batch: List(StoredEnvelope),
  verdicts: List(Verdict),
) -> #(List(Verdict), Stopped) {
  // The order is the mailbox's, so the oldest request gets the last place.
  case batch {
    [] -> #(verdicts, Finished)

    [stored, ..rest] -> {
      let go_on = fn(verdict) {
        take_each(config, held, suspects, rest, [verdict, ..verdicts])
      }

      // Bytes that do not open are settled with nothing stored. Bytes that
      // do are settled only by the engine's commit.
      case open(config, held, suspects, stored) {
        Error(Unopenable) -> go_on(Done(stored.envelope))
        Error(Broken) -> go_on(Crashed(stored.envelope))

        Ok(arrival) ->
          case
            engine.receive_intro(config.engine, config.queue.queue, arrival)
          {
            Ok(engine.Settled) -> go_on(Done(stored.envelope))
            Ok(engine.NoRoom) -> #(verdicts, OutOfRoom)
            Ok(engine.NameGone) -> #(verdicts, Removed)
            Error(_) -> #(verdicts, Unanswered)
          }
      }
    }
  }
}

/// Why an envelope did not open.
type Unopened {
  /// It is not a request to this name. The same bytes never will be.
  Unopenable

  /// Opening it crashed or never finished.
  Broken
}

/// Opens one envelope in a process of its own. A suspect that has crashed
/// its opener as often as allowed is not opened again, and is given up as
/// unopenable.
fn open(
  config: Config,
  held: Held,
  suspects: Suspects,
  stored: StoredEnvelope,
) -> Result(intro.Arrival, Unopened) {
  let crashes =
    dict.get(suspects, id.to_bytes(stored.envelope)) |> result.unwrap(0)
  let suite = config.suite
  let timer = config.timer
  let ciphertext = stored.ciphertext

  let outcomes = fn() {
    weft.new([fn() { intro.open(suite, held, ciphertext) }])
    |> weft.deadline(open_deadline_ms)
    |> weft.with_timer_source(timer)
    |> weft.start
  }

  // Anything but an answer from `intro.open` is a crash, and is counted.
  case crashes >= limits.max_process_attempts {
    True -> Error(Unopenable)

    False ->
      case outcomes() {
        [weft.Completed(value:, ..)] -> Ok(value)
        [weft.Failed(..)] -> Error(Unopenable)
        _ -> Error(Broken)
      }
  }
}

/// The suspects after a batch: each envelope that crashed its opener in it,
/// with one more crash than before.
fn count_crashes(suspects: Suspects, verdicts: List(Verdict)) -> Suspects {
  list.fold(verdicts, dict.new(), fn(counted, verdict) {
    // An envelope that was settled is no longer a suspect.
    case verdict {
      Done(_) -> counted

      Crashed(envelope) -> {
        let key = id.to_bytes(envelope)
        let before = dict.get(suspects, key) |> result.unwrap(0)

        dict.insert(counted, key, before + 1)
      }
    }
  })
}

/// Names exactly the settled envelopes to the mailbox. A failure loses
/// nothing: they are served again, and settled again.
fn acknowledge(
  config: Config,
  verdicts: List(Verdict),
) -> Result(Nil, RoundFailed) {
  let envelopes =
    list.filter_map(verdicts, fn(verdict) {
      case verdict {
        Done(envelope) -> Ok(envelope)
        Crashed(_) -> Error(Nil)
      }
    })

  // A batch with nothing settled in it has nothing to acknowledge.
  case envelopes {
    [] -> Ok(Nil)

    [_, ..] -> {
      let request =
        protocol.Ack(
          queue: config.queue.queue,
          read: config.queue.read,
          envelopes:,
        )
      use answer <- result.try(call(config, request, fetcher.call_timeout_ms))

      // Any other answer leaves them at the mailbox, to be settled again.
      case answer {
        protocol.Acked -> Ok(Nil)

        protocol.QueueCreated(_)
        | protocol.Appended(_)
        | protocol.Batch(_)
        | protocol.QueueDeleted
        | protocol.BlobStored(_)
        | protocol.SealedBlob(_)
        | protocol.RendezvousOpened(..)
        | protocol.RendezvousClaimed(..)
        | protocol.RendezvousSent
        | protocol.RendezvousMessages(_)
        | protocol.RendezvousClosed
        | protocol.IntroKeyStored
        | protocol.IntroKeyServed(..)
        | protocol.Refused(_) -> Error(RoundFailed)
      }
    }
  }
}

/// Long-polls for the oldest requests. It asks for a whole batch however
/// little room there is, because bad requests at its head take none.
fn fetch_batch(config: Config) -> Result(List(StoredEnvelope), RoundFailed) {
  let request =
    protocol.Fetch(
      queue: config.queue.queue,
      read: config.queue.read,
      wait_seconds: limits.long_poll_seconds,
      max_envelopes: limits.fetch_batch_envelopes,
    )

  use answer <- result.try(call(config, request, fetcher.fetch_timeout_ms))

  // The mailbox holds a batch to the limit, and a longer one is cut to it,
  // so one round's work is bounded whatever the mailbox sends.
  case answer {
    protocol.Batch(envelopes:) ->
      Ok(list.take(envelopes, limits.fetch_batch_envelopes))

    protocol.QueueCreated(_)
    | protocol.Appended(_)
    | protocol.Acked
    | protocol.QueueDeleted
    | protocol.BlobStored(_)
    | protocol.SealedBlob(_)
    | protocol.RendezvousOpened(..)
    | protocol.RendezvousClaimed(..)
    | protocol.RendezvousSent
    | protocol.RendezvousMessages(_)
    | protocol.RendezvousClosed
    | protocol.IntroKeyStored
    | protocol.IntroKeyServed(..)
    | protocol.Refused(_) -> Error(RoundFailed)
  }
}

/// One mailbox call, with the status cell told whether it got through.
fn call(
  config: Config,
  request: protocol.Request,
  timeout_ms: Int,
) -> Result(protocol.Response, RoundFailed) {
  let answer =
    mailbox_client.call(
      config.dialer,
      config.queue.mailbox,
      mailbox_client.isolation_group(config.queue.queue),
      request,
      timeout_ms,
    )

  // Any answer, a refusal included, proves the mailbox is reachable.
  case answer {
    Ok(response) -> {
      status.set_mailbox(config.status, status.MailboxReachable)
      Ok(response)
    }

    Error(_) -> {
      status.set_mailbox(config.status, status.MailboxUnreachable)
      Error(RoundFailed)
    }
  }
}
