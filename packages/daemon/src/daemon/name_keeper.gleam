//// The name keeper tells the mailbox what each published name's committed
//// state says it should hold, and counts the overlap of rotated keys
//// (ADR-017).
////
//// It follows `daemon/provisioner`. Everything a name needs was drawn and
//// committed before this module heard of it, and every request it sends is
//// safe to repeat: `CreateIntroQueue` for the same queue and capabilities,
//// `PutIntroKey` for the same documents, and `DeleteQueue` for a queue
//// already gone. So it repeats what the engine says is owed
//// (`engine.name_work`) until the mailbox confirms it. A crash between a
//// request and the commit that records it costs one repeated request. It
//// does not share the provisioner's process. A name remembers the mailbox
//// it was made at, and if that one is gone for good, retrying its deletion
//// must not hold up the queues of new contacts.
////
//// ## Confirming
////
//// Each piece of work carries the name's revision, and so does its
//// confirmation. A name that changes while a call is in flight stays owed.
//// A live name's first work creates the queue and then stores the key, and
//// only the second is confirmed, so the queue is never fetched and the
//// record never printed before the mailbox serves the key.
////
//// A deleted queue answers a second `DeleteQueue` with `Unauthorized`, as a
//// queue that never existed does. Either way it is gone, so `Unauthorized`
//// confirms a deletion. The name's row is kept until that has happened
//// after its overlap as well (`intro.count_down`). Until then its admin
//// capability exists, so no queue is left that nobody can delete.
////
//// ## Counting the overlap
////
//// An overlap is counted in running time, on the monotonic clock
//// (`Config.now`). No setting of the wall clock changes it. The keeper
//// notes which overlaps the engine said were counting, and when. After at
//// least `count_ms` it reports the elapsed seconds for exactly those. A
//// rotation handed out in between was not noted, so the time before it
//// began is not taken from it. If the engine does not answer, the seconds
//// may or may not have been counted. They are given up, which lengthens
//// the overlap and never shortens it. A restart does the same.
////
//// The machine is the provisioner's: one state, and a named timeout armed
//// with a delay that grows while the mailbox does not answer.

import core/capability.{type Capability, type Provision}
import core/id.{type Id, type Queue}
import core/mailbox/protocol
import daemon/engine
import daemon/intro
import daemon/mail.{type Handle}
import daemon/mailbox_client
import daemon/name_trouble
import daemon/provisioner
import daemon/status
import daemon/transport.{type Dialer}
import gleam/erlang/process.{type Name, type Subject}
import gleam/list
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import telemetry/field
import telemetry/log
import weft/state_machine as sm
import weft/timer

/// How much running time the keeper lets pass before it counts it, in
/// milliseconds. Each count is one commit, and a restart gives up at most
/// this much.
pub const count_ms = 60_000

/// What the keeper needs to run.
pub type Config {
  Config(
    /// How to reach the mailboxes.
    dialer: Dialer,
    /// The writer that holds the names.
    engine: Handle(engine.Message),
    /// Told whether the mailbox answered.
    status: Handle(status.Message),
    /// The allowance the mailbox operator issued.
    provision: Capability(Provision),
    /// The monotonic clock, in milliseconds, that overlaps are counted on.
    now: fn() -> Int,
    /// Where the `scan` timeout is armed.
    timer: timer.Source,
  )
}

/// The keeper's mailbox protocol.
pub opaque type Message {
  Nudge
  Tick
}

/// The keeper's only state: waiting for a nudge or the `scan` timeout.
type State {
  Watching
}

/// The overlaps seen counting, and the time from which they were.
type Observed {
  Observed(since: Int, overlaps: List(#(Id(Queue), Int)))
}

/// What the machine keeps between scans.
type Data {
  Data(config: Config, failures: Int, observed: Observed)
}

/// Whether the mailbox confirmed a piece of work.
type Outcome {
  Confirmed
  Unconfirmed
}

/// The name of the timeout that arms the next scan.
const scan_timeout = "scan"

/// Starts the keeper under `name`. Its first scan runs before any request.
///
/// ## Examples
///
/// ```gleam
/// name_keeper.start(name, config)
/// // -> Ok(started)
/// ```
pub fn start(
  name: Name(Message),
  config: Config,
) -> actor.StartResult(Subject(Message)) {
  sm.start(builder(name, config))
}

/// The keeper as a supervised child.
///
/// ## Examples
///
/// ```gleam
/// name_keeper.supervised(name, config)
/// ```
pub fn supervised(
  name: Name(Message),
  config: Config,
) -> supervision.ChildSpecification(Subject(Message)) {
  sm.supervised(builder(name, config))
}

/// The keeper's machine: named, scanning first.
fn builder(
  name: Name(Message),
  config: Config,
) -> sm.Builder(State, Data, Message, Subject(Message)) {
  sm.new_with_initialiser(5000, fn(subject) {
    let observed = Observed(since: config.now(), overlaps: [])

    sm.initialised(Watching, Data(config:, failures: 0, observed:))
    |> sm.returning(subject)
    |> sm.continuing(Tick)
    |> Ok
  })
  |> sm.on_event(handle)
  |> sm.named(name)
  |> sm.with_timer_source(config.timer)
}

/// Tells the keeper a name changed. Safe to lose, since it also scans on a
/// timer.
///
/// ## Examples
///
/// ```gleam
/// name_keeper.nudge(name)
/// // -> Nil
/// ```
pub fn nudge(name: Handle(Message)) -> Nil {
  mail.tell(name, "nudge", Nudge)
}

/// Scans on a nudge or a tick. Only a tick arms the next one, with the
/// delay its outcome earned.
fn handle(
  state: State,
  data: Data,
  message: Message,
) -> sm.Next(State, Data, Message) {
  // A nudge leaves the timeout and the count alone, so nudges can neither
  // shorten a backoff nor split a counted period.
  case state, message {
    Watching, Nudge -> sm.keep(scan(data))

    Watching, Tick -> {
      let next = data |> count_overlaps |> scan

      sm.keep(next)
      |> sm.with_named_timeout(
        name: scan_timeout,
        after: provisioner.delay_ms(next.failures),
        sending: Tick,
      )
    }
  }
}

/// Reports the running time of the observed overlaps once `count_ms` of it
/// has passed, and looks for new ones when none is observed. The next
/// period starts after the engine answered, so no time is counted twice.
fn count_overlaps(data: Data) -> Data {
  let Observed(since:, overlaps:) = data.observed
  let elapsed = data.config.now() - since

  // An overlap being observed is reported only when its period is over.
  case overlaps != [] && elapsed < count_ms {
    True -> data

    False -> {
      let answered =
        engine.count_overlaps(data.config.engine, overlaps, elapsed / 1000)

      // After an error the seconds may have been counted, so they are never
      // reported again: the next scan starts observing afresh.
      let overlaps = result.unwrap(answered, [])
      Data(..data, observed: Observed(since: data.config.now(), overlaps:))
    }
  }
}

/// Does every piece of work owed, and counts the scan as failed if any was
/// not confirmed.
fn scan(data: Data) -> Data {
  // An engine that does not answer counts as a failed scan.
  case engine.name_work(data.config.engine) {
    Error(_) -> Data(..data, failures: data.failures + 1)

    Ok(owed) -> {
      let outcomes = list.map(owed, fn(work) { settle(data.config, work) })

      // One name left owing is enough to slow the next scan.
      case list.contains(outcomes, Unconfirmed) {
        True -> Data(..data, failures: data.failures + 1)
        False -> Data(..data, failures: 0)
      }
    }
  }
}

/// Does one piece of work, and records it only once the mailbox confirmed
/// all of it.
fn settle(config: Config, work: intro.Work) -> Outcome {
  // A key follows its queue, and is all that a live name's confirmation is
  // about. A deletion is confirmed by either answer that means it is gone.
  let done = case work {
    intro.Publish(name:, queue:, keys:) -> {
      use Nil <- result.try(ensure_queue(config, name, queue))

      call(
        config,
        name,
        protocol.PutIntroKey(queue: name.queue, admin: name.admin, keys:),
        fn(response) { response == protocol.IntroKeyStored },
      )
    }

    intro.Delete(name:) ->
      call(
        config,
        name,
        protocol.DeleteQueue(queue: name.queue, admin: name.admin),
        fn(response) {
          response == protocol.QueueDeleted
          || response == protocol.Refused(protocol.Unauthorized)
        },
      )
  }

  // The revision is the one this work was made for, whatever the name's is
  // by now.
  let recorded = {
    use Nil <- result.try(done)

    engine.name_settled(config.engine, work.name.queue, work.name.revision)
    |> result.replace_error(Nil)
  }

  // Work the engine could not record is done again, which is safe.
  case recorded {
    Ok(Nil) -> Confirmed
    Error(Nil) -> Unconfirmed
  }
}

/// Creates the queue of a name whose queue was never confirmed.
fn ensure_queue(
  config: Config,
  name: intro.Name,
  queue: intro.QueueState,
) -> Result(Nil, Nil) {
  case queue {
    intro.Confirmed -> Ok(Nil)

    intro.Unconfirmed ->
      call(
        config,
        name,
        protocol.CreateIntroQueue(
          provision: config.provision,
          queue: name.queue,
          read: name.read,
          admin: name.admin,
        ),
        fn(response) { response == protocol.QueueCreated(name.queue) },
      )
  }
}

/// One mailbox call, and whether its answer is the one `confirms` accepts.
/// A refusal is logged with the queue's prefix and its own tag, as the
/// provisioner logs one. The name is not logged. The operator reads the cause
/// from the status cell, through `api.name_show`.
fn call(
  config: Config,
  name: intro.Name,
  request: protocol.Request,
  confirms: fn(protocol.Response) -> Bool,
) -> Result(Nil, Nil) {
  let answer =
    mailbox_client.call(
      config.dialer,
      name.mailbox,
      mailbox_client.isolation_group(name.queue),
      request,
      provisioner.create_timeout_ms,
    )

  // One report for each call, whichever way it ended.
  let cell = config.status
  let queue = name.queue
  let revision = name.revision
  let report = fn(reached, trouble) {
    status.set_name(cell, reached, queue, revision, trouble)
  }

  // Whether the answer confirms the work is the caller's to say, because
  // one refusal confirms a deletion.
  case result.map(answer, fn(response) { #(confirms(response), response) }) {
    Ok(#(True, _)) -> {
      report(status.MailboxReachable, None)
      Ok(Nil)
    }

    Ok(#(False, protocol.Refused(reason:))) -> {
      report(status.MailboxReachable, Some(name_trouble.of_refusal(reason)))
      log.warning("name_keeper", "refused", [
        field.id("queue", name.queue),
        field.tag("reason", reason),
      ])
      Error(Nil)
    }

    // An answer to some other request.
    Ok(#(False, _)) -> {
      report(status.MailboxReachable, Some(name_trouble.NotUnderstood))
      Error(Nil)
    }

    Error(error) -> {
      report(status.MailboxUnreachable, Some(name_trouble.of_error(error)))
      Error(Nil)
    }
  }
}
