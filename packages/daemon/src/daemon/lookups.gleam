//// The bound on how many name lookups run at once (ADR-017).
////
//// Each lookup opens its own streams through a Tor exit, and the sidecar
//// has `64` outbound slots for everything. Every contact's long poll takes
//// one of them, and so do sends and every other mailbox call. A lookup
//// opens one stream at a time. A stream whose worker was killed can still
//// take five seconds to close (`daemon/resolver`), so one lookup holds at
//// most two slots for that long. `max_lookups` (4) lookups therefore hold
//// at most 8 slots, an eighth of them. The rest stay free for messages.
////
//// This process only counts. The lookup runs in its caller's process, and
//// `daemon/resolver` links everything below it, so a caller that dies takes
//// its streams with it. The count follows from the same fact. Each holder
//// is monitored, and its place is free once it has exited. No caller can
//// leave a place taken, whatever happens to it.
////
//// There is no queue. A caller that finds every place taken is told so at
//// once, and the operator can try again. A queue would let a caller that
//// had already given up start a lookup later.
////
//// It starts before the engine in the daemon's tree, so a restarted engine
//// or worker does not reset the count while lookups still run.

import daemon/mail.{type Handle}
import gleam/erlang/process.{type Name, type Pid, type Subject}
import gleam/list
import gleam/otp/actor as otp_actor
import gleam/otp/supervision
import gleam/result
import weft/actor

/// The most lookups that run at once.
pub const max_lookups = 4

/// How long a caller waits to be told whether it may start.
const ask_ms = 5000

/// The gate's mailbox protocol.
pub opaque type Message {
  /// May this process start a lookup?
  Enter(holder: Pid, reply_with: Subject(Entry))

  /// This process's lookup is over.
  Leave(holder: Pid)

  /// A process that held a place has exited.
  Gone(holder: process.Down)
}

/// Whether a lookup may start.
type Entry {
  Entered
  NoPlace
}

/// Why a lookup did not start.
pub type Refusal {
  /// `max_lookups` are running.
  TooMany

  /// The gate did not answer.
  NoAnswer
}

/// The processes whose lookups are running, each with its monitor.
type Holders =
  List(#(Pid, process.Monitor))

/// Starts the gate under `name`.
///
/// ## Examples
///
/// ```gleam
/// lookups.start(name)
/// // -> Ok(started)
/// ```
pub fn start(name: Name(Message)) -> otp_actor.StartResult(Subject(Message)) {
  actor.start(builder(name))
}

/// The gate as a supervised child.
///
/// ## Examples
///
/// ```gleam
/// lookups.supervised(name)
/// ```
pub fn supervised(
  name: Name(Message),
) -> supervision.ChildSpecification(Subject(Message)) {
  actor.supervised(builder(name))
}

/// The gate's actor: named, with nobody inside, and listening for the exits
/// of those it lets in.
fn builder(
  name: Name(Message),
) -> actor.Builder(Holders, Message, Subject(Message)) {
  actor.new_with_initialiser(1000, fn(subject) {
    let selector =
      process.new_selector()
      |> process.select(subject)
      |> process.select_monitors(Gone)

    actor.initialised([])
    |> actor.selecting(selector)
    |> actor.returning(subject)
    |> Ok
  })
  |> actor.on_message(handle)
  |> actor.named(name)
}

/// Runs `lookup` in the calling process if fewer than `max_lookups` are
/// running. The place is given back when it returns, or when the process
/// exits first.
///
/// ## Examples
///
/// ```gleam
/// lookups.run(handle, fn() { resolver.resolve(config, name, policy) })
/// // -> Ok(Ok(resolution))
/// ```
pub fn run(handle: Handle(Message), lookup: fn() -> a) -> Result(a, Refusal) {
  let holder = process.self()

  let asked = mail.ask(handle, "enter", ask_ms, Enter(holder, _))

  // A late answer may still have given this process a place. Nothing will
  // use it, so it is given back.
  use entry <- result.try(case asked {
    Ok(entry) -> Ok(entry)
    Error(Nil) -> {
      mail.tell(handle, "leave", Leave(holder))
      Error(NoAnswer)
    }
  })

  // Only a process that has a place runs its lookup.
  case entry {
    NoPlace -> Error(TooMany)

    Entered -> {
      let found = lookup()
      mail.tell(handle, "leave", Leave(holder))
      Ok(found)
    }
  }
}

/// Lets a process in if there is a place, and frees the places of those
/// that leave or exit.
fn handle(holders: Holders, message: Message) -> actor.Next(Holders, Message) {
  case message {
    Enter(holder:, reply_with:) ->
      case list.drop(holders, max_lookups - 1) {
        // There is a place, and the monitor is what frees it whatever the
        // holder does.
        [] -> {
          process.send(reply_with, Entered)
          actor.continue([#(holder, process.monitor(holder)), ..holders])
        }

        [_, ..] -> {
          process.send(reply_with, NoPlace)
          actor.continue(holders)
        }
      }

    // A process has one lookup at a time, so every place it holds goes.
    Leave(holder:) -> {
      let #(left, kept) = list.partition(holders, fn(one) { one.0 == holder })
      list.each(left, fn(one) { process.demonitor_process(one.1) })
      actor.continue(kept)
    }

    Gone(process.ProcessDown(monitor:, ..))
    | Gone(process.PortDown(monitor:, ..)) ->
      actor.continue(list.filter(holders, fn(one) { one.1 != monitor }))
  }
}
