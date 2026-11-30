//// The one process that does this daemon's heavy hashing (ADR-017).
////
//// A proof of work can take minutes. This process keeps that work away from
//// everything else:
////
//// - It is one process, so it uses at most one scheduler, however many
////   requests are being sent. The engine, the supervisor and the sends that
////   do not need a proof never wait for it.
//// - It works in short pieces (`run`). Its mailbox is first in, first out,
////   and a caller asks for its next piece only after it has the last one.
////   Callers therefore take turns. A mailbox that asks for the hardest
////   proof slows another request's proof and cannot stop it.
//// - It knows nothing of what it runs. A caller that dies asks for no more
////   pieces, so at most one is wasted. The caller decides between pieces
////   whether the work is still worth doing.
////
//// It is in the daemon's tree, so it stops when the daemon does.

import daemon/mail.{type Handle}
import gleam/erlang/process.{type Name, type Subject}
import gleam/otp/actor as otp_actor
import gleam/otp/supervision
import weft/actor

/// How long a caller waits for one piece: its own, and one of every other
/// caller's before it.
pub const piece_wait_ms = 30_000

/// The solver's mailbox protocol.
pub opaque type Message {
  Run(piece: fn() -> Nil)
}

/// Starts the solver under `name`.
///
/// ## Examples
///
/// ```gleam
/// solver.start(name)
/// // -> Ok(started)
/// ```
pub fn start(name: Name(Message)) -> otp_actor.StartResult(Subject(Message)) {
  actor.start(builder(name))
}

/// The solver as a supervised child.
///
/// ## Examples
///
/// ```gleam
/// solver.supervised(name)
/// ```
pub fn supervised(
  name: Name(Message),
) -> supervision.ChildSpecification(Subject(Message)) {
  actor.supervised(builder(name))
}

/// The solver's actor: named, with nothing to remember between pieces.
fn builder(
  name: Name(Message),
) -> actor.Builder(Nil, Message, Subject(Message)) {
  actor.new(Nil)
  |> actor.on_message(fn(_, message) {
    // The only message is a piece of work, and it answers its own caller.
    case message {
      Run(piece:) -> piece()
    }

    actor.continue(Nil)
  })
  |> actor.named(name)
}

/// Runs one short piece of work in the solver and waits for its answer.
/// `Error(Nil)` means that no answer came, because the solver restarted or
/// was too busy. The piece may still have run.
///
/// ## Examples
///
/// ```gleam
/// solver.run(handle, fn() { 1 + 1 })
/// // -> Ok(2)
/// ```
pub fn run(handle: Handle(Message), piece: fn() -> a) -> Result(a, Nil) {
  mail.ask(handle, "run", piece_wait_ms, fn(reply_with) {
    Run(piece: fn() { process.send(reply_with, piece()) })
  })
}
