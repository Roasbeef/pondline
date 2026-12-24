//// What the daemon can say about itself: whether Tor is up, whether the
//// mailbox answered lately (spec §12.4), and why a published name is not
//// confirmed yet.
////
//// The workers that talk to the network, the scheduler, the fetchers and the
//// provisioner and the name keeper, each learn something about reachability as a side effect of
//// their calls, and none of them owns the question. This actor is the one
//// place those observations land, so `api.health` reads one cell instead of
//// asking every worker. The observations are hints for the operator and
//// drive nothing: no worker decides anything from them, so a stale or lost
//// report costs a wrong line in a status display and nothing else.
////
//// ## Why a `weft/actor` and nothing more
////
//// The cell is a `weft/actor` holding one record, so it answers the OTP
//// system messages with the rest of the tree. It is a single state with several
//// writers and a reader: nothing waits, nothing times out and nothing is
//// postponed, so a `weft/state_machine` would have one state and no
//// transitions, and there are no subscribers, so there is no
//// `weft/event_manager`. It does no first work before serving, so
//// `continuing` has nothing to order.

import core/id.{type Id, type Queue}
import daemon/mail.{type Handle}
import daemon/name_trouble.{type Trouble}
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Name, type Subject}
import gleam/option.{type Option, None, Some}
import gleam/otp/supervision
import weft/actor

/// Where the Tor client stands.
pub type TorStatus {
  /// The daemon was not given a sidecar: only loopback carriers work.
  TorNotUsed

  /// The sidecar is starting or bootstrapping.
  TorStarting

  /// The client bootstrapped and onion streams can be opened.
  TorBootstrapped

  /// The sidecar could not be started or bootstrapped.
  TorUnavailable
}

/// Whether the last call to the mailbox got an answer.
pub type MailboxStatus {
  /// No call has finished yet.
  MailboxUnknown

  /// The last call reached the mailbox, whatever it answered.
  MailboxReachable

  /// The last call failed in transit.
  MailboxUnreachable
}

/// The observations at one moment.
pub type Snapshot {
  Snapshot(
    /// The Tor client.
    tor: TorStatus,
    /// The mailbox.
    mailbox: MailboxStatus,
    /// The published names whose last mailbox call was not confirmed, by
    /// queue, with the revision it was made for. `trouble_of` reads it.
    names: Dict(Id(Queue), #(Int, Trouble)),
  )
}

/// The actor's mailbox protocol.
pub opaque type Message {
  SetTor(status: TorStatus)
  SetMailbox(status: MailboxStatus)
  SetName(
    mailbox: MailboxStatus,
    queue: Id(Queue),
    revision: Int,
    trouble: Option(Trouble),
  )
  Read(reply_with: Subject(Snapshot))
}

/// Starts the status cell under `name`, with Tor at `tor`.
///
/// ## Examples
///
/// ```gleam
/// status.start(name, status.TorNotUsed)
/// // -> Ok(started)
/// ```
pub fn start(
  name: Name(Message),
  tor: TorStatus,
) -> actor.StartResult(Subject(Message)) {
  actor.new(Snapshot(tor:, mailbox: MailboxUnknown, names: dict.new()))
  |> actor.on_message(handle)
  |> actor.named(name)
  |> actor.start
}

/// The status cell as a supervised child.
///
/// ## Examples
///
/// ```gleam
/// status.supervised(name, status.TorNotUsed)
/// ```
pub fn supervised(
  name: Name(Message),
  tor: TorStatus,
) -> supervision.ChildSpecification(Subject(Message)) {
  supervision.worker(fn() { start(name, tor) })
}

/// Records the Tor client's state.
///
/// ## Examples
///
/// ```gleam
/// status.set_tor(name, status.TorBootstrapped)
/// // -> Nil
/// ```
pub fn set_tor(name: Handle(Message), status: TorStatus) -> Nil {
  mail.tell(name, "set_tor", SetTor(status))
}

/// Records whether the last mailbox call got through.
///
/// ## Examples
///
/// ```gleam
/// status.set_mailbox(name, status.MailboxReachable)
/// // -> Nil
/// ```
pub fn set_mailbox(name: Handle(Message), status: MailboxStatus) -> Nil {
  mail.tell(name, "set_mailbox", SetMailbox(status))
}

/// Records how one call for a published name ended: whether the mailbox
/// answered, and what is in the way of the name's `revision`, or `None` when
/// the call was confirmed.
///
/// Both observations travel in one message under `set_mailbox`'s label. The
/// name keeper made exactly one report for each call before this one knew
/// about names, and a second would change the schedule of every recorded
/// simulation seed.
///
/// ## Examples
///
/// ```gleam
/// status.set_name(name, status.MailboxReachable, queue, 1, None)
/// // -> Nil
/// ```
pub fn set_name(
  name: Handle(Message),
  mailbox: MailboxStatus,
  queue: Id(Queue),
  revision: Int,
  trouble: Option(Trouble),
) -> Nil {
  mail.tell(name, "set_mailbox", SetName(mailbox:, queue:, revision:, trouble:))
}

/// What was in the way of a name's `revision` at the last attempt. `None`
/// when nothing is known, and when what is known is of another revision,
/// because a name that changed since is new work.
///
/// ## Examples
///
/// ```gleam
/// status.trouble_of(status.read(name), queue, 1)
/// // -> Some(name_trouble.Unreachable)
/// ```
pub fn trouble_of(
  seen: Snapshot,
  queue: Id(Queue),
  revision: Int,
) -> Option(Trouble) {
  case dict.get(seen.names, queue) {
    Ok(#(at, trouble)) if at == revision -> Some(trouble)
    Ok(_) | Error(Nil) -> None
  }
}

/// The current observations; unknown ones when the cell is not running.
///
/// ## Examples
///
/// ```gleam
/// status.read(name)
/// // -> Snapshot(TorNotUsed, MailboxReachable, names)
/// ```
pub fn read(name: Handle(Message)) -> Snapshot {
  case mail.ask(name, "read", 1000, Read) {
    Ok(snapshot) -> snapshot
    Error(Nil) ->
      Snapshot(tor: TorUnavailable, mailbox: MailboxUnknown, names: dict.new())
  }
}

/// Applies one report or answers one read.
fn handle(state: Snapshot, message: Message) -> actor.Next(Snapshot, Message) {
  // A report replaces what it observed; a read answers with everything.
  case message {
    SetTor(status:) -> actor.continue(Snapshot(..state, tor: status))

    SetMailbox(status:) -> actor.continue(Snapshot(..state, mailbox: status))

    SetName(mailbox:, queue:, revision:, trouble:) -> {
      // A confirmed call removes the name's entry, and a removed name's last
      // call is a confirmed deletion, so entries do not outlive their names.
      let names = case trouble {
        Some(trouble) -> dict.insert(state.names, queue, #(revision, trouble))
        None -> dict.delete(state.names, queue)
      }

      actor.continue(Snapshot(..state, mailbox:, names:))
    }

    Read(reply_with:) -> {
      process.send(reply_with, state)
      actor.continue(state)
    }
  }
}
