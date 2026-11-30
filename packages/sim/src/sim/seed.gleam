//// What a seed means: a mode, a fault mask and a script of operations.
////
//// A seed is a byte string, so a campaign can draw one at random, a failure
//// can be printed in hex, and a regression is one line in the corpus. The
//// layout follows the swarm-testing shape of the neutrino header-sync DST:
////
//// ```text
//// byte 0       mode        byte % 4 picks a production configuration;
////                          the upper nibble is reserved for later modes
//// bytes 1..2   fault mask  one bit per `FaultClass`, little-endian
//// bytes 3..    ops         two bytes each: op byte, argument byte
//// ```
////
//// A seed shorter than three bytes runs with every fault class on. Each
//// seed enables a random subset of fault classes, which finds bugs that
//// need several kinds of fault to stay away. An op whose class is masked
//// off performs an honest action instead (a send, or a short advance of
//// time), so every seed keeps making progress. At most `max_ops` ops are
//// decoded; the rest of a longer seed is ignored.
////
//// ## Flow
////
//// 1. `decode` splits the header from the ops.
//// 2. `decode_ops` reads two bytes at a time through `op_of`.
//// 3. `op_of` picks the op by `byte % op_count` and its arguments from the
////    second byte, or the honest stand-in when the class is masked. The
////    spoken-code ops (ADR-016) are an operator's and a stranger's, not
////    faults, so only their engine fault is gated. The published-name ops
////    (ADR-017) follow the same rule: what an operator does and the time a
////    world sleeps are not gated, and every fault among them is gated by
////    the class it belongs to.

import core/limits
import core/mailbox/protocol
import daemon/engine
import daemon/store
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string

/// The most ops one seed runs.
pub const max_ops = 48

/// How many distinct ops the op byte selects among. It has only grown, and
/// each new op went on the end of the table, so a corpus seed keeps its
/// meaning as long as every op byte in it is below the count it was
/// written under: 20 to 21 for `RestoreMailbox`, when every corpus op byte
/// was below 20, 21 to 26 for the spoken-code ops (ADR-016), when every
/// corpus op byte was below 21, and 26 to 38 for the published-name ops
/// (ADR-017), when every corpus op byte was below 26. A swarm seed drawn
/// from the same generator seed decodes differently after each change.
pub const op_count = 38

/// The first op of the published-name block.
pub const first_intro_op = 26

/// One of the two daemons.
pub type Party {
  A
  B
}

/// A component a fault or a skew can be aimed at.
pub type Target {
  /// One daemon.
  Daemon(party: Party)

  /// The mailbox.
  Mailbox
}

/// A production configuration of the run: how invitations approve their
/// joiner and how large an inbound budget each relationship gets.
pub type Mode {
  Mode(
    /// Whether the inviter's operator must approve each joiner.
    approval: Approval,
    /// The inbound budget each invitation grants.
    budget: Int,
  )
}

/// Whether an invitation activates on a valid `Hello` or waits for
/// `approve`.
pub type Approval {
  Automatic
  ByOperator
}

/// The fault classes, one bit each in the mask.
pub type FaultClass {
  /// Ambiguous commits and failures on a daemon's store.
  StoreDaemon

  /// The same on the mailbox's store.
  StoreMailbox

  /// Engine jobs that fail before or after applying.
  Engine

  /// A request dropped, or a response lost after the mailbox applied it.
  NetLoss

  /// Network events held back while timers fire.
  NetDelay

  /// The mailbox refusing connections, and coming back.
  MailboxDown

  /// A mailbox whose responses lie: truncated, corrupt, refused.
  Byzantine

  /// Per-node clock skew.
  Skew

  /// An authenticated peer sending what an honest one would not.
  Peer

  /// Operator inputs at and past the limits.
  Limits

  /// A daemon stopped and started over the same stores.
  Restarts

  /// One process of a tree killed and restarted by its supervisor.
  Kills

  /// The mailbox restored from a backup, serving acknowledged envelopes
  /// again.
  Restore
}

/// Every fault class, in bit order.
pub fn classes() -> List(FaultClass) {
  [
    StoreDaemon,
    StoreMailbox,
    Engine,
    NetLoss,
    NetDelay,
    MailboxDown,
    Byzantine,
    Skew,
    Peer,
    Limits,
    Restarts,
    Kills,
    Restore,
  ]
}

/// A fault class's name as the swarm's `--without` flag spells it.
///
/// ## Examples
///
/// ```gleam
/// seed.class_name(seed.Skew)
/// // -> "skew"
/// ```
pub fn class_name(class: FaultClass) -> String {
  case class {
    StoreDaemon -> "store_daemon"
    StoreMailbox -> "store_mailbox"
    Engine -> "engine"
    NetLoss -> "net_loss"
    NetDelay -> "net_delay"
    MailboxDown -> "mailbox_down"
    Byzantine -> "byzantine"
    Skew -> "skew"
    Peer -> "peer"
    Limits -> "limits"
    Restarts -> "restarts"
    Kills -> "kills"
    Restore -> "restore"
  }
}

/// The seed with the mask bits of `classes` cleared, so a campaign can
/// keep a class whose bug is already known out of its way. Ops of a
/// cleared class become honest ones, as for any masked class.
///
/// ## Examples
///
/// ```gleam
/// seed.mask_off(<<0, 255, 255>>, [seed.Skew])
/// // -> <<0, 127, 255>>
/// ```
pub fn mask_off(bytes: BitArray, cleared: List(FaultClass)) -> BitArray {
  let clear =
    classes()
    |> list.index_fold(0, fn(acc, class, bit) {
      case list.contains(cleared, class) {
        True -> int.bitwise_or(acc, int.bitwise_shift_left(1, bit))
        False -> acc
      }
    })

  // Only a seed with a full header has a mask to clear.
  case bytes {
    <<mode, low, high, rest:bytes>> -> {
      let mask = int.bitwise_and(low + high * 256, int.bitwise_not(clear))
      let low = mask % 256
      let high = mask / 256
      <<mode, low, high, rest:bits>>
    }
    _ -> bytes
  }
}

/// How an armed store fault fails a transaction.
pub type StoreFault {
  /// Before `BEGIN`: nothing written.
  StoreDown

  /// After `COMMIT`: written, and the caller told it failed.
  StoreAckLost
}

/// How a network fault loses an exchange.
pub type Loss {
  /// The request never reaches the mailbox.
  DropRequest

  /// The mailbox applies the request and the response never arrives.
  LoseResponse
}

/// How a byzantine mailbox lies in its next response to a daemon.
pub type Lie {
  /// The response is cut short and the connection closes.
  Truncate

  /// One byte of the body is flipped.
  Corrupt

  /// An HTTP status other than 200.
  BadStatus

  /// The real answer replaced with this refusal.
  Refuse(reason: protocol.Refusal)

  /// The real answer replaced with an answer to a different request.
  WrongKind

  /// An `IntroAppend` answered with a receipt that is wrong in one field.
  WrongReceipt

  /// A `GetIntroKey` answered with a key that is the mailbox's own.
  AnotherKey

  /// A `GetIntroKey` answered with other postage offers.
  Offers(offer: OfferLie)
}

/// The postage offers of a lying mailbox.
pub type OfferLie {
  /// A proof of work harder than the limit.
  TooHard

  /// A proof of work easier than the limit.
  TooEasy

  /// Only kinds that nobody knows.
  UnknownKinds

  /// A challenge that no epoch of this mailbox has.
  WrongChallenge
}

/// What an authenticated byzantine peer sends.
pub type Forgery {
  /// An application message reusing an id the peer already sent (H2).
  RepeatId

  /// An `Accept` while the relationship is already active.
  StrayAccept

  /// A `Reject` while the relationship is already active.
  StrayReject

  /// A ratchet frame that does not decrypt.
  Garbage
}

/// An operator input at or past one of the limits.
pub type Limit {
  /// An invitation whose description is exactly the limit.
  DescriptionAt

  /// An invitation whose description is one byte past the limit.
  DescriptionPast

  /// An acceptance whose description is one byte past the limit.
  AcceptDescriptionPast

  /// An invitation granting no budget.
  BudgetZero

  /// An invitation granting the largest budget allowed.
  BudgetMax

  /// An invitation granting one more than that.
  BudgetPast

  /// A message whose payload is exactly the limit.
  PayloadAt

  /// A message whose payload is one byte past it.
  PayloadPast

  /// A message whose content type is exactly the limit.
  ContentTypeAt

  /// A message whose content type is one byte past it.
  ContentTypePast

  /// A budget raised by more than the largest budget.
  RaiseHuge
}

/// Which process a kill op ends.
pub type Victim {
  /// A daemon's engine; the supervisor restarts it and every worker.
  KillEngine(party: Party)

  /// A daemon's scheduler.
  KillScheduler(party: Party)

  /// A daemon's provisioner.
  KillProvisioner(party: Party)

  /// A daemon's fetch manager, and with it its fetchers.
  KillFetchManager(party: Party)

  /// The mailbox's coordinator.
  KillCoordinator

  /// The mailbox's notifier, and with it every waiting long poll's wake-up.
  KillNotifier

  /// A daemon's name keeper, and every process started after it.
  KillNameKeeper(party: Party)

  /// A daemon's redeemer, with its attempts.
  KillRedeemer(party: Party)

  /// A daemon's solver, and the intro sender, which starts after it.
  KillSolver(party: Party)

  /// A daemon's intro sender, with its attempts and their proofs.
  KillIntroSender(party: Party)
}

/// Which of its two names a daemon publishes (ADR-017).
pub type Desk {
  /// Its operator approves each request.
  Staffed

  /// The daemon approves requests by itself, within its limit.
  Unstaffed
}

/// The evidence an operator gives for a name's record.
pub type Evidence {
  /// The record the zone publishes now.
  Current

  /// The one it published before that, with signatures that are still
  /// valid, as anyone can replay it.
  Older

  /// Another record, signed with a key that the zone does not have.
  Forged
}

/// Whether the operator gave a request an idempotency key.
pub type Keying {
  Keyed
  Unkeyed
}

/// Which identifier, of those the daemon has shown, an operator repeats to
/// approve a change.
pub type Copied {
  /// The last one shown for the name.
  Newest

  /// The one shown before it, or the only one again.
  Stale
}

/// What an operator decides about a stranger's request.
pub type Decision {
  /// Approve it and choose the contact's name.
  ApproveNamed

  /// Approve it and choose nothing.
  ApproveUnnamed

  /// Drop it.
  Refusal
}

/// The mailbox calls a request to a name is made of.
pub type Exchange {
  /// `PutBlob`: the requester stores its invitation.
  Storing

  /// `GetIntroKey`: the requester asks for the keys and the offers.
  KeyFetch

  /// `IntroAppend`: the request itself.
  Posting

  /// `GetBlob`: the named party fetches the invitation.
  BlobFetch

  /// `Ack` on an intro queue: the named party has stored a request.
  Settling
}

/// A fault on one kind of exchange.
pub type ExchangeFault {
  /// The next one is lost.
  Lost(loss: Loss)

  /// The next `times` answers to one are lies.
  Lies(lie: Lie, times: Int)
}

/// A fault that one job of a daemon's engine meets.
pub type JobFault {
  /// The job itself fails, before or after it ran.
  JobFate(fate: engine.JobFate)

  /// The job runs, and its first transaction fails.
  JobStore(fault: StoreFault)
}

/// A point in the work of a daemon at which something happens to it.
pub type Point {
  /// A job of this kind has run, and its caller's next step is parked.
  AfterJob(kind: engine.JobKind)

  /// The mailbox has answered an exchange of this kind, and the answer has
  /// not arrived.
  OnAnswer(exchange: Exchange)
}

/// What happens at a point.
pub type Interruption {
  /// The daemon crashes there and starts again.
  Crash

  /// Every machine sleeps until this many seconds after the deadline of the
  /// request that ends soonest.
  SleepUntil(offset: Int)
}

/// How an operator ends a relationship.
pub type Ending {
  Close
  Decline
}

/// How a joiner's operator heard the spoken code read to them (ADR-016).
pub type Hearing {
  /// Word for word.
  Exact

  /// With word `word` (1 to 3) heard as another word on the list, which
  /// passes the local check, spends the code and must fail the PAKE's
  /// confirmation on both sides.
  Misheard(word: Int)
}

/// One step of the script.
pub type Op {
  /// The agent sends one message of `size` bytes to its `contact`th
  /// relationship.
  Send(party: Party, contact: Int, size: Int)

  /// The agent sends `count` messages at once.
  Burst(party: Party, contact: Int, count: Int)

  /// The agent reads its ready deliveries and acknowledges them.
  Consume(party: Party)

  /// The operator creates an invitation.
  Invite(party: Party)

  /// The operator accepts the other daemon's `pick`th open invitation.
  Accept(party: Party, pick: Int)

  /// The operator approves every pending relationship.
  Approve(party: Party)

  /// The operator closes or declines its `contact`th relationship.
  End(party: Party, contact: Int, how: Ending)

  /// The operator raises the `contact`th relationship's budget.
  Raise(party: Party, contact: Int, by: Int)

  /// Virtual time moves forward `ms`, firing every timer due on the way.
  Advance(ms: Int)

  /// The `skip`th next transaction on `target`'s store fails.
  ArmStore(target: Target, fault: StoreFault, skip: Int)

  /// The next engine job of `kind` on `party` meets `fate`.
  ArmEngine(party: Party, kind: engine.JobKind, fate: engine.JobFate)

  /// The next exchange `party` starts is lost.
  ArmLoss(party: Party, loss: Loss)

  /// The mailbox goes down, or comes back.
  ToggleMailbox

  /// The mailbox's next response to `party` lies.
  ArmLie(party: Party, lie: Lie)

  /// `target`'s clock moves to `seconds` off the true time.
  SetSkew(target: Target, seconds: Int)

  /// `party` acts as a byzantine peer on its first active relationship.
  Forge(party: Party, forgery: Forgery)

  /// `party`'s operator gives an input at or past a limit.
  Exceed(party: Party, limit: Limit)

  /// `party` stops and starts again over the same stores.
  Restart(party: Party)

  /// One process is killed and its supervisor restarts it.
  Kill(victim: Victim)

  /// The mailbox is restored from a backup taken before its
  /// acknowledgements: every envelope it has tombstoned comes back at its
  /// old place in its queue (`sim/restore`).
  RestoreMailbox

  /// The operator creates an invitation and a spoken code for it
  /// (`invite create --code`, ADR-016), hands the code to the runner the
  /// way an operator reads it out, and waits for the run to end.
  CodeInvite(party: Party)

  /// The operator enters, as `heard`, the `pick`th code the other daemon
  /// read out that nobody has entered yet (`invite accept --code`).
  CodeAccept(party: Party, pick: Int, heard: Hearing)

  /// A stranger who learned a nameplate claims the slot of the `pick`th
  /// most recent code, entered or not, with capabilities of its own. If its
  /// claim stands it acts on `intent`. Before the joiner it spends the
  /// code; after the joiner it must be refused.
  Stranger(pick: Int, intent: Intent)

  /// The operator creates a name for one of its desks (`name create`,
  /// ADR-017) and publishes the record that the command prints. Doing it
  /// again prints the record the name has now.
  Publish(party: Party, desk: Desk)

  /// The operator asks the other daemon's desk for pairing, `count` times
  /// in a row (`intro request`).
  Ask(party: Party, desk: Desk, evidence: Evidence, keying: Keying, count: Int)

  /// The operator decides the first `count` requests that strangers sent
  /// it, all in the same way (`intro approve`, `intro decline`).
  Decide(party: Party, count: Int, decision: Decision)

  /// The operator rotates a desk's key (`name rotate`) and publishes the
  /// record that the command prints.
  Rotate(party: Party, desk: Desk)

  /// The operator takes a desk out of use (`name remove`).
  Unpublish(party: Party, desk: Desk)

  /// The zone's owner publishes another port for a desk's mailbox, which
  /// answers on every port. It is a real change that a requester must
  /// approve, and it moves nothing else.
  Move(party: Party, desk: Desk)

  /// The operator asks again and repeats an identifier that the daemon
  /// showed (`--accept-change`).
  AcceptChange(party: Party, desk: Desk, copied: Copied)

  /// Two requests to one desk are asked for at the same instant. One has
  /// the older record. The other has the current one, and repeats the last
  /// identifier shown if there is one.
  Race(party: Party, desk: Desk)

  /// Every machine sleeps until `offset` seconds after the deadline of the
  /// `pick`th request that is still running. Their wall clocks all move and
  /// no timer fires, as when the machines are suspended. Without such a
  /// request it is a short wait.
  Sleep(pick: Int, offset: Int)

  /// The next engine job of `kind` on `party` meets `fault`.
  ArmJob(party: Party, kind: engine.JobKind, fault: JobFault)

  /// `party`'s next exchanges of one kind meet `fault`.
  ArmExchange(party: Party, exchange: Exchange, fault: ExchangeFault)

  /// What happens to `party` when it next reaches `point`.
  Interrupt(party: Party, point: Point, what: Interruption)
}

/// What a stranger whose claim stands does next.
pub type Intent {
  /// Runs the joiner's half with words it guessed: a spent guess the
  /// inviter counts.
  Guesses

  /// Nothing: the slot stays claimed and silent until its shortened
  /// expiry, so a later claim meets a live, claimed slot.
  WalksAway
}

/// A decoded seed.
pub type Script {
  Script(
    /// The production configuration.
    mode: Mode,
    /// The fault classes this seed enables.
    enabled: List(FaultClass),
    /// The operations, in order.
    ops: List(Op),
  )
}

/// Decodes a seed. Total: every byte string is a script.
///
/// ## Examples
///
/// ```gleam
/// seed.decode(<<0, 255, 255, 0, 1>>).mode
/// // -> Mode(approval: Automatic, budget: 100)
/// ```
pub fn decode(bytes: BitArray) -> Script {
  // The header is three bytes; a shorter seed enables every class.
  case bytes {
    <<mode, low, high, ops:bytes>> -> {
      let mask = low + high * 256
      let enabled =
        classes()
        |> list.index_map(fn(class, bit) { #(class, bit) })
        |> list.filter(fn(pair) {
          int.bitwise_and(mask, int.bitwise_shift_left(1, pair.1)) != 0
        })
        |> list.map(fn(pair) { pair.0 })

      Script(
        mode: mode_of(mode),
        enabled:,
        ops: decode_ops(ops, enabled, max_ops, []),
      )
    }

    <<mode, _:bytes>> ->
      Script(mode: mode_of(mode), enabled: classes(), ops: [])

    _ -> Script(mode: mode_of(0), enabled: classes(), ops: [])
  }
}

/// The configuration selected by the low two bits of the mode byte.
fn mode_of(byte: Int) -> Mode {
  // The upper bits are reserved so a later mode can keep old seeds stable.
  case byte % 4 {
    0 -> Mode(approval: Automatic, budget: 100)
    1 -> Mode(approval: ByOperator, budget: 100)
    2 -> Mode(approval: Automatic, budget: 2)
    _ -> Mode(approval: ByOperator, budget: 2)
  }
}

/// Reads ops two bytes at a time, up to `max_ops`.
fn decode_ops(
  bytes: BitArray,
  enabled: List(FaultClass),
  left: Int,
  acc: List(Op),
) -> List(Op) {
  // A trailing odd byte is ignored, like everything past `max_ops`.
  case bytes, left {
    _, 0 -> list.reverse(acc)
    <<op, arg, rest:bytes>>, _ ->
      decode_ops(rest, enabled, left - 1, [op_of(op, arg, enabled), ..acc])
    _, _ -> list.reverse(acc)
  }
}

/// The op an op byte and its argument byte stand for.
fn op_of(op: Int, arg: Int, enabled: List(FaultClass)) -> Op {
  let party = party_of(arg)
  let contact = arg / 2 % 4
  let gated = fn(class, faulty) {
    case list.contains(enabled, class) {
      True -> faulty()
      False -> honest(arg)
    }
  }

  // The op byte picks the kind; the argument byte its details.
  case op % op_count {
    0 -> Send(party:, contact:, size: arg / 8 % 4)
    1 -> Burst(party:, contact:, count: 2 + arg / 8 % 7)
    2 -> Consume(party:)
    3 -> Invite(party:)
    4 -> Accept(party:, pick: arg / 2 % 3)
    5 -> Approve(party:)
    6 -> ending(arg, party, contact)
    7 -> Raise(party:, contact:, by: 1 + arg / 8 % 8)
    8 | 9 -> Advance(ms: advance_ms(arg))
    10 -> gated(store_class(arg), fn() { arm_store(arg) })
    11 -> gated(Engine, fn() { arm_engine(arg) })
    12 -> gated(NetLoss, fn() { arm_loss(arg) })
    13 -> gated(MailboxDown, fn() { ToggleMailbox })
    14 -> gated(Byzantine, fn() { ArmLie(party:, lie: lie_of(arg / 2)) })
    15 -> gated(Skew, fn() { skew_of(arg) })
    16 -> gated(Peer, fn() { Forge(party:, forgery: forgery_of(arg / 2)) })
    17 -> gated(Limits, fn() { Exceed(party:, limit: limit_of(arg / 2)) })
    18 -> gated(Restarts, fn() { Restart(party:) })
    19 -> gated(Kills, fn() { Kill(victim: victim_of(arg)) })
    20 -> gated(Restore, fn() { RestoreMailbox })
    21 -> CodeInvite(party:)
    22 -> CodeAccept(party:, pick: arg / 2 % 3, heard: Exact)
    23 ->
      CodeAccept(party:, pick: arg / 2 % 3, heard: Misheard(1 + arg / 8 % 3))
    24 -> Stranger(pick: arg % 4, intent: intent_of(arg / 4))
    25 -> gated(Engine, fn() { arm_code_engine(arg) })
    26 -> Publish(party:, desk: desk_of(arg))
    27 | 28 -> ask_of(arg)
    29 | 30 ->
      Decide(party:, count: 1 + arg / 2 % 4, decision: decision_of(arg / 8))
    31 -> change_of(arg)
    32 -> accept_of(arg)
    33 -> clocks_of(arg, gated)
    34 -> gated(job_class(arg), fn() { arm_job(arg) })
    35 -> gated(exchange_class(arg), fn() { arm_exchange(arg) })
    36 -> interrupt_of(arg, gated)
    _ -> gated(job_class(arg), fn() { arm_commit(arg) })
  }
}

/// The desk an argument byte names.
fn desk_of(arg: Int) -> Desk {
  // The bit after the daemon's picks it.
  case arg / 2 % 2 {
    0 -> Staffed
    _ -> Unstaffed
  }
}

/// A request to a name: mostly one, with the current record and a key.
fn ask_of(arg: Int) -> Op {
  // Two residues in eight give other evidence, and one gives no key.
  let #(evidence, keying) = case arg / 4 % 8 {
    5 -> #(Older, Keyed)
    6 -> #(Forged, Keyed)
    7 -> #(Current, Unkeyed)
    _ -> #(Current, Keyed)
  }

  // More than four at once is more than the sender runs at once. The
  // largest is one more than an unstaffed desk approves in a day. Each of
  // these arguments also means the current record and a key.
  let count = case arg / 4 {
    60 -> limits.max_auto_approvals + 1
    56 | 57 | 58 | 59 -> 6
    48 | 49 | 50 | 51 -> 2
    _ -> 1
  }

  Ask(party: party_of(arg), desk: desk_of(arg), evidence:, keying:, count:)
}

/// A decision from an index: three approvals for each refusal.
fn decision_of(index: Int) -> Decision {
  case index % 4 {
    0 | 1 -> ApproveNamed
    2 -> ApproveUnnamed
    _ -> Refusal
  }
}

/// A change to a published name. A removal is rare, because it ends every
/// request to the name.
fn change_of(arg: Int) -> Op {
  let party = party_of(arg)
  let desk = desk_of(arg)

  // Half of the changes move the mailbox's port.
  case arg / 4 % 8 {
    0 -> Unpublish(party:, desk:)
    1 | 2 | 3 -> Rotate(party:, desk:)
    _ -> Move(party:, desk:)
  }
}

/// An approval of a change, or two requests that race for one pin.
fn accept_of(arg: Int) -> Op {
  let party = party_of(arg)
  let desk = desk_of(arg)

  // Half of the arguments approve with what was shown last.
  case arg / 4 % 4 {
    0 | 1 -> AcceptChange(party:, desk:, copied: Newest)
    2 -> AcceptChange(party:, desk:, copied: Stale)
    _ -> Race(party:, desk:)
  }
}

/// A sleep, or a clock that is hours wrong.
fn clocks_of(arg: Int, gated: fn(FaultClass, fn() -> Op) -> Op) -> Op {
  // Sleeping is time that passes, and not a fault.
  case arg % 2 {
    0 -> Sleep(pick: arg / 2 % 4, offset: sleep_offset(arg / 8))
    _ -> gated(Skew, fn() { wide_skew(arg / 2) })
  }
}

/// How long after a deadline a sleep ends, from an index. The values sit on
/// both sides of every limit: the hour that a shorter retention takes off,
/// the deadline itself, and the day after which a redemption that reached
/// nobody is given up.
fn sleep_offset(index: Int) -> Int {
  case index % 10 {
    0 -> -3601
    1 -> -3599
    2 -> -130
    3 -> -2
    4 -> -1
    5 -> 0
    6 -> 1
    7 -> 60
    8 -> 3601
    _ -> 90_000
  }
}

/// A clock 90 or 150 minutes wrong, from an index. 90 minutes ahead is what
/// the shorter retention is for. 150 minutes is past the two hours that a
/// request allows for.
fn wide_skew(index: Int) -> Op {
  // A third of the arguments aim at each clock.
  let target = case index % 3 {
    0 -> Daemon(A)
    1 -> Daemon(B)
    _ -> Mailbox
  }

  // Each size is ahead for half of the arguments and behind for the rest.
  let seconds = case index / 3 % 4 {
    0 -> 5400
    1 -> -5400
    2 -> 9000
    _ -> -9000
  }

  SetSkew(target:, seconds:)
}

/// Every job the two sides of a published name ask of the engine. The index
/// of one is part of what a seed means, so a new one goes on the end, and
/// past 32 an argument byte no longer reaches all of them.
pub fn intro_job_kinds() -> List(engine.JobKind) {
  [
    engine.CreateName,
    engine.Names,
    engine.RotateName,
    engine.HandOutName,
    engine.RemoveName,
    engine.NameWork,
    engine.NameSettled,
    engine.CountOverlaps,
    engine.IntroQueues,
    engine.IntroIntake,
    engine.ReceiveIntro,
    engine.SweepIntros,
    engine.Intros,
    engine.ApproveIntro,
    engine.DeclineIntro,
    engine.ApprovedIntros,
    engine.IntroTicket,
    engine.RedeemIntro,
    engine.FailIntro,
    engine.EarlierIntroSend,
    engine.IntroPin,
    engine.StartIntroSend,
    engine.IntroSends,
    engine.SweepIntroSends,
    engine.OpenIntroSends,
    engine.IntroSendStep,
    engine.SealIntroSend,
    engine.BeginIntroAppend,
    engine.ReserveIntroProof,
    engine.MaySendIntro,
    engine.DeliverIntroSend,
    engine.NoteIntroTrouble,
  ]
}

/// The class of a job fault: the engine's, or the daemon's store's.
fn job_class(arg: Int) -> FaultClass {
  // The third bit picks it.
  case arg / 4 % 2 {
    0 -> Engine
    _ -> StoreDaemon
  }
}

/// A fault on one job, from its argument byte.
fn arm_job(arg: Int) -> Op {
  let kinds = intro_job_kinds()
  let kind =
    list.drop(kinds, arg / 8 % list.length(kinds))
    |> list.first
    |> unwrap_kind

  ArmJob(party: party_of(arg), kind:, fault: job_fault(arg))
}

/// What happens to a job, from its argument byte.
fn job_fault(arg: Int) -> JobFault {
  // The second and third bits pick one of four fates.
  case arg / 2 % 4 {
    0 -> JobFate(engine.ApplyThenFail)
    1 -> JobFate(engine.FailBeforeApply)
    2 -> JobStore(StoreAckLost)
    _ -> JobStore(StoreDown)
  }
}

/// The intro jobs that write. A lost answer to one of these is what a retry
/// must be safe against. They have an op of their own because they are less
/// than half of `intro_job_kinds`, and a fault on a read changes little.
fn commit_kinds() -> List(engine.JobKind) {
  [
    engine.StartIntroSend,
    engine.SealIntroSend,
    engine.BeginIntroAppend,
    engine.ReserveIntroProof,
    engine.DeliverIntroSend,
    engine.ReceiveIntro,
    engine.ApproveIntro,
    engine.DeclineIntro,
    engine.RedeemIntro,
    engine.FailIntro,
    engine.CreateName,
    engine.RotateName,
    engine.HandOutName,
    engine.NameSettled,
    engine.RemoveName,
  ]
}

/// A fault on one job that writes, from its argument byte. Its fate and its
/// class come from the same bits as `arm_job`'s.
fn arm_commit(arg: Int) -> Op {
  let kinds = commit_kinds()
  let kind =
    list.drop(kinds, arg / 8 % list.length(kinds))
    |> list.first
    |> unwrap_kind

  ArmJob(party: party_of(arg), kind:, fault: job_fault(arg))
}

/// Every fault on one kind of exchange, in the order the argument indexes.
fn exchange_faults() -> List(#(Exchange, ExchangeFault)) {
  let losses =
    list.flat_map(
      [Storing, KeyFetch, Posting, BlobFetch, Settling],
      fn(exchange) {
        [
          #(exchange, Lost(DropRequest)),
          #(exchange, Lost(LoseResponse)),
        ]
      },
    )

  // A thousand answers are more than any seed has, so these lies go on
  // until the heal ends them.
  let lies = [
    #(Posting, Lies(WrongReceipt, 2)),
    #(Posting, Lies(Refuse(protocol.BadAdmission), 1000)),
    #(Posting, Lies(Refuse(protocol.BadAdmission), 2)),
    #(Posting, Lies(Refuse(protocol.BadDeadline), 2)),
    #(Posting, Lies(Refuse(protocol.QuotaExceeded), 2)),
    #(Posting, Lies(Refuse(protocol.Conflict), 1)),
    #(Posting, Lies(Corrupt, 1)),
    #(Posting, Lies(Truncate, 1)),
    #(KeyFetch, Lies(AnotherKey, 2)),
    #(KeyFetch, Lies(Offers(TooHard), 3)),
    #(KeyFetch, Lies(Offers(TooEasy), 3)),
    #(KeyFetch, Lies(Offers(UnknownKinds), 3)),
    #(KeyFetch, Lies(Offers(WrongChallenge), 3)),
    #(KeyFetch, Lies(Refuse(protocol.Unauthorized), 2)),
    #(Storing, Lies(Refuse(protocol.BadDeadline), 2)),
    #(Storing, Lies(Refuse(protocol.Conflict), 1)),
    #(BlobFetch, Lies(Refuse(protocol.Unavailable), 1000)),
    #(BlobFetch, Lies(Refuse(protocol.Unauthorized), 2)),
    #(BlobFetch, Lies(Corrupt, 1)),
  ]

  list.append(losses, lies)
}

/// The exchange fault an argument byte picks.
fn exchange_fault(arg: Int) -> #(Exchange, ExchangeFault) {
  let faults = exchange_faults()
  let assert Ok(found) =
    list.drop(faults, arg / 2 % list.length(faults)) |> list.first
    as "the index is within the list"

  found
}

/// The class of the exchange fault an argument byte picks.
fn exchange_class(arg: Int) -> FaultClass {
  case exchange_fault(arg).1 {
    Lost(..) -> NetLoss
    Lies(..) -> Byzantine
  }
}

/// A fault on one kind of exchange, from its argument byte.
fn arm_exchange(arg: Int) -> Op {
  let #(exchange, fault) = exchange_fault(arg)
  ArmExchange(party: party_of(arg), exchange:, fault:)
}

/// The points at which a daemon can be interrupted: after each commit that
/// a request's progress depends on, on both sides, and on each answer.
fn points() -> List(Point) {
  [
    AfterJob(engine.StartIntroSend),
    AfterJob(engine.IntroSendStep),
    AfterJob(engine.SealIntroSend),
    AfterJob(engine.BeginIntroAppend),
    AfterJob(engine.ReserveIntroProof),
    AfterJob(engine.MaySendIntro),
    AfterJob(engine.DeliverIntroSend),
    AfterJob(engine.ReceiveIntro),
    AfterJob(engine.ApproveIntro),
    AfterJob(engine.IntroTicket),
    AfterJob(engine.RedeemIntro),
    AfterJob(engine.FailIntro),
    AfterJob(engine.CreateName),
    AfterJob(engine.RotateName),
    AfterJob(engine.NameSettled),
    AfterJob(engine.HandOutName),
    OnAnswer(Storing),
    OnAnswer(KeyFetch),
    OnAnswer(Posting),
    OnAnswer(BlobFetch),
    OnAnswer(Settling),
  ]
}

/// The points at which a deadline can come between a check and what the
/// check permits. Anywhere else, a sleep at a point does what a `Sleep`
/// between ops does. A mailbox does not serve an expired invitation, so a
/// daemon can only redeem one too late if the deadline comes once it has
/// the invitation. That point is the first.
fn deadline_points() -> List(Point) {
  [
    OnAnswer(BlobFetch),
    AfterJob(engine.BeginIntroAppend),
    AfterJob(engine.ReserveIntroProof),
    OnAnswer(KeyFetch),
    OnAnswer(Posting),
    AfterJob(engine.ApproveIntro),
    AfterJob(engine.IntroTicket),
  ]
}

/// The point that an argument byte picks from these.
fn point_of(points: List(Point), arg: Int) -> Point {
  let assert Ok(point) =
    list.drop(points, arg / 8 % list.length(points)) |> list.first
    as "the index is within the list"

  point
}

/// An interruption at a point, or the end of one intro process.
fn interrupt_of(arg: Int, gated: fn(FaultClass, fn() -> Op) -> Op) -> Op {
  let party = party_of(arg)

  // The top quarter of the arguments kills a process and the rest name a
  // point.
  case arg / 192 {
    0 -> {
      let at_deadline = point_of(deadline_points(), arg)

      // Half of these crash the daemon and half let the world sleep.
      case arg / 2 % 4 {
        0 | 1 ->
          gated(Restarts, fn() {
            Interrupt(party, point_of(points(), arg), Crash)
          })
        2 -> Interrupt(party, at_deadline, SleepUntil(0))
        _ -> Interrupt(party, at_deadline, SleepUntil(3601))
      }
    }

    _ ->
      gated(Kills, fn() {
        Kill(victim: case arg / 2 % 4 {
          0 -> KillNameKeeper(party:)
          1 -> KillRedeemer(party:)
          2 -> KillSolver(party:)
          _ -> KillIntroSender(party:)
        })
      })
  }
}

/// The honest stand-in for an op whose class is masked off.
fn honest(arg: Int) -> Op {
  // Half send, half let time pass, so a masked seed still makes progress.
  case arg % 2 {
    0 -> Send(party: party_of(arg / 2), contact: arg / 4 % 4, size: 0)
    _ -> Advance(ms: advance_ms(arg))
  }
}

/// The daemon an argument byte names.
fn party_of(arg: Int) -> Party {
  // The low bit picks the daemon.
  case arg % 2 {
    0 -> A
    _ -> B
  }
}

/// A close or a decline, rarely: three arguments in four send instead, so
/// a script does not end most of its relationships.
fn ending(arg: Int, party: Party, contact: Int) -> Op {
  // Only two of the eight argument residues end anything.
  case arg / 8 % 8 {
    0 -> End(party:, contact:, how: Close)
    1 -> End(party:, contact:, how: Decline)
    _ -> Send(party:, contact:, size: 0)
  }
}

/// How far an advance moves time: mostly short, sometimes past a long poll
/// or a backoff.
fn advance_ms(arg: Int) -> Int {
  // The top two bits choose the scale.
  case arg / 64 {
    0 -> 50 + arg % 64 * 10
    1 -> 1000 + arg % 64 * 100
    2 -> 5000 + arg % 64 * 500
    _ -> 30_000 + arg % 64 * 2000
  }
}

/// Which store class a store-fault argument aims at.
fn store_class(arg: Int) -> FaultClass {
  // One argument in three aims at the mailbox.
  case arg % 3 {
    2 -> StoreMailbox
    _ -> StoreDaemon
  }
}

/// A store fault from its argument byte.
fn arm_store(arg: Int) -> Op {
  // One argument in three aims at the mailbox's store.
  let target = case arg % 3 {
    0 -> Daemon(A)
    1 -> Daemon(B)
    _ -> Mailbox
  }

  // The next bit chooses an ambiguous commit or an outright failure.
  let fault = case arg / 3 % 2 {
    0 -> StoreAckLost
    _ -> StoreDown
  }

  ArmStore(target:, fault:, skip: arg / 6 % 4)
}

/// An engine fault from its argument byte.
fn arm_engine(arg: Int) -> Op {
  let kinds = job_kinds()
  let kind =
    list.drop(kinds, arg / 4 % list.length(kinds))
    |> list.first
    |> unwrap_kind

  // The second bit chooses whether the job runs before it fails.
  let fate = case arg / 2 % 2 {
    0 -> engine.ApplyThenFail
    _ -> engine.FailBeforeApply
  }

  ArmEngine(party: party_of(arg), kind:, fate:)
}

/// The kind a non-empty drop found; the list is never shorter than the
/// index taken modulo its length.
fn unwrap_kind(found: Result(engine.JobKind, Nil)) -> engine.JobKind {
  // The modulo keeps the index in range, so `Error` cannot happen.
  case found {
    Ok(kind) -> kind
    Error(Nil) -> engine.Send
  }
}

/// Every engine job kind an `ArmEngine` op picks by its argument, in
/// declaration order. The two spoken-code jobs are left out and reached
/// by their own op instead (`arm_code_engine`), so this list, and with it
/// every corpus seed's engine fault, is unchanged.
pub fn job_kinds() -> List(engine.JobKind) {
  [
    engine.Invite,
    engine.InvitationFile,
    engine.Accept,
    engine.Provisioned,
    engine.Approve,
    engine.Decline,
    engine.Close,
    engine.RaiseBudget,
    engine.Send,
    engine.Consume,
    engine.ExpireOffers,
    engine.Process,
    engine.Contacts,
    engine.Deliveries,
    engine.MessageState,
    engine.Audit,
    engine.LiveInboxes,
    engine.PendingInboxes,
    engine.DueOutbox,
    engine.RecordSend,
    engine.Unacked,
    engine.MarkAcked,
    engine.OutboxPending,
  ]
}

/// A stranger's intent from an index: half guess, half walk away.
fn intent_of(index: Int) -> Intent {
  case index % 2 {
    0 -> Guesses
    _ -> WalksAway
  }
}

/// An engine fault on one of the two jobs a spoken-code run asks of the
/// engine, from its argument byte. They have an op of their own because
/// `job_kinds` is indexed by the argument, so adding them there would have
/// changed which job every corpus seed's engine fault hits.
fn arm_code_engine(arg: Int) -> Op {
  // The second bit picks the job.
  let kind = case arg / 2 % 2 {
    0 -> engine.RendezvousFailures
    _ -> engine.ReserveRendezvousGuess
  }

  // The third bit: does the job run before it fails?
  let fate = case arg / 4 % 2 {
    0 -> engine.ApplyThenFail
    _ -> engine.FailBeforeApply
  }

  ArmEngine(party: party_of(arg), kind:, fate:)
}

/// A network loss from its argument byte.
fn arm_loss(arg: Int) -> Op {
  // The second bit picks which half of the exchange is lost.
  case arg / 2 % 2 {
    0 -> ArmLoss(party: party_of(arg), loss: DropRequest)
    _ -> ArmLoss(party: party_of(arg), loss: LoseResponse)
  }
}

/// A byzantine response from an index.
fn lie_of(index: Int) -> Lie {
  // Twelve lies: three framing faults, eight refusals, one wrong answer.
  case index % 12 {
    0 -> Truncate
    1 -> Corrupt
    2 -> BadStatus
    3 -> Refuse(protocol.Unauthorized)
    4 -> Refuse(protocol.Conflict)
    5 -> Refuse(protocol.QuotaExceeded)
    6 -> Refuse(protocol.TooLarge)
    7 -> Refuse(protocol.BadDeadline)
    8 -> Refuse(protocol.Malformed)
    9 -> Refuse(protocol.UnsupportedVersion)
    10 -> Refuse(protocol.Unavailable)
    _ -> WrongKind
  }
}

/// A clock skew from its argument byte: a daemon or the mailbox, ahead or
/// behind, by one second to ten minutes.
fn skew_of(arg: Int) -> Op {
  // A third of the arguments skew the mailbox, the rest a daemon.
  let target = case arg % 3 {
    0 -> Daemon(A)
    1 -> Daemon(B)
    _ -> Mailbox
  }

  // Four scales, from a second to ten minutes.
  let magnitude = case arg / 3 % 4 {
    0 -> 1
    1 -> 5
    2 -> 60
    _ -> 600
  }

  // Ahead or behind the true time.
  let sign = case arg / 12 % 2 {
    0 -> 1
    _ -> -1
  }

  SetSkew(target:, seconds: sign * magnitude)
}

/// A byzantine peer's message from an index.
fn forgery_of(index: Int) -> Forgery {
  // Four forgeries, evenly.
  case index % 4 {
    0 -> RepeatId
    1 -> StrayAccept
    2 -> StrayReject
    _ -> Garbage
  }
}

/// An input at or past a limit, from an index.
fn limit_of(index: Int) -> Limit {
  // Eleven limits, evenly.
  case index % 11 {
    0 -> DescriptionAt
    1 -> DescriptionPast
    2 -> AcceptDescriptionPast
    3 -> BudgetZero
    4 -> BudgetMax
    5 -> BudgetPast
    6 -> PayloadAt
    7 -> PayloadPast
    8 -> ContentTypeAt
    9 -> ContentTypePast
    _ -> RaiseHuge
  }
}

/// A kill target from its argument byte.
fn victim_of(arg: Int) -> Victim {
  let party = party_of(arg)

  // Six victims; the four daemon ones take the daemon from the low bit.
  case arg / 2 % 6 {
    0 -> KillEngine(party:)
    1 -> KillScheduler(party:)
    2 -> KillProvisioner(party:)
    3 -> KillFetchManager(party:)
    4 -> KillCoordinator
    _ -> KillNotifier
  }
}

/// The seed as lowercase hex, the form a failure is printed in.
///
/// ## Examples
///
/// ```gleam
/// seed.to_hex(<<1, 171>>)
/// // -> "01ab"
/// ```
pub fn to_hex(bytes: BitArray) -> String {
  bit_array.base16_encode(bytes) |> string.lowercase
}

/// A seed from hex, upper or lower case.
///
/// ## Examples
///
/// ```gleam
/// seed.from_hex("01ab")
/// // -> Ok(<<1, 171>>)
/// ```
pub fn from_hex(text: String) -> Result(BitArray, Nil) {
  bit_array.base16_decode(string.uppercase(text))
}

/// A short name for a party, used in labels and traces.
///
/// ## Examples
///
/// ```gleam
/// seed.party_name(seed.A)
/// // -> "a"
/// ```
pub fn party_name(party: Party) -> String {
  case party {
    A -> "a"
    B -> "b"
  }
}

/// The other daemon.
///
/// ## Examples
///
/// ```gleam
/// seed.other(seed.A)
/// // -> seed.B
/// ```
pub fn other(party: Party) -> Party {
  case party {
    A -> B
    B -> A
  }
}

/// What an exchange fault is armed under, and what a trace calls it.
///
/// ## Examples
///
/// ```gleam
/// seed.exchange_name(seed.Posting)
/// // -> "posting"
/// ```
pub fn exchange_name(exchange: Exchange) -> String {
  case exchange {
    Storing -> "storing"
    KeyFetch -> "key_fetch"
    Posting -> "posting"
    BlobFetch -> "blob_fetch"
    Settling -> "settling"
  }
}

/// The store fault as the daemon's and the mailbox's stores spell it.
///
/// ## Examples
///
/// ```gleam
/// seed.daemon_fate(seed.StoreAckLost)
/// // -> store.AckLost
/// ```
pub fn daemon_fate(fault: StoreFault) -> store.Fate {
  case fault {
    StoreDown -> store.Down
    StoreAckLost -> store.AckLost
  }
}
