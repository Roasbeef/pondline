//// The deterministic simulation of the real shell: the entry points the
//// tests and campaigns share.
////
//// `sim/runner` plays one seed through two real daemon trees and a real
//// mailbox tree; this module adds the determinism check (every seed run
//// twice, snapshots compared whole) and the corpus.
////
//// ## Flow
////
//// 1. `double_run` runs a seed twice through `runner.run` and compares the
////    snapshots with `first_difference`.
//// 2. `corpus` and `intro_corpus` are the fixed seeds every test run
////    replays twice, and `regressions` the seeds that once failed.

import gleam/int
import gleam/list
import sim/runner.{type Report}
import sim/seed

/// What a double run found.
pub type Replayed {
  /// Both runs produced the same snapshot; the report of the first.
  Same(report: Report)

  /// The snapshots differ at `index`: the first run's line, then the
  /// second's.
  Diverged(index: Int, first: String, second: String)
}

/// Runs a seed twice and compares everything the runs left behind.
///
/// ## Examples
///
/// ```gleam
/// sim.double_run(<<0, 0, 0, 3, 0>>)
/// // -> Same(report)
/// ```
pub fn double_run(bytes: BitArray) -> Replayed {
  let options = runner.Options(verbose: runner.Quiet)
  let first = runner.run(bytes, options)
  let second = runner.run(bytes, options)

  // Equal snapshots are the whole claim; the first difference is the
  // place to start looking when they are not.
  case first.snapshot == second.snapshot {
    True -> Same(first)
    False -> first_difference(first.snapshot, second.snapshot, 0)
  }
}

/// The first line at which two snapshots differ.
fn first_difference(
  first: List(String),
  second: List(String),
  index: Int,
) -> Replayed {
  // A list that ends first differs at its end.
  case first, second {
    [x, ..xs], [y, ..ys] if x == y -> first_difference(xs, ys, index + 1)
    [x, ..], [y, ..] -> Diverged(index:, first: x, second: y)
    [x, ..], [] -> Diverged(index:, first: x, second: "<end>")
    [], [y, ..] -> Diverged(index:, first: "<end>", second: y)
    [], [] -> Diverged(index:, first: "<end>", second: "<end>")
  }
}

/// A one-line summary of a report: steps, virtual time, findings.
///
/// ## Examples
///
/// ```gleam
/// sim.summary(report)
/// // -> "812 events, 61000 ms, 0 violations, 0 excuses"
/// ```
pub fn summary(report: Report) -> String {
  int.to_string(report.steps)
  <> " events, "
  <> int.to_string(report.virtual_ms)
  <> " ms, "
  <> int.to_string(list.length(report.violations))
  <> " violations, "
  <> int.to_string(list.length(report.excuses))
  <> " excuses"
}

/// The fixed corpus, as hex: one honest pairing in each direction, then a
/// fault of one class at a time (the mask bit on, one or two armings, a
/// send behind each, time to recover). Every seed must pass with only the
/// excuses its class allows, and replay exactly.
///
/// ## Examples
///
/// ```gleam
/// list.length(sim.corpus())
/// // -> 29
/// ```
pub fn corpus() -> List(String) {
  [
    // honest, automatic approval.
    "0000000300085004010850000000010850020102000850",
    // honest, operator approval.
    "010000030008500401085005000850000000010850020102000850",
    // small budget: held, then raised.
    "020000030008500401085000000001085002010200085001100850070108500201",
    // daemon store: ack lost, then down.
    "00010003000850040108500000000108500201020008500a00000008500a0300000850000008c0",
    // mailbox store: ack lost, then down.
    "00020003000850040108500000000108500201020008500a02000008500a0500000850000008c0",
    // engine: send, record_send and process apply then fail.
    "00040003000850040108500000000108500201020008500b20000008500b4c000008500b2c000108c0",
    // network: a dropped request and a lost response.
    "00080003000850040108500000000108500201020008500c00000008500c02000008c0",
    // network delay.
    "00100003000850040108500000000108500201020008500110011108c0",
    // mailbox down, then up.
    "00200003000850040108500000000108500201020008500d00000008900d0008c0",
    // byzantine mailbox: truncated, corrupt, unauthorized.
    "00400003000850040108500000000108500201020008500e00000008500e03000108500e06000008c0",
    // small skews that stay within the deadline.
    "00800003000850040108500000000108500201020008500f020f0c0000000108c0",
    // byzantine peer: stray controls and garbage.
    "0000010300085004010850000000010850020102000850100210051006000008c0",
    // operator inputs at and past the limits.
    "000002030008500401085000000001085002010200085011001102110c110e111208c0",
    // daemon restarts.
    "0000040300085004010850000000010850020102000850120000001201000108c0",
    // kills: engine, coordinator, notifier.
    "000008030008500401085000000001085002010200085013000000130800010850130a08c0",
    // H1, fixed by ADR-008: daemon A's clock leads the mailbox by five
    // seconds. Its default deadline (now + retention) was refused as
    // BadDeadline and the row failed for good; the slack below the
    // mailbox's maximum now covers it.
    "00800003000850040108500000000108500201020008500f03000008c0",
    // H2, fixed by ADR-010: A, as an authenticated byzantine peer, repeats
    // a message id it already sent. B's commit failed on UNIQUE (contact,
    // message_id), the envelope was never acknowledged and every later one
    // on that queue waited behind it; the core now ignores the repeat and
    // records it as an incident.
    "00000103000850040108500000000108500201020008501000000008c0",
    // The P model's counterexample (ADR-010, addendum): the mailbox is
    // restored from a backup and serves envelopes B already acknowledged.
    // B answered each Repeat and never acknowledged it again, so its
    // fetcher spun on them and the mailbox held them until retention; a
    // repeat now marks its row unacknowledged and the next round names it.
    "00001003000850040108500000000108500201020008501400000008c0",
    // Spoken codes (ADR-016), from here on. Honest, automatic approval: A
    // reads a code out, B enters it, both end paired and a message
    // crosses each way.
    "00000015000850160108500850000000010850020102000850",
    // Honest under operator approval: B's code accept, then A approves.
    "010000150008501601085005000850000000010850020102000850",
    // One word misheard: confirmation fails and is counted on both sides,
    // and no contact is made.
    "0000001500085017010850085008c0",
    // A stranger claims first and guesses: the inviter counts the guess and
    // B's claim is refused at no cost.
    "000000150008501800085016010850085008c0",
    // A stranger claims and walks away: B's claim on the claimed slot is
    // refused, and the inviter's slot ends never claimed.
    "0000001500085018041601085008c0",
    // The cap: three misheard runs, then both daemons refuse new codes.
    "0000001500085017010850085015000850170108500850150008501701085008501500085015010850160108500850",
    // A restarted mid-run: the run is lost by design, counted as an excuse.
    "000004150008501200160108500850",
    // Network delay around a misheard run.
    "00100015000850170108500850085008c0",
    // A dropped request during an honest code run.
    "0008001500085016010c0508500850",
    // Found by this harness on the code before the reservation rule: A's
    // record of a misheard code's failed confirmation fails in the engine
    // before applying (`ReserveRendezvousGuess` armed `FailBeforeApply`),
    // and the guess went uncounted (`failure_counted`). Now the guess is
    // reserved before it is judged, and a refused reservation stalls the
    // run unjudged.
    "00040015000850190617010850085008c0",
    // Found the same way: two codes open at once at two failures, and a
    // stranger guessing at each. Each run had passed the count before
    // either recorded, so A held four guesses (`guess_bound`). Now the
    // reservation counts and inserts under one write lock, and the second
    // guess is refused unjudged.
    "000000150008501701085008501500085017010850085015000850150008501800085018010850085008c0",
  ]
}

/// The fixed seeds of requests to published names (ADR-017), as hex, with
/// the same rules as `corpus`. Each one reaches states and faults that the
/// others do not. `corpus_test` also requires each group of them to cover
/// what it is for.
///
/// ## Examples
///
/// ```gleam
/// list.length(sim.intro_corpus())
/// // -> 30
/// ```
pub fn intro_corpus() -> List(String) {
  [
    // Honest: A publishes a staffed name, B asks for pairing, A approves and
    // names the contact, and a message crosses each way.
    "0000001a0008501b0108501d000850000000010850020102000850",

    // The same, but B's operator must approve A's `Hello`, and A names
    // nothing.
    "0100001a0008501b0108501d10085005010850000000010850020102000850",

    // Seventeen requests to an unstaffed name. It approves sixteen, and the
    // last waits for its operator.
    "0000001a0208501bf308901d0008501d180850",

    // A changed record. It is refused without an approval, and again with
    // the identifier of an earlier change. It is approved with its own. An
    // identifier that nothing needs, a forged chain, an older record and a
    // repeat without a key are refused as well.
    "0000001a0008501b0108501f101b011f04085020012001085020091b191b151b1d1d060850",

    // Two requests race for one pin, both at first contact and when one of
    // them has an approval.
    "0000001a0008501f10200d0850200d1f10200d1b01200d08501d060850",

    // A name is removed with a request pending and created again. Its new
    // queue is a change to approve.
    "0000001a0008501b0108501f0008501a0008501b01200108501d181d000850",

    // The answers to a stored invitation, a key fetch, an append, a fetched
    // invitation and an acknowledgement are lost, the first three while six
    // requests are being sent.
    "0008001a00085023032307230b23121be10850230e1d060850",

    // The same exchanges never reach the mailbox.
    "0008001a00085023012305230923101be10850230c1d060850",

    // A lying mailbox: wrong receipts, another key, each kind of bad offer,
    // and refusals of the deadline, the request and the invitation.
    "0040001a00085023151b01085023251b01085023271b01085023291b010850232b1b010850232d1b010850231b1b010850231f1b01085023361d060890",

    // Every append is answered `BadAdmission`, and the requester restarts
    // nine times. The eighth proof is the last.
    "0040041a00085023171b0108101201081012010810120108101201081012010810120108101201081012010810120108501d000850",

    // The same lie without a restart, and then the deadline. The request is
    // unconfirmed.
    "0040001a00085023171b0108c0213808c0",

    // Each job that changes the requester's state fails before or after it
    // applied.
    "0004001a00085025011b01085025091b01085025111b01085025191b01085025211b01085025031b010850250b1b01085025131b01085025231b0108501d060850",

    // The same for the named party, with its name's record and its
    // redemption among the jobs.
    "00040025601a00085025281b010850252a1b01085025301d00085025321d0008501b01085025401d0008501b01085025421d000850",

    // The transactions of those jobs fail before they write or after they
    // commit. The first is the one that pins the name.
    "000100256e1a00089025051b01085025071b010850250d1b01085025171b01085025251b010850252c1b01085025361d00085025441d00085025461d000850",

    // The requester crashes after each of its seven steps, and on each
    // answer.
    "0000041a00085024011b01085024091b01085024111b01085024191b01085024211b01085024291b01085024311b01085024811b01085024891b01085024911b0108501d060850",

    // The named party crashes after it stores, approves, reads the ticket
    // and redeems, on the answers to its acknowledgement and its fetch, and
    // while a name is being published or rotated.
    "00000424701a00089024381b01085024a01b01085024401d00085024481d0008501b01085024981d0008501b01085024501d00085024681f040850",

    // Each of the four intro processes is killed, and its supervisor
    // restarts it.
    "0000081a0024c008501b0124c7085024c51b0108501d0624c20850",

    // The mailbox is down while a request is sent, and again while one is
    // redeemed.
    "0020001a0008500d001b0108500d0008900d001d0008500d000850",

    // The deadline comes while the mailbox is down, so the request expires
    // with nothing sent.
    "0020001a0008500d001b010850213808c00d000850",

    // The world sleeps until the deadline right after an append is
    // permitted, on the answer to a key fetch, and on the answer to an
    // append.
    "0000001a000850240d1b010850241d1b01085024251b0108c0",

    // An approved request's invitation cannot be fetched, and its deadline
    // passes. The sweep leaves it alone, and it fails when the mailbox
    // answers.
    "0040001a00085023341b0108501d0008c0213008c01b010850213808c0",

    // The world sleeps past the deadline after the ticket is read, after an
    // approval, and once the invitation has come. None of the three requests
    // is redeemed.
    "0000001a0008501b01085024361d0008501b010850242e1d0008501b01085024061d0008c0",

    // One request is approved and redeemed at its deadline, and its `Hello`
    // comes too late (`invitation_over`). A second later, the next one
    // cannot be approved.
    "0000001a0008501b01085021281d0008501b01085021301d000850",

    // The requester's clock is 90 minutes fast, so only the shorter
    // retention is accepted.
    "0080001a00085021031b0108501d0008c0",

    // It is 150 minutes fast, so the request has to wait (`intro_too_far`).
    "0080001a000850210f1b0108c0",

    // The named party's clock is 150 minutes slow, so it drops the request
    // as too far ahead (`intro_untimely`).
    "0080001a00085021131b0108c0",

    // The mailbox is restored and serves requests again that were
    // acknowledged, before and after one is approved.
    "0000101a0008501b010850140008501d000850140008c0",

    // Seven requests under network delay, one of them approved and redeemed
    // before the other six are sent.
    "0010001a0008501b0108501d0008501be108501d0608c0",

    // The named party's `Hello` arrives and is answered. The record of its
    // append is lost, and its deadline passes before the retry, so the row
    // says that it failed (`failed_after_arrival`).
    "0004001a0008501b0108500b4e1d0021380850",

    // Seventeen requests wait for the mailbox and then start together, with
    // restarts in between. Several attempts start in one step. Only their
    // names keep their order from being the BEAM's (`runner.task_tag`).
    "0020041a0208500d001bf308501201120108500d0008500850",
  ]
}

/// Seeds that found a production bug, with the check each must keep
/// failing until the fix lands (the plan makes the fixes after the harness
/// finds them blind, so the recall table can count them). Each is minimal:
/// the honest corpus pairing, one fault, one send. A fixed bug's seed moves
/// to `corpus`, where it must pass.
///
/// ## Examples
///
/// ```gleam
/// sim.regressions()
/// // -> []
/// ```
pub fn regressions() -> List(#(String, String)) {
  []
}

/// Both corpora decoded, skipping anything that is not hex.
///
/// ## Examples
///
/// ```gleam
/// sim.corpus_seeds()
/// ```
pub fn corpus_seeds() -> List(BitArray) {
  list.append(corpus(), intro_corpus()) |> list.filter_map(seed.from_hex)
}
