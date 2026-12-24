//// The fixed corpus and the regression seeds, each run twice: the two
//// snapshots (both daemons' and the mailbox's tables, the event trace, the
//// network trace, every op's outcome, the daemons' log lines) must be
//// identical, and the findings must be what the seed is recorded to find.
////
//// Each slice is an EUnit generator (`_test_`) carrying its own timeout.
//// gleeunit gives a plain test fifty seconds, and a slice of whole runs
//// needs that much on a machine also running model checkers, where it
//// timed out inside `ffi_vm.quiesce` with nothing wrong. The bound stays,
//// so a run that truly hangs still fails.

import gleam/dict
import gleam/erlang/atom
import gleam/int
import gleam/list
import gleam/string
import sim
import sim/runner
import sim/seed

/// Double-runs one seed and returns the first run's violations as
/// `check: detail` lines, failing the test on any divergence.
fn replayed(hex: String) -> List(String) {
  findings(reported(hex))
}

/// A report's violations as lines.
fn findings(report: runner.Report) -> List(String) {
  list.map(report.violations, fn(found) { found.check <> ": " <> found.detail })
}

/// Double-runs one seed and returns the first run's report, failing the
/// test on any divergence.
fn reported(hex: String) -> runner.Report {
  let assert Ok(bytes) = seed.from_hex(hex)

  // A divergence is a harness failure whatever the seed found.
  case sim.double_run(bytes) {
    sim.Same(report) -> report

    sim.Diverged(index:, first:, second:) ->
      panic as string.join(
          ["diverged at", string.inspect(index), first, "/", second],
          " ",
        )
  }
}

/// How long one slice may take, in seconds, before gleeunit scales every
/// EUnit timeout by ten: ten minutes, against the fifty seconds a plain
/// test gets.
const slice_timeout_seconds = 60

/// A slice as an EUnit test with its own timeout: `{timeout, Seconds, Fun}`,
/// which EUnit runs from a `_test_` generator.
fn timed(body: fn() -> Nil) -> #(atom.Atom, Int, fn() -> Nil) {
  #(atom.create("timeout"), slice_timeout_seconds, body)
}

fn assert_corpus_slice(offset: Int, count: Int) {
  sim.corpus()
  |> list.drop(offset)
  |> list.take(count)
  |> list.each(fn(hex) {
    let found = replayed(hex)
    assert found == []
  })
}

pub fn corpus_slice_1_replays_exactly_and_passes_test_() {
  timed(fn() { assert_corpus_slice(0, 5) })
}

pub fn corpus_slice_2_replays_exactly_and_passes_test_() {
  timed(fn() { assert_corpus_slice(5, 5) })
}

pub fn corpus_slice_3_replays_exactly_and_passes_test_() {
  timed(fn() { assert_corpus_slice(10, 4) })
}

pub fn corpus_slice_4_replays_exactly_and_passes_test_() {
  timed(fn() { assert_corpus_slice(14, 4) })
}

/// The spoken-code seeds (ADR-016): the honest pairings and a misheard
/// word.
pub fn corpus_slice_5_replays_exactly_and_passes_test_() {
  timed(fn() { assert_corpus_slice(18, 3) })
}

/// The two strangers and the cap.
pub fn corpus_slice_6_replays_exactly_and_passes_test_() {
  timed(fn() { assert_corpus_slice(21, 3) })
}

/// Code runs met by a restart, network delay and a dropped request.
pub fn corpus_slice_7_replays_exactly_and_passes_test_() {
  timed(fn() { assert_corpus_slice(24, 3) })
}

/// The counting rule's two findings, fixed.
pub fn corpus_slice_8_replays_exactly_and_passes_test_() {
  timed(fn() {
    let rest = list.length(sim.corpus()) - 27
    assert rest > 0
    assert_corpus_slice(27, rest)
  })
}

/// Double-runs some of the published-name seeds (ADR-017). Each must pass,
/// and together they must cover everything in `required`. A seed that stops
/// reaching what it is for then fails, although nothing it checks broke.
fn assert_intro_slice(offset: Int, count: Int, required: List(String)) {
  let reports =
    sim.intro_corpus()
    |> list.drop(offset)
    |> list.take(count)
    |> list.map(reported)
  let broken = list.flat_map(reports, findings)
  assert broken == []

  let covered =
    list.fold(reports, dict.new(), fn(acc, report) {
      dict.combine(acc, report.coverage, int.add)
    })
  let missing = list.filter(required, fn(what) { !dict.has_key(covered, what) })
  assert missing == []
}

/// Pairing by name, both kinds of approval, pins, races and a removed name.
pub fn intro_slice_1_replays_exactly_and_covers_its_part_test_() {
  timed(fn() {
    assert_intro_slice(0, 6, [
      "send committed", "send preparing>sealed", "send sealed>sending",
      "send sending>delivered", "send delivered>connected",
      "request stored pending", "request stored approved",
      "request pending>approved", "request pending>declined",
      "request approved>redeemed", "wire storing", "wire key_fetch",
      "wire posting unpaid", "wire posting paid", "wire posting whole",
      "wire blob_fetch", "ack stored", "receipt reached", "proof started",
      "Ask answered Saved", "Ask answered Shown", "Ask answered NotResolved",
      "AcceptChange answered Shown", "AcceptChange answered Saved",
      "Race answered Saved", "Race answered Shown", "duty finish",
    ])
  })
}

/// Lost and dropped exchanges, and a lying mailbox.
pub fn intro_slice_2_replays_exactly_and_covers_its_part_test_() {
  timed(fn() {
    let exchanges = [
      seed.Storing,
      seed.KeyFetch,
      seed.Posting,
      seed.BlobFetch,
      seed.Settling,
    ]
    let losses =
      list.flat_map(exchanges, fn(exchange) {
        let name = seed.exchange_name(exchange)
        ["lost " <> name, "dropped " <> name]
      })

    assert_intro_slice(
      6,
      5,
      list.append(losses, [
        "lied posting WrongReceipt", "lied posting Refuse(BadAdmission)",
        "lied posting Refuse(BadDeadline)", "lied posting Refuse(Conflict)",
        "lied key_fetch AnotherKey", "lied key_fetch Offers(TooHard)",
        "lied key_fetch Offers(TooEasy)", "lied key_fetch Offers(UnknownKinds)",
        "lied key_fetch Offers(WrongChallenge)",
        "lied blob_fetch Refuse(Unauthorized)", "trouble wrong_receipt",
        "trouble another_key", "trouble difficulty_refused:29",
        "trouble difficulty_refused:15", "trouble no_usable_postage:7",
        "trouble postage_refused", "trouble proofs_spent",
        "trouble request_conflict", "trouble mailbox_unavailable",
        "trouble home_unavailable", "send sending>unconfirmed",
      ]),
    )
  })
}

/// Engine and store faults in the jobs that write.
pub fn intro_slice_3_replays_exactly_and_covers_its_part_test_() {
  timed(fn() {
    assert_intro_slice(11, 3, [
      "engine fault in start_intro_send", "engine fault in seal_intro_send",
      "engine fault in begin_intro_append",
      "engine fault in reserve_intro_proof",
      "engine fault in deliver_intro_send", "engine fault in receive_intro",
      "engine fault in approve_intro", "engine fault in redeem_intro",
      "engine fault in hand_out_name", "store fault in start_intro_send",
      "store fault in seal_intro_send", "store fault in begin_intro_append",
      "store fault in deliver_intro_send", "store fault in receive_intro",
      "store fault in approve_intro", "store fault in redeem_intro",
      "store fault in name_settled", "Ask answered SavedBefore",
    ])
  })
}

/// Crashes in the middle of an attempt, kills, and the mailbox down.
pub fn intro_slice_4_replays_exactly_and_covers_its_part_test_() {
  timed(fn() {
    assert_intro_slice(14, 4, [
      "crashed at a point", "op Kill", "op ToggleMailbox",
      "request approved>redeemed", "send delivered>connected",
    ])
  })
}

/// Deadlines and clocks, a restored mailbox and network delay.
pub fn intro_slice_5_replays_exactly_and_covers_its_part_test_() {
  timed(fn() {
    let rest = list.length(sim.intro_corpus()) - 18
    assert rest > 0

    assert_intro_slice(18, rest, [
      "slept", "slept at a point", "send preparing>expired",
      "send sealed>expired", "send sending>unconfirmed",
      "request pending>expired and deleted", "request approved>failed",
      "lied blob_fetch Refuse(Unavailable)", "ack unstored TooEarly",
      "trouble deadline_refused", "wire posting shorter", "op RestoreMailbox",
      "duty end",
    ])
  })
}

pub fn every_regression_seed_still_finds_its_bug_test_() {
  timed(fn() {
    list.each(sim.regressions(), fn(entry) {
      let #(hex, check) = entry
      let found = replayed(hex)
      assert list.any(found, fn(line) { string.starts_with(line, check) })
    })
  })
}
