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

import gleam/erlang/atom
import gleam/list
import gleam/string
import sim
import sim/seed

/// Double-runs one seed and returns the first run's violations as
/// `check: detail` lines, failing the test on any divergence.
fn replayed(hex: String) -> List(String) {
  let assert Ok(bytes) = seed.from_hex(hex)

  // A divergence is a harness failure whatever the seed found.
  case sim.double_run(bytes) {
    sim.Same(report) ->
      list.map(report.violations, fn(found) {
        found.check <> ": " <> found.detail
      })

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

pub fn every_regression_seed_still_finds_its_bug_test_() {
  timed(fn() {
    list.each(sim.regressions(), fn(entry) {
      let #(hex, check) = entry
      let found = replayed(hex)
      assert list.any(found, fn(line) { string.starts_with(line, check) })
    })
  })
}
