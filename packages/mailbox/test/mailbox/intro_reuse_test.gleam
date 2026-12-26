//// One proof of work admits one append (ADR-017), whatever happens to the
//// envelope, the process or the clock after it.
////
//// Each test spends a proof once and then tries it again. What it counts is
//// `intro_support.inserted`, the number of envelopes ever inserted, which a
//// second insert raises even if one of the two has since been deleted. The
//// scenario tests each cover one way around admission. The property at the
//// end mixes all of them in random sequences, with a reference for what the
//// retries should be answered.

import core/envelope
import core/id
import core/intro_pow
import core/limits
import core/mailbox/protocol
import core/time.{type Instant, Instant}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import mailbox/intro_support.{
  ack, admit, append, count, inserted, named, qa, receipt, request, unfamiliar,
  with_intro,
}
import mailbox/service
import mailbox/store.{type Store}
import mailbox/support.{cap, eid, now}
import primitives
import qcheck
import sqlight

const quota = protocol.Refused(protocol.QuotaExceeded)

const conflict = protocol.Refused(protocol.Conflict)

const bad_admission = protocol.Refused(protocol.BadAdmission)

fn later(seconds: Int) -> Instant {
  time.add(now, seconds)
}

fn sweep(db: Store, at: Instant) -> Nil {
  let assert Ok(_) = service.sweep(db, at)
  Nil
}

// ------------------------------------------------------------- one proof

/// A retry is answered the first receipt again, stores nothing and takes
/// none of the hour's sixty, even with another deadline, a bad one, another
/// nonce, or when the challenge has expired and the queue is full.
pub fn an_immediate_retry_is_the_first_append_test() {
  use db, path <- with_intro
  let nonce = intro_support.prove(db, now, qa(), 1)
  let first = append(db, now, request(1, later(7200), nonce))
  assert first == receipt(qa(), 1, later(7200))

  assert append(db, now, request(1, later(7200), nonce)) == first
  assert append(db, now, request(1, later(9999), nonce)) == first
  assert append(db, now, request(1, now, nonce)) == first
  assert append(db, now, request(1, Instant(0), <<>>)) == first
  assert append(db, later(1200), request(1, later(7200), nonce)) == first

  intro_support.admitted_rows(db, qa(), now, 59)
  intro_support.pending(db, qa(), 256, later(7200))
  assert append(db, now, request(2, later(60), <<0:64>>)) == quota
  assert append(db, later(1200), request(1, now, <<0:64>>)) == first
  assert append(db, now, unfamiliar(1, now)) == first

  assert inserted(path) == 1 + 256
  assert store.intro_admissions(db, qa(), now) == Ok(60)
}

/// A known request gets its first receipt again even with an admission of
/// an unknown kind, from each of the three records that can know it: the
/// envelope, its tombstone, and the admission row alone. Once none does,
/// that admission is refused.
pub fn a_known_request_needs_no_known_admission_test() {
  use db, path <- with_intro
  let first = admit(db, now, qa(), 1, later(60))
  let retry = fn(at) { append(db, at, unfamiliar(1, time.add(at, 60))) }

  assert retry(now) == first
  assert ack(db, now, qa(), [named(1)]) == protocol.Acked
  assert retry(now) == first
  sweep(db, later(61))
  assert count(path, "SELECT count(*) FROM tombstones") == 0
  assert retry(later(61)) == first

  assert retry(later(limits.intro_window_seconds)) == bad_admission
  assert inserted(path) == 1
}

/// After an acknowledgment, a retry is answered the same receipt and the
/// envelope does not come back.
pub fn a_proof_is_not_spent_again_after_an_acknowledgment_test() {
  use db, path <- with_intro
  let nonce = intro_support.prove(db, now, qa(), 1)
  let first = append(db, now, request(1, later(60), nonce))
  assert ack(db, now, qa(), [named(1)]) == protocol.Acked

  assert append(db, now, request(1, later(60), nonce)) == first
  assert append(db, now, request(1, later(90), nonce)) == first
  assert intro_support.fetch(db, now, qa()) == protocol.Batch([])
  assert inserted(path) == 1

  // Once its deadline passes and it is swept, the tombstone goes too, and
  // only the admission row still knows the request.
  sweep(db, later(61))
  assert count(path, "SELECT count(*) FROM tombstones") == 0
  assert append(db, later(61), request(1, later(120), nonce)) == first
  assert inserted(path) == 1
}

/// A short deadline does not let a proof be spent again once the envelope
/// has expired, before a sweep or after one, even though its challenge is
/// still accepted. The receipt still names the first deadline.
pub fn a_proof_is_not_spent_again_after_its_envelope_expires_test() {
  use db, path <- with_intro
  let nonce = intro_support.prove(db, now, qa(), 1)
  let first = append(db, now, request(1, later(1), nonce))

  assert append(db, later(2), request(1, later(60), nonce)) == first
  assert inserted(path) == 1

  sweep(db, later(2))
  assert count(path, "SELECT count(*) FROM envelopes") == 0
  assert append(db, later(2), request(1, later(60), nonce)) == first
  assert append(db, later(799), request(1, later(900), nonce)) == first
  assert inserted(path) == 1

  // The proof was still good all this time: it fails for a new request only
  // because it is for this one.
  assert append(db, later(2), request(2, later(60), nonce)) == bad_admission
}

/// The admission row is on disk, so a restart does not forget it.
pub fn a_proof_is_not_spent_again_after_a_restart_test() {
  let path = support.fresh_path()
  let assert Ok(db) = store.open(path)
  let _ = intro_support.populate(db, path)
  let nonce = intro_support.prove(db, now, qa(), 1)
  let first = append(db, now, request(1, later(1), nonce))
  sweep(db, later(2))
  let assert Ok(Nil) = store.close(db)

  let assert Ok(db) = store.open(path)
  assert append(db, later(2), request(1, later(60), nonce)) == first
  assert inserted(path) == 1

  let assert Ok(Nil) = store.close(db)
  support.remove_files(path)
}

/// A request is stored only under the identifier its digest gives. Nothing
/// in an `IntroAppend` names another, and the ordinary `Append`, which
/// names one, cannot write to the queue.
pub fn a_request_has_one_identifier_test() {
  use db, path <- with_intro
  let nonce = intro_support.prove(db, now, qa(), 1)
  let _ = append(db, now, request(1, later(60), nonce))

  let assert Ok(padded) = envelope.pad(intro_support.bytes_of(1))
  list.each([eid(1), named(1)], fn(envelope) {
    assert intro_support.serve(
        db,
        now,
        protocol.Append(
          queue: qa(),
          append: cap(73),
          envelope:,
          retention_deadline: later(60),
          ciphertext: padded,
        ),
      )
      == protocol.Refused(protocol.Unauthorized)
  })

  let assert protocol.Batch([stored]) = intro_support.fetch(db, now, qa())
  let assert <<half:bytes-size(16), _:bytes>> =
    primitives.sha256(intro_support.bytes_of(1))
  assert id.to_bytes(stored.envelope) == half
  assert inserted(path) == 1
}

/// A request whose identifier is taken by another digest is a conflict,
/// whichever of the three records holds it: the stored envelope, its
/// tombstone, or the admission row alone. Two requests that share half a
/// digest cannot be made, so each record is written by hand.
pub fn another_digest_under_the_identifier_is_a_conflict_test() {
  use db, path <- with_intro
  let asked = request(1, now, <<>>)
  let written = fn(step) {
    let assert Ok(_) = store.transaction(db, step)
    Nil
  }

  written(fn() {
    store.put_envelope(db, qa(), named(1), <<9:256>>, later(60), <<0:32>>)
  })
  assert append(db, now, asked) == conflict

  // Its acknowledgment leaves a tombstone with the same digest.
  assert ack(db, now, qa(), [named(1)]) == protocol.Acked
  assert count(path, "SELECT count(*) FROM envelopes") == 0
  assert append(db, now, asked) == conflict

  intro_support.forget(path, qa(), 1)
  assert append(db, now, asked) == protocol.Refused(protocol.BadDeadline)
  written(fn() {
    store.put_intro_admission(
      db,
      qa(),
      named(1),
      store.IntroAdmission(digest: <<9:256>>, deadline: now),
      now,
    )
  })
  assert append(db, now, asked) == conflict
}

// ------------------------------------------------------------- the window

/// An admission row is kept through every acknowledgment and sweep inside
/// its window. The first append admitted after the window replaces it
/// without a sweep. The old proof has expired by then, so admitting the
/// same request again takes a fresh one.
pub fn a_row_goes_only_after_its_window_and_without_a_sweep_test() {
  use db, path <- with_intro
  let window = limits.intro_window_seconds
  let nonce = intro_support.prove(db, now, qa(), 1)
  let first = append(db, now, request(1, later(1), nonce))

  // The envelope is swept, and a sweep in the last second of the window
  // keeps the row.
  sweep(db, later(window - 1))
  assert count(path, "SELECT count(*) FROM envelopes") == 0
  assert count(path, "SELECT count(*) FROM intro_admissions") == 1
  let deadline = later(window + 60)
  assert append(db, later(window - 1), request(1, deadline, nonce)) == first

  // At the window's end the row is still there, and is no longer read.
  assert append(db, later(window), request(1, deadline, nonce)) == bad_admission
  assert count(path, "SELECT count(*) FROM intro_admissions") == 1
  assert admit(db, later(window), qa(), 1, deadline)
    == receipt(qa(), 1, deadline)
  assert count(path, "SELECT count(*) FROM intro_admissions") == 1
  assert inserted(path) == 2
}

/// A sweep removes rows outside the window in queues nobody appends to. It
/// keeps those inside, and at the window's end it removes them.
pub fn a_sweep_removes_rows_outside_the_window_test() {
  use db, path <- with_intro
  let window = limits.intro_window_seconds
  intro_support.admitted_rows(db, qa(), now, 3)
  intro_support.admitted_rows(db, intro_support.qb(), later(1), 2)
  let rows = fn() { count(path, "SELECT count(*) FROM intro_admissions") }

  sweep(db, later(window - 1))
  assert rows() == 5
  sweep(db, later(window))
  assert rows() == 2
  sweep(db, later(window + 1))
  assert rows() == 0
}

/// An acknowledged request's tombstone outlives its admission row when its
/// deadline is longer than the window, and still answers the first receipt,
/// to a fresh proof as well.
pub fn a_tombstone_answers_after_the_window_test() {
  use db, path <- with_intro
  let late = later(limits.intro_window_seconds + 10)
  let first = admit(db, now, qa(), 1, later(86_400))
  assert ack(db, now, qa(), [named(1)]) == protocol.Acked
  sweep(db, late)
  assert count(path, "SELECT count(*) FROM intro_admissions") == 0

  assert admit(db, late, qa(), 1, later(90_000)) == first
  assert inserted(path) == 1
}

// -------------------------------------------------------------- the clock

/// A clock set back does not bring a spent proof back: the row's age only
/// gets smaller, and the row still answers.
pub fn a_clock_set_back_does_not_respend_a_proof_test() {
  use db, path <- with_intro
  let nonce = intro_support.prove(db, now, qa(), 1)
  let first = append(db, now, request(1, later(1), nonce))
  sweep(db, later(2))

  list.each([0, -400, -3600, -100_000, -2_000_000], fn(shift) {
    assert append(db, later(shift), request(1, later(60), nonce)) == first
  })
  assert inserted(path) == 1
}

/// A clock that jumps ahead, deletes rows and is then set back is the case
/// age alone cannot answer. The old challenge would be current again, and
/// the row that remembers its proof is gone. The floor keeps intro time
/// past it, so neither the spent proof nor an unspent one of the same age
/// is admitted.
pub fn a_clock_that_jumps_and_returns_does_not_respend_a_proof_test() {
  use db, path <- with_intro
  let window = limits.intro_window_seconds
  let nonce = intro_support.prove(db, now, qa(), 1)
  let unspent = intro_support.prove(db, now, qa(), 2)
  let first = append(db, now, request(1, later(1), nonce))
  assert first == receipt(qa(), 1, later(1))

  // The jump is far ahead, and the sweep during it deletes the row.
  sweep(db, later(1_000_000_000))
  assert count(path, "SELECT count(*) FROM intro_admissions") == 0

  list.each([0, 1, 600, -600, -100_000], fn(shift) {
    let asked = later(shift)
    let deadline = time.add(asked, 60)
    assert append(db, asked, request(1, deadline, nonce)) == bad_admission
    assert append(db, asked, request(2, deadline, unspent)) == bad_admission
  })
  assert inserted(path) == 1

  // The floor is where the deleted row left the window, not where the clock
  // was, so the queue still works: its challenge is the floor's until the
  // clock passes it, and the clock's own again after that.
  let assert Ok(Some(state)) = store.intro_state(db)
  assert state.time_floor == later(window)
  let expected = fn(at) {
    intro_pow.challenge(
      primitives.hmac_sha256,
      state.mailbox_secret,
      qa(),
      intro_pow.epoch(at),
    )
  }
  assert intro_support.challenge(db, now, qa()) == expected(later(window))
  assert intro_support.challenge(db, later(2 * window), qa())
    == expected(later(2 * window))
  assert admit(db, now, qa(), 2, later(60)) == receipt(qa(), 2, later(60))
}

/// An append that purges during the jump sets the same floor as a sweep
/// does, in the transaction that deletes the rows.
pub fn an_append_during_the_jump_sets_the_floor_too_test() {
  use db, path <- with_intro
  let ahead = later(50_000)
  let nonce = intro_support.prove(db, now, qa(), 1)
  let _ = append(db, now, request(1, later(1), nonce))
  let _ = admit(db, ahead, intro_support.qb(), 5, time.add(ahead, 60))
  sweep(db, later(2))
  let assert Ok(Some(state)) = store.intro_state(db)
  assert state.time_floor == later(limits.intro_window_seconds)

  assert append(db, later(2), request(1, later(60), nonce)) == bad_admission
  assert inserted(path) == 2
}

/// A clock set back never lifts the hourly rate. It brings back rows that
/// had left the window, and after a purge intro time stays at the floor and
/// keeps counting what was admitted there.
pub fn a_clock_set_back_does_not_lift_the_rate_test() {
  use db, _ <- with_intro
  let at = fn(shift, n) { admit(db, later(shift), qa(), n, later(shift + 60)) }
  intro_support.admitted_rows(db, qa(), now, 60)

  list.each([0, -1, -3599, -3600, -100_000], fn(shift) {
    assert at(shift, 1) == quota
  })

  // The rows left the window an hour on, so they do not count there. Back
  // before that, they do again, because nothing deleted them.
  let hour = limits.intro_window_seconds
  assert store.intro_admissions(db, qa(), later(hour)) == Ok(0)
  assert at(0, 1) == quota

  // After a purge and a return, sixty more are admitted at the floor, and
  // then no more at any earlier time.
  sweep(db, later(9 * hour))
  intro_support.admitted_rows(db, qa(), later(hour), 59)
  assert at(0, 1) == receipt(qa(), 1, later(60))
  list.each([0, -hour, hour, 2 * hour - 1], fn(shift) {
    assert at(shift, 2) == quota
  })
  assert at(2 * hour, 2) == receipt(qa(), 2, later(2 * hour + 60))
}

// ---------------------------------------------------------- a known gap

/// Deleting a queue deletes its admission rows, and the challenge is a
/// function of the secret, the identifier and the epoch, which a new queue
/// under the same identifier shares. So a spent proof works once more there
/// while its epoch is accepted. It takes the admin capability to delete the
/// queue and an unspent unit of a grant to create it again, so a stranger
/// cannot use this. It is recorded here so that a change to it is noticed.
pub fn a_recreated_queue_accepts_a_spent_proof_test() {
  use db, path, provision <- intro_support.with_ordinary
  let nonce = intro_support.prove(db, now, qa(), 1)
  let _ = append(db, now, request(1, later(60), nonce))

  assert intro_support.serve(
      db,
      now,
      protocol.DeleteQueue(queue: qa(), admin: cap(73)),
    )
    == protocol.QueueDeleted
  assert intro_support.create(db, provision, qa())
    == protocol.QueueCreated(qa())
  let _ =
    intro_support.put_keys(
      db,
      qa(),
      protocol.IntroKeys(current: intro_support.key(1), previous: None),
    )
  intro_support.set_difficulty(path, qa(), limits.min_intro_pow_bits)

  assert append(db, now, request(1, later(90), nonce))
    == receipt(qa(), 1, later(90))
  assert inserted(path) == 2
}

// ---------------------------------------------------------------- wake-ups

/// Only the append that stores a request wakes the queue's readers. A retry
/// costs its sender nothing, so it must not wake them.
pub fn only_the_first_append_wakes_the_reader_test() {
  use db, _ <- with_intro
  let nonce = intro_support.prove(db, now, qa(), 1)
  let wakes = fn(asked) {
    service.serve(
      db,
      now,
      primitives.random_bytes,
      intro_support.intro_append(asked),
    ).wakes
  }

  assert wakes(request(1, later(60), <<0:64>>)) == []
  assert wakes(request(1, later(60), nonce)) == [id.to_bytes(qa())]
  assert wakes(request(1, later(60), nonce)) == []
}

// ---------------------------------------------------------------- property

/// One thing that happens after a proof is found.
type Step {
  /// Do nothing, which is what any other step shrinks to.
  Wait

  /// Send the one request and proof there are, with a deadline this many
  /// seconds away.
  Send(deadline: Int)

  /// Acknowledge the request's envelope.
  Acknowledge

  /// Run a sweep.
  Sweep

  /// Set the clock to this many seconds after the proof was found. It may
  /// be earlier than the clock already reads.
  SetClock(seconds: Int)

  /// Set the clock two windows ahead, sweep there, and set it to this many
  /// seconds after the proof was found. Single steps seldom line up into
  /// this, and it is what the floor is for, so it is one step.
  Excursion(back: Int)

  /// Admit another request with a fresh proof, which purges the rows
  /// outside the window.
  SendAnother

  /// Close the connection and open another, with nothing kept in memory.
  Restart
}

/// How many sequences are drawn, and how many steps each has.
const property_count = 150

const property_steps = 16

/// The seed of the sequences of steps.
const property_seed = 1717

/// The times the clock is set to: while the proof's challenge is accepted,
/// after it, and either side of the end of the window. A few fixed times,
/// rather than any at all, make it common for the clock to come back to a
/// time when the proof was good.
const times = [0, 1, 300, 799, 800, -700, 3599, 3600, 3700, 8000]

fn steps() -> qcheck.Generator(List(Step)) {
  let moves =
    qcheck.bounded_int(0, 9)
    |> qcheck.map(fn(index) {
      let assert Ok(seconds) = list.first(list.drop(times, index))
      seconds
    })
  let sends =
    qcheck.from_generators(qcheck.bounded_int(1, 5), [
      qcheck.bounded_int(6, 9000),
    ])
    |> qcheck.map(Send)

  // The length is fixed because a drawn one would make one list share most
  // of its draws with the next: `bind` does not carry the seed on past the
  // list. `Wait` lets a shrink make a sequence shorter in effect.
  qcheck.fixed_length_list_from(
    qcheck.from_generators(qcheck.constant(Wait), [
      sends,
      sends,
      qcheck.map(moves, SetClock),
      qcheck.map(moves, Excursion),
      qcheck.constant(Sweep),
      qcheck.constant(Acknowledge),
      qcheck.constant(SendAnother),
      qcheck.constant(Restart),
    ]),
    property_steps,
  )
}

/// What a sequence has done so far. The database is in memory, so that
/// hundreds of sequences take seconds, and `keeper` is a second connection
/// that keeps it there while the mailbox's own is closed and opened again.
/// The test of a real restart above uses a file.
type Run {
  Run(
    db: Store,
    keeper: sqlight.Connection,
    path: String,
    nonce: BitArray,
    at: Instant,
    /// The number of the next request `SendAnother` sends.
    next: Int,
    /// How many appends of other requests were admitted.
    others: Int,
    /// The first receipt for the request, once there is one.
    first: Option(protocol.Response),
    /// How often a spent proof was refused at a clock reading where its
    /// challenge would be accepted, which only the floor can do.
    stopped: Int,
  )
}

/// Whatever sequence of sends, acknowledgments, sweeps, restarts, other
/// appends and clock moves follows, one proof inserts at most one envelope,
/// and every send that is accepted gets the same receipt as the first.
pub fn one_proof_admits_at_most_one_append_test() {
  qcheck.default_config()
  |> qcheck.with_test_count(property_count)
  |> qcheck.with_seed(qcheck.seed(property_seed))
  |> qcheck.run(steps(), fn(taken) { finish(play(taken)) })
}

/// The sequences the property draws spend the proof, and they reach the
/// case that the floor exists for: after a purge, the clock comes back to a
/// time when the spent proof's challenge is accepted, and the proof is sent
/// again.
pub fn the_sequences_reach_a_return_after_a_purge_test() {
  let #(drawn, _) =
    qcheck.generate(steps(), property_count, qcheck.seed(property_seed))
  let reached =
    list.fold(drawn, #(0, 0), fn(totals, taken) {
      let run = play(taken)
      finish(run)

      case run.first {
        Some(_) -> #(totals.0 + 1, totals.1 + run.stopped)
        None -> totals
      }
    })

  assert reached.0 >= property_count / 2
  assert reached.1 >= 20
}

/// Runs a sequence on a fresh mailbox, checking the rule after each step.
fn play(taken: List(Step)) -> Run {
  let path =
    "file:intro_reuse_"
    <> int.to_string(support.unique())
    <> "?mode=memory&cache=shared"
  let assert Ok(keeper) = sqlight.open(path)
  let assert Ok(db) = store.open(path)
  let _ = intro_support.populate(db, path)
  let nonce = intro_support.prove(db, now, qa(), 1)

  list.fold(
    taken,
    Run(
      db:,
      keeper:,
      path:,
      nonce:,
      at: now,
      next: 2,
      others: 0,
      first: None,
      stopped: 0,
    ),
    fn(run, step) {
      let run = take(run, step)
      let mine = case run.first {
        Some(_) -> 1
        None -> 0
      }

      assert inserted(path) == mine + run.others
      run
    },
  )
}

fn finish(run: Run) -> Nil {
  let assert Ok(Nil) = store.close(run.db)
  let assert Ok(Nil) = sqlight.close(run.keeper)
  Nil
}

fn take(run: Run, step: Step) -> Run {
  case step {
    Wait -> run

    Send(deadline:) -> {
      let answer =
        append(
          run.db,
          run.at,
          request(1, time.add(run.at, deadline), run.nonce),
        )

      case answer, run.first {
        protocol.Appended(_), None -> Run(..run, first: Some(answer))
        protocol.Appended(_), Some(first) -> {
          assert answer == first
          run
        }
        _, spent -> {
          assert answer == bad_admission
          let epochs = intro_pow.epoch(run.at) - intro_pow.epoch(now)

          case spent != None && { epochs == 0 || epochs == 1 } {
            True -> Run(..run, stopped: run.stopped + 1)
            False -> run
          }
        }
      }
    }

    Acknowledge -> {
      assert ack(run.db, run.at, qa(), [named(1)]) == protocol.Acked
      run
    }

    Sweep -> {
      sweep(run.db, run.at)
      run
    }

    SetClock(seconds:) -> Run(..run, at: later(seconds))

    Excursion(back:) -> {
      sweep(run.db, time.add(run.at, 2 * limits.intro_window_seconds))
      Run(..run, at: later(back))
    }

    SendAnother -> {
      let deadline = time.add(run.at, 30)
      let answer = admit(run.db, run.at, qa(), run.next, deadline)
      assert answer == receipt(qa(), run.next, deadline)
      Run(..run, next: run.next + 1, others: run.others + 1)
    }

    Restart -> {
      let assert Ok(Nil) = store.close(run.db)
      let assert Ok(db) = store.open(run.path)
      Run(..run, db:)
    }
  }
}
