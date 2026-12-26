//// The intro append is one transaction (ADR-017): a failure partway leaves
//// neither of its rows, and concurrent appends cannot pass a limit that
//// only some of them fit under.
////
//// ## What the races really exercise
////
//// In a running mailbox the coordinator is the only writer, and it finishes
//// each request before it reads the next. Requests racing through it would
//// pass whether or not the checks and the write shared a transaction. So
//// the store races here give each process a connection of its own to one
//// file, which is the concurrency that a second writer would bring. There
//// the only thing that keeps a check together with its write is the
//// transaction's `BEGIN IMMEDIATE`. One test also races callers through a
//// node, for the path production takes.

import core/limits
import core/mailbox/protocol.{type Response}
import core/time
import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import mailbox/intro_support.{
  append, count, execute, inserted, qa, receipt, request, with_intro,
}
import mailbox/node
import mailbox/service
import mailbox/store
import mailbox/support.{cap, now, qid}
import weft/timer

const unavailable = protocol.Refused(protocol.Unavailable)

/// How many processes race, each with a connection of its own. Fewer than
/// the ten dirty I/O schedulers a VM starts with, because a connection
/// waiting for the write lock holds one of them for its whole busy timeout.
/// With twelve, the waiters held them all, the lock's owner could not run
/// its `COMMIT`, and every waiter timed out.
const racers = 6

/// Long enough for every racer to finish on a busy machine.
const race_ms = 30_000

fn later(seconds: Int) -> time.Instant {
  time.add(now, seconds)
}

// --------------------------------------------------------------- atomicity

/// A failed envelope insert takes the admission row and the bytes charged
/// with it, and a failed admission insert leaves no envelope. Each failure
/// is a trigger that aborts the insert. The proof is unspent after both, so
/// the same append then succeeds.
pub fn a_failure_partway_leaves_neither_row_test() {
  use db, path <- with_intro
  let asked = request(1, later(60), intro_support.prove(db, now, qa(), 1))

  list.each(["envelopes", "intro_admissions"], fn(table) {
    execute(
      path,
      "CREATE TRIGGER fail BEFORE INSERT ON "
        <> table
        <> " BEGIN SELECT RAISE(ABORT, 'forced'); END",
    )
    assert append(db, now, asked) == unavailable
    execute(path, "DROP TRIGGER fail")

    assert count(path, "SELECT count(*) FROM intro_admissions") == 0
    assert count(path, "SELECT count(*) FROM envelopes") == 0
    let assert Ok(Some(record)) = store.queue_by_id(db, qa())
    assert record.bytes_used == 0
  })

  assert append(db, now, asked) == receipt(qa(), 1, later(60))
  assert count(path, "SELECT count(*) FROM intro_admissions") == 1
  assert count(path, "SELECT count(*) FROM envelopes") == 1
}

/// A purge and the floor it raises are undone together with a failed
/// append, so no failure can delete a row and keep the old floor.
pub fn a_failed_append_undoes_its_purge_test() {
  use db, path <- with_intro
  let late = later(limits.intro_window_seconds)
  intro_support.admitted_rows(db, qa(), now, 2)
  let asked =
    request(1, time.add(late, 60), intro_support.prove(db, late, qa(), 1))

  execute(
    path,
    "CREATE TRIGGER fail BEFORE INSERT ON envelopes BEGIN SELECT RAISE(ABORT, 'forced'); END",
  )
  assert append(db, late, asked) == unavailable
  execute(path, "DROP TRIGGER fail")

  let assert Ok(Some(state)) = store.intro_state(db)
  assert state.time_floor == time.Instant(0)
  assert count(path, "SELECT count(*) FROM intro_admissions") == 2
}

/// The store's fault hook on an append. A transaction that never begins
/// leaves nothing, and the proof is still unspent. One that commits and
/// loses its answer leaves both rows, and the retry is the same append.
pub fn a_lost_answer_is_a_retry_test() {
  use db, path <- with_intro
  let asked = request(1, later(60), intro_support.prove(db, now, qa(), 1))
  let with_fate = fn(fate) {
    let assert Ok(faulty) = store.open_with(path, Some(fn() { fate }))
    let answer = append(faulty, now, asked)
    let assert Ok(Nil) = store.close(faulty)
    answer
  }

  assert with_fate(store.Down) == unavailable
  assert count(path, "SELECT count(*) FROM intro_admissions") == 0
  assert inserted(path) == 0

  assert with_fate(store.AckLost) == unavailable
  assert count(path, "SELECT count(*) FROM intro_admissions") == 1
  assert inserted(path) == 1

  assert append(db, now, asked) == receipt(qa(), 1, later(60))
  assert inserted(path) == 1
}

// ------------------------------------------------------------------- races

/// Runs `work` once for each of 1 to `racers` in its own process, each over
/// its own connection to `path`, starting together once all have one open.
/// Returns every result.
fn race(path: String, work: fn(store.Store, Int) -> a) -> List(a) {
  let ready = process.new_subject()
  let done = process.new_subject()

  list.each(support.upto(1, racers), fn(number) {
    process.spawn(fn() {
      let assert Ok(own) = store.open(path)
      let go = process.new_subject()
      process.send(ready, go)
      let assert Ok(Nil) = process.receive(go, race_ms)

      let result = work(own, number)
      let assert Ok(Nil) = store.close(own)
      process.send(done, result)
    })
  })

  list.map(support.upto(1, racers), fn(_) {
    let assert Ok(go) = process.receive(ready, race_ms)
    go
  })
  |> list.each(process.send(_, Nil))

  list.map(support.upto(1, racers), fn(_) {
    let assert Ok(result) = process.receive(done, race_ms)
    result
  })
}

/// An append over a connection that may wait longer than SQLite's busy
/// timeout on a loaded machine. That is `Unavailable`, with nothing
/// written, so it is tried again.
fn insist(
  db: store.Store,
  asked: intro_support.Request,
  tries: Int,
) -> Response {
  let answer = append(db, now, asked)

  case answer == unavailable && tries > 1 {
    True -> insist(db, asked, tries - 1)
    False -> answer
  }
}

/// Seventy-two different requests, each with its own proof, race for sixty
/// places from six connections. Exactly sixty are admitted, each with
/// both rows, and the other twelve are told the queue is full.
pub fn a_race_admits_exactly_sixty_test() {
  use db, path <- with_intro
  let each = 12
  let challenge = intro_support.challenge(db, now, qa())

  let answers =
    race(path, fn(own, number) {
      let first = { number - 1 } * each + 1

      // Every proof is found before this racer's first append, so that the
      // appends overlap.
      support.upto(first, first + each - 1)
      |> list.map(fn(n) {
        let nonce =
          intro_support.solve(qa(), challenge, intro_support.bytes_of(n))
        request(n, later(60), nonce)
      })
      |> list.map(insist(own, _, 5))
    })
    |> list.flatten

  let admitted =
    list.count(answers, fn(answer) {
      case answer {
        protocol.Appended(_) -> True
        _ -> False
      }
    })
  assert admitted == limits.max_intro_appends_per_hour
  assert list.count(answers, fn(answer) {
      answer == protocol.Refused(protocol.QuotaExceeded)
    })
    == racers * each - limits.max_intro_appends_per_hour

  assert count(path, "SELECT count(*) FROM intro_admissions") == 60
  assert count(
      path,
      "SELECT count(*) FROM envelopes JOIN intro_admissions USING (queue_id, envelope_id, digest, deadline)",
    )
    == 60
  assert inserted(path) == 60
}

/// Six copies of one request, each with its own deadline, race from six
/// connections. One is stored, and all six get its receipt.
pub fn a_race_of_one_request_stores_one_test() {
  use db, path <- with_intro
  let nonce = intro_support.prove(db, now, qa(), 1)

  let answers =
    race(path, fn(own, number) {
      insist(own, request(1, later(60 + number), nonce), 5)
    })

  let assert [protocol.Appended(first), ..] = answers
  assert list.unique(answers) == [protocol.Appended(first)]
  assert inserted(path) == 1
  assert count(path, "SELECT count(*) FROM intro_admissions") == 1
}

/// Six connections each create the mailbox's first intro queue at once,
/// each with its own source of randomness. There is one secret, and one
/// source was drawn from.
pub fn a_race_to_create_draws_one_secret_test() {
  use db, path <- support.with_store
  let assert Ok(provision) =
    service.create_grant(db, racers, support.random(77))
  let drawn = process.new_subject()

  let answers =
    race(path, fn(own, number) {
      let random = fn(size) {
        process.send(drawn, number)
        support.random(number)(size)
      }
      create_insisting(own, provision, random, qid(100 + number), 5)
    })
  assert list.all(answers, fn(answer) {
    case answer {
      protocol.QueueCreated(_) -> True
      _ -> False
    }
  })

  let assert Ok(winner) = process.receive(drawn, 0)
  assert process.receive(drawn, 0) == Error(Nil)
  assert count(path, "SELECT count(*) FROM intro_state") == 1
  assert count(
      path,
      "SELECT count(*) FROM intro_state WHERE hex(mailbox_secret) LIKE '%0"
        <> int.to_string(winner)
        <> "'",
    )
    == 1
}

fn create_insisting(
  db: store.Store,
  provision,
  random: service.Random,
  queue,
  tries: Int,
) -> Response {
  let answer =
    service.serve(
      db,
      now,
      random,
      protocol.CreateIntroQueue(
        provision:,
        queue:,
        read: cap(71),
        admin: cap(73),
      ),
    ).response

  case answer == unavailable && tries > 1 {
    True -> create_insisting(db, provision, random, queue, tries - 1)
    False -> answer
  }
}

// ------------------------------------------------------------ the whole node

/// Runs `body` with a node on a file that `populate` has filled.
fn with_node(body: fn(node.Node, String, BitArray) -> a) -> a {
  let path = support.fresh_path()
  let assert Ok(db) = store.open(path)
  let _ = intro_support.populate(db, path)
  let challenge = intro_support.challenge(db, now, qa())
  let assert Ok(Nil) = store.close(db)

  let assert Ok(#(_, running)) =
    node.start(node.Config(
      path:,
      sweep_period_ms: 60_000,
      clock: fn() { now },
      names: node.new_names(),
      timer: timer.WallClock,
      interceptor: None,
      store_faults: None,
      random: None,
    ))

  let value = body(running, path, challenge)
  support.remove_files(path)
  value
}

/// An intro append wakes the owner's waiting fetch, which then finds the
/// request.
pub fn an_intro_append_wakes_a_long_poll_test() {
  use running, _, challenge <- with_node
  let answer = process.new_subject()
  let started = support.monotonic_ms()
  let nonce = intro_support.solve(qa(), challenge, intro_support.bytes_of(1))

  process.spawn(fn() {
    process.send(
      answer,
      node.handle(
        running,
        protocol.Fetch(
          queue: qa(),
          read: cap(71),
          wait_seconds: 20,
          max_envelopes: 1,
        ),
      ),
    )
  })

  // The fetch is waiting by the time the append is made. If it is not, its
  // look after registering finds the request anyway.
  process.sleep(300)
  let appended =
    node.handle(
      running,
      intro_support.intro_append(request(1, later(60), nonce)),
    )
  assert appended == receipt(qa(), 1, later(60))

  let assert Ok(protocol.Batch([stored])) = process.receive(answer, 10_000)
  assert stored.envelope == intro_support.named(1)
  assert support.monotonic_ms() - started < 10_000
}

/// Seventy-two requests sent at once to a node, with its one writer, admit
/// exactly sixty. This does not depend on the transaction, because the
/// coordinator already takes them one at a time.
pub fn a_burst_through_the_node_admits_exactly_sixty_test() {
  use running, path, challenge <- with_node
  let answers = process.new_subject()

  list.each(support.upto(1, 72), fn(n) {
    process.spawn(fn() {
      let nonce =
        intro_support.solve(qa(), challenge, intro_support.bytes_of(n))
      process.send(
        answers,
        node.handle(
          running,
          intro_support.intro_append(request(n, later(60), nonce)),
        ),
      )
    })
  })

  let admitted =
    list.map(support.upto(1, 72), fn(_) {
      let assert Ok(answer) = process.receive(answers, race_ms)
      answer
    })
    |> list.count(fn(answer) {
      case answer {
        protocol.Appended(_) -> True
        _ -> False
      }
    })
  assert admitted == 60
  assert inserted(path) == 60
}
