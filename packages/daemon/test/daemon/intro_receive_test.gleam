//// Receiving intro requests (ADR-017): requests that cannot be opened,
//// hostile deadlines, repeats, the pending limit, storage failures, and
//// crashes between the commit and the acknowledgement.
////
//// Most tests run `intro_fetcher.run_round` themselves, against a daemon
//// with no workers and a real mailbox, so each round happens exactly when
//// the test says. They assert on the rows, on what the mailbox still holds
//// and on the calls made.

import core/crypto/suite.{Suite} as _
import core/envelope
import core/id
import core/intro_key
import core/intro_request
import core/intro_seal.{Fields}
import core/limits
import core/mailbox/protocol
import core/name_record
import core/offer.{AutoApprove, OperatorApproves}
import core/secret
import core/time.{type Instant, Instant}
import daemon/api
import daemon/config
import daemon/engine
import daemon/intro
import daemon/intro_fetcher.{AtLimit, Polled}
import daemon/intro_support.{Call, Home, Theirs, agents} as names
import daemon/node
import daemon/store
import daemon/support
import gleam/bit_array
import gleam/dict
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import primitives
import primitives/suite
import qcheck
import weft/timer

/// Seals to a name's current key, with no mailbox involved.
fn sealed(
  name: intro.Name,
  text: secret.Secret,
  description: BitArray,
  deadline: Instant,
) -> BitArray {
  let assert Ok(request) =
    intro_seal.seal(
      suite.suite(),
      intro_key.public(name.current.pair),
      Fields(ticket: text, deadline:, description:),
    )
  request
}

/// A request that opens, with a ticket of its own.
fn good(name: intro.Name, n: Int) -> BitArray {
  sealed(name, names.empty_ticket(n), <<"hello":utf8>>, names.in(3600))
}

fn rows(settings: config.Config) -> Int {
  names.count(names.database(settings), "SELECT count(*) FROM intro_requests")
}

/// Every acknowledgement sent home, as how many envelopes each named.
fn acks(world: names.World) -> List(Int) {
  list.filter_map(names.calls(world), fn(call) {
    case call {
      Call(Home, protocol.Ack(envelopes:, ..)) -> Ok(list.length(envelopes))
      _ -> Error(Nil)
    }
  })
}

fn fetches(world: names.World) -> Int {
  list.length(
    names.calls_where(world, fn(call) {
      case call {
        Call(Home, protocol.Fetch(wait_seconds: 25, ..)) -> True
        _ -> False
      }
    }),
  )
}

// ---------------------------------------------------- what is refused

/// Every way bytes can fail to be a request to this name. All of them are
/// acknowledged together with a good request behind them. Only the good one
/// is stored, and nothing else in the database grew.
pub fn bad_requests_are_acknowledged_and_leave_nothing_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let key = intro_key.public(name.current.pair)
  let request = good(name, 1)
  let assert <<version, rest:bytes>> = request
  let assert Ok(stranger) = intro_key.generate(suite.suite())

  let plaintext = fn(body: BitArray) {
    let assert <<exact:bytes-size(512), _:bytes>> = <<body:bits, 0:4096>>
    let assert Ok(made) = intro_seal.seal_plaintext(suite.suite(), key, exact)
    made
  }
  let ticket_text = fn(text: String) {
    sealed(name, secret.new(<<text:utf8>>), <<>>, names.in(3600))
  }
  let assert Ok(spelled) =
    bit_array.to_string(secret.expose(names.empty_ticket(2)))

  let broken = [
    // The wrong version, a damaged seal, and a key this daemon never had.
    <<{ version + 1 }, rest:bits>>,
    flip_last(request),
    sealed(
      intro.Name(..name, current: intro.Key(stranger, Instant(0))),
      names.empty_ticket(3),
      <<>>,
      names.in(3600),
    ),

    // Plaintexts the strict decoder refuses: a ticket length past its
    // limit, a description length past its limit, and padding that is not
    // zero.
    plaintext(<<255, 1:4000>>),
    plaintext(<<0, 5:64, 0xffff:16, 1:3000>>),
    plaintext(<<0, 5:64, 0:16, 1:4008>>),

    // Seals that open, around things that are not tickets: nothing, a
    // misspelled ticket, one with a space, and bytes that are not text.
    ticket_text(""),
    ticket_text("pl1junk"),
    ticket_text(string.uppercase(spelled)),
    ticket_text(" " <> spelled),
    sealed(name, secret.new(<<0xff, 0xfe>>), <<>>, names.in(3600)),
  ]
  list.each(broken, names.inject(world, name.queue, _))

  // Padding that points past the end, and a length that is not a request's.
  names.inject_stored(world, name.queue, <<0xffffffff:32, 0:32_736>>)
  names.inject(world, name.queue, <<1, 2, 3>>)
  names.inject(world, name.queue, good(name, 9))
  let assert [_, ..] = names.stored(world, name)

  let before = table_sizes(settings)
  let assert Ok(Polled(suspects)) =
    intro_fetcher.run_round(names.fetcher_config(world, daemon), dict.new())

  assert dict.is_empty(suspects)
  assert acks(world) == [list.length(broken) + 3]
  assert names.stored(world, name) == []
  let assert [only] = names.listed(daemon)
  assert only.state == intro_request.Pending
  assert api.health(daemon).intros_waiting == Some(1)
  assert table_sizes(settings)
    == list.map(before, fn(size) {
      case size {
        #("intro_requests", count) -> #("intro_requests", count + 1)
        _ -> size
      }
    })
  assert api.incidents(daemon, 10) == Ok([])
  let _ = node.stop(daemon)
}

/// How many rows each table that a request could write to holds.
fn table_sizes(settings: config.Config) -> List(#(String, Int)) {
  ["intro_requests", "processed", "attempts", "incidents", "audit", "meta"]
  |> list.map(fn(table) {
    #(
      table,
      names.count(names.database(settings), "SELECT count(*) FROM " <> table),
    )
  })
}

fn flip_last(request: BitArray) -> BitArray {
  let size = limits.intro_request_bytes - 1
  let assert <<head:bytes-size(size), last>> = request
  <<head:bits, { int.bitwise_exclusive_or(last, 1) }>>
}

/// A request sealed before the padding was added opens only with it
/// removed, which is what the mailbox stores. The bytes as stored do not
/// open.
pub fn a_request_is_opened_without_its_padding_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, OperatorApproves)
  let request = good(name, 1)
  let assert Ok(padded) = envelope.pad(request)

  let assert Ok(opened) = intro.open(suite.suite(), intro.held(name), padded)
  assert opened.locator == names.keys_of(names.empty_ticket(1)).locator
  assert intro_seal.open(
      suite.suite(),
      intro.held(name),
      envelope.to_wire(padded),
    )
    |> is_refused
  let _ = node.stop(daemon)
}

fn is_refused(outcome: Result(a, Nil)) -> Bool {
  outcome == Error(Nil)
}

/// The sealed deadline at each edge. It may not have passed, and may be no
/// further ahead than the window and an hour. Whatever is refused is
/// acknowledged and stores nothing.
pub fn a_deadline_outside_the_window_is_refused_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let longest =
    limits.invitation_window_seconds + limits.retention_slack_seconds

  // The edges themselves are the pure rule's, because a real clock moves.
  let now = Instant(1_800_000_000)
  let judged = fn(ahead) {
    intro.is_timely(time.add(now, ahead), now:, floor: Instant(0))
  }
  assert !judged(-1)
  assert judged(0)
  assert judged(longest)
  assert !judged(longest + 1)

  // The engine applies it: in the past, far ahead, and past any column.
  list.each([-10, longest + 100, 10_000_000_000], fn(ahead) {
    assert engine.receive_intro(
        engine,
        name.queue,
        names.arrival(ahead, names.in(ahead)),
      )
      == Ok(engine.Settled)
  })
  assert engine.receive_intro(
      engine,
      name.queue,
      names.arrival(1, Instant(0xffffffffffffffff)),
    )
    == Ok(engine.Settled)
  assert rows(settings) == 0
  assert engine.receive_intro(
      engine,
      name.queue,
      names.arrival(1, names.in(longest - 100)),
    )
    == Ok(engine.Settled)
  assert rows(settings) == 1
  let _ = node.stop(daemon)
}

/// A request whose opener crashes holds up nothing behind it, and is
/// dropped only after `limits.max_process_attempts` rounds in which it
/// crashed. A round that only failed to store is not one of them.
pub fn a_request_that_crashes_its_opener_is_dropped_in_the_end_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  // This suite raises for one request alone, which it knows by its
  // commitment.
  let poison = good(name, 1)
  let real = suite.suite()
  let crashing =
    Suite(..real, aead_open: fn(key, nonce, aad, ciphertext) {
      let tail = limits.intro_request_bytes - 528
      let assert <<_:bytes-size(tail), sealed:bytes>> = poison
      case ciphertext == sealed {
        True -> panic as "the opener raises"
        False -> real.aead_open(key, nonce, aad, ciphertext)
      }
    })
  let round =
    intro_fetcher.Config(..names.fetcher_config(world, daemon), suite: crashing)

  names.inject(world, name.queue, poison)
  names.inject(world, name.queue, good(name, 2))

  // Each round leaves it at the mailbox, with one more crash counted. The
  // request behind it is stored in the first.
  let suspects =
    list.repeat(Nil, limits.max_process_attempts)
    |> list.index_fold(dict.new(), fn(suspects, _, done) {
      let assert Ok(Polled(next)) = intro_fetcher.run_round(round, suspects)
      assert dict.values(next) == [done + 1]
      assert list.length(names.stored(world, name)) == 1
      assert rows(settings) == 1
      next
    })

  // The next round gives up on it without opening it, and nothing about it
  // was ever stored.
  let assert Ok(Polled(none)) = intro_fetcher.run_round(round, suspects)
  assert dict.is_empty(none)
  assert names.stored(world, name) == []
  assert rows(settings) == 1
  assert names.count(names.database(settings), "SELECT count(*) FROM attempts")
    == 0
  let _ = node.stop(daemon)
}

// --------------------------------------------- commit, then acknowledge

/// A store that cannot commit, however often, settles nothing. The request
/// stays at the mailbox unacknowledged, past the number of attempts that
/// quarantines an ordinary envelope, and is stored once it can be. The bad
/// request before it was acknowledged all the same.
pub fn a_storage_failure_never_drops_a_request_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let round = names.fetcher_config(world, daemon)
  let poison =
    "CREATE TRIGGER poison BEFORE INSERT ON intro_requests
     BEGIN SELECT RAISE(ABORT, 'poisoned'); END;"

  names.execute(names.database(settings), poison)
  names.inject(world, name.queue, flip_last(good(name, 5)))
  names.inject(world, name.queue, good(name, 1))

  list.repeat(Nil, limits.max_process_attempts + 2)
  |> list.each(fn(_) {
    assert intro_fetcher.run_round(round, dict.new())
      == Error(intro_fetcher.RoundFailed)
  })
  assert acks(world) == [1]
  assert list.length(names.stored(world, name)) == 1
  assert rows(settings) == 0

  // The same for each engine job a round makes, and for a lost answer.
  names.execute(names.database(settings), "DROP TRIGGER poison;")
  list.each([engine.IntroIntake, engine.ReceiveIntro], fn(kind) {
    names.job(world, kind, engine.FailBeforeApply)
    assert intro_fetcher.run_round(round, dict.new())
      == Error(intro_fetcher.RoundFailed)
    assert acks(world) == [1]
    names.clear_jobs(world)
  })

  let assert Ok(Polled(_)) = intro_fetcher.run_round(round, dict.new())
  assert acks(world) == [1, 1]
  assert rows(settings) == 1
  assert names.stored(world, name) == []
  let _ = node.stop(daemon)
}

/// The commit comes before the acknowledgement: by the time the mailbox is
/// asked to delete a request, its row can be read through another
/// connection.
pub fn a_request_is_stored_before_it_is_acknowledged_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  names.inject(world, name.queue, good(name, 1))

  // The count is taken as the acknowledgement is sent, and losing the
  // acknowledgement then shows what was stored without it.
  names.network(world, fn(call) {
    case call {
      Call(Home, protocol.Ack(..)) -> {
        assert rows(settings) == 1
        names.Unsent
      }
      _ -> names.Pass
    }
  })
  assert intro_fetcher.run_round(
      names.fetcher_config(world, daemon),
      dict.new(),
    )
    == Error(intro_fetcher.RoundFailed)
  assert acks(world) == [1]
  assert rows(settings) == 1
  let _ = node.stop(daemon)
}

/// A crash between the commit and the acknowledgement, on each side of it:
/// the commit's answer is lost, the acknowledgement is never sent, and its
/// answer is lost. After a restart each gives the same one request, which
/// the mailbox no longer holds.
pub fn a_crash_after_the_commit_gives_one_request_once_test() {
  let lose_ack = fn(fault) {
    fn(world) {
      names.network(world, fn(call) {
        case call {
          Call(Home, protocol.Ack(..)) -> fault
          _ -> names.Pass
        }
      })
    }
  }
  let crashes = [
    fn(world) { names.job(world, engine.ReceiveIntro, engine.ApplyThenFail) },
    lose_ack(names.Unsent),
    lose_ack(names.Unanswered),
  ]

  list.each(crashes, fn(crash) {
    let world = names.start_world()
    let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
    names.inject(world, name.queue, good(name, 1))
    crash(world)
    assert intro_fetcher.run_round(
        names.fetcher_config(world, daemon),
        dict.new(),
      )
      == Error(intro_fetcher.RoundFailed)
    let assert [before] = names.listed(daemon)
    let _ = node.stop(daemon)

    names.clear_jobs(world)
    names.network(world, fn(_) { names.Pass })
    let assert Ok(daemon) = node.start(settings)
    support.eventually(15_000, fn() {
      support.when(names.stored(world, name) == [])
    })
    assert names.listed(daemon) == [before]
    let _ = node.stop(daemon)
  })
}

// ------------------------------------------------------------- repeats

/// A repeat is known by its ticket's locator, in every state, at either of
/// this daemon's names, and whatever the copy says about itself. Nothing of
/// the first request changes, and no copy brings a finished one back, not
/// even one with a later deadline after the first deadline has passed.
pub fn a_repeat_never_changes_or_revives_a_request_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, AutoApprove)
  let engine = api.engine_handle(daemon)
  let assert Ok(Nil) =
    engine.create_name(engine, names.other_name(), OperatorApproves)
  names.publish_by_hand(world, daemon)
  let assert Ok([_, other]) = engine.names(engine)

  let first = names.in(1000)
  let later = names.in(5000)
  let copies = fn(n) {
    list.each(
      [
        #(name.queue, names.arrival(n, first)),
        #(other.queue, names.arrival(n, first)),
        #(
          name.queue,
          names.arrival_of(
            names.empty_ticket(n),
            <<"another story":utf8>>,
            later,
          ),
        ),
        #(name.queue, names.arrival(n, names.in(-5))),
        #(name.queue, names.arrival(n, names.in(10_000_000))),
      ],
      fn(copy) {
        assert engine.receive_intro(engine, copy.0, copy.1)
          == Ok(engine.Settled)
      },
    )
  }

  // One pending at the other name, one approved by this one.
  let assert Ok(_) =
    engine.receive_intro(engine, other.queue, names.arrival(1, first))
  let assert Ok(_) =
    engine.receive_intro(engine, name.queue, names.arrival(2, first))
  let before = names.listed(daemon)
  assert list.map(before, fn(one) { one.state })
    == [intro_request.Pending, intro_request.Approved]
  copies(1)
  copies(2)
  assert names.listed(daemon) == before

  // Every final state, each reached as it is reached in use.
  let assert [pending, approved] = before
  assert api.health(daemon).intros_waiting == Some(1)
  let assert Ok(Nil) = api.intro_decline(daemon, pending.request)
  assert api.health(daemon).intros_waiting == Some(0)
  let assert Ok(engine.Ended) =
    engine.fail_intro(engine, approved.request, intro.Final)
  let finished = names.listed(daemon)
  assert list.map(finished, fn(one) { one.state })
    == [intro_request.Declined, intro_request.Failed]
  copies(1)
  copies(2)
  assert names.listed(daemon) == finished

  // The first deadline passes and the sweep runs, but a copy with the
  // later one could still be accepted, so the locators are kept for it.
  names.shift_wall(world, 2000)
  let assert Ok(Nil) = engine.sweep_intros(engine)
  assert names.listed(daemon) == finished
  list.each([1, 2], fn(n) {
    assert engine.receive_intro(engine, name.queue, names.arrival(n, later))
      == Ok(engine.Settled)
  })
  assert names.listed(daemon) == finished

  // After the later one the rows go. No copy is accepted, even by a clock
  // that has been set back to when the deadlines were good.
  names.shift_wall(world, 6000)
  let assert Ok(Nil) = engine.sweep_intros(engine)
  assert rows(settings) == 0
  list.each([6000, 0, -3000], fn(shift) {
    names.shift_wall(world, shift)
    list.each([first, later], fn(deadline) {
      assert engine.receive_intro(
          engine,
          name.queue,
          names.arrival(1, deadline),
        )
        == Ok(engine.Settled)
    })
    assert rows(settings) == 0
  })
  let _ = node.stop(daemon)
}

/// The sweep expires a pending request the second after its deadline and
/// not at it. It never expires an approved one, and erases what an expired
/// one held.
pub fn only_a_pending_request_expires_test() {
  let path = support.fresh("intro_sweep") <> ".db"
  let assert Ok(db) = store.open(path, suite.suite())
  let name = test_name()
  let assert Ok(Nil) = store.insert_intro_name(db, name)
  let deadline = Instant(5000)
  let add = fn(n, choices) {
    let assert Ok(request) = id.from_bytes(<<n:128>>)
    let assert Ok(Nil) =
      store.insert_intro_request(
        db,
        Instant(1),
        request,
        name,
        names.arrival(n, deadline),
        choices,
      )
    request
  }
  let pending = add(1, None)
  let approved = add(2, Some(store.IntroChoices(description: "x", budget: 1)))

  // A later copy keeps the expired row, so its state can be read.
  let assert Ok(Nil) =
    store.keep_intro_request(
      db,
      names.arrival(1, deadline).locator,
      Instant(6000),
    )
  let state = fn(request) {
    let assert Ok(Some(found)) = store.intro_request_by_id(db, request)
    found.model.state
  }

  let assert Ok(Nil) = store.sweep_intro_requests(db, deadline)
  assert state(pending) == intro_request.Pending
  let assert Ok(Nil) = store.sweep_intro_requests(db, Instant(5001))
  assert state(pending) == intro_request.Expired
  assert state(approved) == intro_request.Approved
  assert store.intro_floor(db) == Ok(Instant(0))
  assert names.count(
      path,
      "SELECT count(*) FROM intro_requests
       WHERE state = 'expired' AND ticket IS NULL AND description IS NULL",
    )
    == 1

  // The row goes the second after it could last matter, and the floor
  // rises to that. The approved one is never deleted.
  let assert Ok(Nil) = store.sweep_intro_requests(db, Instant(6000))
  assert store.intro_floor(db) == Ok(Instant(0))
  let assert Ok(Nil) = store.sweep_intro_requests(db, Instant(1_000_000))
  assert store.intro_request_by_id(db, pending) == Ok(None)
  assert store.intro_floor(db) == Ok(Instant(6000))
  assert state(approved) == intro_request.Approved
  let assert Ok(Nil) = store.close(db)
}

/// A name that no daemon holds, for tests of the store alone.
fn test_name() -> intro.Name {
  let assert Ok(pair) = intro_key.generate(suite.suite())
  let assert Ok(queue) = id.from_bytes(<<1:128>>)
  let assert Ok(inbox) = support.test_inbox()
  intro.new_name(
    agents(),
    OperatorApproves,
    names.home_endpoint(),
    queue,
    inbox.read,
    inbox.admin,
    intro.Key(pair, Instant(1)),
  )
}

// -------------------------------------------------------- the limit

/// One below the limit, at it and above it, with bad and expired requests
/// in the same batch. At the limit nothing is polled and the request over
/// it stays at the mailbox. A decision frees a place, and so does an
/// expiry, and the next round takes the next request, in order.
pub fn a_full_name_leaves_requests_at_the_mailbox_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let round = names.fetcher_config(world, daemon)
  let deadline = names.in(3600)

  // Up to one below the limit, the first of them with a nearer deadline.
  let soon = names.in(1800)
  fill(daemon, name, 1, soon)
  each_from(2, limits.max_pending_intro_requests - 1, fn(n) {
    fill(daemon, name, n, deadline)
  })
  assert rows(settings) == limits.max_pending_intro_requests - 1
  let assert Ok(engine.Room(_)) = engine.intro_intake(engine, name.queue)

  // Bad, good, expired and good, and then bad again. The first good one
  // takes the last place. The expired one is settled, since it needs no
  // place. The second good one stops the batch, and what follows it waits.
  let expired = sealed(name, names.empty_ticket(9001), <<>>, names.in(-10))
  let bad = flip_last(good(name, 9002))
  list.each(
    [bad, good(name, 1001), expired, good(name, 1002), bad, good(name, 1003)],
    names.inject(world, name.queue, _),
  )
  assert intro_fetcher.run_round(round, dict.new()) == Ok(AtLimit)
  assert acks(world) == [3]
  assert list.length(names.stored(world, name)) == 3
  assert rows(settings) == limits.max_pending_intro_requests
  assert engine.intro_intake(engine, name.queue) == Ok(engine.Full)

  // Full: a round asks the engine and never the network.
  let polled = fetches(world)
  list.repeat(Nil, 5)
  |> list.each(fn(_) {
    assert intro_fetcher.run_round(round, dict.new()) == Ok(AtLimit)
  })
  assert fetches(world) == polled

  // A repeat of a held request is settled even when there is no room.
  assert engine.receive_intro(engine, name.queue, names.arrival(2, deadline))
    == Ok(engine.Settled)
  assert engine.receive_intro(engine, name.queue, names.arrival(5000, deadline))
    == Ok(engine.NoRoom)

  // A decision frees one place, which the oldest waiting request takes.
  let assert [_, second, ..] = all_listed(daemon)
  let assert Ok(_) = api.intro_approve(daemon, second.request, None, None)
  assert intro_fetcher.run_round(round, dict.new()) == Ok(AtLimit)
  assert holds(daemon, 1002)
  assert !holds(daemon, 1003)

  // So does an expiry, and then everything else is taken or dropped.
  names.shift_wall(world, 2000)
  let assert Ok(Nil) = engine.sweep_intros(engine)
  let assert Ok(Polled(_)) = intro_fetcher.run_round(round, dict.new())
  assert holds(daemon, 1003)
  assert names.stored(world, name) == []
  assert names.count(
      names.database(settings),
      "SELECT count(*) FROM intro_requests WHERE state = 'pending'",
    )
    == limits.max_pending_intro_requests
  let _ = node.stop(daemon)
}

/// Runs `act` for each number from `first` to `last`, both included.
fn each_from(first: Int, last: Int, act: fn(Int) -> Nil) -> Nil {
  case first > last {
    True -> Nil
    False -> {
      act(first)
      each_from(first + 1, last, act)
    }
  }
}

fn fill(
  daemon: api.Daemon,
  name: intro.Name,
  n: Int,
  deadline: Instant,
) -> Nil {
  let assert Ok(engine.Settled) =
    engine.receive_intro(
      api.engine_handle(daemon),
      name.queue,
      names.arrival(n, deadline),
    )
  Nil
}

fn all_listed(daemon: api.Daemon) -> List(api.IntroView) {
  names.listed(daemon)
}

/// Whether the daemon holds the request with ticket `n`.
fn holds(daemon: api.Daemon, n: Int) -> Bool {
  // A repeat is settled without room, and anything new is not, so a full
  // name's answer says which this is.
  let assert Ok([name]) = engine.names(api.engine_handle(daemon))
  engine.receive_intro(
    api.engine_handle(daemon),
    name.queue,
    names.arrival(n, names.in(3000)),
  )
  == Ok(engine.Settled)
}

/// A running daemon at its limit does not poll, and resumes by itself soon
/// after a decision makes room.
pub fn a_running_fetcher_rests_while_full_and_resumes_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  each_from(1, limits.max_pending_intro_requests, fn(n) {
    fill(daemon, name, n, names.in(3600))
  })
  names.inject(world, name.queue, good(name, 1001))
  let _ = node.stop(daemon)

  let assert Ok(daemon) = node.start(settings)
  let asked = names.job_count(world, engine.IntroIntake)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.IntroIntake) >= asked + 3)
  })
  assert fetches(world) == 0

  let assert Ok([first, ..]) = api.intro_list(daemon, 0, 1)
  let assert Ok(Nil) = api.intro_decline(daemon, first.request)
  support.eventually(5000, fn() {
    support.when(names.stored(world, name) == [])
  })
  assert names.count(
      names.database(settings),
      "SELECT count(*) FROM intro_requests WHERE state = 'pending'",
    )
    == limits.max_pending_intro_requests
  let _ = node.stop(daemon)
}

/// Every round is followed by a rest, even at a mailbox that always
/// answers at once, and a failing mailbox gets longer ones. The timers are
/// the test's own, so it sees each rest that was asked for, and nothing is
/// polled until it ends one.
pub fn a_fetcher_rests_after_every_round_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, OperatorApproves)
  let armed = process.new_subject()
  let bad = flip_last(good(name, 1))

  // There is always something to return.
  names.network(world, fn(call) {
    case call {
      Call(Home, protocol.Fetch(wait_seconds: 25, ..)) -> {
        names.inject(world, name.queue, bad)
        names.Pass
      }
      _ -> names.Pass
    }
  })
  let assert Ok(_) =
    intro_fetcher.start(
      intro_fetcher.Config(
        ..names.fetcher_config(world, daemon),
        timer: timer.Injected(after: fn(after, fire) {
          process.send(armed, #(after, fire))
        }),
      ),
    )

  let #(wait, fire) = next_rest(armed)
  assert wait == intro_fetcher.rest_ms
  assert fetches(world) == 1
  fire()
  let #(wait, fire) = next_rest(armed)
  assert wait == intro_fetcher.rest_ms
  assert fetches(world) == 2

  // Now every poll fails, and the rests grow from the same floor.
  names.network(world, fn(_) { names.Unsent })
  let #(waits, _) =
    list.fold([1, 2, 3, 4], #([], fire), fn(seen, _) {
      let #(waits, fire) = seen
      fire()
      let #(wait, fire) = next_rest(armed)
      #([wait, ..waits], fire)
    })
  assert list.reverse(waits) == [1000, 1000, 2000, 4000]
  assert fetches(world) == 6
  let _ = node.stop(daemon)
}

/// The next rest a fetcher asks for. The other timers are the deadlines of
/// its runs, which are longer than any rest here. A second round's deadline
/// before a rest means that the fetcher did not rest.
fn next_rest(
  armed: process.Subject(#(Int, fn() -> Nil)),
) -> #(Int, fn() -> Nil) {
  find_rest(armed, 0)
}

fn find_rest(
  armed: process.Subject(#(Int, fn() -> Nil)),
  rounds: Int,
) -> #(Int, fn() -> Nil) {
  let assert Ok(#(after, fire)) = process.receive(armed, 30_000)
  let rounds = case after == intro_fetcher.round_deadline_ms {
    True -> rounds + 1
    False -> rounds
  }
  assert rounds <= 1

  case after < intro_fetcher.open_deadline_ms {
    True -> #(after, fire)
    False -> find_rest(armed, rounds)
  }
}

/// A rotation commits during the long poll, and the request that ends the
/// poll is sealed to the new key. Keys read before the poll would not open
/// it, and it would be dropped.
pub fn a_key_made_during_the_poll_opens_what_ends_it_test() {
  let world = names.start_world()
  let #(daemon, _, _) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let round = names.fetcher_config(world, daemon)

  // As the poll is sent, after the round has seen that there is room, the
  // name is rotated and a request to the new key arrives.
  names.network(world, fn(call) {
    case call {
      Call(Home, protocol.Fetch(wait_seconds: 25, ..)) -> {
        let assert Ok(Nil) = engine.rotate_name(engine, agents())
        let rotated = names.only_name(daemon)
        names.inject(world, rotated.queue, good(rotated, 1))
        names.Pass
      }
      _ -> names.Pass
    }
  })

  let assert Ok(Polled(_)) = intro_fetcher.run_round(round, dict.new())
  let assert [_] = names.listed(daemon)
  let _ = node.stop(daemon)
}

/// A name that is being removed takes nothing, and its round ends the
/// fetcher.
pub fn a_removed_name_ends_its_fetcher_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, OperatorApproves)
  let round = names.fetcher_config(world, daemon)
  names.inject(world, name.queue, good(name, 1))

  let assert Ok(Nil) = api.name_remove(daemon, agents())
  assert intro_fetcher.run_round(round, dict.new()) == Ok(intro_fetcher.Over)
  assert fetches(world) == 0
  assert names.listed(daemon) == []
  let _ = node.stop(daemon)
}

// ------------------------------------------------- automatic approval

/// Automatic approval is bounded for each name in each window, gives the
/// generated name and the small budget whatever the request says, and
/// leaves every request past the bound to the operator. A new window starts
/// again, and a clock set back does not open one.
pub fn automatic_approval_is_bounded_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, AutoApprove)
  let engine = api.engine_handle(daemon)
  let receive = fn(n) {
    let deadline = time.add(names.in(3600), shifted(world))
    let description = <<"intro-00000000":utf8>>
    let assert Ok(engine.Settled) =
      engine.receive_intro(
        engine,
        name.queue,
        names.arrival_of(names.empty_ticket(n), description, deadline),
      )
    Nil
  }
  let in_state = fn(state) {
    list.filter(all_listed(daemon), fn(one) { one.state == state })
  }

  each_from(1, limits.max_auto_approvals + 3, receive)
  let approved = in_state(intro_request.Approved)
  assert list.length(approved) == limits.max_auto_approvals
  assert list.length(in_state(intro_request.Pending)) == 3
  assert list.all(approved, fn(one) {
    one.contact_description == Some(intro.generated_description(one.request))
    && one.budget == Some(limits.auto_approval_budget)
  })
  assert list.length(
      list.unique(list.map(approved, fn(one) { one.contact_description })),
    )
    == limits.max_auto_approvals

  // Set back, the window is not over. Past its end there is a new one.
  names.shift_wall(world, -5000)
  receive(100)
  assert list.length(in_state(intro_request.Approved))
    == limits.max_auto_approvals
  names.shift_wall(world, limits.auto_approval_seconds)
  receive(101)
  assert list.length(in_state(intro_request.Approved))
    == limits.max_auto_approvals + 1
  let _ = node.stop(daemon)
}

/// The named daemon's shift now, which is how far its clock is from the
/// test's.
fn shifted(world: names.World) -> Int {
  let Instant(named) = support.shiftable_clock(world.wall)()
  let Instant(true_time) = support.now()
  named - true_time
}

/// No address but the daemon's own mailbox is contacted until a request is
/// approved, whatever is received, listed, declined or left to expire.
pub fn nothing_contacts_a_ticket_before_its_approval_test() {
  let world = names.start_world()
  let #(daemon, _, record) = names.start_named(world, OperatorApproves)
  let name = names.only_name(daemon)
  names.await_fetching(world)

  list.each([1, 2, 3], fn(n) {
    let deadline = names.in(3600)
    let request = sealed(name, names.empty_ticket(n), <<>>, deadline)
    names.append(world, name_record.queue(record), request, deadline)
  })
  support.eventually(15_000, fn() {
    support.when(list.length(names.listed(daemon)) == 3)
  })
  let assert [first, ..] = names.listed(daemon)
  let assert Ok(Nil) = api.intro_decline(daemon, first.request)

  // The redeemer has looked for work several times since.
  let seen = names.job_count(world, engine.ApprovedIntros)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.ApprovedIntros) >= seen + 3)
  })
  assert names.calls_where(world, fn(call) { call.place == Theirs }) == []
  assert names.job_count(world, engine.IntroTicket) == 0

  // An approval that did not commit contacts nothing either.
  let assert [second, ..] = names.listed(daemon)
  names.job(world, engine.ApproveIntro, engine.FailBeforeApply)
  assert api.intro_approve(daemon, second.request, None, None)
    == Error(api.Unavailable)
  names.clear_jobs(world)
  let seen = names.job_count(world, engine.ApprovedIntros)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.ApprovedIntros) >= seen + 3)
  })
  assert names.calls_where(world, fn(call) { call.place == Theirs }) == []

  // The approval that commits is what does, for its own ticket alone.
  let assert Ok(_) = api.intro_approve(daemon, second.request, None, None)
  support.eventually(15_000, fn() {
    support.when(
      names.calls_where(world, fn(call) { call.place == Theirs }) != [],
    )
  })
  let wanted =
    list.map([1, 2, 3], fn(n) { names.keys_of(names.empty_ticket(n)).locator })
  let fetched =
    names.calls_where(world, fn(call) { call.place == Theirs })
    |> list.map(fn(call) {
      let assert protocol.GetBlob(blob:, ..) = call.request
      blob
    })
    |> list.unique
  let assert [blob] = fetched
  assert list.contains(wanted, blob)
  let _ = node.stop(daemon)
}

// ------------------------------------------- receiving against a model

/// One step of a run: a request arrives, is decided or fails, or the clock
/// moves and the sweep runs.
type Step {
  Arrives(ticket: Int, lasting: Int)
  Approves(ticket: Int)
  Declines(ticket: Int)
  Fails(ticket: Int)
  Passes(seconds: Int)
}

/// What the model knows of one ticket: its state, its first deadline, and
/// how long it is remembered.
type Known {
  Known(model: intro_request.Model, keep_until: Int)
}

/// The steps of one run.
///
/// Each list that qcheck generates starts one draw after the list before
/// it, so its runs were nearly the same: 365 steps, only 38 of them
/// different. Each run therefore draws a number of its own, and every step
/// is made from that number and the step's. No step depends on its place,
/// so shrinking can drop any of them without changing the others.
fn steps() -> qcheck.Generator(List(Step)) {
  let any = qcheck.bounded_int(0, 1_000_000_000)
  let numbers = qcheck.generic_list(any, qcheck.bounded_int(1, 25))
  use own, numbers <- qcheck.map2(any, numbers)

  list.map(numbers, fn(number) {
    let digest = primitives.sha256(<<own:32, number:32>>)
    let assert <<kind:32, ticket:32, detail:32, _:bytes>> = digest
    step(kind % 10, ticket % 4 + 1, detail)
  })
}

/// One step of this kind.
fn step(kind: Int, ticket: Int, detail: Int) -> Step {
  case kind {
    0 | 1 | 2 | 3 -> Arrives(ticket:, lasting: detail % 451 - 50)
    4 -> Approves(ticket)
    5 -> Declines(ticket)
    6 -> Fails(ticket)
    _ -> Passes(detail % 201)
  }
}

/// What the model holds: every remembered ticket, the time, and the floor.
type Model {
  Model(known: dict.Dict(Int, Known), now: Int, floor: Int)
}

/// Runs of arrivals, decisions, failures and time, against
/// `core/intro_request` and a map from each ticket. After every step the
/// daemon holds exactly the model's requests, in the model's states. A
/// ticket has one row at most, and a finished one never returns. An open
/// one has its ticket and description, and a finished one has neither.
pub fn receiving_and_deciding_follow_the_model_property_test() {
  let world = names.start_world()

  qcheck.default_config()
  |> qcheck.with_test_count(30)
  |> qcheck.with_seed(qcheck.seed(17))
  |> qcheck.run(steps(), fn(steps) {
    let clock = support.fresh("model_clock")
    support.shift_clock(clock, 1_800_000_000)
    let settings =
      config.Config(
        ..names.named_config(world),
        clock: support.fixed_clock(clock),
      )
    let assert Ok(daemon) = node.start_offline(settings)
    let engine = api.engine_handle(daemon)
    let assert Ok(Nil) = engine.create_name(engine, agents(), OperatorApproves)
    let queue = names.only_name(daemon).queue
    let assert Ok(Nil) = engine.name_settled(engine, queue, 1)

    list.fold(steps, Model(dict.new(), 1_800_000_000, 0), fn(model, step) {
      let next = run_step(daemon, clock, queue, model, step)
      check_model(names.database(settings), next)
      next
    })
    node.stop(daemon)
  })
}

/// Takes one step in the daemon and in the model.
fn run_step(
  daemon: api.Daemon,
  clock: String,
  queue: id.Id(id.Queue),
  model: Model,
  step: Step,
) -> Model {
  let engine = api.engine_handle(daemon)
  let Model(known:, now:, floor:) = model

  case step {
    Arrives(ticket:, lasting:) -> {
      let deadline = now + lasting
      let assert Ok(engine.Settled) =
        engine.receive_intro(
          engine,
          queue,
          names.arrival(ticket, Instant(deadline)),
        )
      let fresh = Known(intro_request.pending(Instant(deadline)), deadline)

      case lasting >= 0 && deadline > floor, dict.get(known, ticket) {
        False, _ -> model
        True, Error(Nil) -> remember(model, ticket, fresh)

        True, Ok(held) ->
          remember(
            model,
            ticket,
            Known(..held, keep_until: int.max(held.keep_until, deadline)),
          )
      }
    }

    Approves(ticket:) ->
      decide(model, ticket, intro_request.Approve(Instant(now)), fn() {
        use request <- with_request(daemon, ticket)
        engine.approve_intro(engine, request, None, None) |> result.replace(Nil)
      })

    Declines(ticket:) ->
      decide(model, ticket, intro_request.Decline, fn() {
        use request <- with_request(daemon, ticket)
        engine.decline_intro(engine, request)
      })

    // The engine answers a failure nothing is waiting for with success, and
    // changes nothing, so only the state is compared.
    Fails(ticket:) -> {
      let _ = {
        use request <- with_request(daemon, ticket)
        engine.fail_intro(engine, request, intro.Final) |> result.replace(Nil)
      }
      step_model(model, ticket, intro_request.RedemptionFailed).0
    }

    Passes(seconds:) -> {
      let now = now + seconds
      support.shift_clock(clock, now)
      let assert Ok(Nil) = engine.sweep_intros(engine)

      let ticked =
        dict.map_values(known, fn(_, held) {
          let assert Ok(moved) =
            intro_request.transition(
              held.model,
              intro_request.Tick(Instant(now)),
            )
          Known(..held, model: moved)
        })
      let is_gone = fn(held: Known) {
        held.keep_until < now && !is_open(held.model.state)
      }
      let gone = list.filter(dict.values(ticked), is_gone)

      Model(
        known: dict.filter(ticked, fn(_, held) { !is_gone(held) }),
        now:,
        floor: list.fold(gone, floor, fn(floor, held) {
          int.max(floor, held.keep_until)
        }),
      )
    }
  }
}

fn remember(model: Model, ticket: Int, held: Known) -> Model {
  Model(..model, known: dict.insert(model.known, ticket, held))
}

/// Whether a request is still to be decided or redeemed.
fn is_open(state: intro_request.State) -> Bool {
  state == intro_request.Pending || state == intro_request.Approved
}

/// The model after an event, and whether the event was accepted.
fn step_model(
  model: Model,
  ticket: Int,
  event: intro_request.Event,
) -> #(Model, Bool) {
  let stepped = {
    use held <- result.try(dict.get(model.known, ticket))
    use next <- result.map(
      intro_request.transition(held.model, event) |> result.replace_error(Nil),
    )
    remember(model, ticket, Known(..held, model: next))
  }

  case stepped {
    Ok(next) -> #(next, True)
    Error(Nil) -> #(model, False)
  }
}

/// Takes an operator's step in both. The daemon accepts it exactly when the
/// machine does.
fn decide(
  model: Model,
  ticket: Int,
  event: intro_request.Event,
  act: fn() -> Result(Nil, engine.Failure),
) -> Model {
  let #(next, accepted) = step_model(model, ticket, event)

  assert result.is_ok(act()) == accepted
  next
}

/// Runs something on the daemon's request for a ticket, if it has one. A
/// description names its ticket, but a finished request has none, so the
/// request is found by its locator through the database.
fn with_request(
  daemon: api.Daemon,
  ticket: Int,
  act: fn(id.Id(intro.Request)) -> Result(Nil, engine.Failure),
) -> Result(Nil, engine.Failure) {
  let locator = names.keys_of(names.empty_ticket(ticket)).locator
  let path = api.state_dir(daemon) <> "/" <> node.database_file
  let found =
    names.rows(
      path,
      "SELECT request FROM intro_requests WHERE locator = "
        <> names.blob(id.to_bytes(locator)),
      decode.field(0, decode.bit_array, decode.success),
    )

  case found {
    [] -> Error(engine.NotFound)
    [bytes, ..] -> {
      let assert Ok(request) = id.from_bytes(bytes)
      act(request)
    }
  }
}

/// The rows are exactly the model's, and each holds its secrets exactly
/// while it is open.
fn check_model(path: String, model: Model) -> Nil {
  let row = {
    use locator <- decode.field(0, decode.bit_array)
    use state <- decode.field(1, decode.string)
    use deadline <- decode.field(2, decode.int)
    use kept <- decode.field(3, decode.int)
    use has_ticket <- decode.field(4, decode.int)
    use has_description <- decode.field(5, decode.int)
    decode.success(#(
      locator,
      #(state, deadline, kept, has_ticket, has_description),
    ))
  }
  let found =
    names.rows(
      path,
      "SELECT locator, state, deadline, keep_until, ticket IS NOT NULL,
              description IS NOT NULL FROM intro_requests",
      row,
    )

  let expected =
    dict.fold(model.known, [], fn(expected, ticket, held) {
      let locator = names.keys_of(names.empty_ticket(ticket)).locator
      let secrets = case is_open(held.model.state) {
        True -> 1
        False -> 0
      }
      let name = string.lowercase(string.inspect(held.model.state))
      let Instant(deadline) = held.model.deadline

      [
        #(
          id.to_bytes(locator),
          #(name, deadline, held.keep_until, secrets, secrets),
        ),
        ..expected
      ]
    })

  assert list.length(found) == list.length(expected)
  assert dict.from_list(found) == dict.from_list(expected)
}
