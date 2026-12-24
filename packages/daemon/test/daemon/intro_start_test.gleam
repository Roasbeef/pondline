//// Committing a request to a published name (ADR-017): the pin, the
//// approval of a change, idempotency keys, what one commit makes, and what
//// the store keeps.

import core/endpoint
import core/field
import core/intro_key
import core/limits
import core/name_record.{
  AnotherChangeGiven, ApprovalNotNeeded, Approved, DnssecVouched, Finding,
  FirstContact, NeedsApproval, NoIdGiven, PinForAnotherName, PinWrite,
  SameRecord, Updated, WebOriginVouched,
}
import core/offer
import core/relationship
import core/route
import core/secret
import core/time.{type Instant}
import daemon/api
import daemon/config
import daemon/engine
import daemon/intro_send.{Delivered, Expired, Preparing}
import daemon/intro_support.{agents} as names
import daemon/mail
import daemon/node
import daemon/send_support.{type Stage, at} as sends
import daemon/store.{KeepPin, PinMoved, SendCommitted, WritePin}
import daemon/support
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import primitives
import primitives/suite
import sqlight

/// Another record for the tests' name. Each call gives a new key.
fn other_record() -> name_record.Record {
  let assert Ok(pair) = intro_key.generate(suite.suite())
  sends.record_for(pair)
}

fn web(record: name_record.Record) -> name_record.Finding {
  Finding(agents(), record, WebOriginVouched)
}

fn pin_of(stage: Stage) -> Option(name_record.Pin) {
  let assert Ok(pin) = engine.intro_pin(stage.sender.engine, agents())
  pin
}

fn check(
  pin: Option(name_record.Pin),
  found: name_record.Finding,
  approval: Option(name_record.ChangeId),
  now: Instant,
) {
  name_record.check_pin(primitives.sha256, pin, found, approval, now)
}

fn begin(stage: Stage, key: String, pin: store.SendPin) {
  engine.start_intro_send(stage.sender.engine, sends.ask(Some(key)), pin)
}

/// Everything a request makes, by how many rows there are: pins, requests,
/// offers.
fn made(stage: Stage) -> #(Int, Int, Int) {
  let rows = fn(table) { sends.count(stage, "SELECT count(*) FROM " <> table) }
  #(rows("intro_pins"), rows("intro_sends"), rows("offers"))
}

// --------------------------------------------------------------- the pin

/// Each of `check_pin`'s five results and two errors, with a pin from the
/// store, and what a commit by it leaves. The two that give no pin cannot
/// be committed by, because a `SendPin` can only be made from a pin.
pub fn each_pin_result_commits_what_it_says_test() {
  let stage = sends.stage()
  let ours = sends.record_for(stage.key)
  let revision = fn() {
    let assert Some(pin) = pin_of(stage)
    name_record.pin_to_row(pin).revision
  }

  // First contact, and here by the web origin.
  let assert Ok(FirstContact(write)) = check(None, web(ours), None, at(0))
  let assert Ok(engine.StartedSend(first)) =
    begin(stage, "first", WritePin(write))
  assert pin_of(stage) == Some(write.pin)
  assert first.vouched_by == WebOriginVouched
  assert revision() == 1

  // The same finding again writes nothing.
  let assert Ok(SameRecord(pin)) = check(pin_of(stage), web(ours), None, at(5))
  let assert Ok(engine.StartedSend(_)) = begin(stage, "same", KeepPin(pin))
  assert pin_of(stage) == Some(write.pin)

  // The same record by DNSSEC updates the pin.
  let assert Ok(Updated(write)) =
    check(pin_of(stage), sends.found(ours), None, at(6))
  let assert Ok(engine.StartedSend(updated)) =
    begin(stage, "updated", WritePin(write))
  assert updated.vouched_by == DnssecVouched
  assert revision() == 2

  // A changed record needs approval, and its own identifier gives it.
  let moved = other_record()
  let assert Ok(NeedsApproval(change, NoIdGiven)) =
    check(pin_of(stage), sends.found(moved), None, at(7))
  let assert Ok(other) = name_record.parse_change_id(string.repeat("0", 64))
  let assert Ok(NeedsApproval(_, AnotherChangeGiven)) =
    check(pin_of(stage), sends.found(moved), Some(other), at(7))
  let assert Ok(typed) =
    name_record.parse_change_id(name_record.change_id(change))
  let assert Ok(Approved(write)) =
    check(pin_of(stage), sends.found(moved), Some(typed), at(8))
  let assert Ok(engine.StartedSend(approved)) =
    begin(stage, "approved", WritePin(write))
  assert approved.record == moved
  assert revision() == 3

  // The same identifier is now not needed, and a pin for another name is
  // never used.
  assert check(pin_of(stage), sends.found(moved), Some(typed), at(9))
    == Error(ApprovalNotNeeded)
  let elsewhere = Finding(names.other_name(), moved, DnssecVouched)
  assert check(pin_of(stage), elsewhere, None, at(9))
    == Error(PinForAnotherName)

  // The pin survives a restart, whole.
  let before = pin_of(stage)
  let stage = sends.restart(stage)
  assert pin_of(stage) == before
  assert made(stage) == #(1, 4, 4)
  sends.close(stage)
}

/// Two requests were decided by the same old pin. Whichever commits first
/// wins, and the second writes nothing, whatever it was about to do: accept
/// a change, accept the very same change, or use the old record.
pub fn only_one_of_two_decisions_by_one_pin_is_kept_test() {
  let stage = sends.stage()
  let ours = sends.record_for(stage.key)
  let assert Ok(FirstContact(write)) =
    check(None, sends.found(ours), None, at(0))
  let assert Ok(engine.StartedSend(_)) = begin(stage, "a", WritePin(write))
  let old = pin_of(stage)
  let assert Some(old_pin) = old

  let change = sends.found(other_record())
  let typed = sends.id_of(stage, change)
  let assert Ok(Approved(accepted)) = check(old, change, Some(typed), at(1))
  let another = sends.found(other_record())
  let other_id = sends.id_of(stage, another)
  let assert Ok(Approved(other)) = check(old, another, Some(other_id), at(1))

  let assert Ok(engine.StartedSend(_)) = begin(stage, "b", WritePin(accepted))
  let after = made(stage)
  list.each([WritePin(other), WritePin(accepted), KeepPin(old_pin)], fn(pin) {
    assert begin(stage, "c", pin) == Ok(engine.PinChanged)
  })
  assert made(stage) == after
  assert pin_of(stage) == Some(accepted.pin)

  // Deciding again asks the operator again, and the identifier that was
  // right for the other change is not right for this one.
  let assert Ok(NeedsApproval(_, AnotherChangeGiven)) =
    check(pin_of(stage), another, Some(other_id), at(2))
  sends.close(stage)
}

/// A first contact decided before another request's first contact is
/// refused, even when both found the same record.
pub fn only_one_first_contact_is_kept_test() {
  let stage = sends.stage()
  let ours = sends.found(sends.record_for(stage.key))
  let assert Ok(FirstContact(write)) = check(None, ours, None, at(0))

  let assert Ok(engine.StartedSend(_)) = begin(stage, "a", WritePin(write))
  assert begin(stage, "b", WritePin(write)) == Ok(engine.PinChanged)
  assert made(stage) == #(1, 1, 1)
  sends.close(stage)
}

/// The pin moves away and back, in one second, so its record, its voucher
/// and its date are all as they were. Only the revision differs. A write
/// and a kept pin from before are both refused, and the old identifier
/// matches no change any more.
pub fn a_pin_that_moved_away_and_back_is_another_pin_test() {
  let stage = sends.stage()
  let ours = sends.found(sends.record_for(stage.key))
  let away = sends.found(other_record())
  let assert Ok(FirstContact(write)) = check(None, ours, None, at(0))
  let assert Ok(engine.StartedSend(_)) = begin(stage, "a", WritePin(write))

  let old = pin_of(stage)
  let assert Some(old_pin) = old
  let old_id = sends.id_of(stage, away)
  let assert Ok(Approved(there)) = check(old, away, Some(old_id), at(0))
  let assert Ok(engine.StartedSend(_)) = begin(stage, "b", WritePin(there))
  let back_id = sends.id_of(stage, ours)
  let assert Ok(Approved(back)) =
    check(pin_of(stage), ours, Some(back_id), at(0))
  let assert Ok(engine.StartedSend(_)) = begin(stage, "c", WritePin(back))

  let assert Some(now) = pin_of(stage)
  let row = name_record.pin_to_row
  assert name_record.PinRow(..row(now), revision: 1) == row(old_pin)
  assert row(now).revision == 3

  let before = made(stage)
  assert begin(stage, "d", KeepPin(old_pin)) == Ok(engine.PinChanged)
  assert begin(stage, "d", WritePin(there)) == Ok(engine.PinChanged)
  assert made(stage) == before
  assert pin_of(stage) == Some(now)
  let assert Ok(NeedsApproval(_, AnotherChangeGiven)) =
    check(pin_of(stage), away, Some(old_id), at(0))
  sends.close(stage)
}

/// A start made by hand, for a test that has no engine.
fn start(pin: store.SendPin, key: Option(String)) -> store.SendStart {
  let real = suite.suite()
  let assert Ok(inbox) = route.new_inbox(real, names.their_endpoint())
  let terms = relationship.Terms(inbox:, description: "", budget: 1)
  let assert Ok(made) = offer.create(real, terms, offer.AutoApprove, at(0))
  let assert Ok(request) = field.fresh_id(real)

  store.SendStart(
    request:,
    offer: made,
    pin:,
    contact_name: "agents@example.com",
    ticket: secret.new(<<"ticket":utf8>>),
    description: secret.new(<<"words":utf8>>),
    key: option.map(key, fn(key) { #(key, <<1:256>>) }),
  )
}

/// The race itself: many connections commit at once, each with a different
/// change that was accepted from the same old pin. Exactly one does, and
/// the pin that is left is the one it wrote.
pub fn concurrent_changes_of_one_pin_keep_exactly_one_test() {
  let path = support.fresh("pin_race") <> ".db"
  let assert Ok(first) = store.open(path, suite.suite())
  let record = other_record()
  let assert Ok(FirstContact(write)) =
    check(None, sends.found(record), None, at(0))
  let assert Ok(SendCommitted(..)) =
    store.start_intro_send(first, at(0), start(WritePin(write), Some("a")))
  let assert Ok(old) = store.intro_pin(first, agents())

  let racers = 8
  let done = process.new_subject()
  list.each(list.repeat(Nil, racers), fn(_) {
    process.spawn(fn() {
      let found = sends.found(other_record())
      let assert Ok(NeedsApproval(change, _)) = check(old, found, None, at(1))
      let assert Ok(typed) =
        name_record.parse_change_id(name_record.change_id(change))
      let assert Ok(Approved(write)) = check(old, found, Some(typed), at(1))
      let assert Ok(opened) = store.open(path, suite.suite())
      let key = string.inspect(process.self())
      let outcome =
        store.start_intro_send(opened, at(1), start(WritePin(write), Some(key)))
      let assert Ok(Nil) = store.close(opened)
      process.send(done, #(outcome, write.pin))
    })
  })

  let outcomes =
    list.map(list.repeat(Nil, racers), fn(_) {
      let assert Ok(outcome) = process.receive(done, 60_000)
      outcome
    })
  let #(won, lost) =
    list.partition(outcomes, fn(outcome) { outcome.0 != Ok(PinMoved) })
  let assert [#(Ok(SendCommitted(record:, ..)), pin)] = won
  assert list.length(lost) == racers - 1
  assert store.intro_pin(first, agents()) == Ok(Some(pin))
  assert record.record == name_record.pin_record(pin)
  assert names.count(path, "SELECT count(*) FROM intro_sends") == 2
  assert names.count(path, "SELECT count(*) FROM offers") == 2
  let assert Ok(Nil) = store.close(first)
}

/// Many connections commit a request without a key at once. Exactly one is
/// kept.
pub fn concurrent_repeats_without_a_key_keep_exactly_one_test() {
  let path = support.fresh("repeat_race") <> ".db"
  let assert Ok(first) = store.open(path, suite.suite())
  let assert Ok(FirstContact(write)) =
    check(None, sends.found(other_record()), None, at(0))

  let done = process.new_subject()
  list.each(list.repeat(Nil, 6), fn(_) {
    process.spawn(fn() {
      let assert Ok(opened) = store.open(path, suite.suite())
      let outcome =
        store.start_intro_send(opened, at(0), start(WritePin(write), None))
      let assert Ok(Nil) = store.close(opened)
      process.send(done, outcome)
    })
  })
  let outcomes =
    list.map(list.repeat(Nil, 6), fn(_) {
      let assert Ok(outcome) = process.receive(done, 60_000)
      outcome
    })
  let #(won, lost) =
    list.partition(outcomes, fn(outcome) { outcome != Ok(store.NameBusy) })
  let assert [Ok(SendCommitted(..))] = won
  assert list.length(lost) == 5
  let assert Ok(Nil) = store.close(first)
}

/// A stored pin that does not read back is an error, and never an absent
/// pin. Otherwise the next lookup would be a first contact, and would
/// accept anything.
pub fn a_damaged_pin_is_not_a_first_contact_test() {
  let stage = sends.stage()
  let record = sends.commit(stage, None)
  let good = name_record.encode(record.record)
  let store_record = fn(text) {
    names.execute(
      names.database(stage.settings),
      "UPDATE intro_pins SET record = '" <> text <> "'",
    )
  }

  list.each(["pondline:v=1;", good <> ";x=1"], fn(damaged) {
    store_record(damaged)
    assert engine.intro_pin(stage.sender.engine, record.name)
      == Error(engine.Unavailable)
    let assert Ok(FirstContact(write)) =
      check(None, sends.found(other_record()), None, at(0))
    assert begin(stage, "x", WritePin(write)) == Error(engine.Unavailable)
  })
  store_record(good)
  assert pin_of(stage) != None
  assert made(stage) == #(1, 1, 1)
  sends.close(stage)
}

// ---------------------------------------------------------------- one commit

/// The commit that makes a request fails before it applies, or applies and
/// its answer is lost, at the engine and at the store. Either everything is
/// there or nothing is. The same command again then gives one request, one
/// ticket and one offer, with a key and without one.
pub fn a_lost_commit_leaves_all_of_a_request_or_none_test() {
  use keyed <- list.each([Some("key"), None])
  use fate <- list.each([
    #(Some(engine.FailBeforeApply), None, 0),
    #(Some(engine.ApplyThenFail), None, 1),
    #(None, Some(store.Down), 0),
    #(None, Some(store.AckLost), 1),
  ])
  let #(engine_fate, store_fate, kept) = fate

  // The store's fault is armed for one transaction only.
  let armed = support.fresh("armed")
  let stage = sends.stage()
  node.stop(stage.daemon)
  let settings =
    config.Config(
      ..stage.settings,
      store_faults: Some(fn() {
        case support.fixed_clock(armed)(), store_fate {
          time.Instant(1), Some(fate) -> {
            support.shift_clock(armed, 0)
            fate
          }
          _, _ -> store.Proceed
        }
      }),
    )
  let stage = sends.start_again(sends.Stage(..stage, settings:))
  let engine = stage.sender.engine
  case engine_fate {
    Some(fate) -> sends.fates(stage, engine.StartIntroSend, [fate])
    None -> support.shift_clock(armed, 1)
  }

  let found = sends.found(sends.record_for(stage.key))
  let first = sends.decision(stage, found, None)
  assert engine.start_intro_send(engine, sends.ask(keyed), first)
    == Error(engine.Unavailable)
  assert made(stage) == #(kept, kept, kept)

  // The daemon dies before anyone can act on that.
  let stage = sends.restart(stage)
  let engine = stage.sender.engine
  assert made(stage) == #(kept, kept, kept)
  let again = sends.decision(stage, found, None)
  let repeated = engine.start_intro_send(engine, sends.ask(keyed), again)
  let before = engine.earlier_intro_send(engine, sends.ask(keyed))
  case keyed, kept, repeated {
    Some(_), 1, Ok(engine.StartedBefore(_)) -> Nil
    _, 0, Ok(engine.StartedSend(_)) -> Nil
    None, 1, Error(engine.Refused(_)) -> Nil
    _, _, _ -> panic as "a repeat makes no second request"
  }
  case keyed {
    Some(_) -> {
      let assert Ok(Some(_)) = before
      Nil
    }
    None -> {
      let assert Error(engine.Refused(message)) = before
      assert string.contains(message, "pondline intro sent")
    }
  }
  assert made(stage) == #(1, 1, 1)
  assert sends.held(stage) == #(1, 1, 0)

  // Every offer belongs to a request.
  assert sends.count(
      stage,
      "SELECT count(*) FROM offers WHERE invitation NOT IN
       (SELECT invitation FROM intro_sends)",
    )
    == 0
  sends.close(stage)
}

/// The database refuses the offer, or the request, after the new pin was
/// written. Nothing of the commit is kept, the pin included, for a first
/// contact and for an approved change. Once the database works again, the
/// same decision still holds.
pub fn a_pin_is_never_kept_without_its_request_test() {
  use table <- list.each(["offers", "intro_sends"])
  let stage = sends.stage()
  let path = names.database(stage.settings)
  let refuse =
    "CREATE TRIGGER refuse BEFORE INSERT ON "
    <> table
    <> " BEGIN SELECT RAISE(ABORT, 'refused'); END"

  let whole = fn(key, pin: store.SendPin) {
    let before = #(pin_of(stage), made(stage))
    names.execute(path, refuse)
    assert begin(stage, key, pin) == Error(engine.Unavailable)
    names.execute(path, "DROP TRIGGER refuse")
    assert #(pin_of(stage), made(stage)) == before
    let assert Ok(engine.StartedSend(_)) = begin(stage, key, pin)
    Nil
  }

  let ours = sends.found(sends.record_for(stage.key))
  whole("first", sends.decision(stage, ours, None))
  let change = sends.found(other_record())
  let approval = Some(sends.id_of(stage, change))
  whole("second", sends.decision(stage, change, approval))
  assert made(stage) == #(1, 2, 2)
  sends.close(stage)
}

/// A key names one request, with the arguments it was first used with. Any
/// other argument under it is refused. How the name was looked up is not an
/// argument, so it is not even given here. A repeat is answered without any
/// decision about the pin, and changes nothing.
pub fn a_key_names_one_request_and_its_arguments_test() {
  let stage = sends.stage()
  let engine = stage.sender.engine
  let ask = sends.ask(Some("key"))
  assert engine.earlier_intro_send(engine, ask) == Ok(None)
  let record = sends.commit(stage, Some("key"))
  assert engine.earlier_intro_send(engine, ask) == Ok(Some(record))

  // The pin that decided the repeat is out of date, and the repeat is
  // still answered.
  let assert Ok(FirstContact(write)) =
    check(None, sends.found(other_record()), None, at(0))
  assert engine.start_intro_send(engine, ask, WritePin(write))
    == Ok(engine.StartedBefore(record))

  let others = [
    engine.SendAsk(..ask, name: names.other_name()),
    engine.SendAsk(..ask, description: secret.new(<<"other":utf8>>)),
    engine.SendAsk(..ask, approval: offer.OperatorApproves),
    engine.SendAsk(..ask, budget: 11),
  ]
  let refused =
    Error(engine.Refused("the idempotency key was used for a different request"))
  list.each(others, fn(other) {
    assert engine.earlier_intro_send(engine, other) == refused
    assert engine.start_intro_send(engine, other, WritePin(write))
      |> result.replace(Nil)
      == refused |> result.replace(Nil)
  })

  // Another key is another request, and the same name twice over.
  let second = sends.commit(stage, Some("other key"))
  assert second.request != record.request
  assert second.contact_name != record.contact_name
  assert string.starts_with(second.contact_name, "agents@example.com-")
  assert made(stage) == #(1, 2, 2)
  sends.close(stage)
}

/// Without a key, a request to a name is refused until the earlier one's
/// deadline, whatever state that one is in. Another name is not affected.
pub fn a_repeat_without_a_key_waits_for_the_deadline_test() {
  let stage = sends.stage()
  let engine = stage.sender.engine
  let record = sends.ready(stage)
  let refused = fn() {
    let assert Error(engine.Refused(message)) =
      engine.earlier_intro_send(engine, sends.ask(None))
    assert string.contains(message, "pondline intro sent")
    assert string.contains(message, "--idempotency-key")
  }
  refused()

  let elsewhere = engine.SendAsk(..sends.ask(None), name: names.other_name())
  assert engine.earlier_intro_send(engine, elsewhere) == Ok(None)

  sends.script_but(stage, fn(_) { None })
  let _ = sends.attempt(stage, record.request, None)
  assert sends.state(stage, record.request) == Delivered
  refused()
  sends.set_wall(stage, limits.intro_request_seconds - 1)
  refused()
  sends.set_wall(stage, limits.intro_request_seconds)
  assert engine.earlier_intro_send(engine, sends.ask(None)) == Ok(None)
  sends.close(stage)
}

/// What the operator gives is bounded before anything else happens, and no
/// refusal repeats it.
pub fn what_is_asked_is_bounded_test() {
  let stage = sends.stage()
  let engine = stage.sender.engine
  let words = fn(size) { secret.new(<<string.repeat("w", size):utf8>>) }
  let ask = sends.ask(Some("key"))
  let assert Ok(None) =
    engine.earlier_intro_send(
      engine,
      engine.SendAsk(..ask, description: words(limits.max_description_bytes)),
    )

  let bad = [
    engine.SendAsk(..ask, description: words(0)),
    engine.SendAsk(..ask, description: words(limits.max_description_bytes + 1)),
    engine.SendAsk(..ask, budget: 0),
    engine.SendAsk(..ask, budget: limits.max_budget_messages + 1),
    engine.SendAsk(..ask, key: Some("")),
    engine.SendAsk(
      ..ask,
      key: Some(string.repeat("k", limits.max_send_key_bytes + 1)),
    ),
  ]
  let assert Ok(FirstContact(write)) =
    check(None, sends.found(other_record()), None, at(0))
  list.each(bad, fn(ask) {
    let assert Error(engine.Refused(message)) =
      engine.earlier_intro_send(engine, ask)
    assert !string.contains(message, "ww") && !string.contains(message, "kk")
    let assert Error(engine.Refused(_)) =
      engine.start_intro_send(engine, ask, WritePin(write))
  })
  assert made(stage) == #(0, 0, 0)
  sends.close(stage)
}

/// A daemon whose own mailbox is a loopback address makes no request. Its
/// ticket would name a place nobody else can reach.
pub fn a_request_needs_an_onion_mailbox_test() {
  let stage = sends.stage()
  node.stop(stage.daemon)
  let assert Ok(port) = endpoint.port(7000)
  let settings =
    config.Config(
      ..stage.settings,
      mailbox: config.Mailbox(
        ..stage.settings.mailbox,
        endpoint: endpoint.Loopback(port),
      ),
      carrier: endpoint.TorOrLoopback,
    )
  let stage = sends.start_again(sends.Stage(..stage, settings:))
  let assert Error(engine.Refused(message)) =
    engine.earlier_intro_send(stage.sender.engine, sends.ask(None))
  assert string.contains(message, "onion")
  sends.close(stage)
}

// --------------------------------------------------------------- the store

/// The schema refuses a request that keeps something its state must not,
/// or lacks something it must have. No statement can leave one behind.
pub fn the_schema_holds_what_each_send_state_may_keep_test() {
  let path = support.fresh("send_checks") <> ".db"
  let assert Ok(opened) = store.open(path, suite.suite())
  let assert Ok(Nil) = store.close(opened)
  let assert Ok(connection) = sqlight.open(path)
  let insert = fn(state, ticket, description, sealed, contact, key, digest) {
    let values =
      string.join([ticket, description, sealed, contact, key, digest], ", ")
    sqlight.exec("DELETE FROM intro_sends;
       INSERT INTO intro_sends
         (request, invitation, name, record, vouched_by, state, deadline,
          created_at, contact_name, proofs, ticket, description, sealed,
          contact, key, digest)
       VALUES (x'01', x'02', 'a@b.c', 'r', 'dnssec', '" <> state <> "', 1, 1, 'n', 0, " <> values <> ");", connection)
    |> result.is_ok
  }
  let no = "NULL"
  let x = "x'07'"

  assert insert("preparing", x, x, no, no, no, no)
  assert insert("preparing", x, x, no, no, "'k'", x)
  assert !insert("preparing", no, x, no, no, no, no)
  assert !insert("preparing", x, no, no, no, no, no)
  assert !insert("preparing", x, x, x, no, no, no)
  assert !insert("preparing", x, x, no, no, "'k'", no)
  assert !insert("preparing", x, x, no, no, no, x)
  list.each(["sealed", "sending"], fn(state) {
    assert insert(state, no, no, x, no, no, no)
    assert !insert(state, no, no, no, no, no, no)
    assert !insert(state, x, no, x, no, no, no)
    assert !insert(state, no, x, x, no, no, no)
  })
  list.each(["delivered", "expired", "unconfirmed"], fn(state) {
    assert insert(state, no, no, no, no, no, no)
    assert !insert(state, no, no, x, no, no, no)
    assert !insert(state, x, x, no, no, no, no)
    assert !insert(state, no, no, no, x, no, no)
  })
  assert insert("connected", no, no, no, x, no, no)
  assert !insert("connected", no, no, no, no, no, no)
  assert !insert("connected", no, no, x, x, no, no)
  assert !insert("other", no, no, no, no, no, no)
  let assert Ok(Nil) = sqlight.close(connection)
}

/// A finished request and its key are kept for a week, and until its
/// deadline. An unfinished one is never forgotten. Once it is forgotten,
/// its key can be used again.
pub fn finished_requests_are_forgotten_after_a_week_test() {
  let stage = sends.stage()
  let engine = stage.sender.engine
  let record = sends.commit(stage, Some("key"))
  let week = limits.send_key_seconds

  sends.set_wall(stage, week)
  assert engine.sweep_intro_sends(engine) == Ok(Nil)
  assert sends.state(stage, record.request) == Expired
  let assert Ok(Some(_)) =
    engine.earlier_intro_send(engine, sends.ask(Some("key")))

  sends.set_wall(stage, week + 1)
  assert engine.sweep_intro_sends(engine) == Ok(Nil)
  assert engine.intro_sends(engine, 0, 10) == Ok([])
  assert engine.earlier_intro_send(engine, sends.ask(Some("key"))) == Ok(None)
  assert pin_of(stage) != None
  sends.close(stage)
}

/// A populated database at schema 7, the last before this, migrates in
/// place. A published name, a stranger's request and a relationship are all
/// as they were, and the new tables are there, empty and in working order.
pub fn a_populated_seventh_schema_migrates_test() {
  let world = names.start_world()
  let #(daemon, settings, _) = names.start_still(world, offer.OperatorApproves)
  let name = names.only_name(daemon)
  let engine = daemon_engine(daemon)
  let assert Ok(engine.Settled) =
    engine.receive_intro(engine, name.queue, names.arrival(1, names.in(3600)))
  let assert Ok(_) = engine.invite(engine, "someone", offer.OperatorApproves, 4)
  let listed = names.listed(daemon)
  node.stop(daemon)

  // Take the file back to what a schema 7 build left on disk.
  let path = names.database(settings)
  names.execute(
    path,
    "DROP TABLE intro_sends; DROP TABLE intro_pins; PRAGMA user_version=7;",
  )
  let rows = fn() {
    list.map(["intro_names", "intro_requests", "offers"], fn(table) {
      names.count(path, "SELECT count(*) FROM " <> table)
    })
  }
  let before = rows()
  assert before == [1, 1, 1]

  let assert Ok(daemon) = node.start_offline(settings)
  assert names.only_name(daemon) == name
  assert names.listed(daemon) == listed
  assert rows() == before
  assert names.rows(
      path,
      "PRAGMA user_version",
      decode.field(0, decode.int, decode.success),
    )
    == [store.schema_version]

  let engine = daemon_engine(daemon)
  assert engine.intro_sends(engine, 0, 10) == Ok([])
  assert engine.intro_pin(engine, agents()) == Ok(None)
  let assert Ok(FirstContact(write)) =
    check(None, sends.found(other_record()), None, support.now())
  let assert PinWrite(replaces: None, ..) = write
  let assert Ok(engine.StartedSend(sent)) =
    engine.start_intro_send(engine, sends.ask(None), WritePin(write))
  assert sent.model.state == Preparing
  assert engine.sweep_intro_sends(engine) == Ok(Nil)
  node.stop(daemon)
}

/// The unfinished requests come first, and then the newest, page by page.
pub fn requests_are_listed_in_order_test() {
  let stage = sends.stage()
  let engine = stage.sender.engine
  let request = fn(key) { sends.commit(stage, Some(key)).request }
  let #(first, second, third) = #(request("1"), request("2"), request("3"))
  sends.open_queues(stage)
  sends.script_but(stage, fn(_) { None })
  let _ = sends.attempt(stage, third, None)

  let page = fn(skip, max) {
    let assert Ok(found) = engine.intro_sends(engine, skip, max)
    list.map(found, fn(one) { one.request })
  }
  assert page(0, 10) == [second, first, third]
  assert page(1, 1) == [first]
  assert page(3, 10) == []
  sends.close(stage)
}

/// A request that may have been delivered keeps its contact's name in use,
/// so nothing else is given that name while its answer may still come.
pub fn a_pending_contacts_name_is_in_use_test() {
  let path = support.fresh("in_use") <> ".db"
  let assert Ok(opened) = store.open(path, suite.suite())
  let assert Ok(FirstContact(write)) =
    check(None, sends.found(other_record()), None, at(0))
  let begun = start(WritePin(write), None)
  let assert Ok(SendCommitted(..)) =
    store.start_intro_send(opened, at(0), begun)
  assert store.contact_names_in_use(opened) == Ok(["agents@example.com"])

  // An expired offer can give no contact, so its name is free.
  let assert Ok(Some(found)) =
    store.offer_by_queue(opened, case begun.offer.state.phase {
      offer.Provisioning(stock) -> stock.inbox.queue
      _ -> panic as "the offer was just made"
    })
  let over = offer.Offer(..found.offer, phase: offer.Expired)
  let assert Ok(_) =
    store.commit(opened, at(1), store.OfferRevised(over, found.version))
  assert store.contact_names_in_use(opened) == Ok([])
  let assert Ok(Nil) = store.close(opened)
}

/// The state that the sweep's SQL leaves is the one the machine's `Tick`
/// gives, for each unfinished state and each side of the deadline.
pub fn the_sweep_agrees_with_the_machine_test() {
  let stage = sends.stage()
  let engine = stage.sender.engine
  let path = names.database(stage.settings)
  let record = sends.commit(stage, None)
  let rewind = fn(state) {
    let held = case state {
      "preparing" -> "ticket = x'01', description = x'02', sealed = NULL"
      "sealed" | "sending" ->
        "ticket = NULL, description = NULL, sealed = x'03'"
      _ -> "ticket = NULL, description = NULL, sealed = NULL"
    }
    let contact = case state {
      "connected" -> "x'" <> string.repeat("05", 16) <> "'"
      _ -> "NULL"
    }
    names.execute(
      path,
      "UPDATE intro_sends SET state = '"
        <> state
        <> "', "
        <> held
        <> ", contact = "
        <> contact,
    )
  }

  use state <- list.each([
    "preparing", "sealed", "sending", "delivered", "connected", "expired",
    "unconfirmed",
  ])
  use now <- list.each([
    limits.intro_request_seconds - 1,
    limits.intro_request_seconds,
    limits.intro_request_seconds + 1,
  ])
  rewind(state)
  let before = sends.stored(stage, record.request).model
  let assert Ok(expected) =
    intro_send.transition(before, intro_send.Tick(at(now)))
  sends.set_wall(stage, now)
  assert engine.sweep_intro_sends(engine) == Ok(Nil)
  assert sends.stored(stage, record.request).model == expected

  // The last one ends the test's daemon.
  case state, now - limits.intro_request_seconds {
    "unconfirmed", 1 -> sends.close(stage)
    _, _ -> Nil
  }
}

fn daemon_engine(daemon: api.Daemon) -> mail.Handle(engine.Message) {
  api.engine_handle(daemon)
}
