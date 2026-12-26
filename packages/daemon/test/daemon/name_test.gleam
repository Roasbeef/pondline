//// Published names (ADR-017), with a real daemon and a real mailbox:
//// creation, rotation and removal, and a crash or a lost answer between
//// each pair of steps. After each one the test checks the rows, the
//// queues, the keys and the calls that are left.

import core/capability
import core/endpoint
import core/id
import core/intro_key
import core/intro_request
import core/limits
import core/mailbox/protocol
import core/name_record
import core/offer.{AutoApprove, OperatorApproves}
import daemon/api
import daemon/config
import daemon/engine
import daemon/intro
import daemon/intro_support.{Call, Home, agents} as names
import daemon/name_trouble
import daemon/node
import daemon/support
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import simplifile

/// Whether a call is a step of a name's setup at its mailbox, as a word.
fn step(call: names.Call) -> Result(String, Nil) {
  case call.request {
    protocol.CreateIntroQueue(..) -> Ok("create")
    protocol.PutIntroKey(..) -> Ok("put")
    protocol.DeleteQueue(..) -> Ok("delete")
    _ -> Error(Nil)
  }
}

fn steps(world: names.World) -> List(String) {
  list.filter_map(names.calls(world), step)
}

/// Every `CreateIntroQueue` sent, as the bytes that identify a queue.
fn creations(world: names.World) {
  list.filter_map(names.calls(world), fn(call) {
    case call.request {
      protocol.CreateIntroQueue(provision: _, queue:, read:, admin:) ->
        Ok(#(queue, capability.expose(read), capability.expose(admin)))

      _ -> Error(Nil)
    }
  })
}

fn current_hash(name: intro.Name) -> intro_key.KeyHash {
  names.hash_of(intro_key.public(name.current.pair))
}

fn queue_count(world: names.World) -> Int {
  names.count(
    world.home.path,
    "SELECT count(*) FROM queues WHERE intro_difficulty IS NOT NULL",
  )
}

/// Counts an overlap down as the keeper does, by exactly `seconds`.
fn count_down(daemon: api.Daemon, seconds: Int) -> Nil {
  let engine = api.engine_handle(daemon)
  let assert Ok(observed) = engine.count_overlaps(engine, [], 0)
  let assert Ok(_) = engine.count_overlaps(engine, observed, seconds)
  Nil
}

// ----------------------------------------------------------- creation

/// The whole of creation: the record names the onion mailbox, the queue and
/// the hash of the key the mailbox serves, and reads back with the strict
/// decoder. Creating the name again gives the same record and draws
/// nothing.
pub fn a_created_name_has_a_record_its_mailbox_backs_test() {
  let world = names.start_world()
  let settings = names.named_config(world)
  let assert Ok(daemon) = node.start(settings)

  let assert Ok(made) = api.name_create(daemon, agents(), OperatorApproves)
  let assert Some(record) = made.record
  let assert Ok([served]) = names.served_keys(world, name_record.queue(record))

  assert made.status == api.Published
  assert name_record.decode(name_record.encode(record)) == Ok(record)
  assert name_record.mailbox(record) == names.home_endpoint()
  assert names.hash_of(served) == name_record.key_hash(record)
  assert steps(world) == ["create", "put"]

  // Again, and then with another setting.
  let assert Ok(again) = api.name_create(daemon, agents(), OperatorApproves)
  assert again.record == Some(record)
  assert queue_count(world) == 1
  assert steps(world) == ["create", "put"]
  let assert Error(api.Refused(_)) =
    api.name_create(daemon, agents(), AutoApprove)

  // The same name after a restart, and after one at another mailbox.
  let _ = node.stop(daemon)
  let assert Ok(daemon) = node.start(settings)
  let assert Ok(after) = api.name_create(daemon, agents(), OperatorApproves)
  assert after.record == Some(record)
  let _ = node.stop(daemon)

  let moved =
    config.Config(
      ..settings,
      mailbox: config.Mailbox(
        ..settings.mailbox,
        endpoint: names.their_endpoint(),
      ),
    )
  let assert Ok(daemon) = node.start_offline(moved)
  let assert Error(api.Refused(_)) =
    api.name_create(daemon, agents(), OperatorApproves)
  let _ = node.stop(daemon)
}

/// A record can name only an onion, so a daemon at a loopback mailbox
/// refuses to create a name, stores nothing and asks the mailbox for
/// nothing. The record's decoder is not involved.
pub fn a_name_needs_an_onion_mailbox_test() {
  let mailbox = support.start_mailbox()
  let #(daemon, settings) = support.start_daemon(mailbox)

  let assert Error(api.Refused(reason)) =
    api.name_create(daemon, agents(), OperatorApproves)
  assert string.contains(reason, "onion")
  assert api.name_show(daemon, None) == Ok([])
  assert names.count(
      names.database(settings),
      "SELECT count(*) FROM intro_names",
    )
    == 0

  let _ = node.stop(daemon)
}

/// Everything the mailbox will be told is committed first. The mailbox's
/// first answer is lost, and the daemon is stopped before it can ask
/// again. The restarted daemon sends the same queue and capabilities, so
/// there is one queue, with the key that was drawn before the first call.
pub fn a_crash_during_creation_resumes_the_same_queue_and_key_test() {
  let world = names.start_world()
  let settings = names.named_config(world)
  names.network(world, fn(call) {
    case step(call) {
      Ok("create") -> names.Unanswered
      _ -> names.Pass
    }
  })

  let assert Ok(daemon) = node.start(settings)
  let assert Ok(Nil) =
    engine.create_name(api.engine_handle(daemon), agents(), OperatorApproves)
  let before = names.only_name(daemon)
  support.eventually(15_000, fn() { support.when(creations(world) != []) })

  // Nothing is ready: no record, no fetching, and no key at the mailbox.
  let assert Ok([api.NameView(status: api.Publishing, record: None, ..)]) =
    api.name_show(daemon, None)
  assert engine.intro_queues(api.engine_handle(daemon)) == Ok([])
  assert engine.hand_out_name(api.engine_handle(daemon), agents()) == Ok(None)
  assert names.served_keys(world, before.queue) == Error(Nil)
  let _ = node.stop(daemon)

  // The mailbox heals, and the restarted daemon finishes the same name.
  names.network(world, fn(_) { names.Pass })
  let assert Ok(daemon) = node.start(settings)
  let assert Ok(made) = api.name_create(daemon, agents(), OperatorApproves)
  let assert Some(record) = made.record

  assert name_record.key_hash(record) == current_hash(before)
  assert list.unique(creations(world))
    == [
      #(
        before.queue,
        capability.expose(before.read),
        capability.expose(before.admin),
      ),
    ]
  assert queue_count(world) == 1
  let _ = node.stop(daemon)
}

/// The queue exists and the key does not, however the key's call fails, so
/// there is no record yet. Only a confirmed key gives one.
pub fn the_record_waits_for_the_key_test() {
  let world = names.start_world()
  let settings = names.named_config(world)

  list.each([names.Unsent, names.Unanswered], fn(fault) {
    names.network(world, fn(call) {
      case step(call) {
        Ok("put") -> fault
        _ -> names.Pass
      }
    })
    let assert Ok(daemon) = node.start(settings)
    let assert Ok(Nil) =
      engine.create_name(api.engine_handle(daemon), agents(), OperatorApproves)
    let sent = list.count(steps(world), fn(step) { step == "put" })
    support.eventually(15_000, fn() {
      support.when(list.count(steps(world), fn(step) { step == "put" }) > sent)
    })

    assert engine.hand_out_name(api.engine_handle(daemon), agents()) == Ok(None)
    let assert Ok([api.NameView(record: None, ..)]) =
      api.name_show(daemon, None)
    let _ = node.stop(daemon)
  })

  names.network(world, fn(_) { names.Pass })
  let assert Ok(daemon) = node.start(settings)
  let assert Ok(api.NameView(record: Some(_), ..)) =
    api.name_create(daemon, agents(), OperatorApproves)
  assert queue_count(world) == 1
  let _ = node.stop(daemon)
}

/// While a name is publishing, `name_show` says what the last attempt met,
/// and it says nothing once the mailbox has confirmed the name.
pub fn a_publishing_name_says_what_is_in_the_way_test() {
  let world = names.start_world()
  let settings = names.named_config(world)
  names.network(world, fn(call) {
    case step(call) {
      Ok("create") -> names.Unanswered
      _ -> names.Pass
    }
  })
  let assert Ok(daemon) = node.start(settings)
  let assert Ok(Nil) =
    engine.create_name(api.engine_handle(daemon), agents(), OperatorApproves)
  await_trouble(daemon, name_trouble.Unreachable)

  // The mailbox answers again, and the same name goes on without a trace.
  names.network(world, fn(_) { names.Pass })
  let assert Ok(made) = api.name_create(daemon, agents(), OperatorApproves)
  assert made.trouble == None
  let assert Ok([shown]) = api.name_show(daemon, None)
  assert shown.status == api.Published && shown.trouble == None
  let _ = node.stop(daemon)
}

/// A grant the mailbox does not know never works, so the operator has to be
/// told that it is the grant, and not that the daemon is still trying.
pub fn a_refused_grant_is_named_as_the_trouble_test() {
  let world = names.start_world()
  let settings = names.named_config(world)
  let file = support.fresh("wrong-grant") <> ".cap"
  let assert Ok(Nil) = simplifile.write_bits(file, <<7:256>>)
  let refused =
    config.Config(
      ..settings,
      mailbox: config.Mailbox(..settings.mailbox, provisioning_file: file),
    )

  let assert Ok(daemon) = node.start(refused)
  let assert Ok(Nil) =
    engine.create_name(api.engine_handle(daemon), agents(), OperatorApproves)
  await_trouble(daemon, name_trouble.NotAuthorized)
  assert queue_count(world) == 0
  let _ = node.stop(daemon)
}

/// Waits until the daemon's one name is publishing with this trouble.
fn await_trouble(daemon: api.Daemon, expected: name_trouble.Trouble) -> Nil {
  support.eventually(15_000, fn() {
    let assert Ok([shown]) = api.name_show(daemon, None)

    support.when(
      shown.status == api.Publishing && shown.trouble == Some(expected),
    )
  })
}

/// Both engine faults on each job of creation, with the daemon stopped
/// after each. A creation that failed before it applied leaves no row, and
/// one that applied is found by the retry. A confirmation that was not
/// recorded, or that was recorded and not heard, ends with one queue and
/// the same key.
pub fn engine_faults_in_creation_leave_one_name_test() {
  let faults = [
    #(engine.CreateName, engine.FailBeforeApply, 0),
    #(engine.CreateName, engine.ApplyThenFail, 1),
  ]
  list.each(faults, fn(fault) {
    let #(kind, fate, rows) = fault
    let world = names.start_world()
    let settings = names.named_config(world)
    let assert Ok(daemon) = node.start(settings)
    names.job(world, kind, fate)

    assert api.name_create(daemon, agents(), OperatorApproves)
      == Error(api.Unavailable)
    let assert Ok(held) = engine.names(api.engine_handle(daemon))
    assert list.length(held) == rows
    let _ = node.stop(daemon)

    names.clear_jobs(world)
    let assert Ok(daemon) = node.start(settings)
    let assert Ok(api.NameView(record: Some(record), ..)) =
      api.name_create(daemon, agents(), OperatorApproves)
    list.each(held, fn(name) {
      assert name.queue == name_record.queue(record)
      assert current_hash(name) == name_record.key_hash(record)
    })
    assert queue_count(world) == 1
    let _ = node.stop(daemon)
  })

  list.each([engine.FailBeforeApply, engine.ApplyThenFail], fn(fate) {
    let world = names.start_world()
    let settings = names.named_config(world)
    names.job(world, engine.NameSettled, fate)
    let assert Ok(daemon) = node.start(settings)
    let assert Ok(Nil) =
      engine.create_name(api.engine_handle(daemon), agents(), OperatorApproves)
    let before = names.only_name(daemon)
    support.eventually(15_000, fn() {
      support.when(names.job_count(world, engine.NameSettled) > 0)
    })
    let _ = node.stop(daemon)

    names.clear_jobs(world)
    let assert Ok(daemon) = node.start(settings)
    let assert Ok(api.NameView(record: Some(record), ..)) =
      api.name_create(daemon, agents(), OperatorApproves)
    assert name_record.queue(record) == before.queue
    assert name_record.key_hash(record) == current_hash(before)
    assert queue_count(world) == 1
    let _ = node.stop(daemon)
  })
}

/// A daemon holds `limits.max_published_names` and no more, and one being
/// removed still counts.
pub fn a_daemon_holds_a_bounded_number_of_names_test() {
  let world = names.start_world()
  let assert Ok(daemon) = node.start_offline(names.named_config(world))
  let engine = api.engine_handle(daemon)
  let create = fn(n) {
    let assert Ok(name) =
      name_record.parse_name("a" <> string.repeat("b", n) <> "@example.com")
    #(name, engine.create_name(engine, name, OperatorApproves))
  }

  let created =
    list.repeat(Nil, limits.max_published_names)
    |> list.index_map(fn(_, n) { create(n) })
  assert list.all(created, fn(one) { one.1 == Ok(Nil) })
  let assert #(_, Error(engine.Refused(_))) = create(limits.max_published_names)

  let assert [#(first, _), ..] = created
  let assert Ok(Nil) = engine.remove_name(engine, first)
  let assert #(_, Error(engine.Refused(_))) = create(limits.max_published_names)
  let _ = node.stop(daemon)
}

// ----------------------------------------------------------- rotation

/// A rotation publishes the new key beside the old one, and only then gives
/// the new record. The overlap starts with that, counts running time, and
/// ends by deleting the old pair in the store and its document at the
/// mailbox. A second rotation inside it is refused and changes nothing, and
/// one after it succeeds.
pub fn a_rotation_keeps_the_old_key_for_the_whole_overlap_test() {
  let world = names.start_world()
  let #(daemon, settings, first) = names.start_named(world, OperatorApproves)
  let old = names.only_name(daemon)

  let assert Ok(rotated) = api.name_rotate(daemon, agents())
  let assert Some(second) = rotated.record
  let assert Ok([newer, older]) = names.served_keys(world, old.queue)
  assert names.hash_of(newer) == name_record.key_hash(second)
  assert names.hash_of(older) == name_record.key_hash(first)
  assert name_record.queue(second) == name_record.queue(first)
  assert rotated.overlap_left == Some(limits.intro_key_overlap_seconds)

  // Refused for the whole overlap, with nothing changed.
  let held = names.only_name(daemon)
  let assert Error(api.Refused(_)) = api.name_rotate(daemon, agents())
  assert names.only_name(daemon) == held
  let _ = node.stop(daemon)

  // One second before the end everything is still held, and a wall clock a
  // year ahead changes nothing.
  let assert Ok(daemon) = node.start_offline(settings)
  names.shift_wall(world, 365 * 86_400)
  count_down(daemon, limits.intro_key_overlap_seconds - 1)
  let kept = names.only_name(daemon)
  assert kept.previous == Some(old.current)
  assert kept.overlap_left == Some(1)
  let assert Error(api.Refused(_)) = api.name_rotate(daemon, agents())
  assert names.only_name(daemon) == kept

  // At the end the old pair is gone from the store, before the mailbox
  // hears of it, and the mailbox is owed the shorter list.
  count_down(daemon, 1)
  let retired = names.only_name(daemon)
  assert retired.previous == None
  assert retired.overlap_left == None
  assert names.count(
      names.database(settings),
      "SELECT count(*) FROM intro_names WHERE previous_pair IS NOT NULL",
    )
    == 0
  let assert Ok([_, _]) = names.served_keys(world, old.queue)
  let _ = node.stop(daemon)

  names.shift_wall(world, 0)
  let assert Ok(daemon) = node.start(settings)
  support.eventually(15_000, fn() {
    support.when(names.served_keys(world, old.queue) == Ok([newer]))
  })
  let assert Ok(api.NameView(record: Some(third), ..)) =
    api.name_rotate(daemon, agents())
  assert name_record.key_hash(third) != name_record.key_hash(second)
  let _ = node.stop(daemon)
}

/// The running keeper counts the overlap on the monotonic clock: a wall
/// clock past its end counts nothing, and the same time of running ends it.
pub fn the_keeper_counts_running_time_and_not_the_wall_clock_test() {
  let world = names.start_world()
  let #(daemon, _, _) = names.start_named(world, OperatorApproves)
  let assert Ok(_) = api.name_rotate(daemon, agents())

  // The keeper has seen the overlap once it has asked for a count since.
  let seen = names.job_count(world, engine.CountOverlaps)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.CountOverlaps) > seen)
  })
  names.shift_wall(world, 10 * limits.intro_key_overlap_seconds)
  let scans = names.job_count(world, engine.NameWork)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.NameWork) > scans + 1)
  })
  let held = names.only_name(daemon)
  assert held.previous != None
  assert held.overlap_left == Some(limits.intro_key_overlap_seconds)

  names.shift_running(world, limits.intro_key_overlap_seconds)
  support.eventually(15_000, fn() {
    support.when(names.only_name(daemon).previous == None)
  })
  let _ = node.stop(daemon)
}

/// Time that passed before an overlap began is never counted towards it,
/// and neither is time observed for an earlier one of the same name. Time
/// whose count was lost is given up.
pub fn only_observed_time_counts_towards_an_overlap_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let whole = limits.intro_key_overlap_seconds

  // Nothing was counting when this time was observed.
  let assert Ok([]) = engine.count_overlaps(engine, [], whole)
  let assert Ok(Nil) = engine.rotate_name(engine, agents())
  publish_and_hand_out(world, daemon)
  let assert Ok([observed]) = engine.count_overlaps(engine, [], whole)
  assert names.only_name(daemon).overlap_left == Some(whole)

  // Removing the name starts an overlap of its own, and the time observed
  // for the rotation's does not shorten it.
  let assert Ok(Nil) = engine.remove_name(engine, agents())
  let assert Ok([fresh]) = engine.count_overlaps(engine, [observed], whole)
  assert fresh != observed
  assert names.only_name(daemon).overlap_left == Some(whole)

  // A count whose answer was lost was applied once.
  names.job(world, engine.CountOverlaps, engine.ApplyThenFail)
  assert engine.count_overlaps(engine, [fresh], 60) == Error(engine.Unavailable)
  names.clear_jobs(world)
  assert names.only_name(daemon).overlap_left == Some(whole - 60)
  assert names.only_name(daemon).queue == name.queue
  let _ = node.stop(daemon)
}

/// Hands a rotation's record out for a daemon that has no keeper.
fn publish_and_hand_out(world: names.World, daemon: api.Daemon) -> Nil {
  names.publish_by_hand(world, daemon)
  let assert Ok(Some(_)) =
    engine.hand_out_name(api.engine_handle(daemon), agents())
  Nil
}

/// A crash at each step of a rotation. Until the new record is handed out
/// there is no countdown, however long the daemon runs, and rotating again
/// finishes the same rotation with the same two keys. The old key cannot be
/// lost while nobody has seen the new record.
pub fn a_crash_during_rotation_resumes_the_same_key_test() {
  let world = names.start_world()
  let #(daemon, settings, first) = names.start_named(world, OperatorApproves)
  let old = names.only_name(daemon)

  // The mailbox hears nothing of the new key. The rotation is committed.
  names.network(world, fn(call) {
    case step(call) {
      Ok("put") -> names.Unsent
      _ -> names.Pass
    }
  })
  let assert Ok(Nil) = engine.rotate_name(api.engine_handle(daemon), agents())
  let rotated = names.only_name(daemon)
  assert rotated.previous == Some(old.current)
  assert rotated.overlap_left == None
  let assert Ok([api.NameView(status: api.Rotating, record: None, ..)]) =
    api.name_show(daemon, None)
  let assert Error(api.Refused(_)) =
    api.name_create(daemon, agents(), OperatorApproves)
  let _ = node.stop(daemon)

  // After a restart the mailbox confirms both keys, and there is still no
  // countdown, since nobody was given the record.
  names.network(world, fn(_) { names.Pass })
  let assert Ok(daemon) = node.start(settings)
  support.eventually(15_000, fn() {
    support.when(names.only_name(daemon).settled == rotated.revision)
  })
  count_down(daemon, 10 * limits.intro_key_overlap_seconds)
  let assert intro.Name(previous: Some(_), overlap_left: None, ..) =
    names.only_name(daemon)

  // The hand-out applies and its answer is lost, so no record came out.
  // Asking again gives it, and does not start the countdown again.
  names.job(world, engine.HandOutName, engine.ApplyThenFail)
  assert api.name_rotate(daemon, agents()) == Error(api.Unavailable)
  names.clear_jobs(world)
  let counting = names.only_name(daemon)
  assert counting.overlap_left == Some(limits.intro_key_overlap_seconds)
  count_down(daemon, 100)
  let assert Ok([api.NameView(record: Some(second), ..)]) =
    api.name_show(daemon, Some(agents()))

  // The name show record is the one the rotation made, and both keys are
  // the ones first committed.
  assert name_record.key_hash(second) == current_hash(rotated)
  assert name_record.key_hash(second) != name_record.key_hash(first)
  let held = names.only_name(daemon)
  assert held.current == rotated.current
  assert held.previous == rotated.previous
  assert held.overlap_left == Some(limits.intro_key_overlap_seconds - 100)
  let assert Ok([_, _]) = names.served_keys(world, old.queue)
  let _ = node.stop(daemon)
}

/// A rotation that failed before it committed changed nothing, and one
/// whose answer was lost is finished by the retry. Neither makes a second
/// new key.
pub fn engine_faults_in_rotation_make_one_new_key_test() {
  list.each([engine.FailBeforeApply, engine.ApplyThenFail], fn(fate) {
    let world = names.start_world()
    let #(daemon, _, first) = names.start_named(world, OperatorApproves)
    let old = names.only_name(daemon)
    names.job(world, engine.RotateName, fate)
    assert api.name_rotate(daemon, agents()) == Error(api.Unavailable)
    let after = names.only_name(daemon)
    names.clear_jobs(world)

    let assert Ok(api.NameView(record: Some(second), ..)) =
      api.name_rotate(daemon, agents())
    let held = names.only_name(daemon)
    assert held.previous == Some(old.current)
    assert name_record.key_hash(second) != name_record.key_hash(first)
    case fate {
      engine.ApplyThenFail -> {
        assert held.current == after.current
      }

      engine.FailBeforeApply | engine.Apply -> {
        assert after.current == old.current
      }
    }
    let _ = node.stop(daemon)
  })
}

/// A confirmation of an older revision that arrives after a rotation does
/// not make the new key look published, so it cannot let out a record the
/// mailbox does not back.
pub fn a_late_confirmation_never_publishes_a_newer_key_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let assert Ok(Nil) = engine.rotate_name(engine, agents())

  let assert Ok(Nil) = engine.name_settled(engine, name.queue, name.revision)
  assert engine.hand_out_name(engine, agents()) == Ok(None)
  let assert Ok([intro.Publish(..)]) = engine.name_work(engine)

  names.publish_by_hand(world, daemon)
  let assert Ok(Some(_)) = engine.hand_out_name(engine, agents())
  assert engine.name_work(engine) == Ok([])
  let _ = node.stop(daemon)
}

/// Creating the name again during the overlap gives the new record and does
/// not restart the countdown. If it did, a script that runs `name create`
/// regularly would keep a replaced key for ever.
pub fn handing_the_record_out_again_does_not_restart_the_overlap_test() {
  let world = names.start_world()
  let #(daemon, _, _) = names.start_named(world, OperatorApproves)
  let assert Ok(rotated) = api.name_rotate(daemon, agents())
  count_down(daemon, 100)
  let counted = names.only_name(daemon)
  assert counted.overlap_left == Some(limits.intro_key_overlap_seconds - 100)

  let assert Ok(again) = api.name_create(daemon, agents(), OperatorApproves)
  assert again.record == rotated.record
  assert names.only_name(daemon) == counted
  let _ = node.stop(daemon)
}

/// A mailbox that refuses the key has confirmed nothing, although it did
/// answer. Here the queue is deleted just before each `PutIntroKey` reaches
/// it. The name stays unpublished, and is published once the mailbox takes
/// the key.
pub fn a_refused_key_is_not_published_test() {
  let world = names.start_world()
  let assert Ok(daemon) = node.start(names.named_config(world))
  names.network(world, fn(call) {
    case call.request {
      protocol.PutIntroKey(queue:, admin:, ..) -> {
        let _ = names.home_call(world, protocol.DeleteQueue(queue:, admin:))
        names.Pass
      }
      _ -> names.Pass
    }
  })
  let engine = api.engine_handle(daemon)
  let assert Ok(Nil) = engine.create_name(engine, agents(), OperatorApproves)

  // The second attempt is made only after the first was refused.
  support.eventually(15_000, fn() {
    support.when(list.count(steps(world), fn(step) { step == "put" }) >= 2)
  })
  assert names.job_count(world, engine.NameSettled) == 0
  assert engine.hand_out_name(engine, agents()) == Ok(None)
  assert engine.intro_queues(engine) == Ok([])

  names.network(world, fn(_) { names.Pass })
  let assert Ok(api.NameView(record: Some(_), ..)) =
    api.name_create(daemon, agents(), OperatorApproves)
  let _ = node.stop(daemon)
}

/// An unpublished name and an unknown one cannot be rotated.
pub fn only_a_published_name_rotates_test() {
  let world = names.start_world()
  let assert Ok(daemon) = node.start_offline(names.named_config(world))
  let engine = api.engine_handle(daemon)

  assert engine.rotate_name(engine, agents()) == Error(engine.NotFound)
  let assert Ok(Nil) = engine.create_name(engine, agents(), OperatorApproves)
  let before = names.only_name(daemon)
  let assert Error(engine.Refused(_)) = engine.rotate_name(engine, agents())
  assert names.only_name(daemon) == before
  let _ = node.stop(daemon)
}

// ------------------------------------------------------------ removal

/// Removing a name stops its fetching and declines its pending requests in
/// one commit, and leaves an approved one. The queue is deleted, and the
/// keys and the admin capability stay for the whole overlap. The queue is
/// deleted a second time before the row goes. The same name can be created
/// again meanwhile, with another queue and key.
pub fn a_removed_name_deletes_its_queue_and_later_its_keys_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)

  // One request to leave pending, and one approved.
  let deadline = names.in(3600)
  let assert Ok(engine.Settled) =
    engine.receive_intro(engine, name.queue, names.arrival(1, deadline))
  let assert Ok(engine.Settled) =
    engine.receive_intro(engine, name.queue, names.arrival(2, deadline))
  let assert [pending, approved] = names.listed(daemon)
  let assert Ok(_) = api.intro_approve(daemon, approved.request, None, None)

  assert api.name_remove(daemon, agents()) == Ok(Nil)
  let assert Ok([api.NameView(status: api.Removing, record: None, ..)]) =
    api.name_show(daemon, Some(agents()))
  assert engine.intro_queues(engine) == Ok([])
  assert engine.approved_intros(engine) == Ok([approved.request])
  assert list.map(names.listed(daemon), fn(one) { #(one.request, one.state) })
    |> list.key_find(pending.request)
    == Ok(intro_request.Declined)

  // A request from a batch that was fetched before the removal is not
  // stored, and neither is one that would have been settled anyway.
  assert engine.receive_intro(engine, name.queue, names.arrival(3, deadline))
    == Ok(engine.NameGone)
  assert engine.receive_intro(engine, name.queue, names.arrival(2, deadline))
    == Ok(engine.NameGone)

  // A retry of the removal changes nothing, and the name is free again.
  let removing = names.only_name(daemon)
  assert api.name_remove(daemon, agents()) == Ok(Nil)
  assert names.only_name(daemon) == removing
  let assert Ok(Nil) = engine.create_name(engine, agents(), AutoApprove)
  let assert Ok([_, replacement]) = engine.names(engine)
  assert replacement.queue != name.queue
  assert current_hash(replacement) != current_hash(name)
  let _ = node.stop(daemon)

  // The keeper deletes the old queue, and the row stays with its keys.
  let assert Ok(daemon) = node.start(settings)
  let engine = api.engine_handle(daemon)
  support.eventually(15_000, fn() {
    let assert Ok([held, _]) = engine.names(engine)
    support.when(held.settled == held.revision)
  })
  assert names.served_keys(world, name.queue) == Error(Nil)
  assert queue_count(world) == 1
  let assert Ok([held, _]) = engine.names(engine)
  assert held.current == name.current
  assert list.count(steps(world), fn(step) { step == "delete" }) == 1
  let _ = node.stop(daemon)

  // One second before the overlap ends nothing has changed. At its end the
  // queue is deleted once more, which the mailbox refuses as unknown, and
  // only then does the row go with its keys.
  let assert Ok(daemon) = node.start_offline(settings)
  count_down(daemon, limits.intro_key_overlap_seconds - 1)
  let assert Ok([_, _]) = engine.names(api.engine_handle(daemon))
  count_down(daemon, 1)
  let assert Ok([_, _]) = engine.names(api.engine_handle(daemon))
  let _ = node.stop(daemon)

  let assert Ok(daemon) = node.start(settings)
  let engine = api.engine_handle(daemon)
  support.eventually(15_000, fn() {
    support.when(
      engine.names(engine)
      |> is_only(replacement.queue),
    )
  })
  assert list.count(steps(world), fn(step) { step == "delete" }) == 2
  assert queue_count(world) == 1
  let _ = node.stop(daemon)
}

fn is_only(
  found: Result(List(intro.Name), engine.Failure),
  queue: id.Id(id.Queue),
) -> Bool {
  case found {
    Ok([only]) -> only.queue == queue
    _ -> False
  }
}

/// A removal whose deletion is lost, or whose record of it is, keeps the
/// admin capability and deletes again after a restart, so the queue is
/// always deleted in the end. A removal that did not commit changed
/// nothing.
pub fn a_crash_during_removal_never_strands_the_queue_test() {
  let world = names.start_world()
  let #(daemon, settings, record) = names.start_named(world, OperatorApproves)

  names.job(world, engine.RemoveName, engine.FailBeforeApply)
  assert api.name_remove(daemon, agents()) == Error(api.Unavailable)
  assert names.only_name(daemon).state == intro.Live
  names.job(world, engine.RemoveName, engine.ApplyThenFail)
  names.job(world, engine.NameSettled, engine.FailBeforeApply)
  names.network(world, fn(call) {
    case step(call) {
      Ok("delete") -> names.Unanswered
      _ -> names.Pass
    }
  })
  assert api.name_remove(daemon, agents()) == Error(api.Unavailable)
  let removing = names.only_name(daemon)
  assert removing.state == intro.Removing

  // The mailbox deleted the queue and its answer was lost.
  support.eventually(15_000, fn() {
    support.when(
      names.served_keys(world, name_record.queue(record)) == Error(Nil),
    )
  })
  assert names.only_name(daemon) == removing
  let _ = node.stop(daemon)

  // The second deletion is refused as unknown, and that confirms it. The
  // confirmation is lost once as well.
  names.network(world, fn(_) { names.Pass })
  let assert Ok(daemon) = node.start(settings)
  let refused = names.job_count(world, engine.NameSettled)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.NameSettled) > refused)
  })
  assert names.only_name(daemon) == removing
  let _ = node.stop(daemon)

  names.clear_jobs(world)
  let assert Ok(daemon) = node.start(settings)
  support.eventually(15_000, fn() {
    let held = names.only_name(daemon)
    support.when(held.settled == held.revision)
  })
  assert names.only_name(daemon).admin == removing.admin
  assert queue_count(world) == 0
  let _ = node.stop(daemon)
}

/// An unknown name is `NotFound` to show and to remove, and the list is of
/// what this daemon holds.
pub fn unknown_names_are_not_found_test() {
  let world = names.start_world()
  let #(daemon, _, _) = names.start_still(world, OperatorApproves)

  assert api.name_show(daemon, Some(names.other_name())) == Error(api.NotFound)
  assert api.name_remove(daemon, names.other_name()) == Error(api.NotFound)
  let assert Ok([shown]) = api.name_show(daemon, None)
  assert shown.name == agents()
  assert shown.mailbox == names.home_endpoint()
  let assert endpoint.Onion(..) = shown.mailbox

  // An age is never negative, whatever the clock has done.
  names.shift_wall(world, 500)
  let assert Ok([older]) = api.name_show(daemon, None)
  assert older.current.age_seconds >= 500
  names.shift_wall(world, -5000)
  let assert Ok([younger]) = api.name_show(daemon, None)
  assert younger.current.age_seconds == 0
  let assert True =
    list.all(names.calls(world), fn(call) {
      let Call(place:, ..) = call
      place == Home
    })
  let _ = node.stop(daemon)
}
