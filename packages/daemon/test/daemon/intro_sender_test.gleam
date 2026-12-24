//// Sending a request, one attempt at a time, against scripted mailboxes
//// (ADR-017). Nothing here sleeps, and both clocks stand still until a test
//// moves them.
////
//// The crash tests kill the whole daemon between two durable steps and
//// start it again on the same files. Each ends by checking the pin, the
//// tickets, offers and queues, and that every append carried the same
//// bytes. The whole path with real daemons and real mailboxes is in
//// `intro_request_test`.

import core/envelope
import core/intro_key
import core/intro_seal.{Held}
import core/invitation
import core/limits
import core/mailbox/protocol
import core/name_record
import core/secret
import core/time
import daemon/engine
import daemon/intro
import daemon/intro_send.{
  Delivered, Expired, Preparing, Sealed, Sending, Unconfirmed,
}
import daemon/intro_sender.{Again, Finished}
import daemon/intro_support as names
import daemon/mail
import daemon/postage
import daemon/send_support.{
  type Stage, Answer, Call, EndlessWork, Lost, Named, Own, Raw, Silent, Unsent,
  at,
} as sends
import daemon/solver
import daemon/store
import daemon/support
import gleam/erlang/process
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import primitives/suite
import weft/timer

/// Runs attempts until the request is finished, at most `most` of them.
/// Each starts with the proof the one before it left.
fn run(
  stage: Stage,
  record: store.SendRecord,
  paid: Option(postage.Paid),
  most: Int,
) -> Nil {
  assert most > 0 as "the request finished in time"
  case sends.attempt(stage, record.request, paid) {
    Finished -> Nil
    Again(paid:) -> run(stage, record, paid, most - 1)
  }
}

/// What has to be true of a stage that made one request, whatever happened
/// to it: one pin, one request and one offer, and every append with the
/// same bytes.
fn one_of_everything(stage: Stage) -> Nil {
  assert sends.count(stage, "SELECT count(*) FROM intro_pins") == 1
  assert sends.count(stage, "SELECT count(*) FROM intro_sends") == 1
  assert sends.count(stage, "SELECT count(*) FROM offers") == 1
  assert sends.count(stage, "SELECT count(DISTINCT inbox_queue) FROM offers")
    == 1

  let sent = list.map(sends.appends(sends.calls(stage)), fn(one) { one.0 })
  assert list.length(list.unique(sent)) <= 1

  let blobs =
    list.filter_map(sends.calls(stage), fn(call) {
      case call.place, call.request {
        Own, protocol.PutBlob(..) as put -> Ok(put)
        _, _ -> Error(Nil)
      }
    })
  assert list.length(list.unique(blobs)) <= 1
}

/// A refusal with this reason.
fn refuse(reason: protocol.Refusal) -> Option(sends.Reply) {
  Some(Answer(protocol.Refused(reason)))
}

// --------------------------------------------------------- an honest send

/// The whole order of one attempt, and what is erased at each step. The
/// invitation is stored before the documents are asked for. The request is
/// committed before any append. The first append has no postage. Only then
/// are offers fetched and paid, and the second append carries the same
/// bytes.
pub fn a_request_is_prepared_sealed_paid_and_delivered_test() {
  let stage = sends.stage()
  let record = sends.commit(stage, None)
  assert record.model == intro_send.new(at(limits.intro_request_seconds))
  assert sends.held(stage) == #(1, 1, 0)

  // There is nothing to do until the queue exists.
  assert sends.attempt(stage, record.request, None) == Finished
  assert engine.open_intro_sends(stage.sender.engine) == Ok([])
  assert sends.calls(stage) == []
  sends.open_queues(stage)
  assert engine.open_intro_sends(stage.sender.engine) == Ok([record.request])

  // What is stored is read while each append is being answered.
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.PutBlob(retention_deadline:, ..) -> {
        assert retention_deadline == record.model.deadline
        assert sends.held(stage) == #(1, 1, 0)
        assert sends.state(stage, record.request) == Preparing
        None
      }
      protocol.IntroAppend(..) -> {
        assert sends.held(stage) == #(0, 0, 1)
        assert sends.state(stage, record.request) == Sending
        None
      }
      _ -> None
    }
  })
  assert sends.attempt(stage, record.request, None) == Finished

  let assert [
    Call(Own, protocol.PutBlob(..)),
    Call(Named, protocol.GetIntroKey(asked)),
    Call(Named, protocol.IntroAppend(request: first, admission: empty, ..)),
    Call(Named, protocol.GetIntroKey(_)),
    Call(Named, protocol.IntroAppend(request: second, retention_deadline:, ..)),
  ] = sends.calls(stage)
  assert asked == sends.queue()
  assert empty == protocol.ProofOfWork(<<0:64>>)
  assert first == second
  assert retention_deadline == record.model.deadline
  assert sends.hashes(stage) == 1

  let ended = sends.stored(stage, record.request)
  assert ended.model.state == Delivered
  assert ended.trouble == None
  assert ended.proofs == 1
  assert sends.held(stage) == #(0, 0, 0)
  assert engine.open_intro_sends(stage.sender.engine) == Ok([])
  one_of_everything(stage)
  sends.close(stage)
}

/// What was sealed opens under the named party's key. It holds the ticket
/// of the stored invitation, the operator's words and the request's own
/// deadline, which is also the invitation's.
pub fn the_three_deadlines_agree_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(_) { None })
  let assert Ok(engine.Prepare(parts:, ..)) =
    engine.intro_send_step(stage.sender.engine, record.request)
  let file = secret.expose(parts.file)
  assert sends.attempt(stage, record.request, None) == Finished

  let assert [#(request, retention), ..] = sends.appends(sends.calls(stage))
  let assert Ok(fields) =
    intro_seal.open(suite.suite(), Held(stage.key, None), request)
  let assert Ok(invited) = invitation.decode(suite.suite(), file)
  assert fields.description == <<"hello, I am a requester":utf8>>
  assert secret.expose(fields.ticket) == secret.expose(parts.ticket)
  assert fields.deadline == record.model.deadline
  assert invited.expires_at == record.model.deadline
  assert retention == record.model.deadline
  assert record.model.deadline
    == time.add(record.created_at, limits.intro_request_seconds)

  // The invitation says nothing about the requester, and the operator's
  // words are not what the contact will be called.
  assert invited.description == ""
  assert record.contact_name == "agents@example.com"
  sends.close(stage)
}

/// A named daemon's own function opens what was sent, and finds its
/// deadline in time.
pub fn the_named_daemon_accepts_what_is_sent_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(_) { None })
  assert sends.attempt(stage, record.request, None) == Finished

  let assert [#(request, _), ..] = sends.appends(sends.calls(stage))
  let assert Ok(padded) = envelope.pad(request)
  let assert Ok(arrival) =
    intro.open(suite.suite(), Held(stage.key, None), padded)
  assert intro.is_timely(arrival.deadline, now: at(0), floor: at(-1))
  sends.close(stage)
}

// ------------------------------------------------------ lost network answers

/// A mailbox step that fails, before it reaches the mailbox or with its
/// answer lost, is repeated with the same bytes. It is never taken for a
/// refusal or for success. The daemon is killed after every attempt.
pub fn every_network_failure_is_resumed_after_a_restart_test() {
  let steps = [
    fn(call: sends.Call, _) {
      case call.request {
        protocol.PutBlob(..) -> True
        _ -> False
      }
    },
    fn(call: sends.Call, _) {
      case call.request {
        protocol.GetIntroKey(_) -> True
        _ -> False
      }
    },
    fn(call: sends.Call, paid) {
      case call.request {
        protocol.IntroAppend(admission: protocol.ProofOfWork(<<0:64>>), ..) ->
          !paid
        _ -> False
      }
    },
    fn(call: sends.Call, paid) {
      case call.request {
        protocol.IntroAppend(admission: protocol.ProofOfWork(nonce), ..) ->
          paid && nonce != <<0:64>>
        _ -> False
      }
    },
  ]

  use step <- list.each(steps)
  use failure <- list.each([Unsent, Lost, Silent, Raw(<<"nonsense":utf8>>)])
  use paid <- list.each([False, True])

  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case step(call, paid) {
      True -> Some(failure)
      False -> None
    }
  })

  let first = sends.attempt(stage, record.request, None)
  let held = sends.stored(stage, record.request)
  case first {
    // This step was not in this run.
    Finished -> {
      assert held.model.state == Delivered
    }
    Again(_) -> {
      assert held.trouble != None
      assert list.contains([Preparing, Sealed, Sending], held.model.state)
    }
  }

  let stage = sends.restart(stage)
  assert sends.stored(stage, record.request) == held
  sends.script_but(stage, fn(_) { None })
  run(stage, record, None, 3)
  assert sends.state(stage, record.request) == Delivered
  assert sends.held(stage) == #(0, 0, 0)
  one_of_everything(stage)
  sends.close(stage)
}

/// The append that stored the request had its answer lost. The next one
/// carries no proof and is accepted, so the lost answer costs no work.
pub fn a_lost_acceptance_costs_no_other_proof_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(admission: protocol.ProofOfWork(nonce), ..)
        if nonce != <<0:64>>
      -> Some(Lost)
      _ -> None
    }
  })
  let assert Again(Some(_)) = sends.attempt(stage, record.request, None)
  let held = sends.stored(stage, record.request)
  assert held.model.state == Sending
  assert held.trouble == Some(intro_send.MailboxUnavailable)
  assert sends.hashes(stage) == 1

  // The mailbox knows the request now, and answers with the first deadline
  // whatever is asked for.
  let stage = sends.restart(stage)
  sends.script(stage, fn(call) {
    let assert protocol.IntroAppend(request:, ..) = call.request
    Answer(protocol.Appended(sends.receipt(request, record.model.deadline)))
  })
  sends.set_wall(stage, 80_000)
  assert sends.attempt(stage, record.request, None) == Finished
  assert sends.state(stage, record.request) == Delivered
  assert sends.hashes(stage) == 1
  assert sends.stored(stage, record.request).proofs == 1
  one_of_everything(stage)
  sends.close(stage)
}

// ---------------------------------------------------------- engine crashes

/// Each job of the sender's fails before it applies, and applies with its
/// answer lost. After a restart the request always ends delivered, with
/// one of everything.
pub fn every_engine_failure_is_resumed_after_a_restart_test() {
  let jobs = [
    engine.IntroSendStep,
    engine.SealIntroSend,
    engine.BeginIntroAppend,
    engine.ReserveIntroProof,
    engine.MaySendIntro,
    engine.DeliverIntroSend,
    engine.NoteIntroTrouble,
  ]

  use job <- list.each(jobs)
  use fate <- list.each([engine.FailBeforeApply, engine.ApplyThenFail])
  use skip <- list.each([0, 1])

  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(_) { None })
  sends.fates(stage, job, list.append(list.repeat(engine.Apply, skip), [fate]))
  let _ = sends.attempt(stage, record.request, None)
  let held = sends.stored(stage, record.request)

  // Each commit is there exactly when its job applied, and no append was
  // made before the bytes and the state were stored.
  let sent = sends.appends(sends.calls(stage))
  case job, fate, skip {
    engine.SealIntroSend, engine.FailBeforeApply, 0 -> {
      assert held.model.state == Preparing
      assert sent == []
    }
    engine.SealIntroSend, engine.ApplyThenFail, 0 -> {
      assert held.model.state == Sealed
      assert sent == []
    }
    engine.BeginIntroAppend, engine.FailBeforeApply, 0 -> {
      assert held.model.state == Sealed
      assert sent == []
    }
    engine.BeginIntroAppend, engine.ApplyThenFail, 0 -> {
      assert held.model.state == Sending
      assert sent == []
    }
    engine.ReserveIntroProof, engine.FailBeforeApply, 0 -> {
      assert held.proofs == 0
      assert sends.hashes(stage) == 0
    }
    engine.ReserveIntroProof, engine.ApplyThenFail, 0 -> {
      assert held.proofs == 1
      assert sends.hashes(stage) == 0
    }
    engine.DeliverIntroSend, engine.FailBeforeApply, 0 -> {
      assert held.model.state == Sending
    }
    engine.DeliverIntroSend, engine.ApplyThenFail, 0 -> {
      assert held.model.state == Delivered
    }
    _, _, _ -> Nil
  }

  let stage = sends.restart(stage)
  assert sends.stored(stage, record.request) == held
  run(stage, record, None, 3)
  assert sends.state(stage, record.request) == Delivered
  assert sends.held(stage) == #(0, 0, 0)
  one_of_everything(stage)
  sends.close(stage)
}

/// Sealing again, after the first seal was stored and its answer was lost,
/// changes nothing. The bytes that are sent are the first ones.
pub fn a_sealed_request_is_never_sealed_again_test() {
  let stage = sends.stage()
  let engine = stage.sender.engine
  let record = sends.ready(stage)

  let first = secret.new(<<"the first seal":utf8>>)
  sends.fates(stage, engine.SealIntroSend, [engine.ApplyThenFail])
  assert engine.seal_intro_send(engine, record.request, first)
    == Error(engine.Unavailable)
  let second = secret.new(<<"another seal":utf8>>)
  assert engine.seal_intro_send(engine, record.request, second) == Ok(Nil)
  let stage = sends.restart(stage)

  let engine = stage.sender.engine
  assert engine.seal_intro_send(engine, record.request, second) == Ok(Nil)
  let assert Ok(Some(permit)) =
    engine.begin_intro_append(engine, record.request)
  assert secret.expose(permit.sealed) == <<"the first seal":utf8>>
  assert engine.seal_intro_send(engine, record.request, second) == Ok(Nil)
  let assert Ok(Some(permit)) =
    engine.begin_intro_append(engine, record.request)
  assert secret.expose(permit.sealed) == <<"the first seal":utf8>>
  sends.close(stage)
}

// --------------------------------------------------------- wrong documents

/// A mailbox that serves another key, or two others, or changes them, gets
/// nothing sealed. The pin does not change. When the right document comes
/// back, in either place, the request goes on.
pub fn nothing_is_sealed_to_another_key_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let assert Ok(pin) = engine.intro_pin(stage.sender.engine, record.name)
  let other = fn() {
    let assert Ok(pair) = intro_key.generate(suite.suite())
    intro_key.public(pair)
  }
  let serve = fn(current, previous) {
    sends.script_but(stage, fn(call) {
      case call.request {
        protocol.GetIntroKey(_) ->
          Some(
            Answer(
              protocol.IntroKeyServed(protocol.IntroKeys(current, previous), [
                sends.proof_offer(22),
              ]),
            ),
          )
        _ -> None
      }
    })
  }

  serve(other(), None)
  assert sends.attempt(stage, record.request, None) == Again(None)
  serve(other(), Some(other()))
  assert sends.attempt(stage, record.request, None) == Again(None)
  let held = sends.stored(stage, record.request)
  assert held.model.state == Preparing
  assert held.trouble == Some(intro_send.AnotherKey)
  assert sends.held(stage) == #(1, 1, 0)
  assert sends.appends(sends.calls(stage)) == []
  assert engine.intro_pin(stage.sender.engine, record.name) == Ok(pin)

  serve(other(), Some(intro_key.public(stage.key)))
  assert sends.attempt(stage, record.request, None) == Finished
  let assert [#(request, _), ..] = sends.appends(sends.calls(stage))
  let assert Ok(_) =
    intro_seal.open(suite.suite(), Held(stage.key, None), request)
  assert engine.intro_pin(stage.sender.engine, record.name) == Ok(pin)
  sends.close(stage)
}

/// A request keeps the record it was committed with, even after another
/// request has moved the pin.
pub fn a_request_is_sealed_by_its_own_record_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let assert Ok(moved) = intro_key.generate(suite.suite())
  let change = sends.found(sends.record_for(moved))
  let approved = sends.decision(stage, change, Some(sends.id_of(stage, change)))
  let assert Ok(engine.StartedSend(later)) =
    engine.start_intro_send(
      stage.sender.engine,
      sends.ask(Some("a second one")),
      approved,
    )
  assert name_record.key_hash(later.record)
    != name_record.key_hash(record.record)

  sends.script_but(stage, fn(_) { None })
  assert sends.attempt(stage, record.request, None) == Finished
  let assert [#(request, _), ..] = sends.appends(sends.calls(stage))
  let assert Ok(_) =
    intro_seal.open(suite.suite(), Held(stage.key, None), request)
  sends.close(stage)
}

/// A queue with no key, or none at all, is a trouble and not an end.
pub fn a_missing_queue_is_tried_again_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.GetIntroKey(_) -> refuse(protocol.Unauthorized)
      _ -> None
    }
  })
  assert sends.attempt(stage, record.request, None) == Again(None)
  assert sends.stored(stage, record.request).trouble
    == Some(intro_send.NoIntroQueue)

  sends.script_but(stage, fn(_) { None })
  assert sends.attempt(stage, record.request, None) == Finished
  sends.close(stage)
}

// ------------------------------------------------------------- hard offers

/// Offers that cannot be used cost no hash and no place in the count of
/// proofs. The operator is told the kinds, or the difficulty.
pub fn an_offer_that_cannot_be_used_costs_nothing_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let offers = fn(offers) {
    sends.script_but(stage, fn(call) {
      case call.request {
        protocol.GetIntroKey(_) -> Some(sends.served(stage, offers))
        _ -> None
      }
    })
    assert sends.attempt(stage, record.request, None) == Again(None)
    sends.stored(stage, record.request).trouble
  }

  assert offers([protocol.UnknownOffer(2), protocol.UnknownOffer(3)])
    == Some(intro_send.NoUsablePostage([2, 3]))
  assert offers([sends.proof_offer(limits.max_intro_pow_bits + 1)])
    == Some(intro_send.DifficultyRefused(limits.max_intro_pow_bits + 1))
  assert offers([sends.proof_offer(limits.min_intro_pow_bits - 1)])
    == Some(intro_send.DifficultyRefused(limits.min_intro_pow_bits - 1))

  assert sends.hashes(stage) == 0
  assert sends.stored(stage, record.request).proofs == 0
  one_of_everything(stage)

  // An unknown offer beside a good one changes nothing.
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.GetIntroKey(_) ->
        Some(
          sends.served(stage, [
            protocol.UnknownOffer(2),
            sends.proof_offer(28),
          ]),
        )
      _ -> None
    }
  })
  assert sends.attempt(stage, record.request, None) == Finished
  sends.close(stage)
}

/// A mailbox that refuses every proof gets `limits.max_intro_proofs` of
/// them and no more, across any number of attempts and restarts. After
/// that nothing is hashed, and the request still ends at its deadline.
pub fn endless_bad_admissions_cost_a_bounded_number_of_proofs_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(..) -> refuse(protocol.BadAdmission)
      _ -> None
    }
  })

  // Each attempt makes at most one proof.
  let attempts = limits.max_intro_proofs + 5
  let stage =
    list.fold(list.repeat(Nil, attempts), stage, fn(stage, _) {
      let before = sends.hashes(stage)
      assert sends.attempt(stage, record.request, None) == Again(None)
      assert sends.hashes(stage) - before <= 1
      sends.restart(stage)
    })
  let held = sends.stored(stage, record.request)
  assert sends.hashes(stage) == limits.max_intro_proofs
  assert held.proofs == limits.max_intro_proofs
  assert held.trouble == Some(intro_send.ProofsSpent)
  assert held.model.state == Sending
  one_of_everything(stage)

  sends.set_wall(stage, limits.intro_request_seconds)
  let calls = list.length(sends.calls(stage))
  assert sends.attempt(stage, record.request, None) == Finished
  assert engine.sweep_intro_sends(stage.sender.engine) == Ok(Nil)
  assert sends.state(stage, record.request) == Unconfirmed
  assert list.length(sends.calls(stage)) == calls
  sends.close(stage)
}

/// A full queue is told before the postage is looked at. However often it
/// is full, no offer is fetched for it and nothing is hashed. A proof that
/// was made before the queue filled is kept, and is the one that is sent
/// once there is room.
pub fn a_full_queue_costs_no_proof_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let full = fn(call: sends.Call) {
    case call.request {
      protocol.IntroAppend(..) -> refuse(protocol.QuotaExceeded)
      _ -> None
    }
  }
  sends.script_but(stage, full)
  list.each([1, 2, 3], fn(_) {
    assert sends.attempt(stage, record.request, None) == Again(None)
  })
  assert sends.hashes(stage) == 0
  assert sends.key_fetches(sends.calls(stage)) == 1
  assert sends.stored(stage, record.request).trouble
    == Some(intro_send.QueueFull)

  // It fills after the proof was made.
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(admission: protocol.ProofOfWork(nonce), ..)
        if nonce != <<0:64>>
      -> refuse(protocol.QuotaExceeded)
      _ -> None
    }
  })
  let assert Again(Some(paid)) = sends.attempt(stage, record.request, None)
  assert sends.hashes(stage) == 1
  sends.script_but(stage, full)
  assert sends.attempt(stage, record.request, Some(paid)) == Again(Some(paid))
  assert sends.hashes(stage) == 1

  sends.script_but(stage, fn(_) { None })
  assert sends.attempt(stage, record.request, Some(paid)) == Finished
  assert sends.hashes(stage) == 1
  assert sends.stored(stage, record.request).proofs == 1
  one_of_everything(stage)
  sends.close(stage)
}

/// A proof whose challenge is out of time is not sent. The empty admission
/// is, and then a new proof is made.
pub fn an_old_proof_is_not_sent_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(admission: protocol.ProofOfWork(nonce), ..)
        if nonce != <<0:64>>
      -> Some(Unsent)
      _ -> None
    }
  })
  let assert Again(Some(paid)) = sends.attempt(stage, record.request, None)
  sends.set_running(stage, postage.proof_life_ms / 1000)

  let made = list.length(sends.calls(stage))
  sends.script_but(stage, fn(_) { None })
  assert sends.attempt(stage, record.request, Some(paid)) == Finished
  let assert [Call(Named, protocol.IntroAppend(admission:, ..)), ..] =
    list.drop(sends.calls(stage), made)
  assert admission == protocol.ProofOfWork(<<0:64>>)
  assert sends.hashes(stage) == 2
  assert sends.stored(stage, record.request).proofs == 2
  sends.close(stage)
}

/// The challenge can expire during the proof. The work stops, the request
/// is in trouble, and nothing more is sent in that attempt.
pub fn a_challenge_that_expires_during_the_proof_stops_it_test() {
  let stage = sends.stage_with(EndlessWork)
  let record = sends.ready(stage)
  let when = sends.start_counter()
  let late =
    intro_sender.Config(..stage.sender, now: fn() {
      // The second piece of work is the last that may start.
      case sends.next(when) < 5 {
        True -> sends.start * 1000
        False -> sends.start * 1000 + postage.proof_life_ms
      }
    })
  sends.script_but(stage, fn(_) { None })
  assert intro_sender.attempt(late, record.request, None) == Again(None)

  assert sends.stored(stage, record.request).trouble
    == Some(intro_send.ProofNotFound)
  let hashes = sends.hashes(stage)
  assert hashes > 0 && hashes <= 4 * postage.piece_tries
  assert list.length(sends.appends(sends.calls(stage))) == 1
  sends.close(stage)
}

/// The same for the request's own deadline, which is on the other clock.
/// The search stops, and nothing is sent after it.
pub fn a_deadline_that_comes_during_the_proof_stops_it_test() {
  let stage = sends.stage_with(EndlessWork)
  let record = sends.ready(stage)

  // The wall clock is moved when the offers for the proof are fetched.
  let fetched = sends.start_counter()
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.GetIntroKey(_) ->
        case sends.next(fetched) {
          2 -> {
            sends.set_wall(stage, limits.intro_request_seconds)
            None
          }
          _ -> None
        }
      _ -> None
    }
  })
  assert sends.attempt(stage, record.request, None) == Again(None)
  assert sends.hashes(stage) == 0
  assert list.length(sends.appends(sends.calls(stage))) == 1

  assert sends.attempt(stage, record.request, None) == Finished
  assert engine.sweep_intro_sends(stage.sender.engine) == Ok(Nil)
  assert sends.state(stage, record.request) == Unconfirmed
  assert list.length(sends.appends(sends.calls(stage))) == 1
  sends.close(stage)
}

/// A request that ends while its proof is being made stops the proof.
pub fn a_request_that_ends_stops_its_proof_test() {
  let stage = sends.stage_with(EndlessWork)
  let record = sends.ready(stage)
  let engine = stage.sender.engine

  // The clock is put right again, so only the request's state can stop it.
  let fetched = sends.start_counter()
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.GetIntroKey(_) ->
        case sends.next(fetched) {
          2 -> {
            let assert Ok(Nil) =
              engine.deliver_intro_send(engine, record.request)
            None
          }
          _ -> None
        }
      _ -> None
    }
  })
  assert sends.attempt(stage, record.request, None) == Again(None)
  assert sends.hashes(stage) == 0
  assert sends.state(stage, record.request) == Delivered
  sends.close(stage)
}

// ---------------------------------------------------------------- deadlines

/// A refused deadline is followed at once by the one shorter deadline, with
/// the same bytes, and no proof is made until one is accepted. If both are
/// refused, nothing was paid, and a later attempt offers both again.
pub fn a_refused_deadline_is_offered_once_more_an_hour_shorter_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let whole = record.model.deadline
  let shorter = time.add(whole, 0 - limits.retention_slack_seconds)
  let refusing = fn(refused) {
    sends.script_but(stage, fn(call) {
      case call.request {
        protocol.IntroAppend(retention_deadline:, ..) ->
          case list.contains(refused, retention_deadline) {
            True -> refuse(protocol.BadDeadline)
            False -> None
          }
        _ -> None
      }
    })
  }

  refusing([whole, shorter])
  assert sends.attempt(stage, record.request, None) == Again(None)
  let deadlines = fn() {
    list.map(sends.appends(sends.calls(stage)), fn(one) { one.1 })
  }
  assert deadlines() == [whole, shorter]
  assert sends.hashes(stage) == 0
  assert sends.stored(stage, record.request).trouble
    == Some(intro_send.DeadlineRefused)

  refusing([whole])
  assert sends.attempt(stage, record.request, None) == Finished
  assert deadlines() == [whole, shorter, whole, shorter, whole, shorter]
  assert sends.hashes(stage) == 1
  assert sends.state(stage, record.request) == Delivered
  one_of_everything(stage)
  sends.close(stage)
}

/// In the last hour the shorter deadline has already passed, so only the
/// whole one is offered.
pub fn the_last_hour_has_only_the_whole_deadline_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(..) -> refuse(protocol.BadDeadline)
      _ -> None
    }
  })
  let last_hour = limits.intro_request_seconds - limits.retention_slack_seconds

  sends.set_wall(stage, last_hour - 1)
  assert sends.attempt(stage, record.request, None) == Again(None)
  assert list.length(sends.appends(sends.calls(stage))) == 2
  sends.set_wall(stage, last_hour)
  assert sends.attempt(stage, record.request, None) == Again(None)
  assert list.length(sends.appends(sends.calls(stage))) == 3
  sends.close(stage)
}

/// The last second before the deadline sends, and the deadline itself does
/// not. That holds for a request in each of its three unfinished states.
/// One that never began an append ends as expired, and any other as
/// unconfirmed. Everything it held is erased in the same step, and its
/// offer is retired with it.
pub fn nothing_is_sent_at_the_deadline_test() {
  let reach = fn(stage: Stage, record: store.SendRecord, wanted) {
    let engine = stage.sender.engine
    case wanted {
      Preparing -> Nil
      Sealed -> {
        sends.fates(stage, engine.BeginIntroAppend, [engine.FailBeforeApply])
        let assert Again(_) = sends.attempt(stage, record.request, None)
        Nil
      }
      _ -> {
        let assert Again(_) = sends.attempt(stage, record.request, None)
        let assert Ok(Some(_)) =
          engine.begin_intro_append(engine, record.request)
        Nil
      }
    }
    assert sends.state(stage, record.request) == wanted
  }
  let quiet = fn(call: sends.Call) {
    case call.request {
      protocol.IntroAppend(..) -> Some(Unsent)
      _ -> None
    }
  }

  use #(wanted, end) <- list.each([
    #(Preparing, Expired),
    #(Sealed, Expired),
    #(Sending, Unconfirmed),
  ])

  // One second before, the request still goes out.
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, quiet)
  reach(stage, record, wanted)
  sends.set_wall(stage, limits.intro_request_seconds - 1)
  assert engine.sweep_intro_sends(stage.sender.engine) == Ok(Nil)
  sends.script_but(stage, fn(_) { None })
  run(stage, record, None, 2)
  assert sends.state(stage, record.request) == Delivered
  sends.close(stage)

  // At the deadline, nothing does, before the sweep or after it.
  let stage = sends.stage()
  let engine = stage.sender.engine
  let record = sends.ready(stage)
  sends.script_but(stage, quiet)
  reach(stage, record, wanted)
  sends.set_wall(stage, limits.intro_request_seconds)
  let before = sends.calls(stage)
  sends.script_but(stage, fn(_) { None })
  assert sends.attempt(stage, record.request, None) == Finished
  assert engine.begin_intro_append(engine, record.request) == Ok(None)
  assert engine.may_send_intro(engine, record.request) == Ok(False)

  assert engine.sweep_intro_sends(engine) == Ok(Nil)
  assert sends.state(stage, record.request) == end
  assert sends.held(stage) == #(0, 0, 0)
  assert sends.attempt(stage, record.request, None) == Finished
  assert sends.calls(stage) == before
  assert engine.open_intro_sends(engine) == Ok([])

  // The offer is still good for this one second, and then it is retired.
  let offered = fn(phase) {
    sends.count(
      stage,
      "SELECT count(*) FROM offers WHERE phase = '" <> phase <> "'",
    )
  }
  sends.set_wall(stage, limits.intro_request_seconds + 1)
  assert engine.expire_offers(engine) == Ok(Nil)
  assert offered("expired") == 1
  assert offered("open") == 0

  // Setting the clock back starts nothing again.
  sends.set_wall(stage, 0)
  assert sends.attempt(stage, record.request, None) == Finished
  assert engine.begin_intro_append(engine, record.request) == Ok(None)
  assert sends.calls(stage) == before
  sends.close(stage)
}

/// A deadline that comes between preparing and the first append stops it.
pub fn a_deadline_that_comes_before_the_append_stops_it_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.GetIntroKey(_) -> {
        sends.set_wall(stage, limits.intro_request_seconds)
        None
      }
      _ -> None
    }
  })
  assert sends.attempt(stage, record.request, None) == Finished
  assert sends.appends(sends.calls(stage)) == []
  assert sends.state(stage, record.request) == Sealed
  assert engine.sweep_intro_sends(stage.sender.engine) == Ok(Nil)
  assert sends.state(stage, record.request) == Expired
  sends.close(stage)
}

/// The deadline comes between the two retention offers of one attempt. The
/// second one is not made.
pub fn a_deadline_that_comes_between_two_offers_stops_the_second_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(..) -> {
        sends.set_wall(stage, limits.intro_request_seconds)
        refuse(protocol.BadDeadline)
      }
      _ -> None
    }
  })
  let assert Again(_) = sends.attempt(stage, record.request, None)
  assert list.length(sends.appends(sends.calls(stage))) == 1
  sends.close(stage)
}

/// The append's answer arrives after the deadline has ended the request as
/// unconfirmed. The receipt settles it, because what is known now is that
/// it was delivered.
pub fn an_answer_after_the_deadline_settles_an_unconfirmed_request_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let engine = stage.sender.engine
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(admission: protocol.ProofOfWork(nonce), ..)
        if nonce != <<0:64>>
      -> {
        sends.set_wall(stage, limits.intro_request_seconds)
        let assert Ok(Nil) = engine.sweep_intro_sends(engine)
        assert sends.state(stage, record.request) == Unconfirmed
        None
      }
      _ -> None
    }
  })
  assert sends.attempt(stage, record.request, None) == Finished
  assert sends.state(stage, record.request) == Delivered
  assert sends.held(stage) == #(0, 0, 0)
  sends.close(stage)
}

/// The append stored the request, its answer was lost, and then the
/// deadline came. Nobody knows what happened, so the end says that.
pub fn a_lost_answer_before_the_deadline_ends_unconfirmed_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.IntroAppend(..) -> Some(Lost)
      _ -> None
    }
  })
  let assert Again(_) = sends.attempt(stage, record.request, None)
  sends.set_wall(stage, limits.intro_request_seconds)
  let stage = sends.restart(stage)
  assert sends.attempt(stage, record.request, None) == Finished
  assert engine.sweep_intro_sends(stage.sender.engine) == Ok(Nil)
  assert sends.state(stage, record.request) == Unconfirmed
  assert list.length(sends.appends(sends.calls(stage))) == 1
  sends.close(stage)
}

/// No refusal, however final it sounds, ends a request before its deadline.
/// An honest mailbox afterwards still gets the same bytes.
pub fn no_refusal_ends_a_request_test() {
  let reasons = [
    protocol.Unauthorized,
    protocol.Conflict,
    protocol.QuotaExceeded,
    protocol.TooLarge,
    protocol.BadDeadline,
    protocol.Malformed,
    protocol.UnsupportedVersion,
    protocol.Unavailable,
    protocol.BadAdmission,
  ]
  let stage = sends.stage()
  let record = sends.ready(stage)

  list.each(reasons, fn(reason) {
    sends.script_but(stage, fn(call) {
      case call.request {
        protocol.IntroAppend(..) -> refuse(reason)
        _ -> None
      }
    })
    let assert Again(_) = sends.attempt(stage, record.request, None)
    assert sends.state(stage, record.request) == Sending
    assert sends.held(stage) == #(0, 0, 1)
  })

  sends.script_but(stage, fn(_) { None })
  run(stage, record, None, 2)
  assert sends.state(stage, record.request) == Delivered
  one_of_everything(stage)
  sends.close(stage)
}

/// A receipt for other bytes, another queue or another deadline delivers
/// nothing, and the bytes are kept to be sent again.
pub fn a_receipt_for_something_else_delivers_nothing_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let deadline = record.model.deadline
  let wrong = [
    fn(_) { sends.receipt(<<"other bytes":utf8>>, deadline) },
    fn(request) { sends.receipt(request, time.add(deadline, 1)) },
    fn(request) { sends.receipt(request, time.add(deadline, -1)) },
  ]

  list.each(wrong, fn(receipt) {
    sends.script_but(stage, fn(call) {
      case call.request {
        protocol.IntroAppend(request:, ..) ->
          Some(Answer(protocol.Appended(receipt(request))))
        _ -> None
      }
    })
    let assert Again(_) = sends.attempt(stage, record.request, None)
    let held = sends.stored(stage, record.request)
    assert held.model.state == Sending
    assert held.trouble == Some(intro_send.WrongReceipt)
    assert sends.held(stage) == #(0, 0, 1)
  })
  assert sends.hashes(stage) == 0
  sends.close(stage)
}

/// The requester's own mailbox can refuse the invitation in several ways.
/// Until it is stored, nothing is asked of the named party's mailbox, so
/// nothing that holds the ticket can have been sealed.
pub fn nothing_is_sealed_before_the_invitation_is_stored_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let rows = [
    #(protocol.QuotaExceeded, intro_send.HomeFull),
    #(protocol.BadDeadline, intro_send.HomeRefusedDeadline),
    #(protocol.Unavailable, intro_send.HomeUnavailable),
    #(protocol.Unauthorized, intro_send.HomeRefused),
  ]

  list.each(rows, fn(row) {
    sends.script_but(stage, fn(call) {
      case call.request {
        protocol.PutBlob(..) -> refuse(row.0)
        _ -> None
      }
    })
    assert sends.attempt(stage, record.request, None) == Again(None)
    assert sends.stored(stage, record.request).trouble == Some(row.1)
    assert sends.state(stage, record.request) == Preparing
  })
  assert list.all(sends.calls(stage), fn(call) { call.place == Own })
  one_of_everything(stage)
  sends.close(stage)
}

// ------------------------------------------------------------- the process

/// One timer that something armed, and the wake that fires it.
type Armed {
  Armed(within: Int, wake: fn() -> Nil)
}

/// The numbers from 1 to this one.
fn numbers(to: Int) -> List(Int) {
  list.index_map(list.repeat(Nil, to), fn(_, index) { index + 1 })
}

/// Starts the sender itself, on timers that fire only when the test says
/// so. Returns its handle, what it armed, and a function that ends it.
fn start_sender(stage: Stage) {
  let armed = process.new_subject()
  let timers =
    timer.Injected(after: fn(within, wake) {
      process.send(armed, Armed(within:, wake:))
    })
  let name = process.new_name("test_intro_sender")
  let assert Ok(started) =
    intro_sender.start(name, intro_sender.Config(..stage.sender, timer: timers))

  let stop = fn() {
    process.unlink(started.pid)
    process.kill(started.pid)
  }
  #(mail.direct(name), armed, stop)
}

/// Waits for a timer of this length to be armed.
fn await_armed(armed: process.Subject(Armed), within: Int) -> Armed {
  case process.receive(armed, 10_000) {
    Ok(found) if found.within == within -> found
    Ok(_) -> await_armed(armed, within)
    Error(Nil) -> panic as "the timer was armed"
  }
}

/// How many invitations have been stored, which is each attempt's first
/// step.
fn stores(stage: Stage) -> Int {
  list.count(sends.calls(stage), fn(call) {
    case call.request {
      protocol.PutBlob(..) -> True
      _ -> False
    }
  })
}

/// At most `max_attempts` requests are being sent at once, however often
/// the sender is nudged. The rest follow as places come free, and every
/// request is delivered.
pub fn a_bounded_number_of_requests_is_sent_at_once_test() {
  let stage = sends.stage()
  let gate = names.start_gate()
  let total = intro_sender.max_attempts + 2
  let records =
    list.map(numbers(total), fn(n) {
      sends.commit(stage, Some(string.inspect(n)))
    })
  sends.open_queues(stage)
  let arrived = process.new_subject()
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.PutBlob(..) -> {
        process.send(arrived, Nil)
        names.wait_at(gate)
        None
      }
      _ -> None
    }
  })

  let #(sender, _, stop) = start_sender(stage)
  list.each(numbers(intro_sender.max_attempts), fn(_) {
    let assert Ok(Nil) = process.receive(arrived, 10_000)
  })
  list.each(numbers(5), fn(_) { intro_sender.nudge(sender) })

  // The engine has answered a question after each nudge, so the nudges
  // have all been handled.
  await_passes(stage, sender)
  assert stores(stage) == intro_sender.max_attempts

  names.open_gate(gate)
  list.each(records, fn(record) {
    support.eventually(10_000, fn() {
      support.when(sends.state(stage, record.request) == Delivered)
    })
  })
  assert stores(stage) == total
  stop()
  sends.close(stage)
}

/// Waits until the sender has nothing left in its mailbox.
fn await_passes(
  stage: Stage,
  sender: mail.Handle(intro_sender.Message),
) -> Nil {
  let assert Ok(pid) = process.named(mail.name(sender))
  support.eventually(10_000, fn() {
    support.when(support.queue_length(pid) == 0)
  })

  // The last message may still be being handled, and it ends in a call to
  // the engine.
  let assert Ok(_) = engine.open_intro_sends(stage.sender.engine)
  Nil
}

/// An attempt that hangs is ended by its deadline, and the request waits
/// and is tried again. A failed attempt is not tried again before its wait
/// is over, on the monotonic clock. Tor coming up ends the wait.
pub fn a_hung_attempt_is_ended_and_tried_again_test() {
  let stage = sends.stage()
  let record = sends.ready(stage)
  let stuck = process.new_subject()
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.PutBlob(..) -> {
        process.send(stuck, process.self())
        process.sleep_forever()
        None
      }
      _ -> None
    }
  })
  let #(sender, armed, stop) = start_sender(stage)
  let assert Ok(worker) = process.receive(stuck, 10_000)
  let deadline = await_armed(armed, intro_sender.attempt_deadline_ms)
  assert process.is_alive(worker)
  deadline.wake()
  support.eventually(10_000, fn() { support.when(!process.is_alive(worker)) })

  // The first wait is two seconds from when the outcome arrived, which is
  // at second 0 or 1. One second is not enough, and three are.
  sends.script_but(stage, fn(call) {
    case call.request {
      protocol.PutBlob(..) -> Some(Unsent)
      _ -> None
    }
  })
  let nudge_at = fn(seconds) {
    sends.set_running(stage, seconds)
    intro_sender.nudge(sender)
    await_passes(stage, sender)
    stores(stage)
  }
  assert nudge_at(1) == 1
  support.eventually(10_000, fn() { support.when(nudge_at(3) == 2) })

  // The second wait is four seconds.
  let assert 2 = nudge_at(5)

  sends.script_but(stage, fn(_) { None })
  intro_sender.reconnected(sender)
  support.eventually(10_000, fn() {
    support.when(sends.state(stage, record.request) == Delivered)
  })
  stop()
  sends.close(stage)
}

/// The sender looks again every `tick_ms`, so a lost nudge costs one tick.
pub fn a_lost_nudge_costs_one_tick_test() {
  let stage = sends.stage()
  sends.script_but(stage, fn(_) { None })
  let #(sender, armed, stop) = start_sender(stage)
  let tick = await_armed(armed, intro_sender.tick_ms)
  await_passes(stage, sender)

  let record = sends.ready(stage)
  assert stores(stage) == 0
  tick.wake()
  support.eventually(10_000, fn() {
    support.when(sends.state(stage, record.request) == Delivered)
  })
  stop()
  sends.close(stage)
}

/// A sender that dies takes its attempt and its proof with it. The daemon
/// cannot go on hashing after it has stopped.
pub fn a_stopped_sender_stops_hashing_test() {
  let stage = sends.stage_with(EndlessWork)
  let _ = sends.ready(stage)
  sends.script_but(stage, fn(_) { None })
  let #(_, _, stop) = start_sender(stage)
  support.eventually(20_000, fn() { support.when(sends.hashes(stage) > 0) })
  stop()

  // At most the piece that was running is finished.
  let assert Ok(Nil) = solver.run(stage.sender.solver, fn() { Nil })
  let hashes = sends.hashes(stage)
  let assert Ok(Nil) = solver.run(stage.sender.solver, fn() { Nil })
  assert sends.hashes(stage) == hashes
  sends.close(stage)
}
