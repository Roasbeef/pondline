//// Random runs of the requester against rules it must never break
//// (ADR-017). A run mixes commands, attempts, network answers, lost
//// answers, engine faults, restarts and changes to both clocks. Every run
//// uses the real engine, store and sender, on a fixed, named seed.
////
//// The rules are checked at every append and after every step. At the end
//// of a run the faults stop and the clock passes every deadline, and then
//// every request must have ended. `what_a_run_must_reach` lists every
//// state, command result, network answer, fault and clock change that
//// these runs claim to cover. The test fails if any of them never
//// happened.
////
//// The stranger's `Hello` is not here, because it takes a second daemon.
//// `intro_request_test` covers it.

import core/id
import core/intro_key.{type IntroKeyPair}
import core/limits
import core/mailbox/protocol
import core/name_record
import core/time.{type Instant, Instant}
import daemon/engine
import daemon/intro_send.{
  Connected, Delivered, Expired, Preparing, Sealed, Sending, Unconfirmed,
}
import daemon/intro_sender.{Again, Finished}
import daemon/intro_support as names
import daemon/postage
import daemon/send_support.{type Stage, Answer, Lost, Own, Unsent} as sends
import daemon/store
import daemon/support
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/io
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/set.{type Set}
import gleam/string
import primitives
import primitives/suite
import qcheck

/// The seed and the number of runs. The census was chosen first, and the
/// number of runs is what it takes to reach all of it with room to spare.
const seed = 20_171

const runs = 60

/// How the named party's mailbox, or the network to it, behaves in one
/// attempt.
type Weather {
  Honest
  NeverArrives
  AnswerLost
  HomeDown
  OtherKey
  OtherReceipt
  UnknownOffers
  HardOffer
  Refuses(reason: protocol.Refusal)
}

/// One step of a run. Keys, records and requests are named by a small
/// number, so a shorter run still means something.
type Step {
  /// The operator asks, with this key or none, after a lookup that found
  /// this record. An approval is given if one is needed.
  Ask(key: Int, record: Int)

  /// The provisioner opens every queue.
  OpenQueues

  /// One attempt at one of the open requests.
  Attempt(pick: Int, weather: Weather)

  /// The next job of this kind meets this fate.
  Fault(kind: engine.JobKind, fate: engine.JobFate)

  /// The daemon is killed and started again.
  Restart

  /// The wall clock moves, forwards or back.
  Wall(seconds: Int)

  /// The monotonic clock moves forwards.
  Running(seconds: Int)
}

const fault_kinds = [
  engine.StartIntroSend,
  engine.IntroSendStep,
  engine.SealIntroSend,
  engine.BeginIntroAppend,
  engine.ReserveIntroProof,
  engine.DeliverIntroSend,
  engine.NoteIntroTrouble,
]

/// Every weather, the likelier ones more than once.
const weathers = [
  Honest,
  Honest,
  Honest,
  NeverArrives,
  AnswerLost,
  AnswerLost,
  HomeDown,
  HomeDown,
  OtherKey,
  OtherKey,
  OtherReceipt,
  UnknownOffers,
  HardOffer,
  Refuses(protocol.BadAdmission),
  Refuses(protocol.BadDeadline),
  Refuses(protocol.QuotaExceeded),
  Refuses(protocol.Unauthorized),
  Refuses(protocol.Unavailable),
]

/// One of these, by a number of any size.
fn nth(from: List(a), number: Int) -> a {
  let assert [one, ..] = list.drop(from, number % list.length(from))
  one
}

/// The steps of one run.
///
/// Each list that qcheck generates starts one draw after the list before
/// it, so 60 lists are nearly the same list 60 times. The census showed
/// that. Some steps never came at all. Each run therefore draws a number of
/// its own, and every step is made from that number and the step's. No step
/// depends on its place, so shrinking can drop any of them without changing
/// the others. What a step does cannot be shrunk.
fn steps() -> qcheck.Generator(List(Step)) {
  let any = qcheck.bounded_int(0, 1_000_000_000)
  let numbers = qcheck.generic_list(any, qcheck.bounded_int(20, 60))
  use own, numbers <- qcheck.map2(any, numbers)

  list.map(numbers, fn(number) {
    let digest = primitives.sha256(<<own:32, number:32>>)
    let assert <<kind:32, detail:32, _:bytes>> = digest
    step(kind % 36, detail)
  })
}

/// One step of this kind.
fn step(kind: Int, detail: Int) -> Step {
  case kind {
    0 | 1 | 2 | 3 | 4 -> OpenQueues
    5 | 6 | 7 | 8 | 9 -> Ask(key: detail % 13, record: detail / 13 % 3)
    10 | 11 | 12 | 13 | 14 | 15 | 16 -> {
      let fates = [engine.FailBeforeApply, engine.ApplyThenFail]
      Fault(nth(fault_kinds, detail), nth(fates, detail / 7))
    }
    17 -> Restart
    18 | 19 -> Wall(detail % 130_000 - 30_000)
    20 -> Running(detail % 1500)
    _ -> Attempt(pick: detail % 6, weather: nth(weathers, detail / 6))
  }
}

// ------------------------------------------------------- what is remembered

/// Two things that outlive a step: what the named party's mailbox holds,
/// and what has been reached.
type Memory {
  Memory(
    /// Each stored request, with the deadline first accepted for it.
    box: Dict(BitArray, Instant),
    /// Every request that an append has carried.
    appended: Set(BitArray),
    /// How often each thing happened.
    reached: Dict(String, Int),
  )
}

type Told =
  Subject(fn(Memory) -> Memory)

fn start_memory() -> #(Told, fn() -> Memory) {
  let first = Memory(dict.new(), set.new(), dict.new())
  let assert Ok(started) =
    actor.new(first)
    |> actor.on_message(fn(memory, change: fn(Memory) -> Memory) {
      actor.continue(change(memory))
    })
    |> actor.start
  let read = fn() {
    let answer = process.new_subject()
    process.send(started.data, fn(memory) {
      process.send(answer, memory)
      memory
    })
    let assert Ok(memory) = process.receive(answer, 10_000)
    memory
  }

  #(started.data, read)
}

fn reach(told: Told, what: String) -> Nil {
  process.send(told, fn(memory) {
    Memory(
      ..memory,
      reached: dict.upsert(memory.reached, what, fn(seen) {
        option.unwrap(seen, 0) + 1
      }),
    )
  })
}

/// What the test knows of a run so far.
type Run {
  Run(
    stage: Stage,
    told: Told,
    read: fn() -> Memory,
    /// The keys the name may be published with.
    pairs: List(IntroKeyPair),
    /// The proof each request was left with.
    paid: Dict(BitArray, Option(postage.Paid)),
    /// The request first saved under each key.
    by_key: Dict(Int, BitArray),
    /// The sealed bytes first seen for each request.
    sealed: Dict(BitArray, BitArray),
    /// The state each request was last in.
    states: Dict(BitArray, intro_send.State),
    wall: Int,
    running: Int,
  )
}

/// Each request that still has its sealed bytes, with them.
fn sealed_now(stage: Stage) -> List(#(BitArray, BitArray)) {
  names.rows(
    names.database(stage.settings),
    "SELECT request, sealed FROM intro_sends WHERE sealed IS NOT NULL",
    {
      use request <- decode.field(0, decode.bit_array)
      use sealed <- decode.field(1, decode.bit_array)
      decode.success(#(request, sealed))
    },
  )
}

// ------------------------------------------------------------- the mailbox

/// Scripts one attempt's weather over a mailbox that keeps what it stores.
/// Each append is checked as it arrives, before it is answered.
fn script(run: Run, weather: Weather) -> Nil {
  let Run(stage:, told:, read:, pairs:, ..) = run
  let Instant(now) = stage.settings.clock()

  sends.script(stage, fn(call) {
    let asked = case call.request {
      protocol.IntroAppend(request:, retention_deadline:, ..) -> {
        // The bytes are already stored, the state already says that they
        // may have been delivered, and the deadline has not come.
        let stored =
          list.filter(sealed_now(stage), fn(row) { row.1 == request })
        let assert [_] = stored as "an append carries stored bytes"
        assert sends.count(
            stage,
            "SELECT count(*) FROM intro_sends WHERE state = 'sending'
             AND sealed = " <> names.blob(request),
          )
          == 1
        assert retention_deadline.unix_seconds > now
        process.send(told, fn(memory) {
          Memory(..memory, appended: set.insert(memory.appended, request))
        })
        True
      }
      _ -> False
    }

    // A document is served for every key, so the request's own record
    // decides which one is right.
    case weather, call.place, call.request {
      HomeDown, Own, _ -> Unsent
      _, Own, protocol.PutBlob(blob:, ..) -> Answer(protocol.BlobStored(blob))
      NeverArrives, _, _ if asked -> Unsent

      OtherKey, _, protocol.GetIntroKey(_) -> {
        let assert Ok(pair) = intro_key.generate(suite.suite())
        serve([pair], [sends.proof_offer(16)])
      }
      UnknownOffers, _, protocol.GetIntroKey(_) ->
        serve(pairs, [protocol.UnknownOffer(9)])
      HardOffer, _, protocol.GetIntroKey(_) ->
        serve(pairs, [sends.proof_offer(limits.max_intro_pow_bits + 1)])
      _, _, protocol.GetIntroKey(_) -> serve(pairs, [sends.proof_offer(16)])

      Refuses(reason:), _, protocol.IntroAppend(..) ->
        Answer(protocol.Refused(reason))
      OtherReceipt, _, protocol.IntroAppend(retention_deadline:, ..) ->
        Answer(
          protocol.Appended(sends.receipt(<<"other":utf8>>, retention_deadline)),
        )
      _, _, protocol.IntroAppend(request:, retention_deadline:, admission:, ..)
      -> {
        let answer = keep(told, read, request, retention_deadline, admission)
        case weather {
          AnswerLost -> Lost
          _ -> answer
        }
      }

      _, _, _ -> panic as "an unexpected request was made"
    }
  })
}

fn serve(
  pairs: List(IntroKeyPair),
  offers: List(protocol.Offer),
) -> sends.Reply {
  let #(current, previous) = case pairs {
    [only] -> #(only, None)
    [first, second, ..] -> #(first, Some(intro_key.public(second)))
    [] -> panic as "there is a key"
  }
  Answer(protocol.IntroKeyServed(
    protocol.IntroKeys(intro_key.public(current), previous),
    offers,
  ))
}

/// What the real mailbox does. A request it knows is answered with its
/// first deadline, whatever the admission. A new one needs postage.
fn keep(
  told: Told,
  read: fn() -> Memory,
  request: BitArray,
  deadline: Instant,
  admission: protocol.Admission,
) -> sends.Reply {
  case dict.get(read().box, request), admission {
    Ok(first), _ -> Answer(protocol.Appended(sends.receipt(request, first)))
    Error(Nil), protocol.ProofOfWork(<<0:64>>) ->
      Answer(protocol.Refused(protocol.BadAdmission))
    Error(Nil), _ -> {
      process.send(told, fn(memory) {
        Memory(..memory, box: dict.insert(memory.box, request, deadline))
      })
      Answer(protocol.Appended(sends.receipt(request, deadline)))
    }
  }
}

// --------------------------------------------------------------- the steps

fn take(run: Run, step: Step) -> Run {
  let Run(stage:, told:, ..) = run
  let engine = stage.sender.engine

  case step {
    Ask(key:, record:) -> ask(run, key, record)

    OpenQueues -> {
      sends.open_queues(stage)
      run
    }

    Attempt(pick:, weather:) -> {
      let assert Ok(open) = engine.open_intro_sends(engine)
      case list.drop(open, pick % int.max(list.length(open), 1)) {
        [] -> run

        [request, ..] -> {
          script(run, weather)
          let key = id.to_bytes(request)
          let paid = case dict.get(run.paid, key) {
            Ok(paid) -> paid
            Error(Nil) -> None
          }
          let before = list.length(sends.calls(stage))
          let paid = case sends.attempt(stage, request, paid) {
            Finished -> None
            Again(paid:) -> paid
          }
          case list.drop(sends.calls(stage), before) {
            [] -> Nil
            [_, ..] -> reach(told, "weather " <> string.inspect(weather))
          }
          let held = sends.stored(stage, request)
          case held.trouble {
            None -> Nil
            Some(trouble) ->
              reach(told, "trouble " <> intro_send.trouble_to_text(trouble))
          }
          Run(..run, paid: dict.insert(run.paid, key, paid))
        }
      }
    }

    Fault(kind:, fate:) -> {
      sends.fates(stage, kind, [fate])
      run
    }

    // A fault that is armed is not lost with the daemon.
    Restart -> {
      reach(told, "restart")
      Run(..run, stage: sends.restart(stage), paid: dict.new())
    }

    Wall(seconds:) -> {
      reach(told, case seconds < 0 {
        True -> "wall clock back"
        False -> "wall clock forward"
      })
      let wall = run.wall + seconds
      sends.set_wall(stage, wall)
      let assert Ok(Nil) = engine.sweep_intro_sends(engine)
      Run(..run, wall:)
    }

    Running(seconds:) -> {
      reach(told, "monotonic clock")
      let running = run.running + seconds
      sends.set_running(stage, running)
      Run(..run, running:)
    }
  }
}

/// The whole of the command after its lookup: the pin, the decision, an
/// approval when one is needed, and the commit. Key 0 is no key.
fn ask(run: Run, key: Int, record: Int) -> Run {
  let Run(stage:, told:, pairs:, ..) = run
  let engine = stage.sender.engine
  let assert [pair, ..] = list.drop(pairs, record % list.length(pairs))
  let found = sends.found(sends.record_for(pair))
  let key_text = case key {
    0 -> None
    _ -> Some(int.to_string(key))
  }

  let assert Ok(before) = engine.intro_pin(engine, found.name)
  let checked =
    name_record.check_pin(
      primitives.sha256,
      before,
      found,
      None,
      stage.settings.clock(),
    )
  let decision = case checked {
    Ok(name_record.NeedsApproval(..)) -> {
      reach(told, "pin approved")
      sends.decision(stage, found, Some(sends.id_of(stage, found)))
    }
    Ok(name_record.FirstContact(..)) -> {
      reach(told, "pin first contact")
      sends.decision(stage, found, None)
    }
    _ -> {
      reach(told, "pin same")
      sends.decision(stage, found, None)
    }
  }
  let outcome = engine.start_intro_send(engine, sends.ask(key_text), decision)

  // The pin moves with a new request and with nothing else.
  let assert Ok(after) = engine.intro_pin(engine, found.name)
  case outcome {
    Ok(engine.StartedSend(request:)) -> {
      reach(told, "started")
      let assert Some(pin) = after
      assert name_record.pin_record(pin) == request.record
      assert request.record == found.record
      saved(run, key, request)
    }

    Ok(engine.StartedBefore(request:)) -> {
      reach(told, "started before")
      assert after == before
      saved(run, key, request)
    }

    Error(engine.Refused(_)) -> {
      reach(told, "name busy")
      assert key == 0
      assert after == before
      run
    }

    // The commit may have happened. A repeat will tell.
    Error(engine.Unavailable) -> {
      reach(told, "start unknown")
      run
    }

    Ok(engine.PinChanged)
    | Error(engine.NotFound)
    | Error(engine.InvalidInvitation(_)) ->
      panic as "one writer decides and commits at once"
  }
}

/// A key always answers with the request it was first used for.
fn saved(run: Run, key: Int, request: store.SendRecord) -> Run {
  let found = id.to_bytes(request.request)

  case key, dict.get(run.by_key, key) {
    0, _ -> run
    _, Error(Nil) -> Run(..run, by_key: dict.insert(run.by_key, key, found))
    _, Ok(first) -> {
      assert first == found
      run
    }
  }
}

// --------------------------------------------------------------- the rules

/// How far along a state is. A request never goes back, except that an
/// unconfirmed one can still turn out to be delivered.
fn rank(state: intro_send.State) -> Int {
  case state {
    Preparing -> 0
    Sealed -> 1
    Sending -> 2
    Expired -> 3
    Unconfirmed -> 3
    Delivered -> 4
    Connected -> 5
  }
}

/// Checks every rule that holds between steps.
fn check(run: Run) -> Run {
  let Run(stage:, told:, read:, ..) = run
  let assert Ok(records) = engine.intro_sends(stage.sender.engine, 0, 1000)
  let Memory(box:, appended:, ..) = read()

  // Every request has one offer, and every offer a request. At most one
  // pin exists for the one name.
  let count = fn(statement) { sends.count(stage, statement) }
  assert count("SELECT count(*) FROM offers") == list.length(records)
  assert count(
      "SELECT count(*) FROM offers WHERE invitation NOT IN
       (SELECT invitation FROM intro_sends)",
    )
    == 0
  assert count("SELECT count(*) FROM intro_pins") <= 1
  let asked_for =
    list.unique(list.map(records, fn(record) { record.invitation }))
  assert list.length(asked_for) == list.length(records)

  // A request's bytes never change once they are stored.
  let sealed =
    list.fold(sealed_now(stage), run.sealed, fn(seen, row) {
      case dict.get(seen, row.0) {
        Error(Nil) -> dict.insert(seen, row.0, row.1)
        Ok(first) -> {
          assert first == row.1
          seen
        }
      }
    })

  let states =
    list.fold(records, run.states, fn(states, record) {
      let key = id.to_bytes(record.request)
      let state = record.model.state
      reach(told, "state " <> string.inspect(state))
      case dict.get(states, key) {
        Ok(before) -> {
          assert rank(state) >= rank(before)
          assert { before == Expired } == { state == Expired }
            || before != Expired
        }
        Error(Nil) -> Nil
      }
      assert record.proofs <= limits.max_intro_proofs

      // What the states claim is true of the mailbox.
      let bytes = dict.get(sealed, key)
      case state, bytes {
        Delivered, Ok(bytes) -> {
          assert dict.has_key(box, bytes)
        }
        Delivered, Error(Nil) -> Nil
        Expired, Ok(bytes) -> {
          assert !set.contains(appended, bytes)
        }
        Preparing, Ok(_) -> panic as "a sealed request is not preparing"
        _, _ -> Nil
      }
      dict.insert(states, key, state)
    })

  Run(..run, sealed:, states:)
}

/// Stops the faults, lets every clock pass every deadline, and checks that
/// every request has ended and holds nothing.
fn finish(run: Run) -> Nil {
  let Run(stage:, told:, ..) = run
  list.each(fault_kinds, sends.fates(stage, _, []))
  list.each(sends.faulted(stage), fn(fault) {
    reach(told, "fault " <> string.inspect(fault))
  })

  let stage = sends.restart(stage)
  let engine = stage.sender.engine
  sends.set_wall(stage, run.wall + 3 * limits.invitation_window_seconds)
  let assert Ok(Nil) = engine.sweep_intro_sends(engine)
  let assert Ok(records) = engine.intro_sends(engine, 0, 1000)
  list.each(records, fn(record) {
    assert rank(record.model.state) >= 3
    assert sends.attempt(stage, record.request, None) == Finished
  })
  assert sends.held(stage) == #(0, 0, 0)
  assert engine.open_intro_sends(engine) == Ok([])
  sends.close(stage)
}

// ------------------------------------------------------------- the census

/// Everything that the runs claim to cover.
fn what_a_run_must_reach() -> List(String) {
  let states =
    list.map(
      [Preparing, Sealed, Sending, Delivered, Expired, Unconfirmed],
      fn(state) { "state " <> string.inspect(state) },
    )
  let weathers =
    list.unique(
      list.map(weathers, fn(weather) { "weather " <> string.inspect(weather) }),
    )
  let faults =
    list.flat_map(fault_kinds, fn(kind) {
      list.map([engine.FailBeforeApply, engine.ApplyThenFail], fn(fate) {
        "fault " <> string.inspect(#(kind, fate))
      })
    })
  let troubles =
    list.map(
      [
        intro_send.HomeUnavailable,
        intro_send.MailboxUnavailable,
        intro_send.NoIntroQueue,
        intro_send.AnotherKey,
        intro_send.NoUsablePostage([9]),
        intro_send.DifficultyRefused(limits.max_intro_pow_bits + 1),
        intro_send.PostageRefused,
        intro_send.QueueFull,
        intro_send.DeadlineRefused,
        intro_send.WrongReceipt,
      ],
      fn(trouble) { "trouble " <> intro_send.trouble_to_text(trouble) },
    )

  list.flatten([
    states,
    weathers,
    faults,
    troubles,
    [
      "restart", "wall clock back", "wall clock forward", "monotonic clock",
      "started", "started before", "name busy", "start unknown",
      "pin first contact", "pin same", "pin approved",
    ],
  ])
}

/// The runs, and then the census.
pub fn requests_follow_the_rules_property_test() {
  let #(told, read) = start_memory()
  let pairs =
    list.map([1, 2], fn(_) {
      let assert Ok(pair) = intro_key.generate(suite.suite())
      pair
    })

  qcheck.default_config()
  |> qcheck.with_test_count(runs)
  |> qcheck.with_seed(qcheck.seed(seed))
  |> qcheck.run(steps(), fn(steps) {
    let run =
      Run(
        stage: sends.stage(),
        told:,
        read:,
        pairs:,
        paid: dict.new(),
        by_key: dict.new(),
        sealed: dict.new(),
        states: dict.new(),
        wall: 0,
        running: 0,
      )

    list.fold(steps, run, fn(run, step) { check(take(run, step)) })
    |> finish
  })

  let reached = read().reached
  let missing =
    list.filter(what_a_run_must_reach(), fn(what) {
      !dict.has_key(reached, what)
    })

  // The counts are printed only when they are asked for.
  case support.env("PONDLINE_CENSUS") {
    Error(Nil) -> Nil
    Ok(_) ->
      dict.to_list(reached)
      |> list.sort(fn(a, b) { string.compare(a.0, b.0) })
      |> list.each(fn(one) {
        io.println_error(int.to_string(one.1) <> " " <> one.0)
      })
  }
  assert missing == []
}
