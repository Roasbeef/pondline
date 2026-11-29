//// The spoken-code run drivers (ADR-016) against a scripted rendezvous:
//// the security rules `daemon/pairing` holds whatever the mailbox says.
//// One step per index on the first message only, a hand-off sealed once
//// and resent byte for byte, a run bounded by its slot's lifetime on the
//// link's clock, and the endings and the count each side reaches. The
//// registry's own deadline is checked here too. The honest exchange over a
//// real mailbox is `pairing_code_test`.

import core/capability
import core/crypto/suite.{type Suite, Suite}
import core/id.{type Id, type Rendezvous}
import core/limits
import core/mailbox/protocol.{type Request, type Response, RendezvousMessage}
import core/nameplate
import core/pairing_code.{type PairingCode}
import core/rendezvous
import core/secret
import daemon/mail
import daemon/pairing
import gleam/erlang/process.{type Subject}
import gleam/list
import gleam/otp/actor
import primitives/suite as primitive_suite
import weft/poll
import weft/timer

// ------------------------------------------------------------- fixtures

/// The ticket text the inviter releases in these runs.
const ticket_text = "pl1-the-ticket-these-runs-hand-off"

/// How long each driver run here may last, on the fake clock.
const lifetime_ms = 120_000

/// A scripted rendezvous mailbox and a clock that moves only when a wait
/// sleeps, both held by one process so a run's calls are seen in order.
type Fake =
  Subject(FakeMessage)

type FakeMessage {
  Call(request: Request, reply: Subject(Result(Response, Nil)))
  Calls(reply: Subject(List(Request)))
  Now(reply: Subject(Int))
  Sleep(ms: Int)
}

type FakeState {
  FakeState(
    calls: List(Request),
    clock: Int,
    answer: fn(Request, List(Request)) -> Result(Response, Nil),
  )
}

/// Starts a fake whose `answer` sees each request and the requests before
/// it, oldest first.
fn start_fake(
  answer: fn(Request, List(Request)) -> Result(Response, Nil),
) -> Fake {
  let assert Ok(started) =
    actor.new(FakeState(calls: [], clock: 0, answer:))
    |> actor.on_message(fake_handle)
    |> actor.start

  started.data
}

fn fake_handle(
  state: FakeState,
  message: FakeMessage,
) -> actor.Next(FakeState, FakeMessage) {
  case message {
    Call(request:, reply:) -> {
      process.send(reply, state.answer(request, list.reverse(state.calls)))
      actor.continue(FakeState(..state, calls: [request, ..state.calls]))
    }

    Calls(reply:) -> {
      process.send(reply, list.reverse(state.calls))
      actor.continue(state)
    }

    Now(reply:) -> {
      process.send(reply, state.clock)
      actor.continue(state)
    }

    Sleep(ms:) -> actor.continue(FakeState(..state, clock: state.clock + ms))
  }
}

/// The link a driver uses to reach the fake, on the fake's clock.
fn link(fake: Fake) -> pairing.Link {
  pairing.Link(
    call: fn(request, _budget) { actor.call(fake, 60_000, Call(request, _)) },
    clock: poll.Clock(now: fn() { actor.call(fake, 1000, Now) }, sleep: fn(ms) {
      actor.send(fake, Sleep(ms))
    }),
  )
}

fn calls(fake: Fake) -> List(Request) {
  actor.call(fake, 1000, Calls)
}

fn now(fake: Fake) -> Int {
  actor.call(fake, 1000, Now)
}

fn rid() -> Id(Rendezvous) {
  let assert Ok(value) = id.from_bytes(<<7:128>>)
  value
}

fn slot(read: Int, append: Int) -> pairing.Slot {
  let assert Ok(read) = capability.from_bytes(<<read:256>>)
  let assert Ok(append) = capability.from_bytes(<<append:256>>)
  pairing.Slot(rendezvous: rid(), read:, append:)
}

fn code() -> PairingCode {
  let assert Ok(plate) = nameplate.from_int(482_719)
  pairing_code.generate(primitive_suite.suite(), plate)
}

fn waiting(code: PairingCode) -> rendezvous.InviterWaiting {
  let assert Ok(waiting) =
    rendezvous.invite(code, rid(), secret.new(<<ticket_text:utf8>>))
  waiting
}

/// A ledger of reserved guesses standing in for the engine's: it hands
/// out a reservation while fewer than `cap` stand and refuses after, and
/// remembers how often it was asked, so a test can say both what the run
/// spent and what it tried to spend.
type Book =
  Subject(BookMessage)

type BookMessage {
  Reserve(reply: Subject(Result(Int, Nil)))
  Release(reservation: Int)
  Standing(reply: Subject(Int))
  Asked(reply: Subject(Int))
}

type BookState {
  BookState(cap: Int, next: Int, standing: List(Int), asked: Int)
}

fn start_book(cap: Int) -> Book {
  let assert Ok(started) =
    actor.new(BookState(cap:, next: 0, standing: [], asked: 0))
    |> actor.on_message(book_handle)
    |> actor.start

  started.data
}

fn book_handle(
  state: BookState,
  message: BookMessage,
) -> actor.Next(BookState, BookMessage) {
  case message {
    Reserve(reply:) -> {
      let asked = BookState(..state, asked: state.asked + 1)

      // Under the cap a row is written; at it the guess is refused.
      case list.length(state.standing) < state.cap {
        True -> {
          process.send(reply, Ok(state.next))
          actor.continue(
            BookState(..asked, next: state.next + 1, standing: [
              state.next,
              ..state.standing
            ]),
          )
        }

        False -> {
          process.send(reply, Error(Nil))
          actor.continue(asked)
        }
      }
    }

    Release(reservation:) -> {
      let standing = list.filter(state.standing, fn(row) { row != reservation })
      actor.continue(BookState(..state, standing:))
    }

    Standing(reply:) -> {
      process.send(reply, list.length(state.standing))
      actor.continue(state)
    }

    Asked(reply:) -> {
      process.send(reply, state.asked)
      actor.continue(state)
    }
  }
}

/// The ledger a driver spends its guess through, over `book`.
fn ledger(book: Book) -> pairing.Ledger(Int) {
  pairing.Ledger(
    reserve: fn() { actor.call(book, 1000, Reserve) },
    release: fn(reservation) { actor.send(book, Release(reservation)) },
  )
}

/// How many reserved guesses stand: the count the cap reads.
fn standing(book: Book) -> Int {
  actor.call(book, 1000, Standing)
}

/// How many times a run asked to reserve.
fn asked(book: Book) -> Int {
  actor.call(book, 1000, Asked)
}

fn count(subject: Subject(a)) -> Int {
  count_loop(subject, 0)
}

fn count_loop(subject: Subject(a), seen: Int) -> Int {
  case process.receive(subject, 0) {
    Ok(_) -> count_loop(subject, seen + 1)
    Error(Nil) -> seen
  }
}

/// The bodies this side sent at `index`, in order.
fn sent_at(requests: List(Request), index: Int) -> List(BitArray) {
  list.filter_map(requests, fn(request) {
    case request {
      protocol.RendezvousSend(index: at, body:, ..) if at == index -> Ok(body)
      _ -> Error(Nil)
    }
  })
}

fn is_fetch(request: Request) -> Bool {
  case request {
    protocol.RendezvousFetch(..) -> True
    _ -> False
  }
}

fn closed(requests: List(Request)) -> Bool {
  list.any(requests, fn(request) {
    case request {
      protocol.CloseRendezvous(..) -> True
      _ -> False
    }
  })
}

/// The joiner's `m1` an honest joiner with `code` sends, and its state.
fn honest_join(code: PairingCode) -> #(rendezvous.JoinerSent, BitArray) {
  let assert Ok(joined) = rendezvous.join(primitive_suite.suite(), code, rid())
  joined
}

// ---------------------------------------------------- one step per index

/// An inviter given two messages at index 0 steps on the first and never on
/// the second. The first is malformed, so the run ends there: nothing is
/// answered, the slot is closed, and nothing is counted. Running the step
/// again on the honest second message would be a second guess at the
/// words, handed to whoever wrote it, so the fake answers any later read of
/// index 0 with the honest message alone, as a mailbox playing the
/// adversary would.
pub fn an_inviter_steps_once_on_the_first_message_at_an_index_test() {
  let code = code()
  let #(_, real_m1) = honest_join(code)
  let junk = <<0:size(272)>>

  let fake =
    start_fake(fn(request, earlier) {
      case request {
        protocol.RendezvousFetch(after: -1, ..) ->
          case list.any(earlier, is_fetch) {
            False ->
              Ok(
                protocol.RendezvousMessages([
                  RendezvousMessage(index: 0, body: junk),
                  RendezvousMessage(index: 0, body: real_m1),
                ]),
              )

            True ->
              Ok(protocol.RendezvousMessages([RendezvousMessage(0, real_m1)]))
          }
        protocol.CloseRendezvous(..) -> Ok(protocol.RendezvousClosed)
        _ -> Ok(protocol.RendezvousMessages([]))
      }
    })
  let book = start_book(limits.max_rendezvous_failures)

  let ended =
    pairing.run_inviter(
      primitive_suite.suite(),
      link(fake),
      slot(1, 2),
      waiting(code),
      lifetime_ms,
      ledger(book),
    )

  assert ended == Error(pairing.Stalled)
  assert sent_at(calls(fake), 0) == []
  assert closed(calls(fake))
  assert standing(book) == 0
}

/// The joiner's half of the same rule: two answers at index 0, the first
/// malformed, end the run without a confirmation sent.
pub fn a_joiner_steps_once_on_the_first_message_at_an_index_test() {
  let code = code()
  let suite = primitive_suite.suite()
  let inviter = waiting(code)

  let fake =
    start_fake(fn(request, earlier) {
      case request {
        protocol.RendezvousSend(..) -> Ok(protocol.RendezvousSent)

        // The honest answer to whatever `m1` the joiner sent, behind junk
        // the first time and alone after that.
        protocol.RendezvousFetch(after: -1, ..) -> {
          let assert [m1, ..] = sent_at(earlier, 0)
          let assert Ok(#(_, real_m2)) =
            rendezvous.inviter_answer(suite, inviter, m1)
          let junk = RendezvousMessage(index: 0, body: <<0:size(13_552)>>)
          let real = RendezvousMessage(index: 0, body: real_m2)

          case list.any(earlier, is_fetch) {
            False -> Ok(protocol.RendezvousMessages([junk, real]))
            True -> Ok(protocol.RendezvousMessages([real]))
          }
        }

        protocol.CloseRendezvous(..) -> Ok(protocol.RendezvousClosed)
        _ -> Ok(protocol.RendezvousMessages([]))
      }
    })
  let book = start_book(limits.max_rendezvous_failures)

  let ended =
    pairing.run_joiner(
      suite,
      link(fake),
      slot(3, 4),
      code,
      lifetime_ms,
      ledger(book),
    )

  assert ended == Error(pairing.Stalled)
  assert list.length(sent_at(calls(fake), 0)) == 1
  assert sent_at(calls(fake), 1) == []
  assert closed(calls(fake))
  assert standing(book) == 0
}

// ---------------------------------------------------------- m4 is sealed once

/// A suite that tells `seals` about every AEAD seal it makes, and otherwise
/// is the real one.
fn counting_suite(seals: Subject(Nil)) -> Suite {
  let real = primitive_suite.suite()

  Suite(..real, aead_seal: fn(key, nonce, associated, plaintext) {
    process.send(seals, Nil)
    real.aead_seal(key, nonce, associated, plaintext)
  })
}

/// A hand-off whose first send loses its answer is sent again with exactly
/// the bytes of the first, and the inviter sealed it once: the hand-off key
/// and nonce never cover a second plaintext. The joiner then opens it to
/// the ticket, so the run was an honest one.
pub fn a_retried_hand_off_carries_the_bytes_sealed_once_test() {
  let code = code()
  let suite = primitive_suite.suite()
  let #(sent, m1) = honest_join(code)
  let confirmations = process.new_subject()

  let fake =
    start_fake(fn(request, earlier) {
      case request {
        protocol.RendezvousFetch(after: -1, ..) ->
          Ok(protocol.RendezvousMessages([RendezvousMessage(0, m1)]))

        // The joiner's confirmation, made from the inviter's own answer.
        protocol.RendezvousFetch(after: 0, ..) -> {
          let assert [m2] = sent_at(earlier, 0)
          let assert Ok(#(confirmed, m3)) =
            rendezvous.joiner_confirm(suite, sent, m2)
          process.send(confirmations, confirmed)
          Ok(protocol.RendezvousMessages([RendezvousMessage(1, m3)]))
        }

        // The first hand-off's answer is lost; the second is stored.
        protocol.RendezvousSend(index: 1, ..) ->
          case sent_at(earlier, 1) {
            [] -> Error(Nil)
            _ -> Ok(protocol.RendezvousSent)
          }

        protocol.RendezvousSend(..) -> Ok(protocol.RendezvousSent)

        // The joiner has read the hand-off and closed the slot.
        protocol.RendezvousFetch(..) ->
          Ok(protocol.Refused(protocol.Unauthorized))
        protocol.CloseRendezvous(..) ->
          Ok(protocol.Refused(protocol.Unauthorized))
        _ -> Error(Nil)
      }
    })
  let seals = process.new_subject()
  let book = start_book(limits.max_rendezvous_failures)

  let ended =
    pairing.run_inviter(
      counting_suite(seals),
      link(fake),
      slot(1, 2),
      waiting(code),
      lifetime_ms,
      ledger(book),
    )

  assert ended == Ok(Nil)

  let assert [first, second] = sent_at(calls(fake), 1)
  assert first == second
  assert count(seals) == 1
  assert standing(book) == 0
  assert asked(book) == 1

  let assert Ok(confirmed) = process.receive(confirmations, 1000)
  let assert Ok(ticket) = rendezvous.joiner_receive(suite, confirmed, first)
  assert secret.expose(ticket) == <<ticket_text:utf8>>
}

// ------------------------------------------------------------------- time

/// A slot nobody claims holds the inviter for its lifetime on the link's
/// clock and no longer: the run ends `NeverClaimed` once the fake clock
/// passes the lifetime, closes the slot, counts nothing, and no long poll
/// asked the mailbox to hold it past what remained.
pub fn a_run_never_outlives_its_slot_test() {
  // Shorter than a long poll, so a wait the mailbox may hold is bounded by
  // what remains of the slot and not by the protocol's own limit.
  let short_ms = 10_000

  let fake =
    start_fake(fn(request, _) {
      case request {
        protocol.CloseRendezvous(..) -> Ok(protocol.RendezvousClosed)
        _ -> Ok(protocol.RendezvousMessages([]))
      }
    })
  let book = start_book(limits.max_rendezvous_failures)

  let ended =
    pairing.run_inviter(
      primitive_suite.suite(),
      link(fake),
      slot(1, 2),
      waiting(code()),
      short_ms,
      ledger(book),
    )

  assert ended == Error(pairing.NeverClaimed)
  assert closed(calls(fake))
  assert standing(book) == 0

  // The close may rest once more past the deadline; the waits did not.
  assert now(fake) >= short_ms
  assert now(fake) <= short_ms + pairing.close_ms

  let waits =
    list.filter_map(calls(fake), fn(request) {
      case request {
        protocol.RendezvousFetch(wait_seconds:, ..) -> Ok(wait_seconds)
        _ -> Error(Nil)
      }
    })
  assert waits != []
  assert list.all(waits, fn(wait) { wait * 1000 <= short_ms })
}

/// A slot that goes away before any message is a code nobody used, and it
/// is not counted.
pub fn a_slot_gone_before_the_first_message_was_never_claimed_test() {
  let fake =
    start_fake(fn(_, _) { Ok(protocol.Refused(protocol.Unauthorized)) })
  let book = start_book(limits.max_rendezvous_failures)

  let ended =
    pairing.run_inviter(
      primitive_suite.suite(),
      link(fake),
      slot(1, 2),
      waiting(code()),
      lifetime_ms,
      ledger(book),
    )

  assert ended == Error(pairing.NeverClaimed)
  assert standing(book) == 0
}

/// A joiner whose confirmation was stored and answered by nothing, the
/// slot running out or being closed, ends `ConfirmationFailed` and counts
/// it once: an inviter whose check failed sends nothing and closes, so this
/// is how a wrong code looks from the joiner's side.
pub fn a_joiner_whose_confirmation_goes_unanswered_counts_it_test() {
  let code = code()
  let suite = primitive_suite.suite()
  let inviter = waiting(code)

  list.each(
    [
      Ok(protocol.RendezvousMessages([])),
      Ok(protocol.Refused(protocol.Unauthorized)),
    ],
    fn(after_m3) {
      let fake =
        start_fake(fn(request, earlier) {
          case request {
            protocol.RendezvousSend(..) -> Ok(protocol.RendezvousSent)

            protocol.RendezvousFetch(after: -1, ..) -> {
              let assert [m1] = sent_at(earlier, 0)
              let assert Ok(#(_, m2)) =
                rendezvous.inviter_answer(suite, inviter, m1)
              Ok(protocol.RendezvousMessages([RendezvousMessage(0, m2)]))
            }

            protocol.RendezvousFetch(after: 0, ..) -> after_m3
            _ -> Ok(protocol.RendezvousClosed)
          }
        })
      let book = start_book(limits.max_rendezvous_failures)

      let ended =
        pairing.run_joiner(
          suite,
          link(fake),
          slot(3, 4),
          code,
          lifetime_ms,
          ledger(book),
        )

      assert ended == Error(pairing.ConfirmationFailed)
      assert list.length(sent_at(calls(fake), 1)) == 1
      assert standing(book) == 1
    },
  )
}

/// An inviter whose check of `confirm_J` fails ends `ConfirmationFailed`,
/// sends no hand-off, closes the slot and counts the failure once.
pub fn an_inviter_whose_check_fails_counts_it_and_sends_nothing_test() {
  let code = code()
  let suite = primitive_suite.suite()
  let #(_, m1) = honest_join(code)

  // The stranger's confirmation is the right size and the wrong words.
  let assert Ok(other_plate) = nameplate.from_int(482_719)
  let other = pairing_code.generate(suite, other_plate)
  let assert Ok(#(other_sent, _)) = rendezvous.join(suite, other, rid())

  let fake =
    start_fake(fn(request, earlier) {
      case request {
        protocol.RendezvousFetch(after: -1, ..) ->
          Ok(protocol.RendezvousMessages([RendezvousMessage(0, m1)]))

        protocol.RendezvousFetch(after: 0, ..) -> {
          let assert [m2] = sent_at(earlier, 0)
          let assert Ok(#(_, m3)) =
            rendezvous.joiner_confirm(suite, other_sent, m2)
          Ok(protocol.RendezvousMessages([RendezvousMessage(1, m3)]))
        }

        protocol.RendezvousSend(..) -> Ok(protocol.RendezvousSent)
        _ -> Ok(protocol.RendezvousClosed)
      }
    })
  let book = start_book(limits.max_rendezvous_failures)

  let ended =
    pairing.run_inviter(
      suite,
      link(fake),
      slot(1, 2),
      waiting(code),
      lifetime_ms,
      ledger(book),
    )

  assert ended == Error(pairing.ConfirmationFailed)
  assert sent_at(calls(fake), 1) == []
  assert closed(calls(fake))
  assert standing(book) == 1
}

// ------------------------------------------------------------- the count

/// A joiner's half against a scripted mailbox: `m1` is stored, the
/// honest inviter's `m2` for whatever `m1` arrived is served, the send of
/// `m3` is answered with `m3_answer`, and the wait for `m4` with
/// `after_m3`.
fn joiner_fake(
  code: PairingCode,
  m3_answer: Result(Response, Nil),
  after_m3: Result(Response, Nil),
) -> Fake {
  let suite = primitive_suite.suite()
  let inviter = waiting(code)

  start_fake(fn(request, earlier) {
    case request {
      protocol.RendezvousSend(index: 1, ..) -> m3_answer
      protocol.RendezvousSend(..) -> Ok(protocol.RendezvousSent)

      protocol.RendezvousFetch(after: -1, ..) -> {
        let assert [m1, ..] = sent_at(earlier, 0)
        let assert Ok(#(_, m2)) = rendezvous.inviter_answer(suite, inviter, m1)
        Ok(protocol.RendezvousMessages([RendezvousMessage(0, m2)]))
      }

      protocol.RendezvousFetch(after: 0, ..) -> after_m3
      _ -> Ok(protocol.RendezvousClosed)
    }
  })
}

/// An inviter's half against a scripted mailbox whose joiner holds
/// `joiner_code`: its `m1`, then its `m3` made from the inviter's own `m2`.
/// Every later fetch finds nothing.
fn inviter_fake(joiner_code: PairingCode) -> Fake {
  let suite = primitive_suite.suite()
  let #(sent, m1) = honest_join(joiner_code)

  start_fake(fn(request, earlier) {
    case request {
      protocol.RendezvousFetch(after: -1, ..) ->
        Ok(protocol.RendezvousMessages([RendezvousMessage(0, m1)]))

      protocol.RendezvousFetch(after: 0, ..) -> {
        let assert [m2] = sent_at(earlier, 0)
        let assert Ok(#(_, m3)) = rendezvous.joiner_confirm(suite, sent, m2)
        Ok(protocol.RendezvousMessages([RendezvousMessage(1, m3)]))
      }

      protocol.RendezvousSend(..) -> Ok(protocol.RendezvousSent)
      protocol.CloseRendezvous(..) -> Ok(protocol.RendezvousClosed)
      _ -> Ok(protocol.RendezvousMessages([]))
    }
  })
}

/// A code with the same nameplate and fresh words: a wrong guess.
fn other_code() -> PairingCode {
  let assert Ok(plate) = nameplate.from_int(482_719)
  pairing_code.generate(primitive_suite.suite(), plate)
}

/// The link to `fake`, except that a close tells `reached` and then never
/// answers: the window between a verdict and the end of the run, held open
/// so a test can kill the run inside it.
fn hanging_close_link(fake: Fake, reached: Subject(Nil)) -> pairing.Link {
  let base = link(fake)

  pairing.Link(..base, call: fn(request, budget) {
    // Only the close hangs; every other call reaches the fake.
    case request {
      protocol.CloseRendezvous(..) -> {
        process.send(reached, Nil)
        process.sleep_forever()
        Error(Nil)
      }

      _ -> base.call(request, budget)
    }
  })
}

/// A suite that tells `compared` about every constant-time comparison,
/// which on the inviter's side happen only inside `inviter_release`.
fn comparing_suite(compared: Subject(Nil)) -> Suite {
  let real = primitive_suite.suite()

  Suite(..real, constant_time_equal: fn(left, right) {
    process.send(compared, Nil)
    real.constant_time_equal(left, right)
  })
}

/// A joiner whose `m3` send is refused may still have delivered it: the
/// mailbox decides what it answers and what it keeps, and `m3` carries
/// `confirm_J`. Whatever the refusal, the run reported `Stalled` and its
/// guess stands counted, because it was reserved before the first send.
pub fn a_joiner_whose_confirmation_send_is_refused_counts_it_test() {
  let code = code()

  list.each(
    [
      protocol.Refused(protocol.Unauthorized),
      protocol.Refused(protocol.Conflict),
      protocol.Refused(protocol.Malformed),
    ],
    fn(refusal) {
      let fake = joiner_fake(code, Ok(refusal), Ok(protocol.RendezvousClosed))
      let book = start_book(limits.max_rendezvous_failures)

      let ended =
        pairing.run_joiner(
          primitive_suite.suite(),
          link(fake),
          slot(3, 4),
          code,
          lifetime_ms,
          ledger(book),
        )

      assert ended == Error(pairing.Stalled)
      assert list.length(sent_at(calls(fake), 1)) == 1
      assert closed(calls(fake))
      assert standing(book) == 1
    },
  )
}

/// A joiner whose `m3` was stored and whose wait for `m4` is answered with
/// what no honest mailbox says, a conflict or a message at the wrong index,
/// reports `Stalled`, and its guess stands counted: the mailbox holds `m3`.
pub fn a_joiner_whose_hand_off_wait_is_interfered_with_counts_it_test() {
  let code = code()

  list.each(
    [
      Ok(protocol.Refused(protocol.Conflict)),
      Ok(protocol.RendezvousMessages([RendezvousMessage(2, <<1, 2, 3>>)])),
    ],
    fn(after_m3) {
      let fake = joiner_fake(code, Ok(protocol.RendezvousSent), after_m3)
      let book = start_book(limits.max_rendezvous_failures)

      let ended =
        pairing.run_joiner(
          primitive_suite.suite(),
          link(fake),
          slot(3, 4),
          code,
          lifetime_ms,
          ledger(book),
        )

      assert ended == Error(pairing.Stalled)
      assert standing(book) == 1
    },
  )
}

/// A joiner whose reservation is refused never sends `m3`, so it spends
/// no guess: the run ends `Stalled`, closes the slot, and nothing stands.
pub fn a_joiner_refused_its_reservation_sends_no_confirmation_test() {
  let code = code()
  let fake =
    joiner_fake(
      code,
      Ok(protocol.RendezvousSent),
      Ok(protocol.RendezvousClosed),
    )
  let book = start_book(0)

  let ended =
    pairing.run_joiner(
      primitive_suite.suite(),
      link(fake),
      slot(3, 4),
      code,
      lifetime_ms,
      ledger(book),
    )

  assert ended == Error(pairing.Stalled)
  assert list.length(sent_at(calls(fake), 0)) == 1
  assert sent_at(calls(fake), 1) == []
  assert closed(calls(fake))
  assert asked(book) == 1
  assert standing(book) == 0
}

/// An inviter whose reservation is refused never judges `m3`, even an
/// honest one that would have paired: no constant-time comparison is made,
/// no `m4` is sealed or sent, the slot is closed and nothing stands.
pub fn an_inviter_refused_its_reservation_never_judges_the_confirmation_test() {
  let code = code()
  let fake = inviter_fake(code)
  let compared = process.new_subject()
  let book = start_book(0)

  let ended =
    pairing.run_inviter(
      comparing_suite(compared),
      link(fake),
      slot(1, 2),
      waiting(code),
      lifetime_ms,
      ledger(book),
    )

  assert ended == Error(pairing.Stalled)
  assert count(compared) == 0
  assert sent_at(calls(fake), 1) == []
  assert closed(calls(fake))
  assert asked(book) == 1
  assert standing(book) == 0
}

/// An inviter killed after it judged a wrong `m3`, while its close is
/// still in flight, has already counted the guess: the row was reserved
/// before the judgement and nothing after it can take the row back.
pub fn an_inviter_killed_after_a_wrong_confirmation_has_counted_it_test() {
  let fake = inviter_fake(other_code())
  let reached = process.new_subject()
  let book = start_book(limits.max_rendezvous_failures)
  let code = code()

  let run =
    process.spawn_unlinked(fn() {
      pairing.run_inviter(
        primitive_suite.suite(),
        hanging_close_link(fake, reached),
        slot(1, 2),
        waiting(code),
        lifetime_ms,
        ledger(book),
      )
    })

  let assert Ok(Nil) = process.receive(reached, 10_000)
  process.kill(run)

  assert !process.is_alive(run)
  assert sent_at(calls(fake), 1) == []
  assert standing(book) == 1
}

/// With the cap at `N`, `N + 1` joiners running side by side against one
/// ledger reserve `N` guesses between them, and the one refused sends no
/// `m3`: the bound holds across concurrent runs, not only per run.
pub fn concurrent_joiners_spend_at_most_the_cap_test() {
  let code = code()
  let cap = limits.max_rendezvous_failures
  let book = start_book(cap)
  let ended = process.new_subject()

  let fakes =
    list.map(list.repeat(Nil, cap + 1), fn(_) {
      let fake =
        joiner_fake(
          code,
          Ok(protocol.RendezvousSent),
          Ok(protocol.Refused(protocol.Unauthorized)),
        )

      process.spawn(fn() {
        process.send(
          ended,
          pairing.run_joiner(
            primitive_suite.suite(),
            link(fake),
            slot(3, 4),
            code,
            lifetime_ms,
            ledger(book),
          ),
        )
      })

      fake
    })

  let endings =
    list.map(fakes, fn(_) {
      let assert Ok(ending) = process.receive(ended, 30_000)
      ending
    })

  let confirmed = list.count(fakes, fn(fake) { sent_at(calls(fake), 1) != [] })
  assert confirmed == cap
  assert list.count(endings, fn(ending) { ending == Error(pairing.Stalled) })
    == 1
  assert standing(book) == cap
}

// --------------------------------------------------------------- registry

fn registry() -> mail.Handle(pairing.Message) {
  let name = process.new_name("pairing_test_registry")
  let assert Ok(_) = pairing.start(name, timer.WallClock, poll.monotonic().now)
  mail.direct(name)
}

/// A run that hangs past the registry's deadline is abandoned, its slot is
/// closed for it, and a caller waiting on it hears `Stalled`.
pub fn the_registry_abandons_a_run_at_its_deadline_test() {
  let registry = registry()
  let abandoned = process.new_subject()

  let assert Ok(Nil) =
    pairing.begin(
      registry,
      rid(),
      fn() {
        process.sleep_forever()
        Ok(Nil)
      },
      200,
      fn() { process.send(abandoned, Nil) },
    )

  assert pairing.await(registry, rid(), 10_000)
    == Ok(pairing.Ended(Error(pairing.Stalled)))
  assert process.receive(abandoned, 5000) == Ok(Nil)
}

/// A run's own ending is what a caller hears, before or after it ends, and
/// a run the registry never started is unknown.
pub fn the_registry_reports_how_a_run_ended_test() {
  let registry = registry()
  let assert Ok(other) = id.from_bytes(<<8:128>>)

  let assert Ok(Nil) =
    pairing.begin(
      registry,
      rid(),
      fn() {
        process.sleep(100)
        Error(pairing.ConfirmationFailed)
      },
      10_000,
      fn() { Nil },
    )

  assert pairing.await(registry, rid(), 10_000)
    == Ok(pairing.Ended(Error(pairing.ConfirmationFailed)))
  assert pairing.await(registry, rid(), 1000)
    == Ok(pairing.Ended(Error(pairing.ConfirmationFailed)))
  assert pairing.await(registry, other, 1000) == Ok(pairing.Unknown)
}

/// A registry started in a process of its own, so killing it does not
/// take the test with it.
fn unlinked_registry(
  name: process.Name(pairing.Message),
) -> mail.Handle(pairing.Message) {
  let ready = process.new_subject()

  process.spawn_unlinked(fn() {
    let assert Ok(_) =
      pairing.start(name, timer.WallClock, poll.monotonic().now)
    process.send(ready, Nil)
    process.sleep_forever()
  })

  let assert Ok(Nil) = process.receive(ready, 5000)
  mail.direct(name)
}

/// A registry restart, which takes its linked runs with it, landing after
/// an inviter judged a wrong `m3` and before its close returned, loses the
/// run and not the count.
pub fn a_registry_restart_after_a_wrong_confirmation_keeps_the_count_test() {
  let name = process.new_name("pairing_test_restart")
  let registry = unlinked_registry(name)
  let fake = inviter_fake(other_code())
  let reached = process.new_subject()
  let book = start_book(limits.max_rendezvous_failures)
  let code = code()
  let suite = primitive_suite.suite()
  let link = hanging_close_link(fake, reached)

  let assert Ok(Nil) =
    pairing.begin(
      registry,
      rid(),
      fn() {
        pairing.run_inviter(
          suite,
          link,
          slot(1, 2),
          waiting(code),
          lifetime_ms,
          ledger(book),
        )
      },
      60_000,
      fn() { Nil },
    )

  let assert Ok(Nil) = process.receive(reached, 10_000)
  let assert Ok(pid) = process.named(name)
  process.kill(pid)

  assert !process.is_alive(pid)
  assert sent_at(calls(fake), 1) == []
  assert standing(book) == 1
}

/// The registry's deadline abandoning an inviter after it judged a wrong
/// `m3`, mid-close, is reported `Stalled` and still counted: the deadline
/// cuts the run off, and the reservation made before the judgement stands.
pub fn an_abandoned_inviter_after_a_wrong_confirmation_keeps_the_count_test() {
  let registry = registry()
  let fake = inviter_fake(other_code())
  let reached = process.new_subject()
  let abandoned = process.new_subject()
  let book = start_book(limits.max_rendezvous_failures)
  let code = code()
  let suite = primitive_suite.suite()
  let link = hanging_close_link(fake, reached)

  let assert Ok(Nil) =
    pairing.begin(
      registry,
      rid(),
      fn() {
        pairing.run_inviter(
          suite,
          link,
          slot(1, 2),
          waiting(code),
          lifetime_ms,
          ledger(book),
        )
      },
      3000,
      fn() { process.send(abandoned, Nil) },
    )

  let assert Ok(Nil) = process.receive(reached, 10_000)
  assert pairing.await(registry, rid(), 10_000)
    == Ok(pairing.Ended(Error(pairing.Stalled)))
  assert process.receive(abandoned, 5000) == Ok(Nil)
  assert standing(book) == 1
}
