//// Choosing and paying postage (ADR-017), and the process that does the
//// hashing. The work of every case is counted in hashes.

import core/crypto/suite.{Suite}
import core/id
import core/intro_pow
import core/limits
import core/mailbox/protocol
import daemon/mail
import daemon/postage.{
  AmbiguousOffers, DifficultyOutOfRange, NothingUsable, OutOfTime, SolverLost,
  Stopped,
}
import daemon/send_support as sends
import daemon/solver
import daemon/support
import gleam/erlang/process
import gleam/list
import gleam/option.{None, Some}
import primitives
import primitives/suite as primitive_suite

fn choose(offers: List(protocol.Offer)) {
  postage.choose(postage.default_policy(), offers, 0)
}

fn queue() -> id.Id(id.Queue) {
  sends.queue()
}

const digest = <<5:256>>

/// A payer whose hashes are announced on the subject with it, and whose
/// every hash is `hash`.
fn payer(hash: BitArray, now: fn() -> Int, go_on: fn() -> Bool) {
  let hashed = process.new_subject()
  let counting =
    Suite(..primitive_suite.suite(), sha256: fn(bytes) {
      process.send(hashed, bytes)
      hash
    })

  #(
    postage.Payer(suite: counting, solver: sends.start_solver(), now:, go_on:),
    hashed,
  )
}

fn count(subject: process.Subject(a)) -> Int {
  case process.receive(subject, 0) {
    Ok(_) -> 1 + count(subject)
    Error(Nil) -> 0
  }
}

/// A proof of work is used whatever else is offered beside it, in any
/// order. Unknown offers alone give their kinds, so the operator can be told
/// what the mailbox wants.
pub fn only_a_proof_of_work_is_chosen_test() {
  let proof = sends.proof_offer(22)
  let other = protocol.UnknownOffer(7)
  let another = protocol.UnknownOffer(2)

  let assert Ok(alone) = choose([proof])
  assert choose([other, proof, another]) == Ok(alone)
  assert choose([proof, another]) == Ok(alone)

  assert choose([other, another]) == Error(NothingUsable([7, 2]))
  assert choose([]) == Error(NothingUsable([]))
  assert choose([proof, sends.proof_offer(20)]) == Error(AmbiguousOffers)
}

/// A difficulty outside the limits is refused when the offer is chosen. At
/// that point there is nothing that could hash.
pub fn a_difficulty_outside_the_limits_is_refused_test() {
  let least = limits.min_intro_pow_bits
  let most = limits.max_intro_pow_bits

  list.each([least, most], fn(bits) {
    let assert Ok(_) = choose([sends.proof_offer(bits)])
  })
  list.each([0, least - 1, most + 1, 255], fn(bits) {
    assert choose([sends.proof_offer(bits)])
      == Error(DifficultyOutOfRange(bits))
  })
}

/// A real proof passes the mailbox's own check, for exactly this queue,
/// challenge and request.
pub fn a_proof_passes_the_mailboxs_check_test() {
  let assert Ok(chosen) = choose([sends.proof_offer(16)])
  let payer =
    postage.Payer(
      suite: primitive_suite.suite(),
      solver: sends.start_solver(),
      now: fn() { 0 },
      go_on: fn() { True },
    )
  let assert Ok(paid) = postage.pay(payer, chosen, queue(), digest)
  let assert protocol.ProofOfWork(nonce:) = postage.present(Some(paid), 0)
  let verify = fn(queue, challenge, digest) {
    intro_pow.verify(primitives.sha256, queue, challenge, digest, nonce, 16)
  }

  let assert Ok(elsewhere) = id.from_bytes(<<1:128>>)
  assert verify(queue(), sends.challenge, digest) == Ok(Nil)
  assert verify(elsewhere, sends.challenge, digest) != Ok(Nil)
  assert verify(queue(), <<8:256>>, digest) != Ok(Nil)
  assert verify(queue(), sends.challenge, <<6:256>>) != Ok(Nil)
}

/// A paid admission is presented until its challenge is out of time, and
/// never after. With nothing paid, the admission is the empty one.
pub fn a_paid_admission_is_presented_only_while_it_is_good_test() {
  let assert Ok(chosen) =
    postage.choose(postage.default_policy(), [sends.proof_offer(16)], 5000)
  let #(payer, _) = payer(<<0:256>>, fn() { 5000 }, fn() { True })
  let payer = postage.Payer(..payer, suite: fixed_start(payer.suite, <<3:64>>))
  let assert Ok(paid) = postage.pay(payer, chosen, queue(), digest)

  let empty = protocol.ProofOfWork(<<0:64>>)
  let good = protocol.ProofOfWork(<<3:64>>)
  let until = 5000 + postage.proof_life_ms
  assert postage.present(None, 0) == empty
  assert postage.present(Some(paid), 5000) == good
  assert postage.present(Some(paid), until - 1) == good
  assert postage.present(Some(paid), until) == empty
}

fn fixed_start(real: suite.Suite, start: BitArray) -> suite.Suite {
  Suite(..real, random: fn(_) { start })
}

/// Two epochs of the mailbox's challenges are exactly how long a challenge
/// can be accepted.
pub fn a_challenge_lives_for_two_epochs_test() {
  assert postage.proof_life_ms == 2 * limits.intro_challenge_seconds * 1000
}

/// A challenge whose time is up before the work starts costs no hash. One
/// whose time runs out during the work costs only the pieces before that.
pub fn the_search_stops_when_the_challenge_is_out_of_time_test() {
  let assert Ok(chosen) = choose([sends.proof_offer(28)])
  let late = fn() { postage.proof_life_ms }
  let #(never, hashed) = payer(<<-1:256>>, late, fn() { True })
  assert postage.pay(never, chosen, queue(), digest) == Error(OutOfTime)
  assert count(hashed) == 0

  // The clock moves to the last millisecond after one piece, and past it
  // after two.
  let ticks = process.new_subject()
  list.each([0, postage.proof_life_ms - 1, postage.proof_life_ms], fn(now) {
    process.send(ticks, now)
  })
  let clock = fn() {
    let assert Ok(now) = process.receive(ticks, 0)
    now
  }
  let #(slow, hashed) = payer(<<-1:256>>, clock, fn() { True })
  assert postage.pay(slow, chosen, queue(), digest) == Error(OutOfTime)
  assert count(hashed) == 2 * postage.piece_tries
}

/// `go_on` is asked before each piece, and a no ends the search there.
pub fn the_search_stops_when_it_is_told_to_test() {
  let assert Ok(chosen) = choose([sends.proof_offer(28)])
  let answers = process.new_subject()
  list.each([True, True, False], process.send(answers, _))
  let go_on = fn() {
    let assert Ok(answer) = process.receive(answers, 0)
    answer
  }

  let #(told, hashed) = payer(<<-1:256>>, fn() { 0 }, go_on)
  assert postage.pay(told, chosen, queue(), digest) == Error(Stopped)
  assert count(hashed) == 2 * postage.piece_tries
}

/// A search starts where the randomness says, and goes on from there
/// without trying a nonce twice, past the largest one too.
pub fn the_search_starts_at_a_random_nonce_test() {
  let assert Ok(chosen) = choose([sends.proof_offer(28)])
  let answers = process.new_subject()
  list.each([True, True, False], process.send(answers, _))
  let #(told, hashed) =
    payer(<<-1:256>>, fn() { 0 }, fn() {
      let assert Ok(answer) = process.receive(answers, 0)
      answer
    })
  let near_the_end = <<-100:64>>
  let told = postage.Payer(..told, suite: fixed_start(told.suite, near_the_end))

  assert postage.pay(told, chosen, queue(), digest) == Error(Stopped)
  let tried = nonces(hashed)
  let assert [first, ..] = tried
  let expected = 2 * postage.piece_tries
  assert first == near_the_end
  assert list.length(tried) == expected
  assert list.length(list.unique(list.take(tried, 300))) == 300
  let assert [_, ..after_wrap] = list.drop(tried, 99)
  assert list.first(after_wrap) == Ok(<<0:64>>)

  // A broken source of randomness makes no proof.
  let #(broken, hashed) = payer(<<0:256>>, fn() { 0 }, fn() { True })
  let broken = postage.Payer(..broken, suite: fixed_start(broken.suite, <<>>))
  assert postage.pay(broken, chosen, queue(), digest) == Error(postage.BadInput)
  assert count(hashed) == 0
}

/// The nonce at the end of each hash's input, in order.
fn nonces(hashed: process.Subject(BitArray)) -> List(BitArray) {
  case process.receive(hashed, 0) {
    Error(Nil) -> []
    Ok(bytes) -> {
      let assert <<_:bytes-size(100), nonce:bytes>> = bytes
      [nonce, ..nonces(hashed)]
    }
  }
}

/// Without a solver there is no proof, and nothing is hashed anywhere else.
pub fn a_lost_solver_ends_the_search_test() {
  let assert Ok(chosen) = choose([sends.proof_offer(16)])
  let #(lost, hashed) = payer(<<0:256>>, fn() { 0 }, fn() { True })
  let nobody = mail.direct(process.new_name("no_solver"))
  let lost = postage.Payer(..lost, solver: nobody)

  assert postage.pay(lost, chosen, queue(), digest) == Error(SolverLost)
  assert count(hashed) == 0
}

/// All the work of two callers is done by one process, which is neither of
/// theirs. A caller can ask for its second piece only once it has its
/// first, so another caller that is already waiting always goes before it.
pub fn one_process_hashes_and_its_callers_take_turns_test() {
  let shared = sends.start_solver()
  let worked = process.new_subject()
  let held = process.new_subject()
  let done = process.new_subject()

  // Each piece of "a" waits for a word from the test, so "b" is waiting
  // before the first one ends.
  let first =
    process.spawn(fn() {
      list.each([1, 2], fn(_) {
        let assert Ok(Nil) =
          solver.run(shared, fn() {
            let word = process.new_subject()
            process.send(worked, #("a", process.self()))
            process.send(held, word)
            let assert Ok(Nil) = process.receive(word, 10_000)
            Nil
          })
      })
      process.send(done, Nil)
    })
  let assert Ok(release) = process.receive(held, 10_000)
  let second =
    process.spawn(fn() {
      let assert Ok(Nil) =
        solver.run(shared, fn() { process.send(worked, #("b", process.self())) })
      process.send(done, Nil)
    })
  await_queued(shared)

  // "b" is done by the time that "a" is working again.
  process.send(release, Nil)
  let assert Ok(release) = process.receive(held, 10_000)
  let pieces = drain(worked)
  assert list.map(pieces, fn(piece) { piece.0 }) == ["a", "b", "a"]
  process.send(release, Nil)
  let assert Ok(Nil) = process.receive(done, 10_000)
  let assert Ok(Nil) = process.receive(done, 10_000)

  let assert [worker] = list.unique(list.map(pieces, fn(piece) { piece.1 }))
  assert worker != first && worker != second
}

/// Waits until a message is waiting in the solver's mailbox.
fn await_queued(handle: mail.Handle(solver.Message)) -> Nil {
  let assert Ok(pid) = process.named(mail.name(handle))
  support.eventually(10_000, fn() {
    support.when(support.queue_length(pid) >= 1)
  })
}

fn drain(subject: process.Subject(a)) -> List(a) {
  case process.receive(subject, 0) {
    Ok(one) -> [one, ..drain(subject)]
    Error(Nil) -> []
  }
}
