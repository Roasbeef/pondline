//// Intro queues at the mailbox (ADR-017): `CreateIntroQueue`,
//// `PutIntroKey`, `GetIntroKey` and `IntroAppend` against a real store
//// through `service.serve`, including their checks, the order of those
//// checks, the edges of each bound, and the challenge secret.
////
//// Proofs of work are real and over the real SHA-256. The fixture lowers
//// its queue to the least difficulty allowed, where one takes about 65,000
//// hashes. The secret comes from a fixed source, so each proof is the same
//// on every run. `intro_reuse_test` covers one proof admitting one append,
//// and `intro_race_test` covers the transaction.

import core/envelope
import core/id
import core/intro_pow
import core/limits
import core/mailbox/codec
import core/mailbox/protocol.{IntroKeys}
import core/secret
import core/time.{Instant}
import gleam/bit_array
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import mailbox.{StatusHuman, StatusJson}
import mailbox/intro_support.{
  append, bare_queue, bytes_of, count, execute, key, qa, qb, request, unfamiliar,
  with_intro,
}
import mailbox/postage
import mailbox/schema
import mailbox/service
import mailbox/store
import mailbox/support.{cap, eid, now, padded, qid}
import primitives

const unauthorized = protocol.Refused(protocol.Unauthorized)

const quota = protocol.Refused(protocol.QuotaExceeded)

const bad_deadline = protocol.Refused(protocol.BadDeadline)

const bad_admission = protocol.Refused(protocol.BadAdmission)

const malformed = protocol.Refused(protocol.Malformed)

fn serve(db: store.Store, asked: protocol.Request) -> protocol.Response {
  intro_support.serve(db, now, asked)
}

fn later(seconds: Int) -> time.Instant {
  time.add(now, seconds)
}

// -------------------------------------------------------------- constants

/// An admission row is kept longer than its proof could be spent, or the
/// same proof could be spent again once its row had gone. A challenge is
/// accepted for two epochs.
pub fn the_window_outlives_the_challenge_test() {
  assert limits.intro_window_seconds > 2 * limits.intro_challenge_seconds
}

/// The difficulty this build sets is one that `intro_pow` accepts, and a
/// full queue of pending requests fits in a queue's byte quota.
pub fn the_default_difficulty_and_the_pending_bound_fit_test() {
  assert limits.intro_pow_bits >= limits.min_intro_pow_bits
  assert limits.intro_pow_bits <= limits.max_intro_pow_bits
  assert limits.max_pending_intro_requests * limits.max_intro_request_bytes
    <= limits.queue_capacity_bytes
}

// --------------------------------------------------------------- creation

/// A creation repeated exactly is the same queue and spends one unit of
/// allowance. Any difference under the identifier, its kind included, is a
/// conflict, and so is an intro queue under an ordinary queue's identifier.
pub fn creating_an_intro_queue_is_idempotent_test() {
  use db, provision <- support.with_queue
  let create = fn(queue, read, admin) {
    serve(
      db,
      protocol.CreateIntroQueue(
        provision:,
        queue:,
        read: cap(read),
        admin: cap(admin),
      ),
    )
  }

  assert create(qid(2), 21, 23) == protocol.QueueCreated(qid(2))
  assert create(qid(2), 21, 23) == protocol.QueueCreated(qid(2))
  let assert Ok(Some(#(_, grant))) =
    store.grant_by_hash(db, primitives.sha256(<<77:256>>))
  assert grant.queues_used == 2

  let conflict = protocol.Refused(protocol.Conflict)
  assert create(qid(2), 99, 23) == conflict
  assert create(qid(2), 21, 99) == conflict
  assert create(qid(1), 11, 13) == conflict

  assert serve(
      db,
      protocol.CreateQueue(
        provision:,
        queue: qid(2),
        read: cap(21),
        append: cap(22),
        admin: cap(23),
      ),
    )
    == conflict
}

/// The mailbox sets the difficulty, keeps it with the queue, and answers
/// it. A queue created under another default is still the same queue to a
/// repeated creation.
pub fn the_difficulty_is_stored_with_the_queue_test() {
  use db, path, provision <- bare_queue
  let assert Ok(Some(record)) = store.queue_by_id(db, qa())
  assert record.kind == store.Intro(postage.default_policy())
  assert postage.to_stored(postage.default_policy())
    == Some(limits.intro_pow_bits)

  let _ = intro_support.put_keys(db, qa(), IntroKeys(key(1), None))
  assert intro_support.offered(db, now, qa()).1 == limits.intro_pow_bits

  intro_support.set_difficulty(path, qa(), 17)
  assert intro_support.offered(db, now, qa()).1 == 17
  assert intro_support.create(db, provision, qa())
    == protocol.QueueCreated(qa())
}

/// A refused creation writes nothing: no queue and no secret, whether the
/// grant is unknown or spent.
pub fn a_refused_creation_draws_no_secret_test() {
  use db, path <- support.with_store
  assert intro_support.create(db, cap(5), qa()) == unauthorized

  let assert Ok(spent) = service.create_grant(db, 1, support.random(88))
  let assert protocol.QueueCreated(_) =
    serve(
      db,
      protocol.CreateQueue(
        provision: spent,
        queue: qid(1),
        read: cap(11),
        append: cap(12),
        admin: cap(13),
      ),
    )
  assert intro_support.create(db, spent, qa()) == quota

  assert store.intro_state(db) == Ok(None)
  assert count(path, "SELECT count(*) FROM queues") == 1
}

/// A source that gives too few bytes for a secret leaves no queue and no
/// secret, and spends no allowance. A later creation with a working source
/// succeeds.
pub fn a_short_secret_rolls_the_creation_back_test() {
  use db, path <- support.with_store
  let assert Ok(provision) = service.create_grant(db, 1, support.random(88))
  let asked =
    protocol.CreateIntroQueue(
      provision:,
      queue: qa(),
      read: cap(71),
      admin: cap(73),
    )

  assert service.serve(db, now, fn(_) { <<1, 2, 3>> }, asked).response
    == protocol.Refused(protocol.Unavailable)
  assert count(path, "SELECT count(*) FROM queues") == 0
  assert store.intro_state(db) == Ok(None)
  assert serve(db, asked) == protocol.QueueCreated(qa())
}

/// Whether the schema accepts a new queue with these columns.
fn accepts_queue(
  path: String,
  kind: String,
  append_hash: String,
  difficulty: String,
) -> Bool {
  intro_support.accepts(
    path,
    "BEGIN; INSERT INTO queues (queue_id, read_hash, append_hash, admin_hash, created_at, bytes_used, capacity, kind, intro_difficulty) VALUES (x'01', x'02', "
      <> append_hash
      <> ", x'04', 0, 0, 0, "
      <> kind
      <> ", "
      <> difficulty
      <> "); ROLLBACK",
  )
}

/// The schema knows two kinds of queue, 0 and 1, and every row has one. Only
/// the kind's own checks can refuse the rows here.
pub fn the_schema_knows_two_kinds_test() {
  use _, path, _ <- bare_queue

  assert accepts_queue(path, "0", "x'03'", "NULL")
  assert accepts_queue(path, "1", "x''", "NULL")
  assert !accepts_queue(path, "2", "x'03'", "NULL")
  assert !accepts_queue(path, "-1", "x'03'", "NULL")
  assert !accepts_queue(path, "NULL", "x'03'", "NULL")
}

/// The schema refuses an ordinary queue without an append hash and an intro
/// queue with one, when it is inserted or changed. An intro queue that does
/// not offer proof of work is stored with no difficulty, and it cannot be
/// given a hash, or an ordinary queue made one by losing its own.
pub fn the_schema_ties_the_kind_to_the_append_hash_test() {
  use _, path, _ <- intro_support.with_ordinary
  let change = intro_support.accepts(path, _)

  assert !accepts_queue(path, "0", "x''", "NULL")
  assert !accepts_queue(path, "1", "x'03'", "NULL")
  assert !accepts_queue(path, "1", "x'03'", "20")

  assert change("UPDATE queues SET intro_difficulty = NULL WHERE kind = 1")
  assert !change("UPDATE queues SET append_hash = x'03' WHERE kind = 1")
  assert !change("UPDATE queues SET append_hash = x'' WHERE kind = 0")
  assert !change("UPDATE queues SET kind = 0 WHERE kind = 1")
  assert !change("UPDATE queues SET kind = 1 WHERE kind = 0")
}

/// The schema refuses a postage setting on an ordinary queue, when it is
/// inserted or changed. An intro queue may have one or not.
pub fn the_schema_keeps_postage_off_ordinary_queues_test() {
  use _, path, _ <- intro_support.with_ordinary
  let change = intro_support.accepts(path, _)

  assert accepts_queue(path, "1", "x''", "20")
  assert accepts_queue(path, "1", "x''", "NULL")
  assert accepts_queue(path, "0", "x'03'", "NULL")
  assert !accepts_queue(path, "0", "x'03'", "20")
  assert !change("UPDATE queues SET intro_difficulty = 20 WHERE kind = 0")
}

/// Every request that names queue A, each authorized as far as it can be.
fn requests_to_a() -> List(protocol.Request) {
  let assert Ok(blob) = id.from_bytes(<<5:128>>)

  [
    protocol.GetIntroKey(qa()),
    intro_support.intro_append(unfamiliar(1, later(60))),
    protocol.PutIntroKey(qa(), admin: cap(73), keys: IntroKeys(key(9), None)),
    protocol.Append(
      queue: qa(),
      append: cap(73),
      envelope: eid(1),
      retention_deadline: later(60),
      ciphertext: padded(1),
    ),
    protocol.PutBlob(
      queue: qa(),
      admin: cap(73),
      blob:,
      retrieve: cap(6),
      retention_deadline: later(60),
      sealed: <<1>>,
    ),
    protocol.Fetch(
      queue: qa(),
      read: cap(71),
      wait_seconds: 0,
      max_envelopes: 1,
    ),
    protocol.Ack(queue: qa(), read: cap(71), envelopes: [eid(1)]),
    protocol.DeleteQueue(queue: qa(), admin: cap(73)),
  ]
}

/// Checks that queue A is damage: the store says so, every request to it is
/// `Unavailable`, a repeated creation included, and nothing is written. The
/// other queues are not affected.
fn is_corrupt(db: store.Store, path: String, provision) -> Nil {
  let unavailable = protocol.Refused(protocol.Unavailable)
  let assert Error(store.Corrupt(_)) = store.queue_by_id(db, qa())

  list.each(requests_to_a(), fn(asked) {
    assert serve(db, asked) == unavailable
  })
  assert intro_support.create(db, provision, qa()) == unavailable
  assert count(path, "SELECT count(*) FROM queues WHERE kind = 1") == 2
  assert intro_support.inserted(path) == 0

  let assert protocol.IntroKeyServed(..) = serve(db, protocol.GetIntroKey(qb()))
  assert support.batch_ids(support.fetch(db, 1)) == []
}

/// An intro queue stored with no postage is damage, because this build
/// always stores a difficulty. It is never an ordinary queue, a free one or
/// one at the default difficulty: a proof that meets the difficulty the
/// queue had before is `Unavailable` as well. Storing the difficulty again repairs it.
pub fn an_intro_queue_with_no_policy_is_corrupt_test() {
  use db, path, provision <- intro_support.with_ordinary
  let asked = request(1, later(60), intro_support.prove(db, now, qa(), 1))
  execute(
    path,
    "UPDATE queues SET intro_difficulty = NULL WHERE kind = 1 AND queue_id = "
      <> intro_support.sql_id(qa()),
  )

  assert postage.from_stored(None) == Error(Nil)
  is_corrupt(db, path, provision)
  assert append(db, now, asked) == protocol.Refused(protocol.Unavailable)

  intro_support.set_difficulty(path, qa(), limits.min_intro_pow_bits)
  let assert protocol.Appended(_) = append(db, now, asked)
}

/// A stored difficulty just outside the range `intro_pow` accepts, or far
/// outside it, is damage too, and its queue is never offered. Both ends of
/// the range are served.
pub fn a_stored_difficulty_out_of_range_is_corrupt_test() {
  use db, path, provision <- intro_support.with_ordinary
  let least = limits.min_intro_pow_bits
  let most = limits.max_intro_pow_bits

  list.each([least - 1, most + 1, 0, -1, 256], fn(bits) {
    intro_support.set_difficulty(path, qa(), bits)
    assert postage.from_stored(Some(bits)) == Error(Nil)
    is_corrupt(db, path, provision)
  })

  list.each([least, most], fn(bits) {
    intro_support.set_difficulty(path, qa(), bits)
    assert intro_support.offered(db, now, qa()).1 == bits
  })
}

// -------------------------------------------------------------------- keys

/// The stored documents are always the last set sent. One can become two
/// and two one, a repeat changes nothing, and everyone is answered the
/// current one first.
pub fn the_key_documents_are_replaced_as_a_set_test() {
  use db, _, _ <- bare_queue
  let served = fn() {
    let assert protocol.IntroKeyServed(keys:, ..) =
      serve(db, protocol.GetIntroKey(qa()))
    keys
  }

  list.each(
    [
      IntroKeys(key(1), None),
      IntroKeys(key(1), None),
      IntroKeys(key(2), Some(key(1))),
      IntroKeys(key(2), Some(key(1))),
      IntroKeys(key(3), None),
    ],
    fn(keys) {
      assert intro_support.put_keys(db, qa(), keys) == protocol.IntroKeyStored
      assert served() == keys
    },
  )
}

/// Only the admin capability of an intro queue stores keys. The read
/// capability, a missing queue and an ordinary queue, even under its own
/// admin capability, are the same refusal, and none of them changes the
/// keys.
pub fn only_an_intro_queues_admin_stores_keys_test() {
  use db, _ <- with_intro
  let put = fn(queue, admin) {
    serve(
      db,
      protocol.PutIntroKey(
        queue:,
        admin: cap(admin),
        keys: IntroKeys(key(9), None),
      ),
    )
  }

  assert put(qa(), 71) == unauthorized
  assert put(qid(404), 73) == unauthorized
  assert put(qid(1), 13) == unauthorized
  let assert protocol.IntroKeyServed(keys:, ..) =
    serve(db, protocol.GetIntroKey(qa()))
  assert keys == IntroKeys(key(1), None)
}

/// A missing queue, an ordinary queue and an intro queue with no key cannot
/// be told apart: both public operations answer each the same. A request of
/// the wrong length gets one answer from all of them and from an open
/// queue, so the length check reveals nothing either.
pub fn closed_queues_are_indistinguishable_test() {
  use db, _, provision <- intro_support.with_ordinary
  let assert protocol.QueueCreated(_) =
    intro_support.create(db, provision, qid(8))
  let append_to = fn(queue, bytes) {
    serve(
      db,
      protocol.IntroAppend(
        queue:,
        request: bytes,
        retention_deadline: later(60),
        admission: protocol.ProofOfWork(<<0:64>>),
      ),
    )
  }

  list.each([qid(404), qid(1), qid(8)], fn(queue) {
    assert serve(db, protocol.GetIntroKey(queue)) == unauthorized
    assert append_to(queue, bytes_of(1)) == unauthorized
    assert append_to(queue, <<1>>) == malformed
  })
  assert append_to(qa(), <<1>>) == malformed
}

// --------------------------------------------------------------- challenge

/// The challenge is the stored secret's for the current epoch. Everyone who
/// asks in that epoch gets the same one, and a later epoch has another.
pub fn the_challenge_is_the_current_epochs_test() {
  use db, _ <- with_intro
  let assert Ok(Some(state)) = store.intro_state(db)
  let expected =
    intro_pow.challenge(
      primitives.hmac_sha256,
      state.mailbox_secret,
      qa(),
      intro_pow.epoch(now),
    )

  assert intro_support.challenge(db, now, qa()) == expected
  assert intro_support.challenge(db, Instant(1_000_199), qa()) == expected
  assert intro_support.challenge(db, Instant(1_000_200), qa()) != expected
}

/// `GetIntroKey` opens no transaction, so it takes no write lock and stores
/// nothing for a challenge. It answers on a store whose every transaction
/// fails, where an `IntroAppend`, which needs one, is `Unavailable`. A
/// request of the wrong length is refused without needing one.
pub fn a_key_fetch_opens_no_transaction_test() {
  use db, path <- with_intro
  let expected = serve(db, protocol.GetIntroKey(qa()))
  let assert Ok(down) = store.open_with(path, Some(fn() { store.Down }))

  assert serve(down, protocol.GetIntroKey(qa())) == expected
  assert serve(down, protocol.GetIntroKey(qid(404))) == unauthorized
  assert append(down, now, request(1, later(60), <<0:64>>))
    == protocol.Refused(protocol.Unavailable)
  assert append(
      down,
      now,
      intro_support.Request(..request(1, later(60), <<0:64>>), bytes: <<1>>),
    )
    == malformed
  let assert Ok(Nil) = store.close(down)
}

/// A proof is accepted through the last second of the epoch after its own
/// and refused from the next. A challenge from a later epoch than the
/// clock's is refused as well.
pub fn a_proof_lives_for_two_epochs_test() {
  use db, _ <- with_intro
  let proof = fn(n) { intro_support.prove(db, now, qa(), n) }
  let deadline = later(7200)
  let at = fn(seconds, n) {
    append(db, Instant(seconds), request(n, deadline, proof(n)))
  }

  // `now` is in the epoch of 999_600 to 1_000_199, the next ends at
  // 1_000_799.
  assert at(999_599, 1) == bad_admission
  let assert protocol.Appended(_) = at(999_600, 1)
  let assert protocol.Appended(_) = at(1_000_199, 2)
  let assert protocol.Appended(_) = at(1_000_200, 3)
  let assert protocol.Appended(_) = at(1_000_799, 4)
  assert at(1_000_800, 5) == bad_admission
}

/// Epoch 0 has no epoch before it. Its own challenge works in it and in
/// epoch 1, a clock that reads before 0 counts as epoch 0, and a challenge
/// for epoch -1 is never accepted.
pub fn epoch_zero_has_no_predecessor_test() {
  use db, _ <- with_intro
  let start = Instant(0)
  let deadline = Instant(5000)
  let proof = intro_support.prove(db, start, qa(), 1)
  let second = intro_support.prove(db, start, qa(), 2)

  let assert protocol.Appended(_) =
    append(db, Instant(-5), request(1, deadline, proof))
  let assert protocol.Appended(_) =
    append(db, Instant(1199), request(2, deadline, second))

  let assert Ok(Some(state)) = store.intro_state(db)
  let before =
    intro_pow.challenge(primitives.hmac_sha256, state.mailbox_secret, qa(), -1)
  let early = intro_support.solve(qa(), before, bytes_of(3))
  assert append(db, Instant(1), request(3, deadline, early)) == bad_admission
}

// ------------------------------------------------------------------- proof

/// A proof must meet its own queue's difficulty. One found at the least
/// difficulty is refused once the queue asks for more, and accepted again
/// when it does not.
pub fn a_proof_must_meet_the_queues_difficulty_test() {
  use db, path <- with_intro
  let asked = request(1, later(60), intro_support.prove(db, now, qa(), 1))

  intro_support.set_difficulty(path, qa(), limits.max_intro_pow_bits)
  assert append(db, now, asked) == bad_admission

  intro_support.set_difficulty(path, qa(), limits.min_intro_pow_bits)
  let assert protocol.Appended(_) = append(db, now, asked)
}

/// A proof is for one queue and one request. One made for another request,
/// one made for another queue, and one made over this queue's challenge
/// with another queue's identifier are each refused, as is a nonce of the
/// wrong length.
pub fn a_proof_is_bound_to_its_queue_and_request_test() {
  use db, _ <- with_intro
  let for_a = intro_support.prove(db, now, qa(), 1)
  let for_b = intro_support.prove(db, now, qb(), 1)
  let crossed =
    intro_support.solve(
      qa(),
      intro_support.challenge(db, now, qb()),
      bytes_of(1),
    )
  let to_b = fn(nonce) {
    append(
      db,
      now,
      intro_support.Request(..request(1, later(60), nonce), queue: qb()),
    )
  }

  assert append(db, now, request(2, later(60), for_a)) == bad_admission
  assert to_b(for_a) == bad_admission
  assert to_b(crossed) == bad_admission
  assert append(db, now, request(1, later(60), for_b)) == bad_admission
  assert append(db, now, request(1, later(60), <<>>)) == bad_admission

  let assert protocol.Appended(_) = to_b(for_b)
  let assert protocol.Appended(_) =
    append(db, now, request(1, later(60), for_a))
}

// ---------------------------------------------------------- what is stored

/// The envelope's identifier is the first half of the request's digest, the
/// receipt has the whole digest of the unpadded request, and the fetch
/// returns the request padded to its bucket.
pub fn a_request_is_stored_under_its_own_digest_test() {
  use db, _ <- with_intro
  let digest = primitives.sha256(bytes_of(1))
  let assert <<half:bytes-size(16), _:bytes>> = digest
  let assert Ok(envelope) = id.from_bytes(half)

  let assert protocol.Appended(receipt) =
    append(
      db,
      now,
      request(1, later(60), intro_support.prove(db, now, qa(), 1)),
    )
  assert receipt
    == protocol.AppendReceipt(
      queue: qa(),
      envelope:,
      digest:,
      retention_deadline: later(60),
    )

  let assert protocol.Batch([stored]) = intro_support.fetch(db, now, qa())
  assert stored.envelope == envelope
  assert stored.retention_deadline == later(60)
  assert envelope.unpad(stored.ciphertext) == Ok(bytes_of(1))
  assert bit_array.byte_size(envelope.to_wire(stored.ciphertext))
    == limits.max_intro_request_bytes

  let assert Ok(Some(record)) = store.queue_by_id(db, qa())
  assert record.bytes_used == limits.max_intro_request_bytes
}

// --------------------------------------------------------- order of checks

/// What the sweep below breaks, each in the order it is checked.
type Broken {
  Broken(
    size: Fault,
    queue: Fault,
    known: Fault,
    room: Fault,
    deadline: Fault,
    postage: Postage,
  )
}

/// What the append's admission is.
type Postage {
  Valid
  Invalid

  /// Of a kind this build does not know.
  Unfamiliar
}

/// Whether a rule holds. For `known`, `Held` means the request is new and
/// `Failed` that it is a retry.
type Fault {
  Held
  Failed
}

/// The answer is always for the first rule broken, over every combination
/// of broken rules: the length, then whether the queue is open, then
/// whether the request is already known, which answers the first receipt,
/// then room, then the deadline, then the postage. An admission of an
/// unknown kind is judged in the same place as an invalid proof, so it
/// never hides an earlier answer.
pub fn the_first_broken_rule_answers_test() {
  use db, path <- with_intro

  // Request 1 is known to both queues, and then queue B is filled to its
  // hourly rate.
  let known_a = intro_support.admit(db, now, qa(), 1, later(60))
  let known_b = intro_support.admit(db, now, qb(), 1, later(60))
  intro_support.admitted_rows(db, qb(), now, 59)
  let good_a = intro_support.prove(db, now, qa(), 2)
  let good_b = intro_support.prove(db, now, qb(), 2)
  let stored = intro_support.inserted(path)

  let cases = {
    use size <- list.flat_map([Held, Failed])
    use queue <- list.flat_map([Held, Failed])
    use known <- list.flat_map([Held, Failed])
    use room <- list.flat_map([Held, Failed])
    use deadline <- list.flat_map([Failed, Held])
    use postage <- list.map([Unfamiliar, Invalid, Valid])
    Broken(size:, queue:, known:, room:, deadline:, postage:)
  }
  assert list.length(cases) == 96

  list.each(cases, fn(broken) {
    let queue = case broken.queue, broken.room {
      Failed, _ -> qid(404)
      Held, Failed -> qb()
      Held, Held -> qa()
    }
    let number = case broken.known {
      Failed -> 1
      Held -> 2
    }
    let bytes = case broken.size {
      Failed -> <<bytes_of(number):bits, 0>>
      Held -> bytes_of(number)
    }
    let deadline = case broken.deadline {
      Failed -> now
      Held -> later(60)
    }
    let admission = case broken.postage, broken.room {
      Unfamiliar, _ -> protocol.UnknownAdmission
      Invalid, _ -> protocol.ProofOfWork(<<0:64>>)
      Valid, Failed -> protocol.ProofOfWork(good_b)
      Valid, Held -> protocol.ProofOfWork(good_a)
    }

    let expected = case broken {
      Broken(size: Failed, ..) -> malformed
      Broken(queue: Failed, ..) -> unauthorized
      Broken(known: Failed, room: Failed, ..) -> known_b
      Broken(known: Failed, room: Held, ..) -> known_a
      Broken(room: Failed, ..) -> quota
      Broken(deadline: Failed, ..) -> bad_deadline
      Broken(postage: Unfamiliar, ..) | Broken(postage: Invalid, ..) ->
        bad_admission
      Broken(postage: Valid, ..) -> {
        // Nothing is broken, so this one request is stored.
        intro_support.receipt(queue, 2, deadline)
      }
    }

    // The one case that stores a request is undone, so that every other
    // case finds the fixture as it was.
    let answer =
      append(
        db,
        now,
        intro_support.Request(queue:, bytes:, deadline:, admission:),
      )
    assert answer == expected

    let is_stored =
      broken
      == Broken(
        size: Held,
        queue: Held,
        known: Held,
        room: Held,
        deadline: Held,
        postage: Valid,
      )
    case is_stored {
      True -> {
        assert intro_support.inserted(path) == stored + 1
        intro_support.forget(path, qa(), 2)
      }
      False -> Nil
    }
  })

  assert intro_support.inserted(path) == stored + 1
}

/// The pending bound comes before the deadline and the proof too, not only
/// the hourly rate.
pub fn a_full_queue_is_told_before_its_deadline_and_proof_are_judged_test() {
  use db, _ <- with_intro
  intro_support.pending(db, qa(), 256, later(60))

  assert append(db, now, request(1, now, <<0:64>>)) == quota
  assert append(db, now, unfamiliar(1, now)) == quota
}

// ----------------------------------------------------------------- postage

/// An admission of a kind this build does not know admits nothing, stores
/// nothing and never counts against the rate, however often it is sent. The
/// request it came with can still be admitted by a proof.
pub fn an_unknown_admission_stores_and_counts_nothing_test() {
  use db, path <- with_intro
  intro_support.admitted_rows(db, qa(), now, 59)

  list.each(support.upto(1, 100), fn(_) {
    assert append(db, now, unfamiliar(1, later(60))) == bad_admission
  })
  assert count(path, "SELECT count(*) FROM intro_admissions") == 59
  assert intro_support.inserted(path) == 0
  let assert Ok(Some(record)) = store.queue_by_id(db, qa())
  assert record.bytes_used == 0

  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qa(), 1, later(60))
}

/// Only step 6 pays for postage. A new request with a bad proof costs two
/// HMACs and two proof hashes beside the one hash of the request. With an
/// admission of an unknown kind it costs only the hash of the request, and
/// so does a known request, a full queue and a bad deadline, even with a
/// proof to check.
pub fn postage_costs_nothing_before_its_turn_test() {
  use db, _ <- with_intro
  let first = intro_support.admit(db, now, qa(), 1, later(60))
  intro_support.admitted_rows(db, qb(), now, 60)
  let cost = fn(asked) {
    intro_support.crypto_calls(fn() { append(db, now, asked) })
  }
  let bad = request(2, later(60), <<0:64>>)

  assert cost(bad) == #(bad_admission, 3, 2)
  assert cost(unfamiliar(2, later(60))) == #(bad_admission, 1, 0)

  assert cost(request(1, later(60), <<0:64>>)) == #(first, 1, 0)
  assert cost(unfamiliar(1, later(60))) == #(first, 1, 0)
  assert cost(intro_support.Request(..bad, queue: qb())) == #(quota, 1, 0)
  assert cost(request(2, now, <<0:64>>)) == #(bad_deadline, 1, 0)
  assert cost(intro_support.Request(..bad, queue: qid(404)))
    == #(unauthorized, 1, 0)
}

/// The policy that judges an admission is read in the append's own
/// transaction. The fault hook runs just before that transaction begins, so
/// it stands in for another writer: it raises the difficulty there, and a
/// proof that met the old one is refused.
pub fn postage_is_judged_inside_the_transaction_test() {
  use db, path <- with_intro
  let asked = request(1, later(60), intro_support.prove(db, now, qa(), 1))
  let raise = fn() {
    intro_support.set_difficulty(path, qa(), limits.max_intro_pow_bits)
    store.Proceed
  }
  let assert Ok(raced) = store.open_with(path, Some(raise))

  assert append(raced, now, asked) == bad_admission
  let assert Ok(Nil) = store.close(raced)

  // The same proof is good under the difficulty it was made for.
  intro_support.set_difficulty(path, qa(), limits.min_intro_pow_bits)
  let assert protocol.Appended(_) = append(db, now, asked)
}

/// The answer to `GetIntroKey` is one size for one document and for two.
pub fn the_answer_is_one_size_test() {
  use db, _ <- with_intro
  let size = fn() {
    serve(db, protocol.GetIntroKey(qa()))
    |> codec.encode_response
    |> bit_array.byte_size
  }
  let one = size()

  let _ = intro_support.put_keys(db, qa(), IntroKeys(key(2), Some(key(1))))
  assert size() == one
}

// ------------------------------------------------------------------ bounds

/// The sixtieth admission in an hour is accepted and the sixty-first is
/// not.
pub fn sixty_appends_are_admitted_in_an_hour_test() {
  use db, _ <- with_intro
  intro_support.admitted_rows(db, qa(), now, 59)

  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qa(), 1, later(60))
  let sixty_first = intro_support.prove(db, now, qa(), 2)
  assert append(db, now, request(2, later(60), sixty_first)) == quota
  assert limits.max_intro_appends_per_hour == 60

  // The other queue has a rate of its own.
  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qb(), 2, later(60))
}

/// An admission counts for 3599 seconds and stops counting at 3600, even
/// though nothing has deleted its row. One with a later time than the clock
/// counts as well.
pub fn the_hour_slides_test() {
  use db, path <- with_intro
  let hour_ago = Instant(now.unix_seconds - limits.intro_window_seconds)
  let inside = time.add(hour_ago, 1)

  intro_support.admitted_rows(db, qa(), inside, 60)
  assert append(
      db,
      now,
      request(1, later(60), intro_support.prove(db, now, qa(), 1)),
    )
    == quota
  execute(
    path,
    "UPDATE intro_admissions SET admitted_at = admitted_at - 1 WHERE envelope_id = (SELECT min(envelope_id) FROM intro_admissions)",
  )
  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qa(), 1, later(60))

  intro_support.admitted_rows(db, qb(), later(90_000), 60)
  let proof = intro_support.prove(db, now, qb(), 1)
  assert append(
      db,
      now,
      intro_support.Request(..request(1, later(60), proof), queue: qb()),
    )
    == quota
}

/// A queue holds 256 pending requests. An envelope is pending through the
/// second of its deadline and not after, whether or not it has been swept.
pub fn pending_requests_are_bounded_and_expire_without_a_sweep_test() {
  use db, path <- with_intro
  let proof = intro_support.prove(db, now, qa(), 1)
  let asked = request(1, later(3600), proof)

  intro_support.pending(db, qa(), 255, later(3600))
  intro_support.pending_from(db, qa(), 1000, 1, now)
  assert append(db, now, asked) == quota

  // A second later the last of them has expired, and its row is still
  // there.
  assert count(path, "SELECT count(*) FROM envelopes") == 256
  let assert protocol.Appended(_) = append(db, later(1), asked)
  assert count(path, "SELECT count(*) FROM envelopes") == 257
  assert limits.max_pending_intro_requests == 256

  // Now 256 are live again, so the next is refused.
  let next = request(2, later(3600), intro_support.prove(db, now, qa(), 2))
  assert append(db, later(1), next) == quota
}

/// Acknowledging a pending request makes room for another.
pub fn an_acknowledgment_frees_a_pending_slot_test() {
  use db, _ <- with_intro
  let asked = request(1, later(60), intro_support.prove(db, now, qa(), 1))
  intro_support.pending(db, qa(), 256, later(60))
  assert append(db, now, asked) == quota

  assert intro_support.ack(db, now, qa(), [eid(1)]) == protocol.Acked
  let assert protocol.Appended(_) = append(db, now, asked)
}

/// The deadline is after now, and no more than the invitation window away.
pub fn the_deadline_is_inside_the_invitation_window_test() {
  use db, _ <- with_intro
  let window = limits.invitation_window_seconds
  let at = fn(n, seconds) {
    let proof = intro_support.prove(db, now, qa(), n)
    append(db, now, request(n, later(seconds), proof))
  }

  assert at(1, -1) == bad_deadline
  assert at(1, 0) == bad_deadline
  let assert protocol.Appended(_) = at(1, 1)
  assert at(2, window + 1) == bad_deadline
  let assert protocol.Appended(_) = at(2, window)
}

/// The bytes are charged to the queue, and an append that does not fit in
/// what is left is refused before its deadline and proof are looked at.
pub fn the_byte_quota_is_the_queues_test() {
  use db, path <- with_intro
  let capacity = fn(bytes) {
    execute(path, "UPDATE queues SET capacity = " <> string.inspect(bytes))
  }
  let asked = request(1, later(60), intro_support.prove(db, now, qa(), 1))

  capacity(limits.max_intro_request_bytes - 1)
  assert append(db, now, asked) == quota
  assert append(db, now, request(1, now, <<0:64>>)) == quota

  capacity(limits.max_intro_request_bytes)
  let assert protocol.Appended(_) = append(db, now, asked)
}

/// A refused append writes nothing and never counts against the rate,
/// whatever it is refused for.
pub fn refused_appends_never_count_test() {
  use db, path <- with_intro
  intro_support.admitted_rows(db, qa(), now, 59)

  list.each(support.upto(1, 100), fn(n) {
    assert append(db, now, request(n, later(60), <<0:64>>)) == bad_admission
    assert append(db, now, request(n, now, <<0:64>>)) == bad_deadline
  })
  assert count(path, "SELECT count(*) FROM intro_admissions") == 59
  assert intro_support.inserted(path) == 0

  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qa(), 1, later(60))
}

// --------------------------------------------- other operations on a queue

/// No capability appends to an intro queue with the ordinary operation, its
/// read and admin capabilities included, and no identifier is written.
pub fn an_ordinary_append_is_refused_on_an_intro_queue_test() {
  use db, path <- with_intro

  list.each([71, 73, 12, 0], fn(capability) {
    assert serve(
        db,
        protocol.Append(
          queue: qa(),
          append: cap(capability),
          envelope: eid(1),
          retention_deadline: later(60),
          ciphertext: padded(1),
        ),
      )
      == unauthorized
  })
  assert intro_support.inserted(path) == 0
}

/// An intro queue does not hold sealed invitations, even for its
/// administrator.
pub fn a_blob_is_refused_on_an_intro_queue_test() {
  use db, path <- with_intro
  let assert Ok(blob) = id.from_bytes(<<5:128>>)

  assert serve(
      db,
      protocol.PutBlob(
        queue: qa(),
        admin: cap(73),
        blob:,
        retrieve: cap(6),
        retention_deadline: later(60),
        sealed: <<1>>,
      ),
    )
    == unauthorized
  assert count(path, "SELECT count(*) FROM blobs") == 0
}

/// `Fetch` and `Ack` need the queue's read capability, as on any queue.
/// Anyone may append, but only the owner reads.
pub fn only_the_read_capability_fetches_and_acks_test() {
  use db, _ <- with_intro
  let assert protocol.Appended(receipt) =
    intro_support.admit(db, now, qa(), 1, later(60))

  assert serve(
      db,
      protocol.Fetch(
        queue: qa(),
        read: cap(73),
        wait_seconds: 0,
        max_envelopes: 1,
      ),
    )
    == unauthorized
  assert serve(
      db,
      protocol.Ack(queue: qa(), read: cap(73), envelopes: [receipt.envelope]),
    )
    == unauthorized

  let assert protocol.Batch([_]) = intro_support.fetch(db, now, qa())
  assert intro_support.ack(db, now, qa(), [receipt.envelope]) == protocol.Acked
  assert intro_support.fetch(db, now, qa()) == protocol.Batch([])
}

/// Deleting an intro queue needs its admin capability, and leaves none of
/// its keys, admissions, envelopes or tombstones behind. The other queue
/// keeps all of its own.
pub fn deleting_an_intro_queue_leaves_nothing_behind_test() {
  use db, path <- with_intro
  let assert protocol.Appended(acked) =
    intro_support.admit(db, now, qa(), 1, later(60))
  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qa(), 2, later(60))
  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qb(), 1, later(60))
  assert intro_support.ack(db, now, qa(), [acked.envelope]) == protocol.Acked

  let delete = fn(admin) {
    serve(db, protocol.DeleteQueue(queue: qa(), admin: cap(admin)))
  }
  let left = fn(table) {
    count(
      path,
      "SELECT count(*) FROM "
        <> table
        <> " WHERE queue_id = x'"
        <> id.to_hex(qa())
        <> "'",
    )
  }
  let tables = [
    "queues", "intro_keys", "intro_admissions", "envelopes", "tombstones",
  ]

  assert delete(71) == unauthorized
  assert list.map(tables, left) == [1, 1, 2, 1, 1]
  assert delete(73) == protocol.QueueDeleted
  assert list.map(tables, left) == [0, 0, 0, 0, 0]

  assert serve(db, protocol.GetIntroKey(qa())) == unauthorized
  assert count(path, "SELECT count(*) FROM intro_keys") == 1
  assert count(path, "SELECT count(*) FROM intro_admissions") == 1
}

// ----------------------------------------------------------------- secret

/// The secret is created once. A restart, a second intro queue and the
/// deletion of every intro queue each keep it, and so keep its challenges.
pub fn the_secret_is_created_once_and_survives_test() {
  let path = support.fresh_path()
  let assert Ok(db) = store.open(path)
  let provision = intro_support.populate(db, path)
  let first = intro_support.challenge(db, now, qa())
  let assert Ok(Nil) = store.close(db)

  // A different source, so a secret drawn again would differ.
  let assert Ok(db) = store.open(path)
  assert intro_support.challenge(db, now, qa()) == first
  let other = fn(asked) {
    service.serve(db, now, support.random(1234), asked).response
  }
  let create = fn(queue) {
    protocol.CreateIntroQueue(provision:, queue:, read: cap(71), admin: cap(73))
  }
  assert other(create(qid(55))) == protocol.QueueCreated(qid(55))
  assert intro_support.challenge(db, now, qa()) == first

  list.each([qa(), qb(), qid(55)], fn(queue) {
    assert other(protocol.DeleteQueue(queue:, admin: cap(73)))
      == protocol.QueueDeleted
  })
  assert other(create(qa())) == protocol.QueueCreated(qa())
  let _ = intro_support.put_keys(db, qa(), IntroKeys(key(1), None))
  assert intro_support.challenge(db, now, qa()) == first

  let assert Ok(Nil) = store.close(db)
  support.remove_files(path)
}

/// Two mailboxes have two secrets in production, where the source is the
/// system's, and both are 32 bytes.
pub fn the_secret_is_drawn_from_the_source_test() {
  let drawn = fn() {
    use db, _ <- support.with_store
    let assert Ok(provision) =
      service.create_grant(db, 1, primitives.random_bytes)
    let assert protocol.QueueCreated(_) =
      service.handle(
        db,
        now,
        protocol.CreateIntroQueue(
          provision:,
          queue: qa(),
          read: cap(71),
          admin: cap(73),
        ),
      )
    let assert Ok(Some(state)) = store.intro_state(db)
    secret.expose(state.mailbox_secret)
  }
  let first = drawn()

  assert bit_array.byte_size(first) == limits.mailbox_secret_bytes
  assert first != drawn()
}

/// The secret shows in nothing that renders: not the state that holds it,
/// not an error from storing one, not any answer, and not the operator's
/// status in either form. Its bytes are all 0xa7, so it would show as 167
/// in decimal, or as a7a7 in either case of hex.
pub fn the_secret_is_never_rendered_test() {
  use db, path <- support.with_store
  let marker = fn(size) { bit_array.concat(list.repeat(<<0xa7>>, size)) }
  let hidden = fn(rendered) {
    assert !string.contains(rendered, "167")
    assert !string.contains(string.lowercase(rendered), "a7a7")
    assert !string.contains(rendered, bit_array.base64_encode(marker(6), False))
    Nil
  }

  let assert Ok(provision) = service.create_grant(db, 5, support.random(9))
  let created =
    service.serve(
      db,
      now,
      marker,
      protocol.CreateIntroQueue(
        provision:,
        queue: qa(),
        read: cap(71),
        admin: cap(73),
      ),
    )
  assert created.response == protocol.QueueCreated(qa())

  let assert Ok(Some(state)) = store.intro_state(db)
  assert secret.expose(state.mailbox_secret) == marker(32)
  hidden(string.inspect(state))
  hidden(string.inspect(created))

  // Neither a second secret nor one of the wrong length replaces it, and
  // neither error repeats it.
  let assert Error(second) = store.put_intro_state(db, secret.new(marker(32)))
  hidden(string.inspect(second))
  execute(path, "DELETE FROM intro_state")
  let assert Error(short) = store.put_intro_state(db, secret.new(marker(31)))
  hidden(string.inspect(short))
  let assert Ok(Nil) = store.put_intro_state(db, secret.new(marker(32)))

  let assert Ok(human) = mailbox.inspect_status(path, None, StatusHuman)
  let assert Ok(json) = mailbox.inspect_status(path, None, StatusJson)
  hidden(human)
  hidden(json)
}

// --------------------------------------------------------------- migration

/// A database at schema 3 keeps its data when it is upgraded. Its queue is
/// ordinary and works as before, and the mailbox can then hold an intro
/// queue.
pub fn a_schema_three_database_is_upgraded_with_its_data_test() {
  let path = support.fresh_path()
  let hex = fn(value) { "x'" <> bit_array.base16_encode(value) <> "'" }
  let hashed = fn(n) { hex(primitives.sha256(<<n:256>>)) }
  let body = envelope.to_wire(padded(1))
  let digest = primitives.sha256(body)

  // The database is built from the first three migrations, with a row in
  // every table they create.
  list.each(list.take(schema.migrations, 3), execute(path, _))
  execute(
    path,
    "PRAGMA user_version=3; INSERT INTO grants VALUES ("
      <> hashed(77)
      <> ", 5, 1); INSERT INTO queues VALUES ("
      <> hex(id.to_bytes(qid(1)))
      <> ", "
      <> string.join([hashed(11), hashed(12), hashed(13)], ", ")
      <> ", 900000, 4097, 67108864); INSERT INTO envelopes VALUES (7, "
      <> hex(id.to_bytes(qid(1)))
      <> ", "
      <> hex(id.to_bytes(eid(1)))
      <> ", "
      <> hex(digest)
      <> ", 1003600, 4096, "
      <> hex(body)
      <> "); INSERT INTO tombstones VALUES ("
      <> hex(id.to_bytes(qid(1)))
      <> ", "
      <> hex(id.to_bytes(eid(2)))
      <> ", x'00', 1003600); INSERT INTO blobs VALUES ("
      <> hex(<<5:128>>)
      <> ", "
      <> hex(id.to_bytes(qid(1)))
      <> ", "
      <> hashed(14)
      <> ", x'00', 1003600, 1, x'AA'); INSERT INTO rendezvous VALUES ("
      <> hex(<<6:128>>)
      <> ", 123456, "
      <> string.join([hashed(77), hashed(21), hashed(22)], ", ")
      <> ", NULL, NULL, 600, 1000600); INSERT INTO rendezvous_messages VALUES ("
      <> hex(<<6:128>>)
      <> ", 0, 0, x'00', x'BB');",
  )

  let assert Ok(db) = store.open(path)
  let assert Ok(settings) = store.settings(db)
  assert settings.user_version == 4

  // Each row is still there, by what the mailbox answers from it.
  // The old queue was given the ordinary kind, and no postage.
  assert count(
      path,
      "SELECT count(*) FROM queues WHERE kind = 0 AND intro_difficulty IS NULL",
    )
    == 1
  let assert Ok(Some(record)) = store.queue_by_id(db, qid(1))
  assert record
    == store.QueueRecord(
      queue: qid(1),
      kind: store.Ordinary(append_hash: primitives.sha256(<<12:256>>)),
      read_hash: primitives.sha256(<<11:256>>),
      admin_hash: primitives.sha256(<<13:256>>),
      created_at: Instant(900_000),
      bytes_used: 4097,
      capacity: limits.queue_capacity_bytes,
    )
  assert support.batch_ids(support.fetch(db, 10)) == [1]
  let assert protocol.Appended(receipt) = support.append(db, 1, padded(1))
  assert receipt.retention_deadline == Instant(1_003_600)
  assert support.append(db, 2, padded(2)) == protocol.Refused(protocol.Conflict)

  let assert Ok(blob) = id.from_bytes(<<5:128>>)
  assert serve(db, protocol.GetBlob(blob:, retrieve: cap(14)))
    == protocol.SealedBlob(<<0xAA>>)
  assert count(path, "SELECT count(*) FROM rendezvous_messages") == 1

  // New work goes through on both kinds of queue, and nothing dangles.
  let assert protocol.Appended(_) = support.append(db, 3, padded(3))
  assert intro_support.create(db, cap(77), qa()) == protocol.QueueCreated(qa())
  let _ = intro_support.put_keys(db, qa(), IntroKeys(key(1), None))
  intro_support.set_difficulty(path, qa(), limits.min_intro_pow_bits)
  let assert protocol.Appended(_) =
    intro_support.admit(db, now, qa(), 1, later(60))
  assert count(path, "SELECT count(*) FROM pragma_foreign_key_check") == 0
  assert count(path, "SELECT count(*) FROM queues WHERE kind = 1") == 1

  // The checks hold for the upgraded row as for a new one.
  assert !intro_support.accepts(
    path,
    "UPDATE queues SET append_hash = x'' WHERE kind = 0",
  )
  assert !intro_support.accepts(
    path,
    "UPDATE queues SET intro_difficulty = 20 WHERE kind = 0",
  )

  let assert Ok(Nil) = store.close(db)
  support.remove_files(path)
}
