//// Fixtures for the intro queue tests (ADR-017): queues, keys, requests
//// and real proofs of work at the least difficulty, with the raw SQL that
//// sets up a state or counts one.

import core/capability.{type Capability, type Provision}
import core/envelope
import core/id.{type Envelope, type Id, type Queue}
import core/intro_key.{type IntroKey}
import core/intro_pow
import core/limits
import core/mailbox/protocol.{
  type Admission, type Response, IntroKeys, ProofOfWork, UnknownAdmission,
}
import core/time.{type Instant}
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None}
import mailbox/service
import mailbox/store.{type Store}
import mailbox/support.{cap, eid, qid}
import primitives
import sqlight

/// The two intro queues of the fixture. Both have the read capability 71
/// and the admin capability 73.
pub fn qa() -> Id(Queue) {
  qid(7)
}

pub fn qb() -> Id(Queue) {
  qid(9)
}

/// What an `IntroAppend` is made from.
pub type Request {
  Request(
    queue: Id(Queue),
    bytes: BitArray,
    deadline: Instant,
    admission: Admission,
  )
}

/// Request number `n`, to queue A, admitted by a proof of work.
pub fn request(n: Int, deadline: Instant, nonce: BitArray) -> Request {
  Request(
    queue: qa(),
    bytes: bytes_of(n),
    deadline:,
    admission: ProofOfWork(nonce:),
  )
}

/// Request number `n`, to queue A, with an admission of a kind this build
/// does not know.
pub fn unfamiliar(n: Int, deadline: Instant) -> Request {
  Request(..request(n, deadline, <<>>), admission: UnknownAdmission)
}

/// The bytes of request number `n`: the right length, and its own for each
/// `n`. The mailbox cannot open a request, so it need not be a sealed one.
pub fn bytes_of(n: Int) -> BitArray {
  let bits = limits.intro_request_bytes * 8
  <<n:size(bits)>>
}

/// Key document `n`. The mailbox checks its length and version only.
pub fn key(n: Int) -> IntroKey {
  let bits = { limits.intro_key_bytes - 1 } * 8
  let assert Ok(key) = intro_key.decode(<<1, n:size(bits)>>)
  key
}

/// `service.serve` with a fixed randomness source, so the secret, and with
/// it every challenge and proof, is the same on every run.
pub fn serve(db: Store, at: Instant, asked: protocol.Request) -> Response {
  service.serve(db, at, support.random(4321), asked).response
}

pub fn create(
  db: Store,
  provision: Capability(Provision),
  queue: Id(Queue),
) -> Response {
  serve(
    db,
    support.now,
    protocol.CreateIntroQueue(provision:, queue:, read: cap(71), admin: cap(73)),
  )
}

pub fn put_keys(
  db: Store,
  queue: Id(Queue),
  keys: protocol.IntroKeys,
) -> Response {
  serve(db, support.now, protocol.PutIntroKey(queue:, admin: cap(73), keys:))
}

/// A store holding queue A with no key and the default difficulty.
pub fn bare_queue(body: fn(Store, String, Capability(Provision)) -> a) -> a {
  use db, path <- support.with_store
  let assert Ok(provision) = service.create_grant(db, 5, support.random(77))
  let assert protocol.QueueCreated(_) = create(db, provision, qa())
  body(db, path, provision)
}

/// A store holding both intro queues, each with one key and the least
/// difficulty, beside the ordinary queue 1.
pub fn with_intro(body: fn(Store, String) -> a) -> a {
  use db, path, _ <- with_ordinary
  body(db, path)
}

/// `with_intro`, also giving the grant.
pub fn with_ordinary(body: fn(Store, String, Capability(Provision)) -> a) -> a {
  use db, path <- support.with_store
  let provision = populate(db, path)
  body(db, path, provision)
}

/// Fills a fresh store with what `with_intro` gives, for a test that opens
/// the file itself.
pub fn populate(db: Store, path: String) -> Capability(Provision) {
  let assert Ok(provision) = service.create_grant(db, 20, support.random(77))
  let assert protocol.QueueCreated(_) =
    serve(
      db,
      support.now,
      protocol.CreateQueue(
        provision:,
        queue: qid(1),
        read: cap(11),
        append: cap(12),
        admin: cap(13),
      ),
    )

  list.each([qa(), qb()], fn(queue) {
    let assert protocol.QueueCreated(_) = create(db, provision, queue)
    let assert protocol.IntroKeyStored =
      put_keys(db, queue, IntroKeys(current: key(1), previous: None))
    set_difficulty(path, queue, limits.min_intro_pow_bits)
  })

  provision
}

/// The one offer the mailbox answers at `at`: its challenge and difficulty.
pub fn offered(db: Store, at: Instant, queue: Id(Queue)) -> #(BitArray, Int) {
  let assert protocol.IntroKeyServed(
    offers: [protocol.ProofOfWorkOffer(challenge:, difficulty:)],
    ..,
  ) = serve(db, at, protocol.GetIntroKey(queue))

  #(challenge, difficulty)
}

/// The challenge the mailbox answers at `at`.
pub fn challenge(db: Store, at: Instant, queue: Id(Queue)) -> BitArray {
  offered(db, at, queue).0
}

/// A proof at the least difficulty for `bytes` over a challenge. Ten
/// million tries fail about once in 10^66 searches.
pub fn solve(
  queue: Id(Queue),
  challenge: BitArray,
  bytes: BitArray,
) -> BitArray {
  let assert Ok(nonce) =
    intro_pow.solve(
      primitives.sha256,
      queue,
      challenge,
      primitives.sha256(bytes),
      limits.min_intro_pow_bits,
      1,
      10_000_000,
    )
  nonce
}

/// A proof for request `n` over the challenge the mailbox answers at `at`.
pub fn prove(db: Store, at: Instant, queue: Id(Queue), n: Int) -> BitArray {
  solve(queue, challenge(db, at, queue), bytes_of(n))
}

pub fn append(db: Store, at: Instant, asked: Request) -> Response {
  serve(db, at, intro_append(asked))
}

pub fn intro_append(asked: Request) -> protocol.Request {
  protocol.IntroAppend(
    queue: asked.queue,
    request: asked.bytes,
    retention_deadline: asked.deadline,
    admission: asked.admission,
  )
}

/// Proves and appends request `n`.
pub fn admit(
  db: Store,
  at: Instant,
  queue: Id(Queue),
  n: Int,
  deadline: Instant,
) -> Response {
  let nonce = prove(db, at, queue, n)
  append(db, at, Request(..request(n, deadline, nonce), queue:))
}

/// The answer a stored request `n` gets.
pub fn receipt(queue: Id(Queue), n: Int, deadline: Instant) -> Response {
  let digest = primitives.sha256(bytes_of(n))

  protocol.Appended(protocol.AppendReceipt(
    queue:,
    envelope: named(n),
    digest:,
    retention_deadline: deadline,
  ))
}

/// The identifier of request `n`.
pub fn named(n: Int) -> Id(Envelope) {
  let assert Ok(envelope) =
    intro_pow.envelope_id(primitives.sha256(bytes_of(n)))
  envelope
}

pub fn fetch(db: Store, at: Instant, queue: Id(Queue)) -> Response {
  serve(
    db,
    at,
    protocol.Fetch(
      queue:,
      read: cap(71),
      wait_seconds: 0,
      max_envelopes: limits.fetch_batch_envelopes,
    ),
  )
}

pub fn ack(
  db: Store,
  at: Instant,
  queue: Id(Queue),
  envelopes: List(Id(Envelope)),
) -> Response {
  serve(db, at, protocol.Ack(queue:, read: cap(71), envelopes:))
}

/// Files `many` admission rows at one time, with no envelopes, as earlier
/// appends that have since been acknowledged would leave.
pub fn admitted_rows(
  db: Store,
  queue: Id(Queue),
  at: Instant,
  many: Int,
) -> Nil {
  let assert Ok(_) =
    store.transaction(db, fn() {
      list.try_each(support.upto(1, many), fn(n) {
        store.put_intro_admission(
          db,
          queue,
          eid(n),
          store.IntroAdmission(digest: <<n:256>>, deadline: at),
          at,
        )
      })
    })
  Nil
}

/// Stores `many` envelopes with one deadline, and no admission rows, as
/// appends older than an hour would leave. Their identifiers start at 1.
pub fn pending(
  db: Store,
  queue: Id(Queue),
  many: Int,
  deadline: Instant,
) -> Nil {
  pending_from(db, queue, 1, many, deadline)
}

/// `pending`, with identifiers starting at `first`.
pub fn pending_from(
  db: Store,
  queue: Id(Queue),
  first: Int,
  many: Int,
  deadline: Instant,
) -> Nil {
  let body = envelope.to_wire(support.padded(1))
  let assert Ok(_) =
    store.transaction(db, fn() {
      list.try_each(support.upto(first, first + many - 1), fn(n) {
        store.put_envelope(db, queue, eid(n), <<n:256>>, deadline, body)
      })
    })
  Nil
}

/// Runs `body`, and returns its answer with how many times it called
/// `primitives.sha256` and `primitives.hmac_sha256`. The count covers the
/// whole VM, so nothing else may be running.
@external(erlang, "support_ffi", "crypto_calls")
pub fn crypto_calls(body: fn() -> a) -> #(a, Int, Int)

// ----------------------------------------------------------------- raw SQL

/// Sets a queue's difficulty. The mailbox has no operation for it.
pub fn set_difficulty(path: String, queue: Id(Queue), bits: Int) -> Nil {
  execute(
    path,
    "UPDATE queues SET intro_difficulty = "
      <> int.to_string(bits)
      <> " WHERE queue_id = "
      <> blob(id.to_bytes(queue)),
  )
}

/// Removes every record of request `n`, so that the mailbox does not know
/// it.
pub fn forget(path: String, queue: Id(Queue), n: Int) -> Nil {
  let where =
    " WHERE queue_id = "
    <> blob(id.to_bytes(queue))
    <> " AND envelope_id = "
    <> blob(id.to_bytes(named(n)))
    <> ";"

  execute(
    path,
    "DELETE FROM envelopes"
      <> where
      <> "DELETE FROM tombstones"
      <> where
      <> "DELETE FROM intro_admissions"
      <> where,
  )
}

/// How many envelopes have ever been inserted, whatever became of them
/// since: the last value of the table's `AUTOINCREMENT` counter. A request
/// stored twice counts twice, even if one copy is gone.
pub fn inserted(path: String) -> Int {
  count(
    path,
    "SELECT coalesce(max(seq), 0) FROM sqlite_sequence WHERE name = 'envelopes'",
  )
}

/// Whether the database takes these statements, run through a connection of
/// their own. Closing it undoes a transaction that a refusal left open.
pub fn accepts(path: String, statements: String) -> Bool {
  let assert Ok(other) = sqlight.open(path)
  let outcome = sqlight.exec(statements, on: other)
  let assert Ok(Nil) = sqlight.close(other)

  case outcome {
    Ok(Nil) -> True

    // Anything but a failed constraint means the statement itself is wrong.
    Error(error) -> {
      assert list.contains(
        [sqlight.ConstraintCheck, sqlight.ConstraintNotnull, sqlight.Constraint],
        error.code,
      )
      False
    }
  }
}

/// An identifier as SQL text.
pub fn sql_id(queue: Id(Queue)) -> String {
  blob(id.to_bytes(queue))
}

pub fn execute(path: String, statements: String) -> Nil {
  let assert Ok(other) = sqlight.open(path)
  let assert Ok(Nil) = sqlight.exec(statements, on: other)
  let assert Ok(Nil) = sqlight.close(other)
  Nil
}

/// The one integer a query returns, read through a connection of its own.
pub fn count(path: String, statement: String) -> Int {
  let assert Ok(other) = sqlight.open(path)
  let assert Ok([total]) =
    sqlight.query(
      statement,
      on: other,
      with: [],
      expecting: support.first_int(),
    )
  let assert Ok(Nil) = sqlight.close(other)
  total
}

fn blob(bytes: BitArray) -> String {
  "x'" <> bit_array.base16_encode(bytes) <> "'"
}
