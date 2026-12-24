//// The mailbox's durable state: one SQLite file and the typed statements
//// that read and write it (spec §8.1).
////
//// This module owns the schema, the pragmas that make a commit durable, and
//// every statement the package runs. Nothing above it writes SQL, and
//// nothing below it knows what a request is. That split is what lets
//// `mailbox/service` state the protocol's rules as plain functions of a
//// `Store`, and lets the storage coordinator be the only process that ever
//// holds one.
////
//// Three decisions shape the file:
////
//// - Durability is configured, then read back by tests. The journal is a
////   write-ahead log, `synchronous` is `FULL` so a commit is on disk before
////   it returns, and `fullfsync` is on because macOS `fsync` does not flush
////   the drive cache (design review B, §3.10). The pragma is harmless on
////   other platforms.
//// - Capabilities are stored only as SHA-256 hashes. A copy of this file
////   therefore grants no authority; the hash of a 256-bit random value
////   cannot be inverted into the value.
////   The one secret here that is not a hash is the key of the intro
////   queues' proof-of-work challenges (ADR-017). It grants nothing. Whoever
////   reads it can compute later challenges and do their work early, and the
////   hourly rate still applies to them.
//// - A multi-statement change is one `transaction`, begun `IMMEDIATE` so the
////   write lock is taken up front and a later statement can never fail for
////   want of it. The body is an ordinary function that runs to the end in
////   one call, so a transaction never spans a process hop.
////
//// Functions that change state assume the caller opened a transaction; they
//// are individually correct only inside one.
////
//// ## Where the SQL text lives
////
//// None of the static SQL is written in this file (ADR-007). The schema is
//// the migration files under `packages/mailbox/sql/`, one per version, which
//// `make gen-sql` embeds in the generated `mailbox/schema`. Every statement
//// is a named query under `src/mailbox/sql/`, which parrot turns into the
//// generated `mailbox/sql`: one function per statement, returning its text,
//// its parameters typed by the columns they bind, and a decoder for its rows.
//// `query` and `write` are the bridge that binds those parameters as sqlight
//// values. What stays hand-written here is what is not a static statement:
//// the pragmas, `BEGIN IMMEDIATE`, `COMMIT` and `ROLLBACK`, and the runner
//// that applies each migration. After editing a `.sql` file, run `make
//// gen-sql`; `test/mailbox/sql_drift_test.gleam` fails until it is run.
////
//// ## The fault hook
////
//// `open_with` takes an optional `Faults` hook for a deterministic
//// simulation, and `open` is `open_with` without one. `transaction`
//// consults the hook once per transaction, through `faulted`: `Down` fails
//// before `BEGIN` and writes nothing, `AckLost` commits and then fails, and
//// both return the I/O error `injected` builds. The migrations run before
//// the hook is attached, and a production store has no hook.
////
//// ## Flow
////
//// 1. `open` configures the connection and migrates the schema through
////    `PRAGMA user_version`.
//// 2. `transaction` wraps one change, and `put_envelope` and
////    `remove_envelope` are the row-level steps `mailbox/service` calls
////    inside it, in the order the protocol needs.
//// 3. `purge_expired_rendezvous`, `put_rendezvous`, `claim_rendezvous` and
////    `put_rendezvous_message` are the rendezvous slot's row-level steps
////    (ADR-016), and `live_rendezvous` and `live_rendezvous_at` are the
////    only ways a request reads a slot, both blind to an expired one.
//// 4. `put_intro_keys`, `put_intro_state` and `put_intro_admission` are an
////    intro queue's row-level steps (ADR-017). `intro_time` is the time its
////    rules read, and `purge_intro_admissions` is the only way an admission
////    row goes while its queue exists.
//// 5. `sweep` is the one maintenance change, a transaction of its own.
////
//// ## Why intro admission has its own time
////
//// An admission row records that a proof was spent, so deleting one is
//// safe only if that proof can never be valid again. By a clock that only
//// moves forward, a row past `intro_window_seconds` is safe to delete,
//// because the window is longer than the two epochs a challenge lives. But
//// suppose the clock jumps ahead, rows are deleted, and the clock is then
//// set back. The old challenge is accepted again and nothing remembers that
//// the proof was spent. So the deletion records, in the same transaction,
//// the instant the newest deleted row left the window, as `time_floor`.
//// `intro_time` never reads earlier than that. The floor is that instant
//// and not the clock's reading, so a clock that was briefly far ahead
//// holds intro time back for at most one window after it is corrected.
//// Rows that were not deleted need no help: a clock set back makes their
//// age smaller or negative, and they still count.

import core/envelope.{type StoredEnvelope, StoredEnvelope}
import core/id.{type Blob, type Envelope, type Id, type Queue, type Rendezvous}
import core/intro_key
import core/limits
import core/mailbox/protocol.{
  type IntroKeys, type RendezvousMessage, IntroKeys, RendezvousMessage,
}
import core/nameplate.{type Nameplate}
import core/secret.{type Secret}
import core/time.{type Instant, Instant}
import gleam/bit_array
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import mailbox/internal/sql_param.{type Param}
import mailbox/postage.{type Policy}
import mailbox/schema
import mailbox/sql
import sqlight

/// The schema version this build writes and understands: the number of
/// migration files under `packages/mailbox/sql/`, as `mailbox/schema` embeds
/// them.
pub const schema_version = schema.version

/// How long SQLite waits on a locked database before giving up. Only an
/// outside process (a backup tool, a stray `sqlite3` shell) can contend with
/// the coordinator, so this is a courtesy, not a queue.
pub const busy_timeout_ms = 5000

/// An open mailbox database.
pub opaque type Store {
  Store(connection: sqlight.Connection, faults: Option(Faults))
}

/// What a fault hook makes of one transaction. Only a simulation sets a
/// hook; a production store runs every transaction as written.
pub type Fate {
  /// Run the transaction as written.
  Proceed

  /// Fail before `BEGIN`: nothing is written and the caller gets an error.
  Down

  /// Run and commit the transaction, then return an error: written, but the
  /// caller cannot tell this from `Down`.
  AckLost
}

/// A fault hook, consulted once per transaction after the store is open.
pub type Faults =
  fn() -> Fate

/// Why a storage operation failed.
pub type Error {
  /// SQLite reported an error. Messages name tables and statements, never
  /// bound values, so no capability can appear here.
  Sql(error: sqlight.Error)

  /// The file was written by a newer build than this one.
  FutureSchema(found: Int, supported: Int)

  /// A stored value does not decode as what its column promises, which means
  /// the file was damaged or written by something else.
  Corrupt(detail: String)
}

/// The durability settings in effect on a connection, as SQLite reports
/// them.
pub type Settings {
  Settings(
    journal_mode: String,
    synchronous: Int,
    fullfsync: Int,
    foreign_keys: Int,
    busy_timeout: Int,
    user_version: Int,
  )
}

/// A provisioning grant: how many queues the holder may still create.
pub type Grant {
  Grant(allowance: Int, queues_used: Int)
}

/// How a queue is written to. Only an ordinary queue has an append hash,
/// so no code can compare a capability with an intro queue's.
pub type QueueKind {
  /// Written with `Append` under the capability whose SHA-256 this is.
  Ordinary(append_hash: BitArray)

  /// An intro queue (ADR-017), written only with `IntroAppend`. Its policy
  /// is the postage it accepts, set by the mailbox when the queue was
  /// created.
  Intro(policy: Policy)
}

/// A queue's row. Every hash, the kind's included, is the SHA-256 of a
/// capability, never the capability itself.
pub type QueueRecord {
  QueueRecord(
    queue: Id(Queue),
    kind: QueueKind,
    read_hash: BitArray,
    admin_hash: BitArray,
    created_at: Instant,
    bytes_used: Int,
    capacity: Int,
  )
}

/// What intro queues share across the mailbox (ADR-017). It is written once,
/// with the first intro queue.
pub type IntroState {
  IntroState(
    /// The secret `mailbox/postage` makes and judges offers with, wrapped so
    /// that a rendering of this record does not show it.
    mailbox_secret: Secret,
    /// The earliest time intro admission may read, whatever the clock says
    /// (see the module doc).
    time_floor: Instant,
  )
}

/// What an intro queue remembers of a request it admitted: the request's
/// SHA-256 and the deadline its first append was accepted with. It outlives
/// the envelope, so a retry gets the first receipt again.
pub type IntroAdmission {
  IntroAdmission(digest: BitArray, deadline: Instant)
}

/// What the mailbox remembers of a stored envelope when it needs only to
/// answer an append retry or an acknowledgment.
pub type EnvelopeRecord {
  EnvelopeRecord(digest: BitArray, deadline: Instant, size: Int)
}

/// The deduplication record an acknowledgment leaves behind (design review
/// B, §3.8): the content digest, so a retry with different bytes is still a
/// conflict, and the deadline after which the record is worthless.
pub type Tombstone {
  Tombstone(digest: BitArray, deadline: Instant)
}

/// What the mailbox remembers of a sealed invitation when it decides a
/// `PutBlob` retry or a `GetBlob` (ADR-009): the queue that paid for it,
/// the hash of its retrieve capability, its digest and its deadline.
pub type BlobRecord {
  BlobRecord(
    queue: Id(Queue),
    retrieve_hash: BitArray,
    digest: BitArray,
    deadline: Instant,
  )
}

/// Which party of a rendezvous (ADR-016) a capability belongs to. The
/// mailbox learns it only from which stored hash a presented capability
/// matches.
pub type Side {
  /// The inviter, which opened the slot.
  Opener

  /// The joiner, which claimed the slot by its nameplate.
  Claimant
}

/// Whether a slot's second party has arrived. The two hashes arrive
/// together, so a slot with one and not the other is damage.
pub type Claim {
  /// Nobody has claimed the slot yet.
  Unclaimed

  /// The claimant's read and append capabilities, as SHA-256 hashes.
  Claimed(read_hash: BitArray, append_hash: BitArray)
}

/// A rendezvous slot's row (ADR-016). The four capabilities are held only as
/// SHA-256 hashes; the bodies live in their own table.
pub type RendezvousRecord {
  RendezvousRecord(
    rendezvous: Id(Rendezvous),
    nameplate: Nameplate,
    /// The hash of the provisioning capability whose grant the slot counts
    /// against.
    grant_hash: BitArray,
    opener_read_hash: BitArray,
    opener_append_hash: BitArray,
    claim: Claim,
    /// The lifetime the open asked for, after the mailbox clamped it; kept
    /// so a repeated open can be told from a different one.
    lifetime: Int,
    expires_at: Instant,
  )
}

/// How many live slots one grant holds and how many the mailbox holds, the
/// two counts an open is refused on.
pub type RendezvousCounts {
  RendezvousCounts(held: Int, live: Int)
}

/// What a sweep removed.
pub type SweepReport {
  SweepReport(envelopes: Int, tombstones: Int, blobs: Int, rendezvous: Int)
}

/// Read-only aggregate counts and byte totals for operator inspection (`mailbox status`).
pub type StatusReport {
  StatusReport(
    grants: Int,
    allowance_total: Int,
    queues_used_total: Int,
    queues: Int,
    bytes_used: Int,
    capacity_total: Int,
    live_envelopes: Int,
    envelope_bytes: Int,
    live_blobs: Int,
    blob_bytes: Int,
    live_tombstones: Int,
  )
}

// -------------------------------------------------------------- lifecycle

/// Opens (creating if absent) the database at `path`, applies the durability
/// pragmas and migrates the schema to `schema_version`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(store) = store.open("/var/lib/mailbox/mailbox.db")
/// store.close(store)
/// // -> Ok(Nil)
/// ```
pub fn open(path: String) -> Result(Store, Error) {
  open_with(path, None)
}

/// `open`, with a fault hook that every transaction after the migrations
/// consults. `None` is `open`; the migrations run without the hook, so it
/// cannot fail the open itself.
///
/// ## Examples
///
/// ```gleam
/// store.open_with("file:m1?mode=memory&cache=shared", None)
/// // -> Ok(store)
/// ```
pub fn open_with(path: String, faults: Option(Faults)) -> Result(Store, Error) {
  use connection <- result.try(sqlight.open(path) |> result.map_error(Sql))
  let store = Store(connection:, faults: None)

  // A failure after the connection exists must not leak it: the file would
  // stay locked until the process exits.
  case configure(store) |> result.try(fn(_) { migrate(store) }) {
    Ok(Nil) -> Ok(Store(..store, faults:))

    Error(error) -> {
      let _ = sqlight.close(connection)
      Error(error)
    }
  }
}

/// Closes the database.
///
/// ## Examples
///
/// ```gleam
/// store.close(store)
/// // -> Ok(Nil)
/// ```
pub fn close(store: Store) -> Result(Nil, Error) {
  sqlight.close(store.connection) |> result.map_error(Sql)
}

/// Reads the durability settings back from SQLite, so a test (or an
/// operator) can see what is in effect rather than what was requested.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(settings) = store.settings(store)
/// settings.journal_mode
/// // -> "wal"
/// ```
pub fn settings(store: Store) -> Result(Settings, Error) {
  use journal_mode <- result.try(pragma_text(store, "journal_mode"))
  use synchronous <- result.try(pragma_int(store, "synchronous"))
  use fullfsync <- result.try(pragma_int(store, "fullfsync"))
  use foreign_keys <- result.try(pragma_int(store, "foreign_keys"))
  use busy_timeout <- result.try(pragma_int(store, "busy_timeout"))
  use user_version <- result.try(pragma_int(store, "user_version"))

  Ok(Settings(
    journal_mode:,
    synchronous:,
    fullfsync:,
    foreign_keys:,
    busy_timeout:,
    user_version:,
  ))
}

/// Applies the durability pragmas. Each is a separate statement because
/// SQLite reports a bad one by name, and `exec` stops at the first failure.
fn configure(store: Store) -> Result(Nil, Error) {
  // WAL must be chosen before the first write and persists in the file; the
  // other pragmas are per connection and so are reapplied on every open.
  use _ <- result.try(pragma_text(store, "journal_mode=WAL"))
  use _ <- result.try(run(store, "PRAGMA synchronous=FULL"))
  use _ <- result.try(run(store, "PRAGMA fullfsync=ON"))
  use _ <- result.try(run(store, "PRAGMA checkpoint_fullfsync=ON"))
  use _ <- result.try(run(store, "PRAGMA foreign_keys=ON"))
  run(store, "PRAGMA busy_timeout=" <> int.to_string(busy_timeout_ms))
}

/// Brings the file to `schema_version`, refusing one written by a newer
/// build rather than guessing at a schema it cannot describe.
fn migrate(store: Store) -> Result(Nil, Error) {
  use found <- result.try(pragma_int(store, "user_version"))

  // A file ahead of this build is refused; one at or behind it replays only
  // the migrations it has not seen.
  case found > schema_version {
    True -> Error(FutureSchema(found:, supported: schema_version))
    False -> apply_migrations(store, list.drop(schema.migrations, found), found)
  }
}

/// Applies each pending migration in its own transaction, in order, bumping
/// `user_version` as it goes.
fn apply_migrations(
  store: Store,
  pending: List(String),
  from: Int,
) -> Result(Nil, Error) {
  // Recurse down the pending list; the empty list is a file at the current
  // version.
  case pending {
    [] -> Ok(Nil)

    [statements, ..rest] -> {
      // The version bump rides in the same transaction as the schema it
      // describes, so a crash leaves either the old version with the old
      // schema or the new with the new.
      use _ <- result.try(
        transaction(store, fn() {
          use _ <- result.try(run(store, statements))
          run(store, "PRAGMA user_version=" <> int.to_string(from + 1))
        }),
      )

      apply_migrations(store, rest, from + 1)
    }
  }
}

/// Runs `body` as one transaction: committed if it returns `Ok`, rolled back
/// if it returns `Error`. The write lock is taken at the start, so nothing
/// the body reads can change underneath it.
///
/// ## Examples
///
/// ```gleam
/// store.transaction(store, fn() { store.put_grant(store, hash, 3) })
/// // -> Ok(Nil)
/// ```
pub fn transaction(
  store: Store,
  body: fn() -> Result(a, Error),
) -> Result(a, Error) {
  // Without a hook this is the transaction as written; a hook may fail it
  // before it starts or after it commits.
  case store.faults {
    None -> atomically(store, body)
    Some(decide) -> faulted(store, decide(), body)
  }
}

/// A transaction under the fate a fault hook chose for it.
fn faulted(
  store: Store,
  fate: Fate,
  body: fn() -> Result(a, Error),
) -> Result(a, Error) {
  case fate {
    Proceed -> atomically(store, body)

    Down -> Error(injected("the database is unavailable"))

    // The commit is real; only the caller's view of it is lost.
    AckLost ->
      atomically(store, body)
      |> result.try(fn(_) { Error(injected("the commit's outcome was lost")) })
  }
}

/// The error a fault hook's failure returns: an I/O error, which is what a
/// real failing disk looks like to the caller.
fn injected(message: String) -> Error {
  Sql(sqlight.SqlightError(sqlight.Ioerr, message, -1))
}

/// Runs `body` between `BEGIN IMMEDIATE` and `COMMIT`, rolling back on any
/// error.
fn atomically(
  store: Store,
  body: fn() -> Result(a, Error),
) -> Result(a, Error) {
  use _ <- result.try(run(store, "BEGIN IMMEDIATE"))

  // The body's own result decides: `Ok` commits, `Error` rolls back.
  case body() {
    Ok(value) ->
      case run(store, "COMMIT") {
        Ok(Nil) -> Ok(value)

        Error(error) -> {
          // A failed COMMIT can leave the transaction open; end it so the
          // connection is usable for the next request.
          let _ = run(store, "ROLLBACK")
          Error(error)
        }
      }

    Error(error) -> {
      let _ = run(store, "ROLLBACK")
      Error(error)
    }
  }
}

// ----------------------------------------------------------------- grants

/// Records a provisioning grant under the hash of its capability.
///
/// ## Examples
///
/// ```gleam
/// store.put_grant(store, primitives.sha256(<<1:256>>), 5)
/// // -> Ok(Nil)
/// ```
pub fn put_grant(
  store: Store,
  hash: BitArray,
  allowance: Int,
) -> Result(Nil, Error) {
  write(store, sql.insert_grant(capability_hash: hash, allowance:))
}

/// The grant stored under `hash`, if any, with its stored hash so the caller
/// can compare it in constant time.
///
/// ## Examples
///
/// ```gleam
/// store.grant_by_hash(store, primitives.sha256(<<1:256>>))
/// // -> Ok(None)
/// ```
pub fn grant_by_hash(
  store: Store,
  hash: BitArray,
) -> Result(Option(#(BitArray, Grant)), Error) {
  use rows <- result.try(query(store, sql.grant_by_hash(capability_hash: hash)))

  rows
  |> list.map(fn(row) {
    #(
      row.capability_hash,
      Grant(allowance: row.allowance, queues_used: row.queues_used),
    )
  })
  |> first
  |> Ok
}

/// Counts one more queue against a grant.
///
/// ## Examples
///
/// ```gleam
/// store.use_grant(store, primitives.sha256(<<1:256>>))
/// // -> Ok(Nil)
/// ```
pub fn use_grant(store: Store, hash: BitArray) -> Result(Nil, Error) {
  write(store, sql.use_grant(capability_hash: hash))
}

// ----------------------------------------------------------------- queues

/// The queue stored under `queue`, if any.
///
/// ## Examples
///
/// ```gleam
/// store.queue_by_id(store, queue)
/// // -> Ok(None)
/// ```
pub fn queue_by_id(
  store: Store,
  queue: Id(Queue),
) -> Result(Option(QueueRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.queue_by_id(queue_id: id.to_bytes(queue)),
  ))

  // The queue identifier is the table's key, so there is at most one row.
  case rows {
    [] -> Ok(None)

    [row, ..] -> {
      use kind <- result.map(queue_kind(
        row.kind,
        row.append_hash,
        row.intro_difficulty,
      ))

      Some(QueueRecord(
        queue:,
        kind:,
        read_hash: row.read_hash,
        admin_hash: row.admin_hash,
        created_at: Instant(row.created_at),
        bytes_used: row.bytes_used,
        capacity: row.capacity,
      ))
    }
  }
}

/// A queue's kind from its columns. The kind column alone decides between
/// the two, so a missing postage setting never makes an intro queue an
/// ordinary one. An intro queue whose settings are no policy is damage, and
/// so is a row the schema's checks would have refused.
fn queue_kind(
  kind: Int,
  append_hash: BitArray,
  intro_difficulty: Option(Int),
) -> Result(QueueKind, Error) {
  case kind, append_hash, intro_difficulty {
    0, <<_, _:bytes>>, None -> Ok(Ordinary(append_hash:))

    1, <<>>, stored ->
      postage.from_stored(stored)
      |> result.map(Intro)
      |> result.replace_error(Corrupt("an intro queue has no valid postage"))

    _, _, _ -> Error(Corrupt("a queue's kind does not match its columns"))
  }
}

/// Inserts a new queue with nothing stored in it.
///
/// ## Examples
///
/// ```gleam
/// store.put_queue(store, record)
/// // -> Ok(Nil)
/// ```
pub fn put_queue(store: Store, record: QueueRecord) -> Result(Nil, Error) {
  // An intro queue's append hash is empty, which the schema requires and no
  // SHA-256 equals. These codes are the ones `queue_kind` reads.
  let #(kind, append_hash, intro_difficulty) = case record.kind {
    Ordinary(append_hash:) -> #(0, append_hash, None)
    Intro(policy:) -> #(1, <<>>, postage.to_stored(policy))
  }

  write(
    store,
    sql.insert_queue(
      queue_id: id.to_bytes(record.queue),
      read_hash: record.read_hash,
      append_hash:,
      admin_hash: record.admin_hash,
      created_at: record.created_at.unix_seconds,
      bytes_used: record.bytes_used,
      capacity: record.capacity,
      kind:,
      intro_difficulty:,
    ),
  )
}

/// Deletes a queue. Everything filed under it, its envelopes, tombstones,
/// blobs, intro keys and intro admissions, goes with it through the foreign
/// keys' cascade.
///
/// ## Examples
///
/// ```gleam
/// store.delete_queue(store, queue)
/// // -> Ok(Nil)
/// ```
pub fn delete_queue(store: Store, queue: Id(Queue)) -> Result(Nil, Error) {
  write(store, sql.delete_queue(queue_id: id.to_bytes(queue)))
}

// -------------------------------------------------------------- envelopes

/// The stored envelope's bookkeeping row, if the envelope is still stored.
///
/// ## Examples
///
/// ```gleam
/// store.envelope_record(store, queue, envelope)
/// // -> Ok(None)
/// ```
pub fn envelope_record(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
) -> Result(Option(EnvelopeRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.envelope_record(
      queue_id: id.to_bytes(queue),
      envelope_id: id.to_bytes(envelope),
    ),
  ))

  rows
  |> list.map(fn(row) {
    EnvelopeRecord(
      digest: row.digest,
      deadline: Instant(row.deadline),
      size: row.size,
    )
  })
  |> first
  |> Ok
}

/// The tombstone left by an acknowledged envelope, if any.
///
/// ## Examples
///
/// ```gleam
/// store.tombstone(store, queue, envelope)
/// // -> Ok(None)
/// ```
pub fn tombstone(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
) -> Result(Option(Tombstone), Error) {
  use rows <- result.try(query(
    store,
    sql.tombstone(
      queue_id: id.to_bytes(queue),
      envelope_id: id.to_bytes(envelope),
    ),
  ))

  rows
  |> list.map(fn(row) {
    Tombstone(digest: row.digest, deadline: Instant(row.deadline))
  })
  |> first
  |> Ok
}

/// Reserves the ciphertext's bytes of the queue's quota and inserts the
/// envelope: the two halves of spec §6.4's atomic append. The caller has
/// already checked the quota and holds the transaction that makes the pair
/// indivisible.
///
/// ## Examples
///
/// ```gleam
/// store.put_envelope(store, queue, envelope, digest, deadline, bytes)
/// // -> Ok(Nil)
/// ```
pub fn put_envelope(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
  digest: BitArray,
  deadline: Instant,
  ciphertext: BitArray,
) -> Result(Nil, Error) {
  let size = bit_array.byte_size(ciphertext)

  use _ <- result.try(adjust_bytes(store, queue, size))

  write(
    store,
    sql.insert_envelope(
      queue_id: id.to_bytes(queue),
      envelope_id: id.to_bytes(envelope),
      digest:,
      deadline: deadline.unix_seconds,
      size:,
      ciphertext:,
    ),
  )
}

/// Up to `limit` unexpired envelopes of the queue, oldest first. An envelope
/// whose deadline equals `now` is still live (`core/time.is_past`).
///
/// ## Examples
///
/// ```gleam
/// store.live_envelopes(store, queue, now, 16)
/// // -> Ok([])
/// ```
pub fn live_envelopes(
  store: Store,
  queue: Id(Queue),
  now: Instant,
  limit: Int,
) -> Result(List(StoredEnvelope), Error) {
  use rows <- result.try(query(
    store,
    sql.live_envelopes(
      queue_id: id.to_bytes(queue),
      now: now.unix_seconds,
      max: limit,
    ),
  ))

  list.try_map(rows, fn(row) {
    // Stored bytes are decoded as totally as wire bytes: a row that no
    // longer parses is reported as damage, never served.
    case id.from_bytes(row.envelope_id), envelope.from_wire(row.ciphertext) {
      Ok(envelope), Ok(padded) ->
        Ok(StoredEnvelope(
          queue:,
          envelope:,
          retention_deadline: Instant(row.deadline),
          ciphertext: padded,
        ))

      _, _ -> Error(Corrupt("an envelope row does not decode"))
    }
  })
}

/// Deletes one stored envelope: its bytes are released from the quota and a
/// tombstone with its digest and deadline is written, all in the caller's
/// transaction. Returns the bytes released, zero if the envelope was not
/// stored.
///
/// ## Examples
///
/// ```gleam
/// store.remove_envelope(store, queue, envelope)
/// // -> Ok(4096)
/// ```
pub fn remove_envelope(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
) -> Result(Int, Error) {
  use found <- result.try(envelope_record(store, queue, envelope))

  // An envelope that is not stored releases nothing and leaves no
  // tombstone: there is no digest to remember.
  case found {
    None -> Ok(0)

    Some(record) -> {
      let queue_id = id.to_bytes(queue)
      let envelope_id = id.to_bytes(envelope)

      use _ <- result.try(write(
        store,
        sql.delete_envelope(queue_id:, envelope_id:),
      ))

      use _ <- result.try(write(
        store,
        sql.put_tombstone(
          queue_id:,
          envelope_id:,
          digest: record.digest,
          deadline: record.deadline.unix_seconds,
        ),
      ))

      use _ <- result.try(adjust_bytes(store, queue, -record.size))

      Ok(record.size)
    }
  }
}

// ------------------------------------------------------------------ blobs

/// The bookkeeping row of a stored blob, expired or not, if its locator is
/// taken.
///
/// ## Examples
///
/// ```gleam
/// store.blob_record(store, blob)
/// // -> Ok(None)
/// ```
pub fn blob_record(
  store: Store,
  blob: Id(Blob),
) -> Result(Option(BlobRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.blob_record(blob_id: id.to_bytes(blob)),
  ))

  // A queue identifier that no longer decodes is damage, never a blob.
  case rows {
    [] -> Ok(None)

    [row, ..] ->
      case id.from_bytes(row.queue_id) {
        Ok(queue) ->
          Ok(
            Some(BlobRecord(
              queue:,
              retrieve_hash: row.retrieve_hash,
              digest: row.digest,
              deadline: Instant(row.deadline),
            )),
          )

        Error(Nil) -> Error(Corrupt("a blob row does not decode"))
      }
  }
}

/// Reserves the sealed bytes of the queue's quota and inserts the blob, the
/// same atomic pair as `put_envelope`. The caller has checked the quota and
/// holds the transaction.
///
/// ## Examples
///
/// ```gleam
/// store.put_blob(store, queue, blob, retrieve_hash, digest, deadline, sealed)
/// // -> Ok(Nil)
/// ```
pub fn put_blob(
  store: Store,
  queue: Id(Queue),
  blob: Id(Blob),
  retrieve_hash: BitArray,
  digest: BitArray,
  deadline: Instant,
  sealed: BitArray,
) -> Result(Nil, Error) {
  let size = bit_array.byte_size(sealed)

  use _ <- result.try(adjust_bytes(store, queue, size))

  write(
    store,
    sql.insert_blob(
      blob_id: id.to_bytes(blob),
      queue_id: id.to_bytes(queue),
      retrieve_hash:,
      digest:,
      deadline: deadline.unix_seconds,
      size:,
      sealed:,
    ),
  )
}

/// The hash of a live blob's retrieve capability and its sealed bytes. A
/// blob whose deadline is before `now` is not live, swept or not.
///
/// ## Examples
///
/// ```gleam
/// store.live_blob(store, blob, now)
/// // -> Ok(Some(#(retrieve_hash, sealed)))
/// ```
pub fn live_blob(
  store: Store,
  blob: Id(Blob),
  now: Instant,
) -> Result(Option(#(BitArray, BitArray)), Error) {
  use rows <- result.try(query(
    store,
    sql.live_blob(blob_id: id.to_bytes(blob), now: now.unix_seconds),
  ))

  rows
  |> list.map(fn(row) { #(row.retrieve_hash, row.sealed) })
  |> first
  |> Ok
}

// ------------------------------------------------------------- rendezvous

/// The live slot stored under `rendezvous`, if any. A slot whose expiry is
/// before `now` is not live, swept or not.
///
/// ## Examples
///
/// ```gleam
/// store.live_rendezvous(store, rendezvous, now)
/// // -> Ok(None)
/// ```
pub fn live_rendezvous(
  store: Store,
  rendezvous: Id(Rendezvous),
  now: Instant,
) -> Result(Option(RendezvousRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.rendezvous_by_id(
      rendezvous_id: id.to_bytes(rendezvous),
      now: now.unix_seconds,
    ),
  ))

  // The two generated row types hold the same columns; each is read through
  // the one decoder of a stored slot.
  rows
  |> list.map(fn(row) {
    rendezvous_record(
      row.rendezvous_id,
      row.nameplate,
      row.grant_hash,
      #(row.opener_read_hash, row.opener_append_hash),
      #(row.claimant_read_hash, row.claimant_append_hash),
      #(row.lifetime, row.expires_at),
    )
  })
  |> first_record
}

/// The live slot a nameplate names, if any, under the same rule as
/// `live_rendezvous`. At most one slot holds a nameplate, which the
/// schema's unique index enforces.
///
/// ## Examples
///
/// ```gleam
/// store.live_rendezvous_at(store, nameplate, now)
/// // -> Ok(None)
/// ```
pub fn live_rendezvous_at(
  store: Store,
  nameplate: Nameplate,
  now: Instant,
) -> Result(Option(RendezvousRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.rendezvous_by_nameplate(
      nameplate: nameplate.to_int(nameplate),
      now: now.unix_seconds,
    ),
  ))

  rows
  |> list.map(fn(row) {
    rendezvous_record(
      row.rendezvous_id,
      row.nameplate,
      row.grant_hash,
      #(row.opener_read_hash, row.opener_append_hash),
      #(row.claimant_read_hash, row.claimant_append_hash),
      #(row.lifetime, row.expires_at),
    )
  })
  |> first_record
}

/// How many live slots the grant under `grant_hash` holds, and how many the
/// mailbox holds in all.
///
/// ## Examples
///
/// ```gleam
/// store.rendezvous_counts(store, grant_hash, now)
/// // -> Ok(RendezvousCounts(held: 0, live: 0))
/// ```
pub fn rendezvous_counts(
  store: Store,
  grant_hash: BitArray,
  now: Instant,
) -> Result(RendezvousCounts, Error) {
  use held <- result.try(query(
    store,
    sql.live_rendezvous_of_grant(grant_hash:, now: now.unix_seconds),
  ))
  use live <- result.try(query(
    store,
    sql.live_rendezvous(now: now.unix_seconds),
  ))

  // A count always returns one row; anything else is a damaged file.
  case held, live {
    [held], [live] -> Ok(RendezvousCounts(held: held.held, live: live.live))
    _, _ -> Error(Corrupt("a rendezvous count returned no row"))
  }
}

/// Whether any stored slot, live or not, holds `nameplate`. The open that
/// asks has purged the expired slots first, so in practice this is the
/// question "does a live slot hold it".
///
/// ## Examples
///
/// ```gleam
/// store.nameplate_taken(store, nameplate)
/// // -> Ok(False)
/// ```
pub fn nameplate_taken(
  store: Store,
  nameplate: Nameplate,
) -> Result(Bool, Error) {
  use rows <- result.try(query(
    store,
    sql.nameplate_taken(nameplate: nameplate.to_int(nameplate)),
  ))

  // A count always returns one row.
  case rows {
    [row] -> Ok(row.taken > 0)
    _ -> Error(Corrupt("a nameplate count returned no row"))
  }
}

/// Deletes every slot whose expiry is before `now`, with its messages
/// through the cascade, and returns how many went. An open runs it first,
/// so an expired slot can neither hold a nameplate nor block its own
/// identifier.
///
/// ## Examples
///
/// ```gleam
/// store.purge_expired_rendezvous(store, now)
/// // -> Ok(0)
/// ```
pub fn purge_expired_rendezvous(
  store: Store,
  now: Instant,
) -> Result(Int, Error) {
  let cutoff = now.unix_seconds

  use expired <- result.try(query(store, sql.expired_rendezvous(now: cutoff)))
  use _ <- result.try(write(store, sql.delete_expired_rendezvous(now: cutoff)))

  Ok(list.fold(expired, 0, fn(sum, row) { sum + row.expired }))
}

/// Inserts a new, unclaimed slot. The caller holds the transaction and has
/// checked the grant, the quotas and that the nameplate is free.
///
/// ## Examples
///
/// ```gleam
/// store.put_rendezvous(store, record)
/// // -> Ok(Nil)
/// ```
pub fn put_rendezvous(
  store: Store,
  record: RendezvousRecord,
) -> Result(Nil, Error) {
  write(
    store,
    sql.insert_rendezvous(
      rendezvous_id: id.to_bytes(record.rendezvous),
      nameplate: nameplate.to_int(record.nameplate),
      grant_hash: record.grant_hash,
      opener_read_hash: record.opener_read_hash,
      opener_append_hash: record.opener_append_hash,
      lifetime: record.lifetime,
      expires_at: record.expires_at.unix_seconds,
    ),
  )
}

/// Binds the claimant's two capability hashes to an unclaimed slot and sets
/// its new expiry. The statement itself refuses a slot already claimed, so
/// a second claim can never replace the first even if a caller forgot to
/// look.
///
/// ## Examples
///
/// ```gleam
/// store.claim_rendezvous(store, rendezvous, read_hash, append_hash, expiry)
/// // -> Ok(Nil)
/// ```
pub fn claim_rendezvous(
  store: Store,
  rendezvous: Id(Rendezvous),
  read_hash: BitArray,
  append_hash: BitArray,
  expires_at: Instant,
) -> Result(Nil, Error) {
  write(
    store,
    sql.claim_rendezvous(
      read_hash: Some(read_hash),
      append_hash: Some(append_hash),
      expires_at: expires_at.unix_seconds,
      rendezvous_id: id.to_bytes(rendezvous),
    ),
  )
}

/// Deletes a slot and, through the cascade, its messages.
///
/// ## Examples
///
/// ```gleam
/// store.delete_rendezvous(store, rendezvous)
/// // -> Ok(Nil)
/// ```
pub fn delete_rendezvous(
  store: Store,
  rendezvous: Id(Rendezvous),
) -> Result(Nil, Error) {
  write(store, sql.delete_rendezvous(rendezvous_id: id.to_bytes(rendezvous)))
}

/// The digest of the message `side` stored under `index`, if it stored one.
///
/// ## Examples
///
/// ```gleam
/// store.rendezvous_message_digest(store, rendezvous, Opener, 0)
/// // -> Ok(None)
/// ```
pub fn rendezvous_message_digest(
  store: Store,
  rendezvous: Id(Rendezvous),
  side: Side,
  index: Int,
) -> Result(Option(BitArray), Error) {
  use rows <- result.try(query(
    store,
    sql.rendezvous_message_digest(
      rendezvous_id: id.to_bytes(rendezvous),
      side: side_code(side),
      message_index: index,
    ),
  ))

  rows
  |> list.map(fn(row) { row.digest })
  |> first
  |> Ok
}

/// Stores one message of `side`. The caller holds the transaction and has
/// checked the index and size bounds and that the index is free.
///
/// ## Examples
///
/// ```gleam
/// store.put_rendezvous_message(store, rendezvous, Opener, 0, digest, body)
/// // -> Ok(Nil)
/// ```
pub fn put_rendezvous_message(
  store: Store,
  rendezvous: Id(Rendezvous),
  side: Side,
  index: Int,
  digest: BitArray,
  body: BitArray,
) -> Result(Nil, Error) {
  write(
    store,
    sql.insert_rendezvous_message(
      rendezvous_id: id.to_bytes(rendezvous),
      side: side_code(side),
      message_index: index,
      digest:,
      body:,
    ),
  )
}

/// The messages `side` stored with an index greater than `after`, in index
/// order.
///
/// ## Examples
///
/// ```gleam
/// store.rendezvous_messages(store, rendezvous, Claimant, -1)
/// // -> Ok([])
/// ```
pub fn rendezvous_messages(
  store: Store,
  rendezvous: Id(Rendezvous),
  side: Side,
  after: Int,
) -> Result(List(RendezvousMessage), Error) {
  use rows <- result.try(query(
    store,
    sql.rendezvous_messages_after(
      rendezvous_id: id.to_bytes(rendezvous),
      side: side_code(side),
      after:,
    ),
  ))

  rows
  |> list.map(fn(row) {
    RendezvousMessage(index: row.message_index, body: row.body)
  })
  |> Ok
}

/// A slot's columns as a record, decoded as totally as wire bytes: an
/// identifier, a nameplate or a half-written claim that does not decode is
/// damage, never a slot.
fn rendezvous_record(
  rendezvous_id: BitArray,
  stored_nameplate: Int,
  grant_hash: BitArray,
  opener: #(BitArray, BitArray),
  claimant: #(Option(BitArray), Option(BitArray)),
  timing: #(Int, Int),
) -> Result(RendezvousRecord, Error) {
  let damaged = Corrupt("a rendezvous row does not decode")

  use rendezvous <- result.try(
    id.from_bytes(rendezvous_id) |> result.replace_error(damaged),
  )
  use plate <- result.try(
    nameplate.from_int(stored_nameplate) |> result.replace_error(damaged),
  )

  // The claimant's two hashes are written by one statement, so they are
  // both present or both absent.
  use claim <- result.try(case claimant {
    #(None, None) -> Ok(Unclaimed)
    #(Some(read_hash), Some(append_hash)) ->
      Ok(Claimed(read_hash:, append_hash:))
    #(Some(_), None) | #(None, Some(_)) -> Error(damaged)
  })

  Ok(RendezvousRecord(
    rendezvous:,
    nameplate: plate,
    grant_hash:,
    opener_read_hash: opener.0,
    opener_append_hash: opener.1,
    claim:,
    lifetime: timing.0,
    expires_at: Instant(timing.1),
  ))
}

/// The first decoded slot, or the damage that stopped its decoding.
fn first_record(
  rows: List(Result(RendezvousRecord, Error)),
) -> Result(Option(RendezvousRecord), Error) {
  case rows {
    [] -> Ok(None)
    [Ok(record), ..] -> Ok(Some(record))
    [Error(error), ..] -> Error(error)
  }
}

/// The column value of a side: 0 for the opener, 1 for the claimant.
fn side_code(side: Side) -> Int {
  case side {
    Opener -> 0
    Claimant -> 1
  }
}

// ----------------------------------------------------------- intro queues

/// The key documents an intro queue serves, if it has been given any. They
/// are decoded as strictly as from the wire; a stored document that does
/// not decode is damage.
///
/// ## Examples
///
/// ```gleam
/// store.intro_keys(store, queue)
/// // -> Ok(None)
/// ```
pub fn intro_keys(
  store: Store,
  queue: Id(Queue),
) -> Result(Option(IntroKeys), Error) {
  use rows <- result.try(query(
    store,
    sql.intro_keys(queue_id: id.to_bytes(queue)),
  ))

  // The queue identifier is the table's key, so there is at most one row.
  case rows {
    [] -> Ok(None)

    [row, ..] -> {
      use current <- result.try(stored_key(row.current_key))

      // No previous key is the ordinary state, outside a rotation.
      use previous <- result.try(case row.previous_key {
        None -> Ok(None)
        Some(bytes) -> result.map(stored_key(bytes), Some)
      })

      Ok(Some(IntroKeys(current:, previous:)))
    }
  }
}

fn stored_key(bytes: BitArray) -> Result(intro_key.IntroKey, Error) {
  intro_key.decode(bytes)
  |> result.replace_error(Corrupt("an intro key does not decode"))
}

/// Replaces an intro queue's key documents. They are one row, so one
/// statement replaces the whole set.
///
/// ## Examples
///
/// ```gleam
/// store.put_intro_keys(store, queue, IntroKeys(current:, previous: None))
/// // -> Ok(Nil)
/// ```
pub fn put_intro_keys(
  store: Store,
  queue: Id(Queue),
  keys: IntroKeys,
) -> Result(Nil, Error) {
  write(
    store,
    sql.put_intro_keys(
      queue_id: id.to_bytes(queue),
      current_key: intro_key.encode(keys.current),
      previous_key: option.map(keys.previous, intro_key.encode),
    ),
  )
}

/// The mailbox's intro state, or `None` if it has never held an intro
/// queue.
///
/// ## Examples
///
/// ```gleam
/// store.intro_state(store)
/// // -> Ok(None)
/// ```
pub fn intro_state(store: Store) -> Result(Option(IntroState), Error) {
  use rows <- result.try(query(store, sql.intro_state()))

  rows
  |> list.map(fn(row) {
    IntroState(
      mailbox_secret: secret.new(row.mailbox_secret),
      time_floor: Instant(row.time_floor),
    )
  })
  |> first
  |> Ok
}

/// Stores the mailbox's challenge secret, with no time floor. It only
/// inserts: the schema has room for one row, so a second secret is an error
/// and never a replacement, as is one that is not 32 bytes.
///
/// ## Examples
///
/// ```gleam
/// store.put_intro_state(store, secret.new(random(32)))
/// // -> Ok(Nil)
/// ```
pub fn put_intro_state(
  store: Store,
  mailbox_secret: Secret,
) -> Result(Nil, Error) {
  // The secret is exposed only to be bound as a parameter, which no error
  // message includes.
  write(
    store,
    sql.insert_intro_state(mailbox_secret: secret.expose(mailbox_secret)),
  )
}

/// The time intro admission reads: the clock, or the floor when the clock
/// is behind it. The challenge epochs and the hourly window must both use
/// it, because the rule that a window is longer than two epochs is about
/// one clock. Deadlines use the real clock, as everywhere else.
///
/// ## Examples
///
/// ```gleam
/// let state = IntroState(mailbox_secret:, time_floor: Instant(50))
/// assert store.intro_time(state, Instant(40)) == Instant(50)
/// ```
pub fn intro_time(state: IntroState, now: Instant) -> Instant {
  Instant(int.max(now.unix_seconds, state.time_floor.unix_seconds))
}

/// The admission row filed under `envelope`, if it is still in the window at
/// `at`, a reading of `intro_time`. A row outside the window is not
/// returned, whether or not it has been deleted.
///
/// ## Examples
///
/// ```gleam
/// store.intro_admission(store, queue, envelope, at)
/// // -> Ok(None)
/// ```
pub fn intro_admission(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
  at: Instant,
) -> Result(Option(IntroAdmission), Error) {
  use rows <- result.try(query(
    store,
    sql.intro_admission(
      queue_id: id.to_bytes(queue),
      envelope_id: id.to_bytes(envelope),
      cutoff: window_cutoff(at),
    ),
  ))

  rows
  |> list.map(fn(row) {
    IntroAdmission(digest: row.digest, deadline: Instant(row.deadline))
  })
  |> first
  |> Ok
}

/// How many appends the queue admitted inside the window at `at`, a reading
/// of `intro_time`. An admission in the future, left by a clock that has
/// since been set back, counts too.
///
/// ## Examples
///
/// ```gleam
/// store.intro_admissions(store, queue, at)
/// // -> Ok(0)
/// ```
pub fn intro_admissions(
  store: Store,
  queue: Id(Queue),
  at: Instant,
) -> Result(Int, Error) {
  use rows <- result.try(query(
    store,
    sql.intro_admissions_after(
      queue_id: id.to_bytes(queue),
      cutoff: window_cutoff(at),
    ),
  ))

  // A count always returns one row.
  case rows {
    [row] -> Ok(row.admitted)
    _ -> Error(Corrupt("an admission count returned no row"))
  }
}

/// How many unexpired envelopes the queue holds at `now`, by the clock. An
/// expired one does not count, swept or not.
///
/// ## Examples
///
/// ```gleam
/// store.pending_intro_requests(store, queue, now)
/// // -> Ok(0)
/// ```
pub fn pending_intro_requests(
  store: Store,
  queue: Id(Queue),
  now: Instant,
) -> Result(Int, Error) {
  use rows <- result.try(query(
    store,
    sql.pending_intro_requests(
      queue_id: id.to_bytes(queue),
      now: now.unix_seconds,
    ),
  ))

  // A count always returns one row.
  case rows {
    [row] -> Ok(row.pending)
    _ -> Error(Corrupt("a pending count returned no row"))
  }
}

/// Records that a request was admitted at `at`, a reading of `intro_time`.
/// The caller has purged first, because a row outside the window would
/// still hold the identifier.
///
/// ## Examples
///
/// ```gleam
/// store.put_intro_admission(store, queue, envelope, admission, at)
/// // -> Ok(Nil)
/// ```
pub fn put_intro_admission(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
  admission: IntroAdmission,
  at: Instant,
) -> Result(Nil, Error) {
  write(
    store,
    sql.insert_intro_admission(
      queue_id: id.to_bytes(queue),
      envelope_id: id.to_bytes(envelope),
      digest: admission.digest,
      deadline: admission.deadline.unix_seconds,
      admitted_at: at.unix_seconds,
    ),
  )
}

/// Deletes every admission row outside the window, in every queue, after
/// raising the time floor to the instant the newest of them left it. Each
/// admitted append runs this, so neither correctness nor the table's size
/// waits for the sweep, and the sweep runs it for queues nobody appends to.
///
/// ## Examples
///
/// ```gleam
/// store.purge_intro_admissions(store, now)
/// // -> Ok(Nil)
/// ```
pub fn purge_intro_admissions(
  store: Store,
  now: Instant,
) -> Result(Nil, Error) {
  use state <- result.try(intro_state(store))

  // A mailbox that never had an intro queue has no state and no rows.
  case state {
    None -> Ok(Nil)
    Some(state) -> purge_before(store, window_cutoff(intro_time(state, now)))
  }
}

/// Raises the floor over the rows at or before `cutoff` and deletes them.
/// Both are in the caller's transaction, so no crash can delete a row and
/// keep the old floor.
fn purge_before(store: Store, cutoff: Int) -> Result(Nil, Error) {
  use stale <- result.try(query(
    store,
    sql.newest_stale_intro_admission(cutoff:),
  ))

  // Nothing to delete means no floor to raise.
  case stale {
    [] -> Ok(Nil)

    [newest, ..] -> {
      use _ <- result.try(write(
        store,
        sql.raise_intro_floor(
          time_floor: newest.admitted_at + limits.intro_window_seconds,
        ),
      ))

      write(store, sql.delete_stale_intro_admissions(cutoff:))
    }
  }
}

/// The newest admission time that is outside the window at `at`.
fn window_cutoff(at: Instant) -> Int {
  at.unix_seconds - limits.intro_window_seconds
}

// ------------------------------------------------------------ maintenance

/// Deletes every envelope and every sealed blob whose deadline is before
/// `now`, releasing each queue's bytes, every tombstone past its deadline,
/// every rendezvous slot past its expiry with its messages, and every intro
/// admission outside its window, which the report does not count. Expired
/// envelopes leave no tombstone: the tombstone would carry the same
/// deadline, so it would already be worthless.
///
/// ## Examples
///
/// ```gleam
/// store.sweep(store, now)
/// // -> Ok(SweepReport(envelopes: 0, tombstones: 0, blobs: 0, rendezvous: 0))
/// ```
pub fn sweep(store: Store, now: Instant) -> Result(SweepReport, Error) {
  let cutoff = now.unix_seconds

  transaction(store, fn() {
    use expired <- result.try(query(store, sql.expired_per_queue(now: cutoff)))

    // Each queue gives back the bytes its expired envelopes held, before the
    // envelopes go.
    use _ <- result.try(
      list.try_each(expired, fn(entry) {
        write(
          store,
          sql.adjust_bytes(delta: -entry.bytes, queue_id: entry.queue_id),
        )
      }),
    )

    use _ <- result.try(write(store, sql.delete_expired_envelopes(now: cutoff)))
    use stale <- result.try(query(store, sql.stale_tombstones(now: cutoff)))
    use _ <- result.try(write(store, sql.delete_stale_tombstones(now: cutoff)))

    // Expired blobs give their bytes back the same way, so an invitation
    // nobody fetched costs its queue nothing once its deadline passes.
    use blobs <- result.try(query(
      store,
      sql.expired_blobs_per_queue(now: cutoff),
    ))
    use _ <- result.try(
      list.try_each(blobs, fn(entry) {
        write(
          store,
          sql.adjust_bytes(delta: -entry.bytes, queue_id: entry.queue_id),
        )
      }),
    )
    use _ <- result.try(write(store, sql.delete_expired_blobs(now: cutoff)))

    // Rendezvous slots charge no queue, so they go without any accounting;
    // their messages follow through the cascade (ADR-016).
    use rendezvous <- result.try(purge_expired_rendezvous(store, now))

    // Admission rows go by their own window, never with their envelope: the
    // row is what keeps the envelope's proof from being spent again.
    use _ <- result.try(purge_intro_admissions(store, now))

    Ok(SweepReport(
      envelopes: list.fold(expired, 0, fn(sum, entry) { sum + entry.envelopes }),
      tombstones: list.fold(stale, 0, fn(sum, row) { sum + row.stale }),
      blobs: list.fold(blobs, 0, fn(sum, entry) { sum + entry.blobs }),
      rendezvous:,
    ))
  })
}

/// Reads aggregate grant, queue, envelope, blob and tombstone counts as of `now`
/// without exposing any capability hash or identifier.
///
/// ## Examples
///
/// ```gleam
/// store.status(opened, Instant(1_700_000_000))
/// // -> Ok(StatusReport(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
/// ```
pub fn status(store: Store, now: Instant) -> Result(StatusReport, Error) {
  let Instant(unix_seconds) = now
  transaction(store, fn() {
    use grant_rows <- result.try(query(store, sql.grant_summary()))
    use queue_rows <- result.try(query(store, sql.queue_summary()))
    use envelope_rows <- result.try(query(
      store,
      sql.envelope_summary(now: unix_seconds),
    ))
    use blob_rows <- result.try(query(
      store,
      sql.blob_summary(now: unix_seconds),
    ))
    use tombstone_rows <- result.try(query(
      store,
      sql.live_tombstones(now: unix_seconds),
    ))

    // Aggregate queries always return one row; missing rows report Corrupt.
    case grant_rows, queue_rows, envelope_rows, blob_rows, tombstone_rows {
      [g], [q], [e], [b], [t] ->
        Ok(StatusReport(
          grants: g.grants,
          allowance_total: g.allowance_total,
          queues_used_total: g.queues_used_total,
          queues: q.queues,
          bytes_used: q.bytes_used,
          capacity_total: q.capacity_total,
          live_envelopes: e.envelopes,
          envelope_bytes: e.envelope_bytes,
          live_blobs: b.blobs,
          blob_bytes: b.blob_bytes,
          live_tombstones: t.tombstones,
        ))
      _, _, _, _, _ ->
        Error(Corrupt("summary query returned unexpected row count"))
    }
  })
}

// ---------------------------------------------------------------- helpers

/// Adds `delta` (negative to release) to the queue's byte count.
fn adjust_bytes(
  store: Store,
  queue: Id(Queue),
  delta: Int,
) -> Result(Nil, Error) {
  write(store, sql.adjust_bytes(delta:, queue_id: id.to_bytes(queue)))
}

fn first(rows: List(a)) -> Option(a) {
  case rows {
    [row, ..] -> Some(row)
    [] -> None
  }
}

/// Runs hand-written SQL with no parameters and no rows: a pragma, a
/// transaction boundary, or a whole migration, which may hold several
/// statements.
fn run(store: Store, statements: String) -> Result(Nil, Error) {
  sqlight.exec(statements, on: store.connection) |> result.map_error(Sql)
}

// ---------------------------------------------------------- the bridge
//
// A generated function in `mailbox/sql` returns its statement's text, its
// parameters as parrot's `dev.Param`, and, for a statement that returns rows,
// the decoder for them. `query` and `write` bind those parameters as sqlight
// values and run the statement, so values travel as bound parameters, never
// spliced into the SQL, and no request field can alter a statement.

/// Runs a generated statement and decodes every row it returns with the
/// decoder generated beside it.
fn query(
  store: Store,
  statement: #(String, List(Param), decode.Decoder(a)),
) -> Result(List(a), Error) {
  let #(text, parameters, decoder) = statement
  let arguments = list.map(parameters, bind)

  sqlight.query(text, on: store.connection, with: arguments, expecting: decoder)
  |> result.map_error(Sql)
}

/// Runs a generated statement for its effect.
fn write(
  store: Store,
  statement: #(String, List(Param)),
) -> Result(Nil, Error) {
  let #(text, parameters) = statement

  query(store, #(text, parameters, decode.success(Nil)))
  |> result.replace(Nil)
}

/// One generated parameter as the sqlight value it binds as.
///
/// Every table is `STRICT` over `INTEGER`, `TEXT` and `BLOB`, so sqlc types
/// each parameter as an integer, a string or a bit array, optional where
/// the column is nullable, and `mailbox/internal/sql_param` has exactly
/// those variants. A statement that needed any other kind would not compile,
/// so every parameter binds and this cannot fail.
fn bind(parameter: Param) -> sqlight.Value {
  case parameter {
    sql_param.ParamInt(value) -> sqlight.int(value)
    sql_param.ParamString(value) -> sqlight.text(value)
    sql_param.ParamBitArray(value) -> sqlight.blob(value)
    sql_param.ParamNullable(Some(inner)) -> bind(inner)
    sql_param.ParamNullable(None) -> sqlight.null()
  }
}

/// Reads one integer pragma, such as `user_version`. A pragma's name is
/// composed here, so it is the one read that does not come from
/// `mailbox/sql`.
fn pragma_int(store: Store, name: String) -> Result(Int, Error) {
  use rows <- result.try(
    query(store, #("PRAGMA " <> name, [], decode.at([0], decode.int))),
  )

  first_or_corrupt(rows, name)
}

/// Reads one text pragma, such as `journal_mode`.
fn pragma_text(store: Store, name: String) -> Result(String, Error) {
  use rows <- result.try(
    query(store, #("PRAGMA " <> name, [], decode.at([0], decode.string))),
  )

  first_or_corrupt(rows, name)
}

fn first_or_corrupt(rows: List(a), name: String) -> Result(a, Error) {
  case rows {
    [row, ..] -> Ok(row)
    [] -> Error(Corrupt("pragma " <> name <> " returned no row"))
  }
}
