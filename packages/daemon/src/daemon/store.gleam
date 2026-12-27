//// The daemon's durable state: one SQLite file, the typed statements that
//// read and write it, and `commit`, the only way a `Plan` becomes durable
//// (spec §8.1, §8.2, §8.3).
////
//// This module owns the schema, the durability pragmas and every statement
//// the daemon runs. Nothing above it writes SQL, and nothing below it knows
//// what a transition is. The shape follows `mailbox/store`: a connection
//// held by exactly one process (the engine), pragmas that make a commit
//// durable (a write-ahead log, `synchronous=FULL`, `fullfsync` because
//// macOS `fsync` does not flush the drive cache), and `user_version`
//// migrations that refuse a file written by a newer build.
////
//// ## Where the SQL text lives
////
//// None of the static SQL is written in this file (ADR-007). The schema is
//// the migration files under `packages/daemon/sql/`, one per version, which
//// `make gen-sql` embeds in the generated `daemon/schema`. Every statement
//// is a named query under `src/daemon/sql/`, which parrot turns into the
//// generated `daemon/sql`: one function per statement, returning its text,
//// its parameters typed by the columns they bind, and a decoder for its rows.
//// `query` and `write` are the bridge that binds those parameters as sqlight
//// values. What stays hand-written here is what is not a static statement:
//// the pragmas, `BEGIN IMMEDIATE`, `COMMIT` and `ROLLBACK`, and the runner
//// that applies each migration. After editing a `.sql` file, run `make
//// gen-sql`; `test/daemon/sql_drift_test.gleam` fails until it is run.
////
//// ## The commit is the gate
////
//// `commit` takes one `Commit`, a whole `Plan` together with the state
//// version it was computed from, and writes the new state blob and every
//// record in one `BEGIN IMMEDIATE` transaction. It returns a `Committed`,
//// an opaque value only this module constructs, and that value is the only
//// source of the effects the engine may act on. The delivery scheduler and
//// the fetchers never receive bytes from a plan; they read outbox and
//// processed rows back from this module, so "no send before commit" and "no
//// ack before commit" (spec §13.1) are consequences of where their bytes
//// come from and not of anyone remembering an order.
////
//// A state write checks the version it read. An `UPDATE ... WHERE version =
//// ?` that touches no row is a `Conflict`, the transaction rolls back and
//// nothing of the plan survives. The engine is a single writer, so a
//// conflict means a bug or a second process on the same file; the version is
//// the backstop spec §8.4 asks for.
////
//// ## Layout
////
//// `relationships` and `offers` keep the `core/snapshot` blob as the truth
//// and a few plain columns (phase, queue, inbox) so the shell can find work
//// without decoding every blob. `outbox` holds immutable ciphertext, and
//// `processed` the envelopes already handled, keyed by queue and envelope
//// with the digest they were handled under. `deliveries`, `sent_messages`
//// and `audit` are what the local API reads.
////
//// ## End-to-end retransmission
////
//// Schema version 2 adds the two halves of ADR-006. On the sending side an
//// outbox row carries `retransmits` (how many copies of its bytes were
//// committed before it) and `retransmit_at`, set from `retransmit.due_at`
//// when the mailbox's receipt is recorded and cleared when the peer's
//// receipt names the message or the row is replaced. A retransmit
//// (`Retransmitted`) is an `INSERT ... SELECT` from the replaced row, so the
//// copy's bytes, route and deadline come from the committed row and from
//// nowhere else. On the receiving side `fingerprints` maps a relationship's
//// ratchet-message digest to the message it carried, written with the
//// delivery and pruned once the message expires, which is all the bound it
//// needs: no honest sender retransmits past a message's expiry.
////
//// ## Secrets
////
//// The blobs hold identity keys, ratchet state and capabilities, and
//// `deliveries` and `audit` hold plaintext, as the owner ruled for the audit
//// log. All of it is protected by file permissions alone (see
//// `daemon/config`). Error values here name tables and statements and never
//// a bound value, so none of it can reach a log through an error.
////
//// ## The fault hook
////
//// `open_with` takes an optional `Faults` hook for a deterministic
//// simulation, and `open` is `open_with` without one. `transaction`
//// consults the hook once per transaction, through `faulted`: `Down` fails
//// before `BEGIN` and writes nothing, `AckLost` commits and then fails, and
//// both return the I/O error `injected` builds, which is what a failing disk
//// returns. The migrations run before the hook is attached. Without a hook,
//// which is every production store, `transaction` is `BEGIN IMMEDIATE`,
//// the body and `COMMIT`, as written.
////
//// ## Flow
////
//// 1. `open` configures the connection and migrates the schema.
//// 2. The `*_by_*` readers give the engine the state a transition starts
////    from, with its version.
//// 3. `commit` writes the transition's result through `apply` and
////    `put_record`.
//// 4. `due` and `record_send` are what the scheduler reads and updates after
////    a commit, and `unacked` and `mark_acked` what the fetchers do.
//// 5. `rendezvous_failures`, `reserve_rendezvous_guess` and
////    `release_rendezvous_guess` keep the count of spoken-code guesses per
////    rendezvous endpoint (schema 6, ADR-016): reserved before a guess can
////    be spent, released only on a verified success. It is the one piece
////    of rendezvous state a daemon stores.
//// 6. `intro_names`, `insert_intro_name` and `update_intro_names` keep the
////    published names, and `insert_intro_request`, `approve_intro_request`
////    and `end_intro_request` the requests sent to them (schema 7,
////    ADR-017). `approved_intro_ticket` is the only read of a ticket.

import core/capability
import core/crypto/suite.{type Suite}
import core/endpoint
import core/envelope.{type Padded}
import core/id.{
  type Blob, type Contact, type Envelope, type Id,
  type Invitation as InvitationKind, type Message as MessageKind, type Queue,
}
import core/intro_key
import core/intro_request
import core/invitation
import core/limits
import core/mailbox/codec
import core/mailbox/protocol
import core/name_record
import core/offer.{type Offer}
import core/plan.{type Effect, type EnvelopeRef, type Plan, type Record}
import core/relationship.{type Relationship}
import core/retransmit.{type Retransmission, type Unreceipted}
import core/route.{type Inbox, type Route}
import core/secret
import core/snapshot
import core/time.{type Instant, Instant}
import daemon/internal/sql_param.{type Param}
import daemon/intro
import daemon/intro_send
import daemon/schema
import daemon/sql
import gleam/bool
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import sqlight

/// The schema version this build writes and understands: the number of
/// migration files under `packages/daemon/sql/`, as `daemon/schema` embeds
/// them.
pub const schema_version = schema.version

/// How long SQLite waits on a locked database before giving up. Only an
/// outside process can contend with the engine, so this is a courtesy.
pub const busy_timeout_ms = 5000

/// An open daemon database. The suite is held only to rebuild typed values
/// from snapshot blobs.
pub opaque type Store {
  Store(connection: sqlight.Connection, suite: Suite, faults: Option(Faults))
}

/// What a fault hook makes of one transaction. Only a simulation sets a
/// hook; a production store runs every transaction as written.
pub type Fate {
  /// Run the transaction as written.
  Proceed

  /// Fail before `BEGIN`: nothing is written and the caller gets an error,
  /// as when the database cannot be reached.
  Down

  /// Run and commit the transaction, then return an error, as when the
  /// commit reached the disk but its acknowledgement did not reach the
  /// caller. The caller cannot tell this from `Down`.
  AckLost
}

/// A fault hook, consulted once per transaction after the store is open.
/// SQLite transactions are atomic, so there is no torn mode to offer.
pub type Faults =
  fn() -> Fate

/// Why a storage operation failed.
pub type Error {
  /// SQLite reported an error. Messages name tables and statements, never
  /// bound values.
  Sql(error: sqlight.Error)

  /// The file was written by a newer build than this one.
  FutureSchema(found: Int, supported: Int)

  /// A stored relationship or offer was written by an older release, whose
  /// identities this one cannot verify (ADR-021). The row is not damaged,
  /// and no migration can carry it over: the contacts must pair again.
  OlderState

  /// A stored value does not decode as what its column promises, or a
  /// commit was asked to write something its rows cannot hold.
  Corrupt(detail: String)

  /// A state write found the version it read already replaced. The whole
  /// commit rolled back.
  Conflict
}

/// The durability settings in effect, as SQLite reports them.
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

/// A relationship as stored: the operator's label for it, and the version
/// the next write must name.
pub type ContactRecord {
  ContactRecord(
    /// The row's version, incremented by every state write.
    version: Int,
    /// The operator's label for the peer, unverified.
    description: String,
    /// The decoded relationship.
    relationship: Relationship,
  )
}

/// An offer as stored.
pub type OfferRecord {
  OfferRecord(
    /// The row's version, incremented by every state write.
    version: Int,
    /// The operator's label for the invitation.
    description: String,
    /// The decoded offer.
    offer: Offer,
  )
}

/// One transition's result, in the shape each caller produces. Each variant
/// carries exactly what its write needs, so a plan with outbox rows cannot be
/// committed without the relationship that owns them.
pub type Commit {
  /// An envelope the core refused or ignored: only the `Processed` row, so
  /// the mailbox can be acknowledged.
  Dropped(ref: EnvelopeRef)

  /// A new relationship the operator started by accepting an invitation.
  Started(plan: Plan(Relationship), description: String)

  /// A transition of an existing relationship, computed from `version`.
  Revised(plan: Plan(Relationship), version: Int)

  /// A send under a caller's idempotency key (ADR-011): `Revised`, and the
  /// key remembered with the message it produced in the same transaction,
  /// so a retry that finds the key finds a message that is committed.
  KeyedSend(plan: Plan(Relationship), version: Int, key: SendKey)

  /// An approved intro request redeemed (ADR-017): `Started` under the name
  /// the approval stored, and the request ended as redeemed with that
  /// contact, in one transaction. A relationship that a request produced
  /// therefore never exists beside a request that says otherwise, whenever
  /// the daemon stops.
  IntroRedeemed(
    plan: Plan(Relationship),
    description: String,
    request: Id(intro.Request),
  )

  /// An invitation consumed: the offer is replaced and the relationship it
  /// produced is inserted, atomically, under the offer's label. If a request
  /// to a published name owns the offer, it ends as connected in the same
  /// transaction (ADR-017).
  Redeemed(
    offer: Offer,
    offer_version: Int,
    description: String,
    plan: Plan(Relationship),
  )

  /// A new offer the operator created. It must hold its stock, because the
  /// row keeps the invitation file and the inbox. An offer plan carries no
  /// records, only the queue to create.
  OfferStarted(plan: Plan(Offer), description: String)

  /// A transition of an existing offer, computed from `version`.
  OfferRevised(offer: Offer, version: Int)

  /// A stored row sent again: a copy of its bytes under a fresh envelope,
  /// queued, and the replaced row's schedule ended. The commit fails with
  /// `Conflict` if the replaced row's schedule already ended.
  Retransmitted(retransmission: Retransmission)

  /// A stored row that will not be sent again; its schedule ends.
  RetransmitStopped(envelope: Id(Envelope))

  /// An envelope that failed to process `attempts` times, set aside
  /// (ADR-010): its `Processed` row is written as dropped, so the fetcher
  /// acknowledges it, and an incident tells the operator. Nothing else
  /// changes, so its sender's retransmit can still be processed fresh.
  Quarantined(ref: EnvelopeRef, contact: Option(Id(Contact)), attempts: Int)
}

/// Proof that a `Commit` is durable, and the effects the engine may now
/// act on. Only `commit` builds one.
pub opaque type Committed {
  Committed(effects: List(Effect))
}

/// What the mailbox's receipt for an outbox row says, as the scheduler
/// reports it.
pub type SendOutcome {
  /// The mailbox stored the envelope. The bytes are the encoded response,
  /// kept as evidence (spec §6.4).
  Stored(receipt: BitArray)

  /// The mailbox refused for a reason a retry will not change.
  Rejected

  /// A transient failure; try again at this instant, this being the
  /// `attempts`th.
  Retry(attempts: Int, next_attempt_at: Instant)
}

/// An outbox row the scheduler may send.
pub type OutboxRow {
  OutboxRow(
    /// The identifier the mailbox deduplicates retries by.
    envelope: Id(Envelope),
    /// Where to send it.
    route: Route,
    /// The committed ciphertext, resent byte for byte.
    padded: Padded,
    /// After this instant the mailbox may discard it, and so do we.
    deadline: Instant,
    /// How many sends have already failed.
    attempts: Int,
  )
}

/// A stored row due to be sent again, with the relationship that sent it.
pub type DueRetransmit {
  DueRetransmit(contact: Id(Contact), row: Unreceipted)
}

/// Where an outbound message stands (spec §7.2).
pub type SentState {
  LocallyQueued
  StoredByMailbox
  ReceivedByPeer
  Failed
}

/// An inbound message stored for the agent.
pub type DeliveryRecord {
  DeliveryRecord(
    message: Id(MessageKind),
    contact: Id(Contact),
    content_type: String,
    payload: secret.Secret,
    in_reply_to: Option(Id(MessageKind)),
    received_at: Instant,
  )
}

/// Which way an audited message went.
pub type Direction {
  Inbound
  Outbound
}

/// One plaintext audit entry.
pub type AuditRecord {
  AuditRecord(
    contact: Id(Contact),
    direction: Direction,
    message: Id(MessageKind),
    content_type: String,
    payload: secret.Secret,
    at: Instant,
  )
}

/// Why the daemon set an inbound envelope aside without delivering it
/// (ADR-010). Both are written for the operator, never for the agent.
pub type IncidentKind {
  /// An authenticated peer sent an application message under an identifier
  /// it had already used on the relationship. The session advanced past
  /// it; nothing was delivered.
  RepeatedMessageId

  /// An envelope failed to process `limits.max_process_attempts` times and
  /// was dropped and acknowledged so the queue behind it could move.
  QuarantinedEnvelope
}

/// One incident as the operator reads it: identifiers, a count and a time,
/// never a payload.
pub type IncidentRecord {
  IncidentRecord(
    /// What happened.
    kind: IncidentKind,
    /// The queue the envelope came from.
    queue: Id(Queue),
    /// The envelope.
    envelope: Id(Envelope),
    /// The relationship that owns the queue, when one does.
    contact: Option(Id(Contact)),
    /// The repeated message identifier, for a `RepeatedMessageId`.
    message: Option(Id(MessageKind)),
    /// How many times the envelope was handed to the core, when counted.
    attempts: Option(Int),
    /// When it was recorded.
    at: Instant,
  )
}

/// A caller's idempotency key for one send on one relationship, with what
/// it produced (ADR-011).
pub type SendKey {
  SendKey(
    /// The caller's key, 1 to `limits.max_send_key_bytes` bytes.
    key: String,
    /// The message the first send under the key queued.
    message: Id(MessageKind),
    /// SHA-256 over the request the key named (content type, payload and
    /// reply target), so a reuse of the key for another message is told
    /// apart from a retry.
    digest: BitArray,
  )
}

/// What `invitation_file` found.
pub type InvitationFile {
  /// The offer is open: the file may be handed out.
  FileReady(bytes: BitArray)

  /// The offer's queue is still being created.
  FileNotYet

  /// The offer is consumed or expired, or there is none.
  FileGone
}

/// One spoken-code guess reserved against the durable cap (ADR-016): the
/// row `reserve_rendezvous_guess` inserted. Only this module builds one,
/// so `release_rendezvous_guess` can delete only a row a reservation made,
/// never another run's.
pub opaque type Reservation {
  Reservation(seq: Int)
}

/// One intro request as stored (ADR-017), without its ticket. Only
/// `approved_intro_ticket` reads that.
pub type IntroRecord {
  IntroRecord(
    /// The identifier this daemon drew for it.
    request: Id(intro.Request),
    /// The name it was sent to.
    name: name_record.Name,
    /// Where it stands, with the requester's deadline.
    model: intro_request.Model,
    /// The latest deadline of any copy of it that was timely when it came.
    /// Its locator is kept until then, so each of those copies is
    /// recognised for as long as it could still be accepted.
    keep_until: Instant,
    /// When this daemon stored it.
    received_at: Instant,
    /// The requester's own words, until the request ends. Any bytes, and a
    /// `Secret` so that they print nowhere but the operator's list.
    description: Option(secret.Secret),
    /// What the contact is called, once approved. Never the requester's
    /// text.
    contact_description: Option(String),
    /// The contact's inbound budget, once approved.
    budget: Option(Int),
    /// The relationship, once redeemed.
    contact: Option(Id(Contact)),
  )
}

/// The local choices an approval stores before anything is contacted.
pub type IntroChoices {
  IntroChoices(
    /// What the contact will be called.
    description: String,
    /// The inbound messages it may deliver.
    budget: Int,
  )
}

/// One request this daemon sends (ADR-017), without its ticket, its
/// description or its sealed bytes. Only `intro_send_parts` reads the first
/// two, and only `intro_send_sealed` the third.
pub type SendRecord {
  SendRecord(
    /// The identifier this daemon drew for it.
    request: Id(intro_send.Outgoing),
    /// The invitation its ticket is for, which is also its offer's.
    invitation: Id(InvitationKind),
    /// The name it is sent to.
    name: name_record.Name,
    /// The record that was accepted for the name in the commit that made
    /// the request. It is sealed and sent by this record alone, whatever
    /// the pin becomes.
    record: name_record.Record,
    /// Who vouched for that record.
    vouched_by: name_record.VouchedBy,
    /// Where it stands, with its deadline.
    model: intro_send.Model,
    /// When it was committed.
    created_at: Instant,
    /// What its contact is called, or will be.
    contact_name: String,
    /// How many proofs of work have been started for it.
    proofs: Int,
    /// Why it has not been delivered yet, if an attempt has failed.
    trouble: Option(intro_send.Trouble),
    /// The contact, once connected.
    contact: Option(Id(Contact)),
    /// The digest of its arguments, if it has an idempotency key.
    digest: Option(BitArray),
  )
}

/// Everything `start_intro_send` writes.
pub type SendStart {
  SendStart(
    /// The identifier drawn for the request.
    request: Id(intro_send.Outgoing),
    /// The offer behind its ticket. Its invitation's deadline is the
    /// request's.
    offer: Plan(Offer),
    /// The pin the request was decided by.
    pin: SendPin,
    /// What the contact will be called.
    contact_name: String,
    /// The ticket's text.
    ticket: secret.Secret,
    /// What the named party will be shown.
    description: secret.Secret,
    /// The operator's idempotency key and the digest of its arguments.
    key: Option(#(String, BitArray)),
  )
}

/// The pin that decided a request.
pub type SendPin {
  /// The record had not changed. Nothing is written, and this must still be
  /// the stored pin.
  KeepPin(pin: name_record.Pin)

  /// The pin to write, and the one it may replace.
  WritePin(write: name_record.PinWrite)
}

/// What `start_intro_send` did. Only the first wrote anything.
pub type SendStarted {
  /// The pin, the offer and the request are committed. These are the
  /// offer's effects.
  SendCommitted(record: SendRecord, effects: List(Effect))

  /// The stored pin is not the one that decided the request.
  PinMoved

  /// The idempotency key has been used, for this request.
  KeyUsed(record: SendRecord)

  /// There was no key, and a request to this name has not reached its
  /// deadline.
  NameBusy
}

/// What a preparing request needs to store its invitation and to be
/// sealed.
pub type SendParts {
  SendParts(
    /// The ticket's text.
    ticket: secret.Secret,
    /// What the named party will be shown.
    description: secret.Secret,
    /// The invitation file that the ticket opens.
    file: secret.Secret,
    /// The offer's inbox, whose admin capability pays for the blob.
    inbox: Inbox,
  )
}

/// What `reserve_rendezvous_guess` decided.
pub type Guess {
  /// A row was inserted and counts from now until it is released or leaves
  /// the window.
  Reserved(reservation: Reservation)

  /// `limits.max_rendezvous_failures` rows already fall inside the window
  /// at that endpoint, so nothing was inserted and the guess must not be
  /// spent.
  CapReached
}

// -------------------------------------------------------------- lifecycle

/// Opens (creating if absent) the database at `path`, applies the durability
/// pragmas and migrates the schema to `schema_version`. The file is created
/// `0600` by the caller before this runs; SQLite gives its `-wal` and `-shm`
/// files the same mode.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(store) = store.open("/var/lib/pondline/daemon.db", suite)
/// store.close(store)
/// // -> Ok(Nil)
/// ```
pub fn open(path: String, suite: Suite) -> Result(Store, Error) {
  open_with(path, suite, None)
}

/// `open`, with a fault hook that every transaction after the migrations
/// consults. `None` is `open`. The migrations run without it, so a hook
/// cannot fail the open itself; a simulation that wants a store that will
/// not open points `path` somewhere unusable instead.
///
/// ## Examples
///
/// ```gleam
/// store.open_with("file:d1?mode=memory&cache=shared", suite, None)
/// // -> Ok(store)
/// ```
pub fn open_with(
  path: String,
  suite: Suite,
  faults: Option(Faults),
) -> Result(Store, Error) {
  use connection <- result.try(sqlight.open(path) |> result.map_error(Sql))
  let store = Store(connection:, suite:, faults: None)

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

/// Refuses a database whose contacts or pending offers an older release
/// wrote. A daemon asks before it starts: running on such a database, it
/// could pair anew but would answer every request about an old contact with
/// a storage error. Any other bad row is left for the read that needs it.
///
/// ## Examples
///
/// ```gleam
/// store.refuse_older_state(store)
/// // -> Error(OlderState)
/// ```
pub fn refuse_older_state(store: Store) -> Result(Nil, Error) {
  // Every offer that could still be redeemed has a deadline before the
  // largest integer SQLite holds.
  let pending = expirable_offers(store, Instant(9_223_372_036_854_775_807))

  // Either table is enough to refuse: a pending offer carries the same
  // identities a contact does.
  case contacts(store), pending {
    Error(OlderState), _ | _, Error(OlderState) -> Error(OlderState)
    _, _ -> Ok(Nil)
  }
}

/// What `file_age` found in a database file it has not opened as a store.
pub type FileAge {
  /// Some contact or pending offer was written by an older release, whose
  /// snapshots this one cannot read. The daemon must not start on it.
  OlderRelease

  /// No row is from an older release: the file is this release's, is empty,
  /// or does not exist yet. A newer schema is `open`'s to refuse.
  NotOlder
}

/// Finds whether a database file holds contacts or pending offers that an
/// older release wrote, before anything changes it. `refuse_older_state` asks the
/// same of an open store, but `open` migrates first, and a file migrated
/// past the schema of the release that wrote it can no longer be opened by
/// that release. An operator who is refused should still be able to go back
/// to it and keep their contacts, so a daemon asks this before it opens.
///
/// The connection is a plain one, with no pragmas and no migration, and it
/// changes nothing in a file that exists (SQLite creates an empty one that
/// does not). Both tables have held their snapshots in a `blob` column
/// since the first schema, so one query serves every release. A file that
/// does not exist yet, or has no schema, has nothing to refuse.
///
/// ## Examples
///
/// ```gleam
/// store.file_age("/var/lib/pondline/daemon.db")
/// // -> Ok(OlderRelease)
/// ```
pub fn file_age(path: String) -> Result(FileAge, Error) {
  use connection <- result.try(sqlight.open(path) |> result.map_error(Sql))
  let checked = older_rows(connection)
  let closed = sqlight.close(connection) |> result.map_error(Sql)

  // The connection is closed whatever the rows say.
  use heads <- result.try(checked)
  use Nil <- result.try(closed)

  // One old row is enough: the release that wrote it wrote them all.
  case list.any(heads, snapshot.is_older) {
    True -> Ok(OlderRelease)
    False -> Ok(NotOlder)
  }
}

/// The first bytes of every stored snapshot, enough for `snapshot.is_older`,
/// or none for a file with no schema yet.
fn older_rows(connection: sqlight.Connection) -> Result(List(BitArray), Error) {
  use versions <- result.try(
    sqlight.query(
      "PRAGMA user_version",
      on: connection,
      with: [],
      expecting: decode.at([0], decode.int),
    )
    |> result.map_error(Sql),
  )

  // Version 0 is a new or empty file, which has neither table.
  case versions {
    [0] | [] -> Ok([])

    _ ->
      sqlight.query(
        "SELECT substr(blob, 1, 8) FROM relationships
         UNION ALL SELECT substr(blob, 1, 8) FROM offers",
        on: connection,
        with: [],
        expecting: decode.at([0], decode.bit_array),
      )
      |> result.map_error(Sql)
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

/// Reads the durability settings back from SQLite, so a test can see what
/// is in effect rather than what was requested.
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

/// Applies the durability pragmas, one statement each, because SQLite
/// reports a bad one by name and `exec` stops at the first failure.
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
/// `user_version` in the same transaction as the schema it describes.
fn apply_migrations(
  store: Store,
  pending: List(String),
  from: Int,
) -> Result(Nil, Error) {
  // The empty list is a file at the current version.
  case pending {
    [] -> Ok(Nil)

    [statements, ..rest] -> {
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
/// store.transaction(store, fn() { store.meta_put(store, "k", <<1>>) })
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
/// real unreachable or failing disk looks like to the caller.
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

// ---------------------------------------------------------------- commit

/// Writes one transition's result in one transaction and returns proof that
/// it is durable. Nothing of a failed commit survives: the state blob, the
/// outbox rows and the processed record roll back together.
///
/// ## Examples
///
/// ```gleam
/// store.commit(store, now, store.Dropped(ref))
/// // -> Ok(committed)
/// ```
pub fn commit(
  store: Store,
  now: Instant,
  change: Commit,
) -> Result(Committed, Error) {
  transaction(store, fn() { apply(store, now, change) })
}

/// The effects a commit's plan asked for, now that it is durable.
///
/// ## Examples
///
/// ```gleam
/// store.effects(committed)
/// // -> [plan.Transmit]
/// ```
pub fn effects(committed: Committed) -> List(Effect) {
  committed.effects
}

/// Runs one `Commit` inside the caller's transaction.
fn apply(
  store: Store,
  now: Instant,
  change: Commit,
) -> Result(Committed, Error) {
  // Each variant writes its state, then its records, and the effects come
  // only from the plan that was written.
  case change {
    Dropped(ref:) -> {
      use _ <- result.try(put_record(store, now, None, plan.dropped(ref)))
      Ok(Committed(effects: []))
    }

    Started(plan:, description:) -> {
      use _ <- result.try(insert_relationship(store, plan.state, description))
      settle(store, now, plan)
    }

    Revised(plan:, version:) -> {
      use _ <- result.try(update_relationship(store, plan.state, version))
      settle(store, now, plan)
    }

    KeyedSend(plan:, version:, key:) -> {
      use _ <- result.try(update_relationship(store, plan.state, version))
      use committed <- result.try(settle(store, now, plan))
      use _ <- result.try(put_send_key(store, now, plan.state.contact, key))

      Ok(committed)
    }

    IntroRedeemed(plan:, description:, request:) -> {
      use _ <- result.try(insert_relationship(store, plan.state, description))
      use _ <- result.try(write_intro_end(
        store,
        request,
        intro_request.Redeemed,
        Some(plan.state.contact),
      ))

      settle(store, now, plan)
    }

    // An offer made for a published name is connected to its request here,
    // so the contact and the request can never disagree. Any other offer
    // has no request, and then this changes nothing.
    Redeemed(offer:, offer_version:, description:, plan:) -> {
      use _ <- result.try(update_offer(store, offer, offer_version))
      use _ <- result.try(insert_relationship(store, plan.state, description))
      use _ <- result.try(write(
        store,
        sql.connect_intro_send(
          contact: Some(id.to_bytes(plan.state.contact)),
          invitation: id.to_bytes(offer.id),
        ),
      ))

      settle(store, now, plan)
    }

    OfferStarted(plan:, description:) -> {
      use _ <- result.try(insert_offer(store, plan.state, description))
      Ok(Committed(effects: plan.effects))
    }

    OfferRevised(offer:, version:) -> {
      use _ <- result.try(update_offer(store, offer, version))
      Ok(Committed(effects: []))
    }

    Retransmitted(retransmission:) -> {
      use _ <- result.try(copy_row(store, now, retransmission))
      Ok(Committed(effects: [plan.Transmit]))
    }

    RetransmitStopped(envelope:) -> {
      use _ <- result.try(end_schedule(store, envelope))
      Ok(Committed(effects: []))
    }

    Quarantined(ref:, contact:, attempts:) -> {
      use _ <- result.try(put_record(store, now, None, plan.dropped(ref)))
      use _ <- result.try(write(
        store,
        sql.insert_incident(
          kind: incident_kind_name(QuarantinedEnvelope),
          queue: id.to_bytes(ref.queue),
          envelope: id.to_bytes(ref.envelope),
          contact: option.map(contact, id.to_bytes),
          message_id: None,
          attempts: Some(attempts),
          at: now.unix_seconds,
        ),
      ))

      Ok(Committed(effects: []))
    }
  }
}

/// Commits a retransmit: the replaced row's bytes, route, deadline, kind
/// and message are copied under the fresh envelope, due at once, and the
/// replaced row's schedule ends. Copying in SQL is what keeps a retransmit
/// to the committed ciphertext: no bytes enter from outside the store. A
/// replaced row whose schedule already ended copies nothing, which is a
/// `Conflict`: something settled it since it was read.
fn copy_row(
  store: Store,
  now: Instant,
  retransmission: Retransmission,
) -> Result(Nil, Error) {
  use rows <- result.try(query(
    store,
    sql.copy_for_retransmit(
      fresh: id.to_bytes(retransmission.envelope),
      now: now.unix_seconds,
      retransmits: retransmission.retransmits,
      replaces: id.to_bytes(retransmission.replaces),
    ),
  ))
  use _ <- result.try(one_row_or_conflict(rows))

  end_schedule(store, retransmission.replaces)
}

/// Ends one row's retransmit schedule.
fn end_schedule(store: Store, envelope: Id(Envelope)) -> Result(Nil, Error) {
  write(store, sql.end_schedule(envelope: id.to_bytes(envelope)))
}

/// Writes a relationship plan's records, in order, under its contact.
fn settle(
  store: Store,
  now: Instant,
  plan: Plan(Relationship),
) -> Result(Committed, Error) {
  let contact = Some(plan.state.contact)

  use _ <- result.try(
    list.try_each(plan.records, fn(record) {
      put_record(store, now, contact, record)
    }),
  )

  Ok(Committed(effects: plan.effects))
}

/// Remembers a send's key, after dropping the keys whose window passed, so
/// the table holds at most the keys of `limits.send_key_seconds` of sends.
fn put_send_key(
  store: Store,
  now: Instant,
  contact: Id(Contact),
  key: SendKey,
) -> Result(Nil, Error) {
  use _ <- result.try(write(store, sql.prune_send_keys(now: now.unix_seconds)))

  write(
    store,
    sql.put_send_key(
      contact: id.to_bytes(contact),
      key: key.key,
      message_id: id.to_bytes(key.message),
      digest: key.digest,
      expires_at: now.unix_seconds + limits.send_key_seconds,
    ),
  )
}

/// Inserts a new relationship at version 1.
fn insert_relationship(
  store: Store,
  relationship: Relationship,
  description: String,
) -> Result(Nil, Error) {
  // A joiner names the invitation it redeems, which is what makes a retried
  // accept find it (ADR-011); a relationship an offer produced names none.
  let invitation = case relationship.phase {
    relationship.Joining(invitation:, ..) -> Some(id.to_bytes(invitation.id))

    relationship.AwaitingAccept(_)
    | relationship.PendingApproval(_)
    | relationship.Active(_)
    | relationship.Closed(_) -> None
  }

  write(
    store,
    sql.insert_relationship(
      contact: id.to_bytes(relationship.contact),
      phase: relationship_phase(relationship),
      description:,
      inbox_queue: id.to_bytes(relationship.inbox.queue),
      inbox: route.encode_inbox(relationship.inbox),
      blob: secret.expose(snapshot.encode_relationship(relationship)),
      invitation:,
    ),
  )
}

/// Replaces a relationship's state if its version is still the one the
/// transition read.
fn update_relationship(
  store: Store,
  relationship: Relationship,
  version: Int,
) -> Result(Nil, Error) {
  use rows <- result.try(query(
    store,
    sql.update_relationship(
      phase: relationship_phase(relationship),
      blob: secret.expose(snapshot.encode_relationship(relationship)),
      contact: id.to_bytes(relationship.contact),
      version:,
    ),
  ))

  one_row_or_conflict(rows)
}

/// Inserts a new offer at version 1, keeping its invitation file and inbox,
/// which are readable only while it holds its stock.
fn insert_offer(
  store: Store,
  offer: Offer,
  description: String,
) -> Result(Nil, Error) {
  // The file and the inbox exist only in the phases that hold the stock; an
  // offer that has already lost it has nothing to export or fetch.
  case offer.phase {
    offer.Provisioning(stock) | offer.Open(stock) ->
      write(
        store,
        sql.insert_offer(
          invitation: id.to_bytes(offer.id),
          phase: offer_phase(offer),
          description:,
          deadline: stock.invitation.expires_at.unix_seconds,
          inbox_queue: id.to_bytes(stock.inbox.queue),
          inbox: route.encode_inbox(stock.inbox),
          blob: secret.expose(snapshot.encode_offer(offer)),
          file: secret.expose(invitation.encode(stock.invitation)),
        ),
      )

    offer.Consumed(..) | offer.Expired ->
      Error(Corrupt("a new offer must hold its prekey stock"))
  }
}

/// Replaces an offer's state if its version is still the one read.
fn update_offer(
  store: Store,
  offer: Offer,
  version: Int,
) -> Result(Nil, Error) {
  use rows <- result.try(query(
    store,
    sql.update_offer(
      phase: offer_phase(offer),
      blob: secret.expose(snapshot.encode_offer(offer)),
      invitation: id.to_bytes(offer.id),
      version:,
    ),
  ))

  one_row_or_conflict(rows)
}

/// A state write that touched no row lost a race. The rows are whatever the
/// statement's `RETURNING` clause gave back; only their number matters.
fn one_row_or_conflict(rows: List(a)) -> Result(Nil, Error) {
  case rows {
    [_] -> Ok(Nil)
    [] | [_, ..] -> Error(Conflict)
  }
}

/// Writes one record. Records that belong to a relationship need its
/// contact, which every relationship plan supplies; a `Processed` row needs
/// none.
fn put_record(
  store: Store,
  now: Instant,
  owner: Option(Id(Contact)),
  record: Record,
) -> Result(Nil, Error) {
  // The record's own variant says which table it lands in.
  case record, owner {
    // An envelope that is settled has no more attempts to count, so its
    // count goes in the same transaction and the table holds only
    // envelopes still in doubt.
    plan.Processed(queue:, envelope:, digest:, outcome:), _ -> {
      let queue = id.to_bytes(queue)
      let envelope = id.to_bytes(envelope)

      use _ <- result.try(write(
        store,
        sql.put_processed(
          queue:,
          envelope:,
          digest:,
          outcome: outcome_name(outcome),
        ),
      ))

      write(store, sql.clear_attempts(queue:, envelope:))
    }

    plan.Outbound(envelope:, route:, padded:, retention_deadline:, kind:),
      Some(contact)
    ->
      put_outbound(
        store,
        now,
        contact,
        envelope,
        route,
        padded,
        kind,
        retention_deadline,
      )

    plan.Delivered(
      message:,
      contact:,
      content_type:,
      payload:,
      in_reply_to:,
      status:,
      at:,
    ),
      _
    ->
      // A plain `INSERT`: `UNIQUE (contact, message_id)` makes a second
      // delivery of the same message fail the commit and roll it back. The
      // core delivers each message once, so a duplicate means the state and
      // the store have diverged, and `OR IGNORE` would hide exactly that by
      // keeping the first row.
      write(
        store,
        sql.insert_delivery(
          contact: id.to_bytes(contact),
          message_id: id.to_bytes(message),
          content_type:,
          payload: secret.expose(payload),
          in_reply_to: option.map(in_reply_to, id.to_bytes),
          status: delivery_status(status),
          received_at: at.unix_seconds,
        ),
      )

    plan.Released(contact:, messages:), _ ->
      list.try_each(messages, fn(message) {
        write(
          store,
          sql.release_delivery(
            contact: id.to_bytes(contact),
            message_id: id.to_bytes(message),
          ),
        )
      })

    // The receipt also ends the retransmit schedule of every row that
    // carries the message; a regenerated receipt for a message already
    // received changes nothing.
    plan.PeerReceived(contact:, messages:), _ ->
      list.try_each(messages, fn(message) {
        let contact = id.to_bytes(contact)
        let message_id = id.to_bytes(message)

        use _ <- result.try(write(
          store,
          sql.mark_received_by_peer(contact:, message_id:),
        ))

        // `outbox.message_id` is nullable, so sqlc makes the parameter
        // optional; a receipt always names its message.
        write(
          store,
          sql.end_message_schedules(contact:, message_id: Some(message_id)),
        )
      })

    // A fingerprint replaces the one with the same digest, which is how a
    // regenerated receipt counts. Expired fingerprints are pruned in the
    // same transaction, so the table holds only messages still alive.
    plan.Remembered(contact:, fingerprint:), _ -> {
      use _ <- result.try(write(
        store,
        sql.put_fingerprint(
          contact: id.to_bytes(contact),
          digest: fingerprint.digest,
          message_id: id.to_bytes(fingerprint.message),
          expires_at: fingerprint.expires_at.unix_seconds,
          receipts: fingerprint.receipts,
        ),
      ))

      write(store, sql.prune_fingerprints(now: now.unix_seconds))
    }

    plan.Audit(direction:, contact:, message:, content_type:, payload:, at:), _
    ->
      write(
        store,
        sql.insert_audit(
          contact: id.to_bytes(contact),
          direction: direction_name(direction),
          message_id: id.to_bytes(message),
          content_type:,
          payload: secret.expose(payload),
          at: at.unix_seconds,
        ),
      )

    // The core ignored a repeated identifier; the operator hears of it.
    plan.RepeatedMessage(contact:, message:, queue:, envelope:), _ ->
      write(
        store,
        sql.insert_incident(
          kind: incident_kind_name(RepeatedMessageId),
          queue: id.to_bytes(queue),
          envelope: id.to_bytes(envelope),
          contact: Some(id.to_bytes(contact)),
          message_id: Some(id.to_bytes(message)),
          attempts: None,
          at: now.unix_seconds,
        ),
      )

    plan.Outbound(..), None ->
      Error(Corrupt("an outbox row needs the relationship that owns it"))
  }
}

/// Inserts an outbox row, due at once, and for an application message the
/// `sent_messages` row that `status` reads.
fn put_outbound(
  store: Store,
  now: Instant,
  contact: Id(Contact),
  envelope: Id(Envelope),
  target: Route,
  padded: Padded,
  kind: plan.OutboundKind,
  deadline: Instant,
) -> Result(Nil, Error) {
  let #(kind_name, message) = outbound_kind(kind)

  use _ <- result.try(write(
    store,
    sql.insert_outbound(
      envelope: id.to_bytes(envelope),
      contact: id.to_bytes(contact),
      kind: kind_name,
      message_id: option.map(message, id.to_bytes),
      route: route.encode(target),
      padded: envelope.to_wire(padded),
      deadline: deadline.unix_seconds,
      next_attempt_at: now.unix_seconds,
    ),
  ))

  // Only application messages have a state the agent can ask about.
  case kind {
    plan.ApplicationOut(message: sent) ->
      write(
        store,
        sql.insert_sent_message(
          message_id: id.to_bytes(sent),
          contact: id.to_bytes(contact),
        ),
      )

    plan.Handshake | plan.ReceiptOut(_) | plan.ControlOut(_) -> Ok(Nil)
  }
}

// ---------------------------------------------------------- state readers

/// The relationship with this contact, if any.
///
/// ## Examples
///
/// ```gleam
/// store.relationship_by_contact(store, contact)
/// // -> Ok(Some(record))
/// ```
pub fn relationship_by_contact(
  store: Store,
  contact: Id(Contact),
) -> Result(Option(ContactRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.relationship_by_contact(contact: id.to_bytes(contact)),
  ))

  rows
  |> list.map(fn(row) { #(row.version, row.description, row.blob) })
  |> one_contact(store, _)
}

/// The relationship whose inbox is this queue, if any.
///
/// ## Examples
///
/// ```gleam
/// store.relationship_by_queue(store, queue)
/// // -> Ok(None)
/// ```
pub fn relationship_by_queue(
  store: Store,
  queue: Id(Queue),
) -> Result(Option(ContactRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.relationship_by_queue(inbox_queue: id.to_bytes(queue)),
  ))

  rows
  |> list.map(fn(row) { #(row.version, row.description, row.blob) })
  |> one_contact(store, _)
}

/// Every relationship, oldest first.
///
/// ## Examples
///
/// ```gleam
/// store.contacts(store)
/// // -> Ok([record])
/// ```
pub fn contacts(store: Store) -> Result(List(ContactRecord), Error) {
  use rows <- result.try(query(store, sql.relationships()))

  list.try_map(rows, fn(row) {
    contact_record(store, #(row.version, row.description, row.blob))
  })
}

/// The contacts whose `Hello` was given up on. A failed row is not proof
/// that it never arrived, because the scheduler also fails a row whose
/// deadline passed after the mailbox's answer was lost.
///
/// ## Examples
///
/// ```gleam
/// store.failed_hellos(store)
/// // -> Ok([contact])
/// ```
pub fn failed_hellos(store: Store) -> Result(List(Id(Contact)), Error) {
  use rows <- result.try(query(store, sql.failed_hellos()))

  list.try_map(rows, fn(row) {
    id.from_bytes(row.contact)
    |> result.map_error(fn(_) { corrupt("outbox") })
  })
}

/// The offer whose inbox is this queue, if any.
///
/// ## Examples
///
/// ```gleam
/// store.offer_by_queue(store, queue)
/// // -> Ok(None)
/// ```
pub fn offer_by_queue(
  store: Store,
  queue: Id(Queue),
) -> Result(Option(OfferRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.offer_by_queue(inbox_queue: id.to_bytes(queue)),
  ))

  rows
  |> list.map(fn(row) { #(row.version, row.description, row.blob) })
  |> one_offer(store, _)
}

/// Offers still waiting to be redeemed whose acceptance deadline is before
/// `now`.
///
/// ## Examples
///
/// ```gleam
/// store.expirable_offers(store, now)
/// // -> Ok([])
/// ```
pub fn expirable_offers(
  store: Store,
  now: Instant,
) -> Result(List(OfferRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.expirable_offers(now: now.unix_seconds),
  ))

  list.try_map(rows, fn(row) {
    offer_record(store, #(row.version, row.description, row.blob))
  })
}

/// The invitation file of an offer, once its queue exists.
///
/// ## Examples
///
/// ```gleam
/// store.invitation_file(store, invitation)
/// // -> Ok(FileReady(bytes))
/// ```
pub fn invitation_file(
  store: Store,
  invitation: Id(InvitationKind),
) -> Result(InvitationFile, Error) {
  use rows <- result.try(query(
    store,
    sql.invitation_file(invitation: id.to_bytes(invitation)),
  ))

  // The phase column says whether the file may leave the daemon yet.
  case rows {
    [sql.InvitationFile(phase: "open", file:), ..] -> Ok(FileReady(file))
    [sql.InvitationFile(phase: "provisioning", file: _), ..] -> Ok(FileNotYet)
    [sql.InvitationFile(..), ..] | [] -> Ok(FileGone)
  }
}

/// The inboxes the daemon should be fetching from: open offers and
/// relationships that have a session.
///
/// ## Examples
///
/// ```gleam
/// store.live_inboxes(store)
/// // -> Ok([inbox])
/// ```
pub fn live_inboxes(store: Store) -> Result(List(Inbox), Error) {
  use rows <- result.try(query(store, sql.live_inboxes()))
  decode_inboxes(list.map(rows, fn(row) { row.inbox }))
}

/// The inboxes no longer fetched (a closed relationship, a consumed or
/// expired offer) that still hold committed envelopes not acknowledged to
/// the mailbox. Each gets a fetcher that acknowledges them and stops.
///
/// ## Examples
///
/// ```gleam
/// store.draining_inboxes(store)
/// // -> Ok([])
/// ```
pub fn draining_inboxes(store: Store) -> Result(List(Inbox), Error) {
  use rows <- result.try(query(store, sql.draining_inboxes()))
  decode_inboxes(list.map(rows, fn(row) { row.inbox }))
}

/// The inboxes whose queue the mailbox has not been asked to create yet:
/// offers still `Provisioning` and relationships still `Joining`.
///
/// ## Examples
///
/// ```gleam
/// store.pending_inboxes(store)
/// // -> Ok([inbox])
/// ```
pub fn pending_inboxes(store: Store) -> Result(List(Inbox), Error) {
  use rows <- result.try(query(store, sql.pending_inboxes()))
  decode_inboxes(list.map(rows, fn(row) { row.inbox }))
}

/// Decodes the stored inbox columns an inbox query selected.
fn decode_inboxes(rows: List(BitArray)) -> Result(List(Inbox), Error) {
  list.try_map(rows, fn(bytes) {
    route.decode_inbox(bytes)
    |> result.replace_error(Corrupt("a stored inbox does not decode"))
  })
}

// ----------------------------------------------------------- the outbox

/// The queued rows whose time has come, oldest first. A scheduler sends only
/// what this returns, and everything here was committed.
///
/// ## Examples
///
/// ```gleam
/// store.due(store, now, 8)
/// // -> Ok([row])
/// ```
pub fn due(
  store: Store,
  now: Instant,
  limit: Int,
) -> Result(List(OutboxRow), Error) {
  use rows <- result.try(query(
    store,
    sql.due(now: now.unix_seconds, max: limit),
  ))

  list.try_map(rows, fn(row) {
    use envelope <- result.try(
      id.from_bytes(row.envelope)
      |> result.map_error(fn(_) { corrupt("outbox") }),
    )
    use route <- result.try(
      route.decode(row.route) |> result.map_error(fn(_) { corrupt("outbox") }),
    )
    use padded <- result.try(
      envelope.from_wire(row.padded)
      |> result.map_error(fn(_) { corrupt("outbox") }),
    )

    Ok(OutboxRow(
      envelope:,
      route:,
      padded:,
      deadline: Instant(row.deadline),
      attempts: row.attempts,
    ))
  })
}

/// Applies the scheduler's report on one row, and moves the message state
/// with it: `stored_by_mailbox` only from `locally_queued`, so a receipt
/// that already arrived is never downgraded, and `failed` likewise. A row
/// the mailbox stored at `now` is scheduled to be sent again
/// (`retransmit.due_at`), unless its peer already receipted it.
///
/// ## Examples
///
/// ```gleam
/// store.record_send(store, now, envelope, store.Rejected)
/// // -> Ok(Nil)
/// ```
pub fn record_send(
  store: Store,
  now: Instant,
  envelope: Id(Envelope),
  outcome: SendOutcome,
) -> Result(Nil, Error) {
  let key = id.to_bytes(envelope)

  // One transaction per report, so a row never says `stored` while its
  // message still says `locally_queued`.
  transaction(store, fn() {
    // The outcome decides the row's status and the message's next state.
    case outcome {
      Stored(receipt:) -> {
        use due <- result.try(retransmit_schedule(store, now, envelope))
        use _ <- result.try(write(
          store,
          sql.mark_stored(
            receipt: Some(receipt),
            retransmit_at: option.map(due, fn(at) { at.unix_seconds }),
            envelope: key,
          ),
        ))
        advance_message(store, key, "stored_by_mailbox")
      }

      Rejected -> {
        use _ <- result.try(write(store, sql.mark_failed(envelope: key)))
        advance_message(store, key, "failed")
      }

      Retry(attempts:, next_attempt_at:) ->
        write(
          store,
          sql.reschedule(
            attempts:,
            next_attempt_at: next_attempt_at.unix_seconds,
            envelope: key,
          ),
        )
    }
  })
}

/// When a row the mailbox stored at `now` is due to be sent again, if ever:
/// `retransmit.due_at` over the row's kind, copies so far and deadline, and
/// never for a message its peer already receipted, which can happen when the
/// receipt overtakes the scheduler's report of the mailbox's answer.
fn retransmit_schedule(
  store: Store,
  now: Instant,
  envelope: Id(Envelope),
) -> Result(Option(Instant), Error) {
  use rows <- result.try(query(
    store,
    sql.retransmit_schedule(envelope: id.to_bytes(envelope)),
  ))

  // A row that is gone has nothing to schedule; a receipted message needs
  // no copy.
  case rows {
    [] -> Ok(None)

    [sql.RetransmitSchedule(receipted: True, ..), ..] -> Ok(None)

    [sql.RetransmitSchedule(receipted: False, ..) as row, ..] -> {
      use kind <- result.try(outbound_kind_of(row.kind, row.message_id))

      Ok(retransmit.due_at(
        limits.receipt_window_seconds,
        kind,
        now,
        row.retransmits,
        Instant(row.deadline),
      ))
    }
  }
}

/// The stored rows whose retransmit is due at `now`, earliest first, at
/// most `limit` of them.
///
/// ## Examples
///
/// ```gleam
/// store.due_retransmits(store, now, 16)
/// // -> Ok([DueRetransmit(contact, row)])
/// ```
pub fn due_retransmits(
  store: Store,
  now: Instant,
  limit: Int,
) -> Result(List(DueRetransmit), Error) {
  // sqlc types the bound instant by the column it is compared with, and
  // `retransmit_at` is nullable, so the generated parameter is optional.
  use rows <- result.try(query(
    store,
    sql.due_retransmits(now: Some(now.unix_seconds), max: limit),
  ))

  list.try_map(rows, fn(row) {
    use envelope <- result.try(
      id.from_bytes(row.envelope)
      |> result.map_error(fn(_) { corrupt("outbox") }),
    )
    use contact <- result.try(
      id.from_bytes(row.contact)
      |> result.map_error(fn(_) { corrupt("outbox") }),
    )
    use kind <- result.try(outbound_kind_of(row.kind, row.message_id))

    Ok(DueRetransmit(
      contact:,
      row: retransmit.Unreceipted(
        envelope:,
        kind:,
        deadline: Instant(row.deadline),
        retransmits: row.retransmits,
      ),
    ))
  })
}

/// Moves the application message behind an outbox row out of
/// `locally_queued`, and never out of a later state.
fn advance_message(
  store: Store,
  envelope: BitArray,
  to: String,
) -> Result(Nil, Error) {
  write(store, sql.advance_message(state: to, envelope:))
}

/// How many outbox rows are still waiting to be stored by a mailbox.
///
/// ## Examples
///
/// ```gleam
/// store.pending_count(store)
/// // -> Ok(0)
/// ```
pub fn pending_count(store: Store) -> Result(Int, Error) {
  use rows <- result.try(query(store, sql.pending_count()))

  rows
  |> list.map(fn(row) { row.pending })
  |> first_or(0)
  |> Ok
}

// ------------------------------------------------------- the inbound log

/// The digest an envelope was processed under, if it was.
///
/// ## Examples
///
/// ```gleam
/// store.processed_digest(store, queue, envelope)
/// // -> Ok(Some(digest))
/// ```
pub fn processed_digest(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
) -> Result(Option(BitArray), Error) {
  use rows <- result.try(query(
    store,
    sql.processed_digest(
      queue: id.to_bytes(queue),
      envelope: id.to_bytes(envelope),
    ),
  ))

  Ok(first(list.map(rows, fn(row) { row.digest })))
}

/// The fingerprint a relationship remembers for a ratchet message's digest,
/// if any. Expiry is the core's to judge (`relationship.resend_receipt`).
///
/// ## Examples
///
/// ```gleam
/// store.fingerprint(store, contact, digest)
/// // -> Ok(Some(plan.Fingerprint(..)))
/// ```
pub fn fingerprint(
  store: Store,
  contact: Id(Contact),
  digest: BitArray,
) -> Result(Option(plan.Fingerprint), Error) {
  use rows <- result.try(query(
    store,
    sql.fingerprint(contact: id.to_bytes(contact), digest:),
  ))

  // The primary key admits one row at most.
  case rows {
    [] -> Ok(None)

    [row, ..] -> {
      use message <- result.try(
        id.from_bytes(row.message_id)
        |> result.map_error(fn(_) { corrupt("fingerprints") }),
      )

      Ok(
        Some(plan.Fingerprint(
          digest:,
          message:,
          expires_at: Instant(row.expires_at),
          receipts: row.receipts,
        )),
      )
    }
  }
}

/// Counts one more attempt to process an envelope, durably and in a
/// transaction of its own, and returns the count including this one
/// (ADR-010). It commits before the envelope is handed to the core, so an
/// attempt that crashes the engine, or whose commit fails, has already
/// counted; the `Processed` row that settles the envelope clears it.
///
/// ## Examples
///
/// ```gleam
/// store.count_attempt(store, queue, envelope)
/// // -> Ok(1)
/// ```
pub fn count_attempt(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
) -> Result(Int, Error) {
  transaction(store, fn() {
    use rows <- result.try(query(
      store,
      sql.count_attempt(
        queue: id.to_bytes(queue),
        envelope: id.to_bytes(envelope),
      ),
    ))

    // An upsert with `RETURNING` always returns its row.
    case rows {
      [row, ..] -> Ok(row.count)
      [] -> Error(Corrupt("the attempt count returned no row"))
    }
  })
}

/// Whether a relationship already stored a message under `message`, held,
/// ready, consumed or recorded expired: the `IdHistory` the core's
/// `relationship.receive` is told (ADR-010). `UNIQUE (contact, message_id)`
/// admits one row at most.
///
/// ## Examples
///
/// ```gleam
/// store.message_history(store, contact, message)
/// // -> Ok(relationship.FreshId)
/// ```
pub fn message_history(
  store: Store,
  contact: Id(Contact),
  message: Id(MessageKind),
) -> Result(relationship.IdHistory, Error) {
  use rows <- result.try(query(
    store,
    sql.delivery_of(
      contact: id.to_bytes(contact),
      message_id: id.to_bytes(message),
    ),
  ))

  // Any row at all means the identifier was used.
  case rows {
    [] -> Ok(relationship.FreshId)
    [_, ..] -> Ok(relationship.UsedId)
  }
}

/// The relationship a joiner started by redeeming `invitation` and has not
/// closed, if any (ADR-011). A closed one releases its invitation, so an
/// operator can close a joiner that cannot move (its `Hello` was quarantined
/// at the inviter, say) and accept the invitation again while the offer is
/// open.
///
/// ## Examples
///
/// ```gleam
/// store.contact_by_invitation(store, invitation)
/// // -> Ok(Some(contact))
/// ```
pub fn contact_by_invitation(
  store: Store,
  invitation: Id(InvitationKind),
) -> Result(Option(Id(Contact)), Error) {
  use rows <- result.try(query(
    store,
    sql.relationship_by_invitation(invitation: Some(id.to_bytes(invitation))),
  ))

  // The partial unique index admits one open row at most.
  case rows {
    [] -> Ok(None)

    [row, ..] ->
      id.from_bytes(row.contact)
      |> result.map(Some)
      |> result.map_error(fn(_) { corrupt("relationships") })
  }
}

/// What a send under `key` on a relationship produced, while the key is
/// remembered (ADR-011).
///
/// ## Examples
///
/// ```gleam
/// store.send_by_key(store, contact, "order-17", now)
/// // -> Ok(Some(SendKey(..)))
/// ```
pub fn send_by_key(
  store: Store,
  contact: Id(Contact),
  key: String,
  now: Instant,
) -> Result(Option(SendKey), Error) {
  use rows <- result.try(query(
    store,
    sql.send_by_key(contact: id.to_bytes(contact), key:, now: now.unix_seconds),
  ))

  // The primary key admits one row at most.
  case rows {
    [] -> Ok(None)

    [row, ..] -> {
      use message <- result.try(
        id.from_bytes(row.message_id)
        |> result.map_error(fn(_) { corrupt("send_keys") }),
      )

      Ok(Some(SendKey(key:, message:, digest: row.digest)))
    }
  }
}

/// The envelopes of `queue` that are processed and committed but not yet
/// acknowledged to the mailbox. This is the only list a fetcher acknowledges
/// from.
///
/// ## Examples
///
/// ```gleam
/// store.unacked(store, queue)
/// // -> Ok([envelope])
/// ```
pub fn unacked(
  store: Store,
  queue: Id(Queue),
) -> Result(List(Id(Envelope)), Error) {
  use rows <- result.try(query(
    store,
    sql.unacked(queue: id.to_bytes(queue), max: unacked_batch),
  ))

  list.try_map(rows, fn(row) {
    id.from_bytes(row.envelope)
    |> result.map_error(fn(_) { corrupt("processed") })
  })
}

/// The most envelopes one acknowledgement names, the mailbox's own fetch
/// batch.
const unacked_batch = 16

/// Records that the mailbox acknowledged these envelopes.
///
/// ## Examples
///
/// ```gleam
/// store.mark_acked(store, queue, [envelope])
/// // -> Ok(Nil)
/// ```
pub fn mark_acked(
  store: Store,
  queue: Id(Queue),
  envelopes: List(Id(Envelope)),
) -> Result(Nil, Error) {
  transaction(store, fn() {
    list.try_each(envelopes, fn(envelope) {
      write(
        store,
        sql.mark_acked(
          queue: id.to_bytes(queue),
          envelope: id.to_bytes(envelope),
        ),
      )
    })
  })
}

/// Records that an acknowledged envelope is owed an acknowledgement again,
/// because the mailbox served it once more under the same identifier and
/// bytes: a mailbox restored from a backup taken before the
/// acknowledgement, or a sender's late retry stored again after the
/// tombstone was swept (ADR-010, addendum). The processed row, and with it
/// the digest that makes the envelope a repeat, stays; only `acked` goes
/// back to zero, so `unacked` lists it and the fetcher's next round names
/// it to the mailbox. A row that was never acknowledged is unchanged.
///
/// ## Examples
///
/// ```gleam
/// store.mark_unacked(store, queue, envelope)
/// // -> Ok(Nil)
/// ```
pub fn mark_unacked(
  store: Store,
  queue: Id(Queue),
  envelope: Id(Envelope),
) -> Result(Nil, Error) {
  transaction(store, fn() {
    write(
      store,
      sql.mark_unacked(
        queue: id.to_bytes(queue),
        envelope: id.to_bytes(envelope),
      ),
    )
  })
}

// ------------------------------------------------- what the agent reads

/// Ready deliveries, oldest first, for one contact or for all of them.
///
/// ## Examples
///
/// ```gleam
/// store.ready_deliveries(store, None, 10)
/// // -> Ok([record])
/// ```
pub fn ready_deliveries(
  store: Store,
  contact: Option(Id(Contact)),
  max: Int,
) -> Result(List(DeliveryRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.ready_deliveries(contact: option.map(contact, id.to_bytes), max:),
  ))

  list.try_map(rows, delivery_record)
}

/// Marks a ready delivery consumed. `False` when no ready delivery has this
/// identifier, which includes a held one: the agent cannot consume what it
/// has not been shown.
///
/// ## Examples
///
/// ```gleam
/// store.consume(store, message)
/// // -> Ok(True)
/// ```
pub fn consume(store: Store, message: Id(MessageKind)) -> Result(Bool, Error) {
  use rows <- result.try(query(
    store,
    sql.consume(message_id: id.to_bytes(message)),
  ))

  // An update that touched a row consumed a ready delivery.
  case rows {
    [] -> Ok(False)
    [_, ..] -> Ok(True)
  }
}

/// Gives a contact a new description, the name `--contact` finds it by.
/// `False` means there is no such contact and nothing changed.
///
/// ## Examples
///
/// ```gleam
/// store.rename_contact(store, contact, "kevin")
/// // -> Ok(True)
/// ```
pub fn rename_contact(
  store: Store,
  contact: Id(Contact),
  description: String,
) -> Result(Bool, Error) {
  use rows <- result.try(query(
    store,
    sql.rename_relationship(description:, contact: id.to_bytes(contact)),
  ))

  // An update that touched a row renamed an existing contact.
  case rows {
    [] -> Ok(False)
    [_, ..] -> Ok(True)
  }
}

/// Where an outbound message stands, if the daemon sent it.
///
/// ## Examples
///
/// ```gleam
/// store.sent_state(store, message)
/// // -> Ok(Some(StoredByMailbox))
/// ```
pub fn sent_state(
  store: Store,
  message: Id(MessageKind),
) -> Result(Option(SentState), Error) {
  use rows <- result.try(query(
    store,
    sql.sent_state(message_id: id.to_bytes(message)),
  ))

  // The column's text names the state; any other text is a damaged row.
  case rows {
    [] -> Ok(None)

    [sql.SentState(state:), ..] ->
      case state {
        "locally_queued" -> Ok(Some(LocallyQueued))
        "stored_by_mailbox" -> Ok(Some(StoredByMailbox))
        "received_by_peer" -> Ok(Some(ReceivedByPeer))
        "failed" -> Ok(Some(Failed))
        _ -> Error(corrupt("sent_messages"))
      }
  }
}

/// The most recent audit entries, newest first.
///
/// ## Examples
///
/// ```gleam
/// store.audit(store, None, 20)
/// // -> Ok([entry])
/// ```
pub fn audit(
  store: Store,
  contact: Option(Id(Contact)),
  limit: Int,
) -> Result(List(AuditRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.audit_entries(contact: option.map(contact, id.to_bytes), max: limit),
  ))

  list.try_map(rows, audit_record)
}

/// The most recent incidents, newest first (ADR-010).
///
/// ## Examples
///
/// ```gleam
/// store.incidents(store, 20)
/// // -> Ok([IncidentRecord(..)])
/// ```
pub fn incidents(
  store: Store,
  limit: Int,
) -> Result(List(IncidentRecord), Error) {
  use rows <- result.try(query(store, sql.incidents(max: limit)))

  list.try_map(rows, incident_record)
}

/// How many incidents were ever recorded, for the daemon's health.
///
/// ## Examples
///
/// ```gleam
/// store.incident_count(store)
/// // -> Ok(0)
/// ```
pub fn incident_count(store: Store) -> Result(Int, Error) {
  use rows <- result.try(query(store, sql.incident_count()))

  Ok(first_or(list.map(rows, fn(row) { row.total }), 0))
}

// ------------------------------------------------------------ rendezvous

/// How many spoken-code guesses (ADR-016) stand at a rendezvous endpoint
/// inside the window that ends at `now`,
/// `limits.rendezvous_failure_window_seconds` long: every reservation not
/// released by a verified success, whether its run failed its confirmation,
/// stalled after reserving, crashed or is still going. The endpoint is its
/// text, as `endpoint.to_string` spells it. This count, with the time of
/// each reservation, is the only rendezvous state the daemon keeps.
///
/// ## Examples
///
/// ```gleam
/// store.rendezvous_failures(store, "127.0.0.1:4000", now)
/// // -> Ok(0)
/// ```
pub fn rendezvous_failures(
  store: Store,
  endpoint: String,
  now: Instant,
) -> Result(Int, Error) {
  let since = now.unix_seconds - limits.rendezvous_failure_window_seconds

  use rows <- result.try(query(
    store,
    sql.rendezvous_failure_count(endpoint:, since:),
  ))

  Ok(first_or(list.map(rows, fn(row) { row.total }), 0))
}

/// Reserves one spoken-code guess at a rendezvous endpoint, at `now`, or
/// refuses it when the cap is reached (ADR-016, addendum of 2026-11-28). A run
/// calls it before its guess can be spent: the inviter before it judges
/// the joiner's confirmation, the joiner before it sends its own. The row
/// is the count from that moment, so a run that crashes, is cut off at a
/// deadline or is starved by a hostile mailbox has already been counted,
/// and only a verified success takes the row back.
///
/// One `BEGIN IMMEDIATE` transaction prunes the rows that left the window,
/// counts the endpoint's rows and inserts the new one. The write lock is
/// held from the count to the insert, so two runs at one endpoint, on this
/// connection or another, cannot both read a count below the cap and both
/// insert past it: at most `limits.max_rendezvous_failures` reservations
/// stand inside one window. A refusal commits only the prune.
///
/// ## Examples
///
/// ```gleam
/// store.reserve_rendezvous_guess(store, "127.0.0.1:4000", now)
/// // -> Ok(Reserved(reservation))
/// ```
pub fn reserve_rendezvous_guess(
  store: Store,
  endpoint: String,
  now: Instant,
) -> Result(Guess, Error) {
  let since = now.unix_seconds - limits.rendezvous_failure_window_seconds

  use <- transaction(store)
  use _ <- result.try(write(store, sql.prune_rendezvous_failures(since:)))
  use rows <- result.try(query(
    store,
    sql.rendezvous_failure_count(endpoint:, since:),
  ))

  // The count and the insert share the transaction's write lock, which is
  // the whole of the cap's guarantee under concurrency.
  let standing = first_or(list.map(rows, fn(row) { row.total }), 0)
  use <- bool.guard(standing >= limits.max_rendezvous_failures, Ok(CapReached))

  use inserted <- result.try(query(
    store,
    sql.reserve_rendezvous_guess(endpoint:, at: now.unix_seconds),
  ))

  // `RETURNING seq` answers one row for the one insert; none would be a
  // broken database, never a reason to spend the guess unreserved.
  case inserted {
    [row, ..] -> Ok(Reserved(Reservation(seq: row.seq)))
    [] -> Error(Corrupt("a reserved guess returned no row"))
  }
}

/// Deletes the row a reservation inserted, after the other side proved it
/// held the words, so a pairing that succeeded spends nothing of the cap.
/// Deleting a row already pruned, or released, is a no-op. A release that
/// fails leaves the row counted, which costs an honest pairing one place
/// under the cap and never lets a guess through.
///
/// ## Examples
///
/// ```gleam
/// store.release_rendezvous_guess(store, reservation)
/// // -> Ok(Nil)
/// ```
pub fn release_rendezvous_guess(
  store: Store,
  reservation: Reservation,
) -> Result(Nil, Error) {
  use <- transaction(store)

  write(store, sql.release_rendezvous_guess(seq: reservation.seq))
}

// ----------------------------------------------------------- intro names

/// Every published name, oldest first, those being removed included
/// (ADR-017). The private halves and capabilities come back inside the
/// typed keys and capabilities of `core`, which print as closures.
///
/// ## Examples
///
/// ```gleam
/// store.intro_names(store)
/// // -> Ok([name])
/// ```
pub fn intro_names(store: Store) -> Result(List(intro.Name), Error) {
  use rows <- result.try(query(store, sql.intro_names()))

  list.try_map(rows, fn(row) {
    intro_name(row) |> result.map_error(fn(_) { corrupt("intro_names") })
  })
}

/// Stores a new name with everything the mailbox will be told, before it is
/// told anything. A second live name with the same text fails on the
/// schema's unique index.
///
/// ## Examples
///
/// ```gleam
/// store.insert_intro_name(store, name)
/// // -> Ok(Nil)
/// ```
pub fn insert_intro_name(store: Store, name: intro.Name) -> Result(Nil, Error) {
  use <- transaction(store)

  // The key pair and the capabilities are exposed here to be written, and
  // like the rest of the file they are protected by its mode alone.
  write(
    store,
    sql.insert_intro_name(
      queue: id.to_bytes(name.queue),
      name: name_record.name_to_string(name.name),
      approval: approval_name(name.approval),
      mailbox: endpoint.to_string(name.mailbox),
      read_capability: capability.expose(name.read),
      admin_capability: capability.expose(name.admin),
      current_pair: secret.expose(intro_key.to_secret(name.current.pair)),
      current_since: name.current.since.unix_seconds,
    ),
  )
}

/// Replaces names as one change. A removed name also declines its pending
/// requests in that transaction, so no request is left for an operator to
/// approve under a name it no longer has. Approved requests are untouched.
///
/// ## Examples
///
/// ```gleam
/// store.update_intro_names(store, [name])
/// // -> Ok(Nil)
/// ```
pub fn update_intro_names(
  store: Store,
  names: List(intro.Name),
) -> Result(Nil, Error) {
  use <- transaction(store)

  list.try_each(names, fn(name) {
    use _ <- result.try(write_intro_name(store, name))

    // Only a name in use can hold pending requests.
    case name.state {
      intro.Live -> Ok(Nil)

      intro.Removing ->
        write(
          store,
          sql.decline_pending_intro_requests(queue: id.to_bytes(name.queue)),
        )
    }
  })
}

/// Deletes a removed name with its keys. Its requests stay until their own
/// deadlines.
///
/// ## Examples
///
/// ```gleam
/// store.forget_intro_name(store, queue)
/// // -> Ok(Nil)
/// ```
pub fn forget_intro_name(store: Store, queue: Id(Queue)) -> Result(Nil, Error) {
  use <- transaction(store)

  write(store, sql.delete_intro_name(queue: id.to_bytes(queue)))
}

/// Writes every column of a name that can change, in the caller's
/// transaction.
fn write_intro_name(store: Store, name: intro.Name) -> Result(Nil, Error) {
  let exposed = fn(key: intro.Key) {
    secret.expose(intro_key.to_secret(key.pair))
  }

  write(
    store,
    sql.update_intro_name(
      state: case name.state {
        intro.Live -> "live"
        intro.Removing -> "removing"
      },
      current_pair: exposed(name.current),
      current_since: name.current.since.unix_seconds,
      previous_pair: option.map(name.previous, exposed),
      previous_since: option.map(name.previous, fn(key) {
        key.since.unix_seconds
      }),
      revision: name.revision,
      settled: name.settled,
      overlap_left: name.overlap_left,
      auto_since: name.auto_since.unix_seconds,
      auto_used: name.auto_used,
      queue: id.to_bytes(name.queue),
    ),
  )
}

/// Builds a name from its row, or nothing when any column does not decode.
fn intro_name(row: sql.IntroNames) -> Result(intro.Name, Nil) {
  use queue <- result.try(id.from_bytes(row.queue))
  use name <- result.try(
    name_record.parse_name(row.name) |> result.replace_error(Nil),
  )
  use approval <- result.try(parse_approval(row.approval))
  use state <- result.try(parse_name_state(row.state))
  use mailbox <- result.try(
    endpoint.parse(row.mailbox) |> result.replace_error(Nil),
  )
  use read <- result.try(capability.from_bytes(row.read_capability))
  use admin <- result.try(capability.from_bytes(row.admin_capability))
  use current <- result.try(intro_stored_key(
    row.current_pair,
    row.current_since,
  ))

  // The schema keeps the previous pair and its time together, so one
  // without the other is a damaged row.
  use previous <- result.map(case row.previous_pair, row.previous_since {
    None, None -> Ok(None)
    Some(pair), Some(since) -> intro_stored_key(pair, since) |> result.map(Some)
    Some(_), None | None, Some(_) -> Error(Nil)
  })

  intro.Name(
    queue:,
    name:,
    approval:,
    state:,
    mailbox:,
    read:,
    admin:,
    current:,
    previous:,
    revision: row.revision,
    settled: row.settled,
    overlap_left: row.overlap_left,
    auto_since: Instant(row.auto_since),
    auto_used: row.auto_used,
  )
}

/// A stored key pair with the time it was made.
fn intro_stored_key(pair: BitArray, since: Int) -> Result(intro.Key, Nil) {
  intro_key.from_secret(secret.new(pair))
  |> result.map(intro.Key(_, Instant(since)))
}

/// The `approval` column of a name.
fn approval_name(approval: offer.Approval) -> String {
  case approval {
    offer.OperatorApproves -> "operator"
    offer.AutoApprove -> "auto"
  }
}

/// The approval an `approval` column names.
fn parse_approval(name: String) -> Result(offer.Approval, Nil) {
  // Any other text is a damaged row.
  case name {
    "operator" -> Ok(offer.OperatorApproves)
    "auto" -> Ok(offer.AutoApprove)
    _ -> Error(Nil)
  }
}

/// The state a name's `state` column names.
fn parse_name_state(name: String) -> Result(intro.NameState, Nil) {
  // Any other text is a damaged row.
  case name {
    "live" -> Ok(intro.Live)
    "removing" -> Ok(intro.Removing)
    _ -> Error(Nil)
  }
}

// -------------------------------------------------------- intro requests

/// Stores a request this daemon has not seen, in one transaction: as
/// pending for the operator (`None`), or already approved with the choices
/// given, together with the name whose automatic approval it spent. An
/// automatic approval so takes the same committed step an operator's does,
/// before anything is contacted.
///
/// ## Examples
///
/// ```gleam
/// store.insert_intro_request(store, now, request, name, arrival, None)
/// // -> Ok(Nil)
/// ```
pub fn insert_intro_request(
  store: Store,
  now: Instant,
  request: Id(intro.Request),
  name: intro.Name,
  arrival: intro.Arrival,
  choices: Option(IntroChoices),
) -> Result(Nil, Error) {
  use <- transaction(store)

  // The name changes only when one of its automatic approvals was spent.
  use _ <- result.try(case choices {
    None -> Ok(Nil)
    Some(_) -> write_intro_name(store, name)
  })

  // Choices are what makes the row approved instead of pending.
  let state = case choices {
    None -> intro_request.Pending
    Some(_) -> intro_request.Approved
  }

  // The ticket and the description are exposed here to be written, and the
  // schema clears both when the request ends.
  write(
    store,
    sql.insert_intro_request(
      locator: id.to_bytes(arrival.locator),
      request: id.to_bytes(request),
      queue: id.to_bytes(name.queue),
      name: name_record.name_to_string(name.name),
      state: intro_state_name(state),
      deadline: arrival.deadline.unix_seconds,
      keep_until: arrival.deadline.unix_seconds,
      received_at: now.unix_seconds,
      ticket: Some(secret.expose(arrival.ticket)),
      description: Some(secret.expose(arrival.description)),
      contact_description: option.map(choices, fn(made) { made.description }),
      budget: option.map(choices, fn(made) { made.budget }),
    ),
  )
}

/// The request whose ticket names this blob, in any state.
///
/// ## Examples
///
/// ```gleam
/// store.intro_request_by_locator(store, locator)
/// // -> Ok(None)
/// ```
pub fn intro_request_by_locator(
  store: Store,
  locator: Id(Blob),
) -> Result(Option(IntroRecord), Error) {
  find_intro_request(store, None, Some(id.to_bytes(locator)))
}

/// The request with this identifier.
///
/// ## Examples
///
/// ```gleam
/// store.intro_request_by_id(store, request)
/// // -> Ok(Some(record))
/// ```
pub fn intro_request_by_id(
  store: Store,
  request: Id(intro.Request),
) -> Result(Option(IntroRecord), Error) {
  find_intro_request(store, Some(id.to_bytes(request)), None)
}

/// The one request either key finds. Both columns are unique.
fn find_intro_request(
  store: Store,
  request: Option(BitArray),
  locator: Option(BitArray),
) -> Result(Option(IntroRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.find_intro_request(request:, locator:),
  ))

  // The columns are the list query's, so one function decodes both.
  list.try_map(rows, fn(row) {
    intro_record(sql.IntroRequests(
      request: row.request,
      name: row.name,
      state: row.state,
      deadline: row.deadline,
      keep_until: row.keep_until,
      received_at: row.received_at,
      description: row.description,
      contact_description: row.contact_description,
      budget: row.budget,
      contact: row.contact,
    ))
  })
  |> result.map(first)
}

/// The requests still held, oldest first, with the open ones before the
/// finished, after the first `skip` and at most `max`.
///
/// ## Examples
///
/// ```gleam
/// store.intro_requests(store, 0, 50)
/// // -> Ok([record])
/// ```
pub fn intro_requests(
  store: Store,
  skip: Int,
  max: Int,
) -> Result(List(IntroRecord), Error) {
  use rows <- result.try(query(
    store,
    sql.intro_requests(limit: max, offset: skip),
  ))

  list.try_map(rows, intro_record)
}

/// How many requests of one name wait for the operator.
///
/// ## Examples
///
/// ```gleam
/// store.pending_intro_count(store, queue)
/// // -> Ok(0)
/// ```
pub fn pending_intro_count(
  store: Store,
  queue: Id(Queue),
) -> Result(Int, Error) {
  use rows <- result.try(query(
    store,
    sql.pending_intro_count(queue: id.to_bytes(queue)),
  ))

  Ok(first_or(list.map(rows, fn(row) { row.total }), 0))
}

/// Approves a pending request and stores the local choices with it, which
/// is the commit that precedes every contact with the ticket's mailbox.
///
/// ## Examples
///
/// ```gleam
/// store.approve_intro_request(store, request, choices)
/// // -> Ok(Nil)
/// ```
pub fn approve_intro_request(
  store: Store,
  request: Id(intro.Request),
  choices: IntroChoices,
) -> Result(Nil, Error) {
  use <- transaction(store)
  use rows <- result.try(query(
    store,
    sql.approve_intro_request(
      contact_description: Some(choices.description),
      budget: Some(choices.budget),
      request: id.to_bytes(request),
    ),
  ))

  one_row_or_conflict(rows)
}

/// Ends an open request in a final state, erasing its ticket and
/// description in the same transaction. `contact` is present exactly when
/// the state is redeemed, which the schema checks.
///
/// ## Examples
///
/// ```gleam
/// store.end_intro_request(store, request, intro_request.Declined, None)
/// // -> Ok(Nil)
/// ```
pub fn end_intro_request(
  store: Store,
  request: Id(intro.Request),
  state: intro_request.State,
  contact: Option(Id(Contact)),
) -> Result(Nil, Error) {
  use <- transaction(store)

  write_intro_end(store, request, state, contact)
}

/// `end_intro_request` in the caller's transaction. A request that is not
/// open is a `Conflict`, which rolls back whatever was to commit with it: a
/// relationship is never stored for a request that cannot say so.
fn write_intro_end(
  store: Store,
  request: Id(intro.Request),
  state: intro_request.State,
  contact: Option(Id(Contact)),
) -> Result(Nil, Error) {
  use rows <- result.try(query(
    store,
    sql.end_intro_request(
      state: intro_state_name(state),
      contact: option.map(contact, id.to_bytes),
      request: id.to_bytes(request),
    ),
  ))

  one_row_or_conflict(rows)
}

/// Keeps a request's locator until `keep_until`, after a copy of it that
/// carried a later deadline.
///
/// ## Examples
///
/// ```gleam
/// store.keep_intro_request(store, locator, deadline)
/// // -> Ok(Nil)
/// ```
pub fn keep_intro_request(
  store: Store,
  locator: Id(Blob),
  keep_until: Instant,
) -> Result(Nil, Error) {
  use <- transaction(store)

  write(
    store,
    sql.keep_intro_request(
      keep_until: keep_until.unix_seconds,
      locator: id.to_bytes(locator),
    ),
  )
}

/// The approved requests, whose redemption has begun or will resume.
///
/// ## Examples
///
/// ```gleam
/// store.approved_intro_requests(store)
/// // -> Ok([request])
/// ```
pub fn approved_intro_requests(
  store: Store,
) -> Result(List(Id(intro.Request)), Error) {
  use rows <- result.try(query(store, sql.approved_intro_requests()))

  intro_request_ids(list.map(rows, fn(row) { row.request }))
}

/// The ticket of an approved request, and `None` for a request in any other
/// state. This is the one read of a stored ticket, which is what keeps
/// every mailbox uncontacted until the approval has committed.
///
/// ## Examples
///
/// ```gleam
/// store.approved_intro_ticket(store, request)
/// // -> Ok(Some(secret))
/// ```
pub fn approved_intro_ticket(
  store: Store,
  request: Id(intro.Request),
) -> Result(Option(secret.Secret), Error) {
  use rows <- result.try(query(
    store,
    sql.approved_intro_ticket(request: id.to_bytes(request)),
  ))

  Ok(
    first(rows)
    |> option.then(fn(row) { row.ticket })
    |> option.map(secret.new),
  )
}

/// Expires the pending requests whose deadline has passed at `now`, then
/// deletes the finished ones no copy of which could still be accepted. The
/// floor is raised to the latest deadline among the deleted, in the same
/// transaction. Every copy that was stored or recognised in time is then at
/// or under the floor, so it is refused even if the clock is later set back
/// (`intro.is_timely`). A copy of the same ticket with a later deadline is
/// a new request.
///
/// Each step is one statement and the whole sweep one commit. Strangers
/// choose the deadlines, and could give a thousand requests the same one.
/// A sweep that finds nothing to do takes no write lock.
///
/// ## Examples
///
/// ```gleam
/// store.sweep_intro_requests(store, now)
/// // -> Ok(Nil)
/// ```
pub fn sweep_intro_requests(store: Store, now: Instant) -> Result(Nil, Error) {
  let now = now.unix_seconds

  use due <- result.try(query(store, sql.intro_sweep_due(now:)))
  use <- bool.guard(due == [], Ok(Nil))
  use <- transaction(store)
  use _ <- result.try(write(store, sql.expire_intro_requests(now:)))
  use latest <- result.try(query(store, sql.latest_finished_intro_request(now:)))

  // The expiry above may have left requests that a later copy still keeps,
  // and then there is nothing to delete yet.
  case latest {
    [] -> Ok(Nil)

    [row, ..] -> {
      use floor <- result.try(intro_floor(store))
      use _ <- result.try(write(
        store,
        sql.set_intro_floor(floor: int.max(floor.unix_seconds, row.keep_until)),
      ))

      write(store, sql.prune_intro_requests(now:))
    }
  }
}

/// The latest deadline of any request already deleted.
///
/// ## Examples
///
/// ```gleam
/// store.intro_floor(store)
/// // -> Ok(Instant(0))
/// ```
pub fn intro_floor(store: Store) -> Result(Instant, Error) {
  use rows <- result.try(query(store, sql.intro_floor()))

  // The migration wrote the one row, so its absence is a damaged file and
  // never a floor of zero.
  case rows {
    [row, ..] -> Ok(Instant(row.floor))
    [] -> Error(corrupt("intro_floor"))
  }
}

/// What every open contact is called, and what every approved request's
/// contact will be.
///
/// ## Examples
///
/// ```gleam
/// store.contact_names_in_use(store)
/// // -> Ok(["alice"])
/// ```
pub fn contact_names_in_use(store: Store) -> Result(List(String), Error) {
  use rows <- result.try(query(store, sql.contact_names_in_use()))

  Ok(list.map(rows, fn(row) { row.description }))
}

/// Decodes the request identifiers a query selected.
fn intro_request_ids(
  rows: List(BitArray),
) -> Result(List(Id(intro.Request)), Error) {
  list.try_map(rows, fn(bytes) {
    id.from_bytes(bytes)
    |> result.map_error(fn(_) { corrupt("intro_requests") })
  })
}

/// Builds a request record from its row.
fn intro_record(row: sql.IntroRequests) -> Result(IntroRecord, Error) {
  let broken = corrupt("intro_requests")

  use request <- result.try(
    id.from_bytes(row.request) |> result.replace_error(broken),
  )
  use name <- result.try(
    name_record.parse_name(row.name) |> result.replace_error(broken),
  )
  use state <- result.try(parse_intro_state(row.state))
  use contact <- result.map(optional_id(row.contact, "intro_requests"))

  IntroRecord(
    request:,
    name:,
    model: intro_request.Model(state:, deadline: Instant(row.deadline)),
    keep_until: Instant(row.keep_until),
    received_at: Instant(row.received_at),
    description: option.map(row.description, secret.new),
    contact_description: row.contact_description,
    budget: row.budget,
    contact:,
  )
}

/// The `state` column of a request.
fn intro_state_name(state: intro_request.State) -> String {
  case state {
    intro_request.Pending -> "pending"
    intro_request.Approved -> "approved"
    intro_request.Redeemed -> "redeemed"
    intro_request.Declined -> "declined"
    intro_request.Failed -> "failed"
    intro_request.Expired -> "expired"
  }
}

/// The request state a `state` column names.
fn parse_intro_state(name: String) -> Result(intro_request.State, Error) {
  // Any other text is a damaged row.
  case name {
    "pending" -> Ok(intro_request.Pending)
    "approved" -> Ok(intro_request.Approved)
    "redeemed" -> Ok(intro_request.Redeemed)
    "declined" -> Ok(intro_request.Declined)
    "failed" -> Ok(intro_request.Failed)
    "expired" -> Ok(intro_request.Expired)
    _ -> Error(corrupt("intro_requests"))
  }
}

// ---------------------------------------------------- outgoing requests

/// The pin stored for a name.
///
/// ## Examples
///
/// ```gleam
/// store.intro_pin(store, name)
/// // -> Ok(None)
/// ```
pub fn intro_pin(
  store: Store,
  name: name_record.Name,
) -> Result(Option(name_record.Pin), Error) {
  use rows <- result.try(query(
    store,
    sql.intro_pin(name: name_record.name_to_string(name)),
  ))

  // A row that does not read back is a damaged file. It is never taken for
  // no pin, because the next lookup would then be a first contact.
  list.try_map(rows, fn(row) {
    name_record.pin_from_row(name_record.PinRow(
      name: row.name,
      record: row.record,
      vouched_by: row.vouched_by,
      pinned_at: row.pinned_at,
      revision: row.revision,
    ))
    |> result.map_error(fn(_) { corrupt("intro_pins") })
  })
  |> result.map(first)
}

/// Commits a request with everything it needs, or says why not. This is the
/// first durable step of a request, and nothing of it exists before this.
/// All of it happens in one transaction, in this order:
///
/// 1. An idempotency key that has been used answers with its request. A
///    request without a key is refused while another one to the same name
///    has not reached its deadline.
/// 2. The whole stored pin, its revision included, must still be the one
///    that decided this request. That holds even if the record had not
///    changed and nothing will be written.
/// 3. A pin to write is written.
/// 4. The offer and the request are stored. The request has its ticket,
///    its description and the record that was just accepted.
///
/// ## Examples
///
/// ```gleam
/// store.start_intro_send(store, now, start)
/// // -> Ok(SendCommitted(record, effects))
/// ```
pub fn start_intro_send(
  store: Store,
  now: Instant,
  start: SendStart,
) -> Result(SendStarted, Error) {
  // A pin to keep is also the pin that must be stored.
  let #(expected, accepted) = case start.pin {
    KeepPin(pin:) -> #(Some(pin), pin)
    WritePin(write:) -> #(write.replaces, write.pin)
  }

  let name = name_record.pin_name(accepted)

  use <- transaction(store)
  use earlier <- result.try(earlier_send(store, now, name, start.key))
  use stored <- result.try(intro_pin(store, name))

  // An earlier request decides before the pin does, because it is the
  // answer to a repeat whatever has happened to the pin since.
  case earlier, stored == expected {
    Some(outcome), _ -> Ok(outcome)
    None, False -> Ok(PinMoved)
    None, True -> write_send(store, now, accepted, start)
  }
}

/// The request that answers instead of a new one, if there is one.
fn earlier_send(
  store: Store,
  now: Instant,
  name: name_record.Name,
  key: Option(#(String, BitArray)),
) -> Result(Option(SendStarted), Error) {
  // A key decides by itself, and without one the name does.
  case key {
    Some(#(key, _)) ->
      find_send(store, None, Some(key))
      |> result.map(option.map(_, KeyUsed))

    None -> {
      use live <- result.map(has_live_intro_send(store, name, now))

      // Only a request without a key can be refused for another one.
      case live {
        True -> Some(NameBusy)
        False -> None
      }
    }
  }
}

/// Steps 3 and 4 of `start_intro_send`.
fn write_send(
  store: Store,
  now: Instant,
  accepted: name_record.Pin,
  start: SendStart,
) -> Result(SendStarted, Error) {
  let row = name_record.pin_to_row(accepted)

  // The record not having changed is the one case with nothing to write.
  use _ <- result.try(case start.pin {
    KeepPin(_) -> Ok(Nil)
    WritePin(_) ->
      write(
        store,
        sql.put_intro_pin(
          name: row.name,
          record: row.record,
          vouched_by: row.vouched_by,
          pinned_at: row.pinned_at,
          revision: row.revision,
        ),
      )
  })

  // The request's deadline is its invitation's, so the two cannot differ.
  let offer = start.offer.state

  // Only an offer that still has its invitation has a deadline.
  use deadline <- result.try(case offer.phase {
    offer.Provisioning(stock) | offer.Open(stock) ->
      Ok(stock.invitation.expires_at)
    offer.Consumed(..) | offer.Expired ->
      Error(Corrupt("a new request's offer must hold its invitation"))
  })

  use _ <- result.try(insert_offer(store, offer, start.contact_name))

  // The ticket and the description are exposed here to be written. The
  // schema clears both when the request is sealed or ends.
  use _ <- result.try(write(
    store,
    sql.insert_intro_send(
      request: id.to_bytes(start.request),
      invitation: id.to_bytes(offer.id),
      name: row.name,
      record: row.record,
      vouched_by: row.vouched_by,
      deadline: deadline.unix_seconds,
      created_at: now.unix_seconds,
      contact_name: start.contact_name,
      ticket: Some(secret.expose(start.ticket)),
      description: Some(secret.expose(start.description)),
      key: option.map(start.key, fn(key) { key.0 }),
      digest: option.map(start.key, fn(key) { key.1 }),
    ),
  ))
  use written <- result.try(find_send(
    store,
    Some(id.to_bytes(start.request)),
    None,
  ))
  use record <- result.map(option.to_result(written, corrupt("intro_sends")))

  SendCommitted(record:, effects: start.offer.effects)
}

/// The request that an idempotency key was used for.
///
/// ## Examples
///
/// ```gleam
/// store.intro_send_by_key(store, "first-contact")
/// // -> Ok(None)
/// ```
pub fn intro_send_by_key(
  store: Store,
  key: String,
) -> Result(Option(SendRecord), Error) {
  find_send(store, None, Some(key))
}

/// The request with this identifier.
///
/// ## Examples
///
/// ```gleam
/// store.intro_send_by_id(store, request)
/// // -> Ok(Some(record))
/// ```
pub fn intro_send_by_id(
  store: Store,
  request: Id(intro_send.Outgoing),
) -> Result(Option(SendRecord), Error) {
  find_send(store, Some(id.to_bytes(request)), None)
}

/// The one request either key finds. Both columns are unique.
fn find_send(
  store: Store,
  request: Option(BitArray),
  key: Option(String),
) -> Result(Option(SendRecord), Error) {
  use rows <- result.try(query(store, sql.find_intro_send(request:, key:)))

  // The columns are the list query's, so one function decodes both.
  list.try_map(rows, fn(row) {
    send_record(sql.IntroSends(
      request: row.request,
      invitation: row.invitation,
      name: row.name,
      record: row.record,
      vouched_by: row.vouched_by,
      state: row.state,
      deadline: row.deadline,
      created_at: row.created_at,
      contact_name: row.contact_name,
      proofs: row.proofs,
      trouble: row.trouble,
      contact: row.contact,
      digest: row.digest,
    ))
  })
  |> result.map(first)
}

/// Whether a request to this name has not reached its deadline, whatever
/// its state.
///
/// ## Examples
///
/// ```gleam
/// store.has_live_intro_send(store, name, now)
/// // -> Ok(False)
/// ```
pub fn has_live_intro_send(
  store: Store,
  name: name_record.Name,
  now: Instant,
) -> Result(Bool, Error) {
  use rows <- result.map(query(
    store,
    sql.live_intro_send(
      name: name_record.name_to_string(name),
      now: now.unix_seconds,
    ),
  ))

  rows != []
}

/// The requests still kept, the unfinished ones first and then the newest,
/// after the first `skip` and at most `max`.
///
/// ## Examples
///
/// ```gleam
/// store.intro_sends(store, 0, 50)
/// // -> Ok([record])
/// ```
pub fn intro_sends(
  store: Store,
  skip: Int,
  max: Int,
) -> Result(List(SendRecord), Error) {
  use rows <- result.try(query(store, sql.intro_sends(limit: max, offset: skip)))

  list.try_map(rows, send_record)
}

/// The requests that have a step to take.
///
/// ## Examples
///
/// ```gleam
/// store.open_intro_sends(store)
/// // -> Ok([request])
/// ```
pub fn open_intro_sends(
  store: Store,
) -> Result(List(Id(intro_send.Outgoing)), Error) {
  use rows <- result.try(query(store, sql.open_intro_sends()))

  list.try_map(rows, fn(row) {
    id.from_bytes(row.request)
    |> result.map_error(fn(_) { corrupt("intro_sends") })
  })
}

/// What a preparing request needs, once its queue exists. `None` for a
/// request in any other state. This is the one read of its ticket and its
/// description.
///
/// ## Examples
///
/// ```gleam
/// store.intro_send_parts(store, request)
/// // -> Ok(Some(parts))
/// ```
pub fn intro_send_parts(
  store: Store,
  request: Id(intro_send.Outgoing),
) -> Result(Option(SendParts), Error) {
  use rows <- result.try(query(
    store,
    sql.intro_send_parts(request: id.to_bytes(request)),
  ))

  // The schema says that a preparing request has both values.
  list.try_map(rows, fn(row) {
    use ticket <- result.try(option.to_result(row.ticket, Nil))
    use description <- result.try(option.to_result(row.description, Nil))
    use inbox <- result.map(
      route.decode_inbox(row.inbox) |> result.replace_error(Nil),
    )

    SendParts(
      ticket: secret.new(ticket),
      description: secret.new(description),
      file: secret.new(row.file),
      inbox:,
    )
  })
  |> result.map(first)
  |> result.map_error(fn(_) { corrupt("intro_sends") })
}

/// Stores a request's sealed bytes, and erases its ticket and description
/// in the same transaction. Only a preparing request can be sealed, so its
/// bytes are written once. Any other is a `Conflict`.
///
/// ## Examples
///
/// ```gleam
/// store.seal_intro_send(store, request, sealed)
/// // -> Ok(Nil)
/// ```
pub fn seal_intro_send(
  store: Store,
  request: Id(intro_send.Outgoing),
  sealed: secret.Secret,
) -> Result(Nil, Error) {
  use <- transaction(store)

  // The bytes are exposed only to be written.
  use rows <- result.try(query(
    store,
    sql.seal_intro_send(
      sealed: Some(secret.expose(sealed)),
      request: id.to_bytes(request),
    ),
  ))

  one_row_or_conflict(rows)
}

/// Marks a sealed request as sending, before its first append.
///
/// ## Examples
///
/// ```gleam
/// store.begin_intro_send(store, request)
/// // -> Ok(Nil)
/// ```
pub fn begin_intro_send(
  store: Store,
  request: Id(intro_send.Outgoing),
) -> Result(Nil, Error) {
  use <- transaction(store)
  use rows <- result.try(query(
    store,
    sql.begin_intro_send(request: id.to_bytes(request)),
  ))

  one_row_or_conflict(rows)
}

/// A sealed or sending request's stored bytes, and `None` for a request in
/// any other state. This is the one read of them, so an append can carry
/// nothing else.
///
/// ## Examples
///
/// ```gleam
/// store.intro_send_sealed(store, request)
/// // -> Ok(Some(secret))
/// ```
pub fn intro_send_sealed(
  store: Store,
  request: Id(intro_send.Outgoing),
) -> Result(Option(secret.Secret), Error) {
  use rows <- result.map(query(
    store,
    sql.intro_send_sealed(request: id.to_bytes(request)),
  ))

  first(rows)
  |> option.then(fn(row) { row.sealed })
  |> option.map(secret.new)
}

/// Counts one more proof of work for a request, unless it has had `most`.
/// `False` means that it has, or that it may not be sent any more, and then
/// nothing is counted.
///
/// ## Examples
///
/// ```gleam
/// store.count_intro_proof(store, request, limits.max_intro_proofs)
/// // -> Ok(True)
/// ```
pub fn count_intro_proof(
  store: Store,
  request: Id(intro_send.Outgoing),
  most: Int,
) -> Result(Bool, Error) {
  use <- transaction(store)
  use rows <- result.map(query(
    store,
    sql.count_intro_proof(request: id.to_bytes(request), most:),
  ))

  rows != []
}

/// Ends a request as delivered and erases its sealed bytes.
///
/// ## Examples
///
/// ```gleam
/// store.deliver_intro_send(store, request)
/// // -> Ok(Nil)
/// ```
pub fn deliver_intro_send(
  store: Store,
  request: Id(intro_send.Outgoing),
) -> Result(Nil, Error) {
  use <- transaction(store)
  use rows <- result.try(query(
    store,
    sql.deliver_intro_send(request: id.to_bytes(request)),
  ))

  one_row_or_conflict(rows)
}

/// Records why an unfinished request has not been delivered yet. It changes
/// nothing else.
///
/// ## Examples
///
/// ```gleam
/// store.note_intro_send_trouble(store, request, intro_send.QueueFull)
/// // -> Ok(Nil)
/// ```
pub fn note_intro_send_trouble(
  store: Store,
  request: Id(intro_send.Outgoing),
  trouble: intro_send.Trouble,
) -> Result(Nil, Error) {
  use <- transaction(store)

  write(
    store,
    sql.note_intro_send_trouble(
      trouble: Some(intro_send.trouble_to_text(trouble)),
      request: id.to_bytes(request),
    ),
  )
}

/// Ends every unfinished request whose deadline has come, and erases what
/// it still held. One that began an append ends as unconfirmed, and any
/// other as expired. Then it deletes the finished requests that are older
/// than an idempotency key is kept (`limits.send_key_seconds`) and past
/// their deadline. All of it is one commit. A sweep that finds nothing to
/// do takes no write lock.
///
/// A request's offer has the same deadline, so `expirable_offers` retires
/// it at the same time.
///
/// ## Examples
///
/// ```gleam
/// store.sweep_intro_sends(store, now)
/// // -> Ok(Nil)
/// ```
pub fn sweep_intro_sends(store: Store, now: Instant) -> Result(Nil, Error) {
  let forget_before = now.unix_seconds - limits.send_key_seconds
  let now = now.unix_seconds

  use due <- result.try(query(
    store,
    sql.intro_send_sweep_due(now:, forget_before:),
  ))
  use <- bool.guard(due == [], Ok(Nil))
  use <- transaction(store)
  use _ <- result.try(write(store, sql.expire_intro_sends(now:)))
  use _ <- result.try(write(store, sql.lose_intro_sends(now:)))

  write(store, sql.prune_intro_sends(now:, forget_before:))
}

/// Builds an outgoing request's record from its row.
fn send_record(row: sql.IntroSends) -> Result(SendRecord, Error) {
  let broken = corrupt("intro_sends")

  use request <- result.try(
    id.from_bytes(row.request) |> result.replace_error(broken),
  )
  use invitation <- result.try(
    id.from_bytes(row.invitation) |> result.replace_error(broken),
  )
  use name <- result.try(
    name_record.parse_name(row.name) |> result.replace_error(broken),
  )
  use record <- result.try(
    name_record.decode(row.record) |> result.replace_error(broken),
  )
  use vouched_by <- result.try(parse_vouched_by(row.vouched_by))
  use state <- result.try(parse_send_state(row.state))
  use trouble <- result.try(
    intro_send.stored_trouble(row.trouble) |> result.replace_error(broken),
  )
  use contact <- result.map(optional_id(row.contact, "intro_sends"))

  SendRecord(
    request:,
    invitation:,
    name:,
    record:,
    vouched_by:,
    model: intro_send.Model(state:, deadline: Instant(row.deadline)),
    created_at: Instant(row.created_at),
    contact_name: row.contact_name,
    proofs: row.proofs,
    trouble:,
    contact:,
    digest: row.digest,
  )
}

/// Who a `vouched_by` column names. `name_record.pin_to_row` writes it.
fn parse_vouched_by(text: String) -> Result(name_record.VouchedBy, Error) {
  case text {
    "dnssec" -> Ok(name_record.DnssecVouched)
    "web-origin" -> Ok(name_record.WebOriginVouched)
    _ -> Error(corrupt("intro_sends"))
  }
}

/// The state an outgoing request's `state` column names. Only the queries
/// write it.
fn parse_send_state(name: String) -> Result(intro_send.State, Error) {
  // Any other text is a damaged row.
  case name {
    "preparing" -> Ok(intro_send.Preparing)
    "sealed" -> Ok(intro_send.Sealed)
    "sending" -> Ok(intro_send.Sending)
    "delivered" -> Ok(intro_send.Delivered)
    "connected" -> Ok(intro_send.Connected)
    "expired" -> Ok(intro_send.Expired)
    "unconfirmed" -> Ok(intro_send.Unconfirmed)
    _ -> Error(corrupt("intro_sends"))
  }
}

// ------------------------------------------------------------------ meta

/// A stored daemon-wide value, such as the agent identifier.
///
/// ## Examples
///
/// ```gleam
/// store.meta_get(store, "agent_id")
/// // -> Ok(Some(<<...>>))
/// ```
pub fn meta_get(store: Store, key: String) -> Result(Option(BitArray), Error) {
  use rows <- result.try(query(store, sql.meta_get(key:)))

  Ok(first(list.map(rows, fn(row) { row.value })))
}

/// Stores a daemon-wide value, replacing any earlier one.
///
/// ## Examples
///
/// ```gleam
/// store.meta_put(store, "agent_id", <<1:128>>)
/// // -> Ok(Nil)
/// ```
pub fn meta_put(
  store: Store,
  key: String,
  value: BitArray,
) -> Result(Nil, Error) {
  write(store, sql.meta_put(key:, value:))
}

// --------------------------------------------------------------- helpers

/// Decodes a relationship row's snapshot from its version, description and
/// blob columns, the three every state reader selects.
fn contact_record(
  store: Store,
  row: #(Int, String, BitArray),
) -> Result(ContactRecord, Error) {
  let #(version, description, blob) = row

  use relationship <- result.try(
    snapshot.decode_relationship(store.suite, blob)
    |> result.map_error(fn(_) { unreadable(blob, "relationships") }),
  )

  Ok(ContactRecord(version:, description:, relationship:))
}

/// Decodes an offer row's snapshot.
fn offer_record(
  store: Store,
  row: #(Int, String, BitArray),
) -> Result(OfferRecord, Error) {
  let #(version, description, blob) = row

  use offer <- result.try(
    snapshot.decode_offer(store.suite, blob)
    |> result.map_error(fn(_) { unreadable(blob, "offers") }),
  )

  Ok(OfferRecord(version:, description:, offer:))
}

/// The first row decoded as a relationship, or none.
fn one_contact(
  store: Store,
  rows: List(#(Int, String, BitArray)),
) -> Result(Option(ContactRecord), Error) {
  case rows {
    [] -> Ok(None)
    [row, ..] -> contact_record(store, row) |> result.map(Some)
  }
}

/// The first row decoded as an offer, or none.
fn one_offer(
  store: Store,
  rows: List(#(Int, String, BitArray)),
) -> Result(Option(OfferRecord), Error) {
  case rows {
    [] -> Ok(None)
    [row, ..] -> offer_record(store, row) |> result.map(Some)
  }
}

/// Builds a delivery record from its row, decoding each identifier.
fn delivery_record(row: sql.ReadyDeliveries) -> Result(DeliveryRecord, Error) {
  use message <- result.try(
    id.from_bytes(row.message_id)
    |> result.map_error(fn(_) { corrupt("deliveries") }),
  )
  use contact <- result.try(
    id.from_bytes(row.contact)
    |> result.map_error(fn(_) { corrupt("deliveries") }),
  )
  use in_reply_to <- result.try(optional_id(row.in_reply_to, "deliveries"))

  Ok(DeliveryRecord(
    message:,
    contact:,
    content_type: row.content_type,
    payload: secret.new(row.payload),
    in_reply_to:,
    received_at: Instant(row.received_at),
  ))
}

/// An optional identifier column of `table`: absent is fine, present must
/// decode.
fn optional_id(
  bytes: Option(BitArray),
  table: String,
) -> Result(Option(Id(kind)), Error) {
  // A reply target or an incident's contact is optional, but a stored one
  // must decode.
  case bytes {
    None -> Ok(None)

    Some(raw) ->
      id.from_bytes(raw)
      |> result.map(Some)
      |> result.map_error(fn(_) { corrupt(table) })
  }
}

/// The direction an audit row names; only the writer's two names are valid.
fn parse_direction(name: String) -> Result(Direction, Error) {
  // Any other text is a damaged row.
  case name {
    "in" -> Ok(Inbound)
    "out" -> Ok(Outbound)
    _ -> Error(corrupt("audit"))
  }
}

/// Builds an audit record from its row, decoding each identifier and the
/// direction.
fn audit_record(row: sql.AuditEntries) -> Result(AuditRecord, Error) {
  use contact <- result.try(
    id.from_bytes(row.contact) |> result.map_error(fn(_) { corrupt("audit") }),
  )
  use message <- result.try(
    id.from_bytes(row.message_id)
    |> result.map_error(fn(_) { corrupt("audit") }),
  )
  use direction <- result.try(parse_direction(row.direction))

  Ok(AuditRecord(
    contact:,
    direction:,
    message:,
    content_type: row.content_type,
    payload: secret.new(row.payload),
    at: Instant(row.at),
  ))
}

/// Builds an incident record from its row.
fn incident_record(row: sql.Incidents) -> Result(IncidentRecord, Error) {
  use kind <- result.try(parse_incident_kind(row.kind))
  use queue <- result.try(
    id.from_bytes(row.queue) |> result.map_error(fn(_) { corrupt("incidents") }),
  )
  use envelope <- result.try(
    id.from_bytes(row.envelope)
    |> result.map_error(fn(_) { corrupt("incidents") }),
  )
  use contact <- result.try(optional_id(row.contact, "incidents"))
  use message <- result.try(optional_id(row.message_id, "incidents"))

  Ok(IncidentRecord(
    kind:,
    queue:,
    envelope:,
    contact:,
    message:,
    attempts: row.attempts,
    at: Instant(row.at),
  ))
}

/// The `kind` column of an incident.
fn incident_kind_name(kind: IncidentKind) -> String {
  case kind {
    RepeatedMessageId -> "repeated_message"
    QuarantinedEnvelope -> "quarantined"
  }
}

/// The incident kind a `kind` column names; only the writer's names are
/// valid.
fn parse_incident_kind(name: String) -> Result(IncidentKind, Error) {
  // Any other text is a damaged row.
  case name {
    "repeated_message" -> Ok(RepeatedMessageId)
    "quarantined" -> Ok(QuarantinedEnvelope)
    _ -> Error(corrupt("incidents"))
  }
}

fn corrupt(table: String) -> Error {
  Corrupt("a row of " <> table <> " does not decode")
}

/// Why a snapshot blob of `table` did not decode: an older release wrote it,
/// or it is damaged.
fn unreadable(blob: BitArray, table: String) -> Error {
  case snapshot.is_older(blob) {
    True -> OlderState
    False -> corrupt(table)
  }
}

/// The `phase` column of a relationship.
fn relationship_phase(relationship: Relationship) -> String {
  case relationship.phase {
    relationship.Joining(..) -> "joining"
    relationship.AwaitingAccept(_) -> "awaiting"
    relationship.PendingApproval(_) -> "pending"
    relationship.Active(_) -> "active"
    relationship.Closed(_) -> "closed"
  }
}

/// The `phase` column of an offer.
fn offer_phase(offer: Offer) -> String {
  case offer.phase {
    offer.Provisioning(_) -> "provisioning"
    offer.Open(_) -> "open"
    offer.Consumed(..) -> "consumed"
    offer.Expired -> "expired"
  }
}

fn outcome_name(outcome: plan.ProcessedOutcome) -> String {
  case outcome {
    plan.Applied -> "applied"
    plan.Dropped -> "dropped"
  }
}

/// The `status` column of a delivery.
fn delivery_status(status: plan.DeliveryStatus) -> String {
  case status {
    plan.Ready -> "ready"
    plan.Held -> "held"
    plan.Expired -> "expired"
  }
}

fn direction_name(direction: plan.Direction) -> String {
  case direction {
    plan.In -> "in"
    plan.Out -> "out"
  }
}

/// The outbox kind its `kind` and `message_id` columns name, the inverse of
/// `outbound_kind`.
fn outbound_kind_of(
  name: String,
  message: Option(BitArray),
) -> Result(plan.OutboundKind, Error) {
  // A present identifier must decode; an absent one is valid only for the
  // handshake, which the case below decides.
  let message = case message {
    Some(bytes) -> id.from_bytes(bytes) |> result.replace_error(Nil)
    None -> Error(Nil)
  }

  // Only the writer's four names are valid, and every kind but the
  // handshake names its message.
  case name, message {
    "handshake", _ -> Ok(plan.Handshake)
    "application", Ok(sent) -> Ok(plan.ApplicationOut(sent))
    "receipt", Ok(sent) -> Ok(plan.ReceiptOut(sent))
    "control", Ok(sent) -> Ok(plan.ControlOut(sent))
    _, _ -> Error(corrupt("outbox"))
  }
}

/// The `kind` column and the message an outbox row is about, if any.
fn outbound_kind(
  kind: plan.OutboundKind,
) -> #(String, Option(Id(MessageKind))) {
  case kind {
    plan.Handshake -> #("handshake", None)
    plan.ApplicationOut(message:) -> #("application", Some(message))
    plan.ReceiptOut(message:) -> #("receipt", Some(message))
    plan.ControlOut(message:) -> #("control", Some(message))
  }
}

fn first(rows: List(a)) -> Option(a) {
  case rows {
    [row, ..] -> Some(row)
    [] -> None
  }
}

fn first_or(rows: List(a), default: a) -> a {
  case rows {
    [row, ..] -> row
    [] -> default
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
// A generated function in `daemon/sql` returns its statement's text, its
// parameters as parrot's `dev.Param`, and, for a statement that returns rows,
// the decoder for them. `query` and `write` bind those parameters as sqlight
// values and run the statement, so values travel as bound parameters and are
// never spliced into the SQL.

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
/// the column is nullable, and `daemon/internal/sql_param` has exactly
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
/// `daemon/sql`.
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

/// An encoded `Appended` response, for the receipt column.
///
/// ## Examples
///
/// ```gleam
/// store.receipt_bytes(receipt)
/// // -> <<...>>
/// ```
pub fn receipt_bytes(receipt: protocol.AppendReceipt) -> BitArray {
  codec.encode_response(protocol.Appended(receipt:))
}
