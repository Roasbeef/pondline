//// Raw reads of the daemons' and the mailbox's tables, for the oracle and
//// the snapshot.
////
//// The oracle reads what is durable, not what any process believes: each
//// node's database is an in-memory SQLite shared cache, and the harness
//// holds its own connection to it (the keeper that also keeps the data
//// alive across restarts). Reading at quiescence, when no transaction is
//// open, sees exactly the committed state. Nothing here writes.
////
//// A read that fails is a harness fault, not a finding, so it panics with
//// the table's name.

import gleam/dynamic
import gleam/dynamic/decode
import gleam/list
import gleam/option.{type Option}
import gleam/string
import sim/internal/ffi_vm
import sqlight.{type Connection}

/// One daemon outbox row.
pub type Outbox {
  Outbox(
    envelope: BitArray,
    contact: BitArray,
    kind: String,
    message: Option(BitArray),
    padded: BitArray,
    status: String,
    attempts: Int,
    deadline: Int,
  )
}

/// One daemon `processed` row.
pub type Processed {
  Processed(queue: BitArray, envelope: BitArray, outcome: String, acked: Int)
}

/// One daemon delivery.
pub type Delivery {
  Delivery(
    seq: Int,
    contact: BitArray,
    message: BitArray,
    payload: BitArray,
    status: String,
  )
}

/// One daemon `sent_messages` row.
pub type Sent {
  Sent(message: BitArray, contact: BitArray, state: String)
}

/// One daemon offer row. The description is the operator's label, which
/// the sim makes unique per op, so a spoken-code run's offer is found by
/// the label its op gave it. `deadline` is its invitation's.
pub type Offer {
  Offer(
    invitation: BitArray,
    phase: String,
    description: String,
    deadline: Int,
    inbox_queue: BitArray,
    blob: BitArray,
  )
}

/// One daemon relationship row. `invitation` is set on a joiner's row and
/// names the invitation it redeemed (ADR-011). `description` is what the
/// contact is called.
pub type Relationship {
  Relationship(
    contact: BitArray,
    phase: String,
    description: String,
    inbox_queue: BitArray,
    invitation: Option(BitArray),
    blob: BitArray,
  )
}

/// One failed spoken-code confirmation a daemon recorded (ADR-016): the
/// rendezvous endpoint it is counted against and when, by the daemon's
/// clock, in unix seconds.
pub type Failure {
  Failure(seq: Int, endpoint: String, at: Int)
}

/// One rendezvous slot the mailbox holds (ADR-016): its identifier, its
/// nameplate, the hash of the claimant's read capability once claimed, and
/// its expiry in unix seconds by the mailbox's clock.
pub type Slot {
  Slot(
    rendezvous: BitArray,
    nameplate: Int,
    claimant_read: Option(BitArray),
    expires_at: Int,
  )
}

/// One name a daemon publishes (ADR-017), with its key pairs as stored.
pub type IntroName {
  IntroName(
    queue: BitArray,
    name: String,
    approval: String,
    state: String,
    current: BitArray,
    previous: Option(BitArray),
    revision: Int,
    settled: Int,
  )
}

/// One request a stranger sent to a daemon's name.
pub type IntroRequest {
  IntroRequest(
    locator: BitArray,
    request: BitArray,
    queue: BitArray,
    state: String,
    deadline: Int,
    keep_until: Int,
    ticket: Option(BitArray),
    description: Option(BitArray),
    contact_description: Option(String),
    budget: Option(Int),
    contact: Option(BitArray),
  )
}

/// One request a daemon sends to a published name.
pub type IntroSend {
  IntroSend(
    request: BitArray,
    invitation: BitArray,
    name: String,
    record: String,
    vouched_by: String,
    state: String,
    deadline: Int,
    created_at: Int,
    ticket: Option(BitArray),
    description: Option(BitArray),
    sealed: Option(BitArray),
    proofs: Int,
    trouble: Option(String),
    contact: Option(BitArray),
  )
}

/// The record a daemon accepted for a name.
pub type IntroPin {
  IntroPin(
    name: String,
    record: String,
    vouched_by: String,
    pinned_at: Int,
    revision: Int,
  )
}

/// Everything one daemon holds about published names, on both sides.
pub type Intro {
  Intro(
    names: List(IntroName),
    requests: List(IntroRequest),
    /// The latest deadline of a request it has deleted.
    floor: Int,
    sends: List(IntroSend),
    pins: List(IntroPin),
  )
}

/// One request the mailbox admitted to an intro queue, and when, by the
/// mailbox's clock.
pub type Admission {
  Admission(queue: BitArray, envelope: BitArray, at: Int)
}

/// One mailbox envelope or tombstone: which queue, which envelope.
pub type Stored {
  Stored(queue: BitArray, envelope: BitArray)
}

/// Every outbox row, in insertion order.
///
/// ## Examples
///
/// ```gleam
/// tables.outbox(keeper)
/// // -> [Outbox(..)]
/// ```
pub fn outbox(connection: Connection) -> List(Outbox) {
  let row = {
    use envelope <- decode.field(0, decode.bit_array)
    use contact <- decode.field(1, decode.bit_array)
    use kind <- decode.field(2, decode.string)
    use message <- decode.field(3, decode.optional(decode.bit_array))
    use padded <- decode.field(4, decode.bit_array)
    use status <- decode.field(5, decode.string)
    use attempts <- decode.field(6, decode.int)
    use deadline <- decode.field(7, decode.int)
    decode.success(Outbox(
      envelope:,
      contact:,
      kind:,
      message:,
      padded:,
      status:,
      attempts:,
      deadline:,
    ))
  }

  read(
    connection,
    "SELECT envelope, contact, kind, message_id, padded, status, attempts,
            deadline
     FROM outbox ORDER BY rowid",
    row,
  )
}

/// Every `processed` row.
///
/// ## Examples
///
/// ```gleam
/// tables.processed(keeper)
/// ```
pub fn processed(connection: Connection) -> List(Processed) {
  let row = {
    use queue <- decode.field(0, decode.bit_array)
    use envelope <- decode.field(1, decode.bit_array)
    use outcome <- decode.field(2, decode.string)
    use acked <- decode.field(3, decode.int)
    decode.success(Processed(queue:, envelope:, outcome:, acked:))
  }

  read(
    connection,
    "SELECT queue, envelope, outcome, acked FROM processed
     ORDER BY queue, envelope",
    row,
  )
}

/// Every delivery, oldest first.
///
/// ## Examples
///
/// ```gleam
/// tables.deliveries(keeper)
/// ```
pub fn deliveries(connection: Connection) -> List(Delivery) {
  let row = {
    use seq <- decode.field(0, decode.int)
    use contact <- decode.field(1, decode.bit_array)
    use message <- decode.field(2, decode.bit_array)
    use payload <- decode.field(3, decode.bit_array)
    use status <- decode.field(4, decode.string)
    decode.success(Delivery(seq:, contact:, message:, payload:, status:))
  }

  read(
    connection,
    "SELECT seq, contact, message_id, payload, status FROM deliveries
     ORDER BY seq",
    row,
  )
}

/// Every `sent_messages` row.
///
/// ## Examples
///
/// ```gleam
/// tables.sent(keeper)
/// ```
pub fn sent(connection: Connection) -> List(Sent) {
  let row = {
    use message <- decode.field(0, decode.bit_array)
    use contact <- decode.field(1, decode.bit_array)
    use state <- decode.field(2, decode.string)
    decode.success(Sent(message:, contact:, state:))
  }

  read(
    connection,
    "SELECT message_id, contact, state FROM sent_messages ORDER BY rowid",
    row,
  )
}

/// Every offer row.
///
/// ## Examples
///
/// ```gleam
/// tables.offers(keeper)
/// ```
pub fn offers(connection: Connection) -> List(Offer) {
  let row = {
    use invitation <- decode.field(0, decode.bit_array)
    use phase <- decode.field(1, decode.string)
    use description <- decode.field(2, decode.string)
    use inbox_queue <- decode.field(3, decode.bit_array)
    use blob <- decode.field(4, decode.bit_array)
    use deadline <- decode.field(5, decode.int)
    decode.success(Offer(
      invitation:,
      phase:,
      description:,
      deadline:,
      inbox_queue:,
      blob:,
    ))
  }

  read(
    connection,
    "SELECT invitation, phase, description, inbox_queue, blob, deadline
     FROM offers ORDER BY rowid",
    row,
  )
}

/// Every relationship row.
///
/// ## Examples
///
/// ```gleam
/// tables.relationships(keeper)
/// ```
pub fn relationships(connection: Connection) -> List(Relationship) {
  let row = {
    use contact <- decode.field(0, decode.bit_array)
    use phase <- decode.field(1, decode.string)
    use inbox_queue <- decode.field(2, decode.bit_array)
    use invitation <- decode.field(3, decode.optional(decode.bit_array))
    use blob <- decode.field(4, decode.bit_array)
    use description <- decode.field(5, decode.string)
    decode.success(Relationship(
      contact:,
      phase:,
      description:,
      inbox_queue:,
      invitation:,
      blob:,
    ))
  }

  read(
    connection,
    "SELECT contact, phase, inbox_queue, invitation, blob, description
     FROM relationships ORDER BY rowid",
    row,
  )
}

/// Every failed spoken-code confirmation a daemon has recorded, oldest
/// first.
///
/// ## Examples
///
/// ```gleam
/// tables.rendezvous_failures(keeper)
/// // -> [Failure(seq: 1, endpoint: "aaaa…d.onion:80", at: 1_800_000_012)]
/// ```
pub fn rendezvous_failures(connection: Connection) -> List(Failure) {
  let row = {
    use seq <- decode.field(0, decode.int)
    use endpoint <- decode.field(1, decode.string)
    use at <- decode.field(2, decode.int)
    decode.success(Failure(seq:, endpoint:, at:))
  }

  read(
    connection,
    "SELECT seq, endpoint, at FROM rendezvous_failures ORDER BY seq",
    row,
  )
}

/// Every rendezvous slot the mailbox holds, expired ones the sweep has not
/// reached included.
///
/// ## Examples
///
/// ```gleam
/// tables.slots(mailbox_keeper)
/// // -> [Slot(rendezvous: <<..>>, nameplate: 482_719, ..)]
/// ```
pub fn slots(connection: Connection) -> List(Slot) {
  let row = {
    use rendezvous <- decode.field(0, decode.bit_array)
    use nameplate <- decode.field(1, decode.int)
    use claimant_read <- decode.field(2, decode.optional(decode.bit_array))
    use expires_at <- decode.field(3, decode.int)
    decode.success(Slot(rendezvous:, nameplate:, claimant_read:, expires_at:))
  }

  read(
    connection,
    "SELECT rendezvous_id, nameplate, claimant_read_hash, expires_at
     FROM rendezvous ORDER BY rendezvous_id",
    row,
  )
}

/// Everything a daemon holds about published names.
///
/// ## Examples
///
/// ```gleam
/// tables.intro(keeper).sends
/// // -> [IntroSend(state: "preparing", ..)]
/// ```
pub fn intro(connection: Connection) -> Intro {
  Intro(
    names: intro_names(connection),
    requests: intro_requests(connection),
    floor: intro_floor(connection),
    sends: intro_sends(connection),
    pins: intro_pins(connection),
  )
}

/// Every name, oldest first.
fn intro_names(connection: Connection) -> List(IntroName) {
  let row = {
    use queue <- decode.field(0, decode.bit_array)
    use name <- decode.field(1, decode.string)
    use approval <- decode.field(2, decode.string)
    use state <- decode.field(3, decode.string)
    use current <- decode.field(4, decode.bit_array)
    use previous <- decode.field(5, decode.optional(decode.bit_array))
    use revision <- decode.field(6, decode.int)
    use settled <- decode.field(7, decode.int)

    decode.success(IntroName(
      queue:,
      name:,
      approval:,
      state:,
      current:,
      previous:,
      revision:,
      settled:,
    ))
  }

  read(
    connection,
    "SELECT queue, name, approval, state, current_pair, previous_pair,
            revision, settled
     FROM intro_names ORDER BY rowid",
    row,
  )
}

/// Every request received, oldest first.
fn intro_requests(connection: Connection) -> List(IntroRequest) {
  let row = {
    use locator <- decode.field(0, decode.bit_array)
    use request <- decode.field(1, decode.bit_array)
    use queue <- decode.field(2, decode.bit_array)
    use state <- decode.field(3, decode.string)
    use deadline <- decode.field(4, decode.int)
    use keep_until <- decode.field(5, decode.int)
    use ticket <- decode.field(6, decode.optional(decode.bit_array))
    use description <- decode.field(7, decode.optional(decode.bit_array))

    use contact_description <- decode.field(8, decode.optional(decode.string))
    use budget <- decode.field(9, decode.optional(decode.int))
    use contact <- decode.field(10, decode.optional(decode.bit_array))

    decode.success(IntroRequest(
      locator:,
      request:,
      queue:,
      state:,
      deadline:,
      keep_until:,
      ticket:,
      description:,
      contact_description:,
      budget:,
      contact:,
    ))
  }

  read(
    connection,
    "SELECT locator, request, queue, state, deadline, keep_until, ticket,
            description, contact_description, budget, contact
     FROM intro_requests ORDER BY seq",
    row,
  )
}

/// The one floor row.
fn intro_floor(connection: Connection) -> Int {
  let row = {
    use floor <- decode.field(0, decode.int)
    decode.success(floor)
  }

  let assert [floor] =
    read(connection, "SELECT floor FROM intro_floor WHERE id = 1", row)
    as "the schema gives every daemon one floor"

  floor
}

/// Every request sent, oldest first.
fn intro_sends(connection: Connection) -> List(IntroSend) {
  let row = {
    use request <- decode.field(0, decode.bit_array)
    use invitation <- decode.field(1, decode.bit_array)
    use name <- decode.field(2, decode.string)
    use record <- decode.field(3, decode.string)
    use vouched_by <- decode.field(4, decode.string)
    use state <- decode.field(5, decode.string)
    use deadline <- decode.field(6, decode.int)
    use created_at <- decode.field(7, decode.int)

    use ticket <- decode.field(8, decode.optional(decode.bit_array))
    use description <- decode.field(9, decode.optional(decode.bit_array))
    use sealed <- decode.field(10, decode.optional(decode.bit_array))
    use proofs <- decode.field(11, decode.int)
    use trouble <- decode.field(12, decode.optional(decode.string))
    use contact <- decode.field(13, decode.optional(decode.bit_array))

    decode.success(IntroSend(
      request:,
      invitation:,
      name:,
      record:,
      vouched_by:,
      state:,
      deadline:,
      created_at:,
      ticket:,
      description:,
      sealed:,
      proofs:,
      trouble:,
      contact:,
    ))
  }

  read(
    connection,
    "SELECT request, invitation, name, record, vouched_by, state, deadline,
            created_at, ticket, description, sealed, proofs, trouble, contact
     FROM intro_sends ORDER BY seq",
    row,
  )
}

/// Every pin.
fn intro_pins(connection: Connection) -> List(IntroPin) {
  let row = {
    use name <- decode.field(0, decode.string)
    use record <- decode.field(1, decode.string)
    use vouched_by <- decode.field(2, decode.string)
    use pinned_at <- decode.field(3, decode.int)
    use revision <- decode.field(4, decode.int)
    decode.success(IntroPin(name:, record:, vouched_by:, pinned_at:, revision:))
  }

  read(
    connection,
    "SELECT name, record, vouched_by, pinned_at, revision FROM intro_pins
     ORDER BY name",
    row,
  )
}

/// Every request the mailbox has admitted to an intro queue and still
/// counts or remembers.
///
/// ## Examples
///
/// ```gleam
/// tables.admissions(mailbox_keeper)
/// // -> [Admission(..)]
/// ```
pub fn admissions(connection: Connection) -> List(Admission) {
  let row = {
    use queue <- decode.field(0, decode.bit_array)
    use envelope <- decode.field(1, decode.bit_array)
    use at <- decode.field(2, decode.int)
    decode.success(Admission(queue:, envelope:, at:))
  }

  read(
    connection,
    "SELECT queue_id, envelope_id, admitted_at FROM intro_admissions
     ORDER BY queue_id, envelope_id",
    row,
  )
}

/// Every envelope the mailbox stores.
///
/// ## Examples
///
/// ```gleam
/// tables.envelopes(mailbox_keeper)
/// ```
pub fn envelopes(connection: Connection) -> List(Stored) {
  read(
    connection,
    "SELECT queue_id, envelope_id FROM envelopes ORDER BY seq",
    stored(),
  )
}

/// Every tombstone the mailbox keeps.
///
/// ## Examples
///
/// ```gleam
/// tables.tombstones(mailbox_keeper)
/// ```
pub fn tombstones(connection: Connection) -> List(Stored) {
  read(
    connection,
    "SELECT queue_id, envelope_id FROM tombstones
     ORDER BY queue_id, envelope_id",
    stored(),
  )
}

/// The envelopes the mailbox's backup holds that it has tombstoned since,
/// oldest first: what a restore from the backup brings back
/// (`sim/restore`).
///
/// ## Examples
///
/// ```gleam
/// tables.restorable(mailbox_keeper)
/// ```
pub fn restorable(connection: Connection) -> List(Stored) {
  read(
    connection,
    "SELECT b.queue_id, b.envelope_id FROM sim_backup AS b
     JOIN tombstones AS t
       ON t.queue_id = b.queue_id AND t.envelope_id = b.envelope_id
     ORDER BY b.seq",
    stored(),
  )
}

/// A `(queue, envelope)` row.
fn stored() -> decode.Decoder(Stored) {
  use queue <- decode.field(0, decode.bit_array)
  use envelope <- decode.field(1, decode.bit_array)
  decode.success(Stored(queue:, envelope:))
}

/// Every row of `table` as a digest of its whole value, sorted: the
/// snapshot's view. A digest rather than the printed row, because printing
/// a padded envelope byte by byte cost more than the run that wrote it.
///
/// ## Examples
///
/// ```gleam
/// tables.dump(keeper, "outbox")
/// // -> ["0a1b..", ..]
/// ```
pub fn dump(connection: Connection, table: String) -> List(String) {
  read(connection, "SELECT * FROM " <> table, decode.dynamic)
  |> list.map(fn(row: dynamic.Dynamic) { ffi_vm.term_digest(row) })
  |> list.sort(string.compare)
}

/// Runs one read, panicking with the statement if it fails.
fn read(
  connection: Connection,
  sql: String,
  row: decode.Decoder(a),
) -> List(a) {
  let assert Ok(rows) =
    sqlight.query(sql, on: connection, with: [], expecting: row)
    as "the harness's read of a node's table failed"

  rows
}
