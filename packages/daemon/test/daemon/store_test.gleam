//// The durable store: settings, the modes of the state directory, the
//// refusal of a newer schema, and the commit's version check and atomicity.

import core/endpoint
import core/id
import core/limits
import core/offer
import core/plan.{Plan}
import core/relationship
import core/route
import core/secret
import core/time.{Instant}
import daemon/config
import daemon/node
import daemon/store
import daemon/support
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import primitives/suite
import simplifile
import sqlight

const at = Instant(1000)

fn open() -> #(store.Store, String) {
  let path = support.fresh("store") <> ".db"
  let assert Ok(opened) = store.open(path, suite.suite())

  #(opened, path)
}

fn terms() -> relationship.Terms {
  let assert Ok(port) = endpoint.port(7000)
  let assert Ok(inbox) = route.new_inbox(suite.suite(), endpoint.Loopback(port))

  relationship.Terms(inbox:, description: "peer", budget: 3)
}

/// A new offer, committed as `Provisioning`.
fn started(opened: store.Store) -> offer.Offer {
  let assert Ok(made) =
    offer.create(suite.suite(), terms(), offer.OperatorApproves, at)
  let assert Ok(_) = store.commit(opened, at, store.OfferStarted(made, "label"))

  made.state
}

pub fn durability_settings_are_in_effect_test() {
  let #(opened, _) = open()
  let assert Ok(settings) = store.settings(opened)

  assert settings.journal_mode == "wal"
  assert settings.synchronous == 2
  assert settings.fullfsync == 1
  assert settings.foreign_keys == 1
  assert settings.busy_timeout == store.busy_timeout_ms
  assert settings.user_version == store.schema_version
}

pub fn a_newer_schema_is_refused_test() {
  let #(opened, path) = open()
  let assert Ok(Nil) = store.close(opened)

  let assert Ok(connection) = sqlight.open(path)
  let assert Ok(Nil) = sqlight.exec("PRAGMA user_version=99", connection)
  let assert Ok(Nil) = sqlight.close(connection)

  let assert Error(store.FutureSchema(found: 99, supported:)) =
    store.open(path, suite.suite())
  assert supported == store.schema_version
}

/// Contacts of a release that signed with Ed25519 cannot be verified any
/// more (ADR-021). The daemon says so and does not start, and it does not
/// call the database damaged.
pub fn contacts_of_an_older_release_are_refused_test() {
  let mailbox = support.start_mailbox()
  let directory = support.fresh("older")
  let settings = support.daemon_config(mailbox, directory)
  let path = directory <> "/daemon.db"
  let assert Ok(Nil) = simplifile.create_directory_all(directory)

  let assert Ok(opened) = store.open(path, suite.suite())
  let #(contact, _) = joined(opened)
  assert store.refuse_older_state(opened) == Ok(Nil)
  let assert Ok(Nil) = store.close(opened)

  // Only the version record differs: type 0, one byte long.
  let assert Ok(connection) = sqlight.open(path)
  let assert Ok(Nil) =
    sqlight.exec(
      "UPDATE relationships
       SET blob = CAST(x'000101' || substr(blob, 4) AS BLOB);",
      connection,
    )
  let assert Ok(Nil) = sqlight.close(connection)

  let assert Ok(opened) = store.open(path, suite.suite())
  assert store.relationship_by_contact(opened, contact)
    == Error(store.OlderState)
  assert store.refuse_older_state(opened) == Error(store.OlderState)
  let assert Ok(Nil) = store.close(opened)

  assert node.start(settings) == Error(node.StateFromOlderRelease)
}

/// The refusal comes before the migrations. A file from a release with an
/// older schema is left at that schema, so the operator can go back to the
/// release that wrote it. The file here claims schema 5, v0.1.1's; it holds
/// today's tables, so a migration that ran would fail instead of refusing.
pub fn an_older_release_file_is_refused_before_it_is_migrated_test() {
  let mailbox = support.start_mailbox()
  let directory = support.fresh("older-schema")
  let settings = support.daemon_config(mailbox, directory)
  let path = directory <> "/daemon.db"
  let assert Ok(Nil) = simplifile.create_directory_all(directory)

  let assert Ok(opened) = store.open(path, suite.suite())
  let _ = joined(opened)
  let assert Ok(Nil) = store.close(opened)

  let assert Ok(connection) = sqlight.open(path)
  let assert Ok(Nil) =
    sqlight.exec(
      "UPDATE relationships
       SET blob = CAST(x'000101' || substr(blob, 4) AS BLOB);
       PRAGMA user_version=5;",
      connection,
    )
  let assert Ok(Nil) = sqlight.close(connection)

  assert store.file_age(path) == Ok(store.OlderRelease)
  assert node.start(settings) == Error(node.StateFromOlderRelease)

  let assert Ok(connection) = sqlight.open(path)
  let assert Ok([5]) =
    sqlight.query(
      "PRAGMA user_version",
      on: connection,
      with: [],
      expecting: decode.at([0], decode.int),
    )
  let assert Ok(Nil) = sqlight.close(connection)
}

/// A file of today's release, and one that does not exist yet, are not
/// refused.
pub fn a_current_or_missing_file_is_not_refused_test() {
  let #(opened, path) = open()
  let _ = started(opened)
  let assert Ok(Nil) = store.close(opened)

  assert store.file_age(path) == Ok(store.NotOlder)
  assert store.file_age(support.fresh("none") <> "-missing.db")
    == Ok(store.NotOlder)
}

/// A pending offer holds an identity too.
pub fn offers_of_an_older_release_are_refused_test() {
  let #(opened, path) = open()
  let _ = started(opened)
  let assert Ok(Nil) = store.close(opened)

  let assert Ok(connection) = sqlight.open(path)
  let assert Ok(Nil) =
    sqlight.exec(
      "UPDATE offers SET blob = CAST(x'000101' || substr(blob, 4) AS BLOB);",
      connection,
    )
  let assert Ok(Nil) = sqlight.close(connection)

  let assert Ok(opened) = store.open(path, suite.suite())
  assert store.refuse_older_state(opened) == Error(store.OlderState)
}

/// A file written by schema 1, with a committed outbox row, migrates to
/// schema 2 in place: the row survives, nothing is due for retransmission,
/// and the new fingerprint table answers.
pub fn a_populated_first_schema_migrates_test() {
  let #(opened, path) = open()
  let #(contact, _) = joined(opened)
  let assert Ok(Nil) = store.close(opened)

  // Take the file back to what a schema 1 build left on disk.
  let assert Ok(connection) = sqlight.open(path)
  let assert Ok(Nil) =
    sqlight.exec(
      "DROP INDEX outbox_retransmit;
       ALTER TABLE outbox DROP COLUMN retransmits;
       ALTER TABLE outbox DROP COLUMN retransmit_at;
       DROP TABLE fingerprints;
       DROP TABLE incidents;
       DROP TABLE attempts;
       DROP INDEX relationships_by_invitation;
       ALTER TABLE relationships DROP COLUMN invitation;
       DROP TABLE send_keys;
       DROP TABLE rendezvous_failures;
       DROP TABLE intro_names;
       DROP TABLE intro_requests;
       DROP TABLE intro_floor;
       DROP TABLE intro_pins;
       DROP TABLE intro_sends;
       PRAGMA user_version=1;",
      connection,
    )
  let assert Ok(rows_before) = outbox_rows(connection)
  let assert Ok(Nil) = sqlight.close(connection)
  assert rows_before > 0

  let assert Ok(migrated) = store.open(path, suite.suite())
  let assert Ok(settings) = store.settings(migrated)
  assert settings.user_version == store.schema_version
  assert store.due_retransmits(migrated, at, 16) == Ok([])
  assert store.fingerprint(migrated, contact, <<0:256>>) == Ok(None)
  let assert Ok(Nil) = store.close(migrated)

  let assert Ok(connection) = sqlight.open(path)
  assert outbox_rows(connection) == Ok(rows_before)
  let assert Ok(Nil) = sqlight.close(connection)
}

/// A populated database at schema 6, which is the last before published
/// names, migrates in place (ADR-017). Every row it held survives, the new
/// tables are there and empty, and the floor starts at nothing.
pub fn a_populated_sixth_schema_migrates_test() {
  let #(opened, path) = open()
  let #(contact, _) = joined(opened)
  let here = "127.0.0.1:4000"
  let assert Ok(store.Reserved(_)) =
    store.reserve_rendezvous_guess(opened, here, at)
  let assert Ok(Nil) = store.close(opened)

  // Take the file back to what a schema 6 build left on disk.
  let assert Ok(connection) = sqlight.open(path)
  let assert Ok(Nil) =
    sqlight.exec(
      "DROP TABLE intro_names;
       DROP TABLE intro_requests;
       DROP TABLE intro_floor;
       DROP TABLE intro_pins;
       DROP TABLE intro_sends;
       PRAGMA user_version=6;",
      connection,
    )
  let assert Ok(rows_before) = outbox_rows(connection)
  let assert Ok(Nil) = sqlight.close(connection)

  let assert Ok(migrated) = store.open(path, suite.suite())
  let assert Ok(settings) = store.settings(migrated)
  assert settings.user_version == store.schema_version
  let assert Ok(Some(found)) = store.relationship_by_contact(migrated, contact)
  assert found.relationship.contact == contact
  assert store.rendezvous_failures(migrated, here, at) == Ok(1)

  assert store.intro_names(migrated) == Ok([])
  assert store.intro_requests(migrated, 0, 10) == Ok([])
  assert store.intro_floor(migrated) == Ok(Instant(0))
  assert store.sweep_intro_requests(migrated, at) == Ok(Nil)
  let assert Ok(Nil) = store.close(migrated)

  let assert Ok(connection) = sqlight.open(path)
  assert outbox_rows(connection) == Ok(rows_before)
  let assert Ok(Nil) = sqlight.close(connection)
}

/// The schema itself refuses a finished request that keeps its ticket or
/// its description, an open one without them, a redeemed one without its
/// contact, and an approved one without its choices. So no statement can
/// leave one behind.
pub fn the_schema_holds_what_each_intro_state_may_keep_test() {
  let #(opened, path) = open()
  let assert Ok(Nil) = store.close(opened)
  let assert Ok(connection) = sqlight.open(path)
  let insert = fn(state, ticket, description, name, budget, contact) {
    sqlight.exec("DELETE FROM intro_requests;
       INSERT INTO intro_requests
         (locator, request, queue, name, state, deadline, keep_until,
          received_at, ticket, description, contact_description, budget,
          contact)
       VALUES (x'01', x'02', x'03', 'a@b.c', '" <> state <> "', 1, 1, 1, " <> ticket <> ", " <> description <> ", " <> name <> ", " <> budget <> ", " <> contact <> ");", connection)
    |> result.is_ok
  }

  assert insert("pending", "x'04'", "x''", "NULL", "NULL", "NULL")
  assert !insert("pending", "NULL", "x''", "NULL", "NULL", "NULL")
  assert !insert("pending", "x'04'", "NULL", "NULL", "NULL", "NULL")
  assert insert("approved", "x'04'", "x''", "'n'", "1", "NULL")
  assert !insert("approved", "x'04'", "x''", "NULL", "1", "NULL")
  assert !insert("approved", "x'04'", "x''", "'n'", "NULL", "NULL")
  assert insert("redeemed", "NULL", "NULL", "'n'", "1", "x'05'")
  assert !insert("redeemed", "NULL", "NULL", "'n'", "1", "NULL")

  list.each(["declined", "failed", "expired"], fn(state) {
    assert insert(state, "NULL", "NULL", "NULL", "NULL", "NULL")
    assert !insert(state, "x'04'", "NULL", "NULL", "NULL", "NULL")
    assert !insert(state, "NULL", "x''", "NULL", "NULL", "NULL")
    assert !insert(state, "NULL", "NULL", "NULL", "NULL", "x'05'")
  })
  let assert Ok(Nil) = sqlight.close(connection)
}

/// Reserved spoken-code guesses count per endpoint inside the window that
/// ends now, and a reservation prunes those that left it (ADR-016).
pub fn rendezvous_failures_count_inside_their_window_test() {
  let #(opened, _) = open()
  let window = limits.rendezvous_failure_window_seconds
  let here = "127.0.0.1:4000"
  let there = "127.0.0.1:4001"
  let later = Instant(at.unix_seconds + window)

  let assert Ok(store.Reserved(_)) =
    store.reserve_rendezvous_guess(opened, here, at)
  let assert Ok(store.Reserved(_)) =
    store.reserve_rendezvous_guess(opened, here, at)
  let assert Ok(store.Reserved(_)) =
    store.reserve_rendezvous_guess(opened, there, at)

  assert store.rendezvous_failures(opened, here, at) == Ok(2)
  assert store.rendezvous_failures(opened, there, at) == Ok(1)

  // The last second inside the window still counts; the next does not.
  let edge = Instant(later.unix_seconds - 1)
  assert store.rendezvous_failures(opened, here, edge) == Ok(2)
  assert store.rendezvous_failures(opened, here, later) == Ok(0)

  // A reservation made once the old ones left the window prunes them.
  let assert Ok(store.Reserved(_)) =
    store.reserve_rendezvous_guess(opened, there, later)
  assert store.rendezvous_failures(opened, here, at) == Ok(0)
  assert store.rendezvous_failures(opened, there, later) == Ok(1)
  let assert Ok(Nil) = store.close(opened)
}

/// At `limits.max_rendezvous_failures` standing reservations the next is
/// refused and writes nothing; another endpoint is unaffected, and a
/// release, which a verified success makes, gives exactly one place back.
pub fn a_reservation_past_the_cap_is_refused_and_a_release_frees_one_test() {
  let #(opened, _) = open()
  let here = "127.0.0.1:4000"
  let cap = limits.max_rendezvous_failures

  let reservations =
    list.map(list.repeat(Nil, cap), fn(_) {
      let assert Ok(store.Reserved(reservation)) =
        store.reserve_rendezvous_guess(opened, here, at)
      reservation
    })

  assert store.reserve_rendezvous_guess(opened, here, at)
    == Ok(store.CapReached)
  assert store.rendezvous_failures(opened, here, at) == Ok(cap)
  let assert Ok(store.Reserved(_)) =
    store.reserve_rendezvous_guess(opened, "127.0.0.1:4001", at)

  // A release deletes its own row only, and twice is as good as once.
  let assert [first, ..] = reservations
  let assert Ok(Nil) = store.release_rendezvous_guess(opened, first)
  let assert Ok(Nil) = store.release_rendezvous_guess(opened, first)
  assert store.rendezvous_failures(opened, here, at) == Ok(cap - 1)

  let assert Ok(store.Reserved(_)) =
    store.reserve_rendezvous_guess(opened, here, at)
  assert store.reserve_rendezvous_guess(opened, here, at)
    == Ok(store.CapReached)
  let assert Ok(Nil) = store.close(opened)
}

/// One more reservation than the cap, made at once from as many
/// connections to one file, yields exactly the cap: the count and the
/// insert share one `BEGIN IMMEDIATE` transaction, so no two of them read
/// the same count below the cap.
pub fn concurrent_reservations_never_pass_the_cap_test() {
  let #(opened, path) = open()
  let here = "127.0.0.1:4000"
  let cap = limits.max_rendezvous_failures
  let answers = process.new_subject()
  let ready = process.new_subject()

  // Every racer opens its connection first and waits for the start, so the
  // reservations begin together rather than in the order of the spawns.
  list.each(list.repeat(Nil, cap + 1), fn(_) {
    process.spawn(fn() {
      let go = process.new_subject()
      let assert Ok(own) = store.open(path, suite.suite())
      process.send(ready, go)
      let assert Ok(Nil) = process.receive(go, 10_000)
      process.send(answers, store.reserve_rendezvous_guess(own, here, at))
      let assert Ok(Nil) = store.close(own)
    })
  })

  let starts =
    list.map(list.repeat(Nil, cap + 1), fn(_) {
      let assert Ok(go) = process.receive(ready, 10_000)
      go
    })
  list.each(starts, fn(go) { process.send(go, Nil) })

  let guesses =
    list.map(starts, fn(_) {
      let assert Ok(Ok(guess)) = process.receive(answers, 10_000)
      guess
    })

  assert list.count(guesses, fn(guess) { guess == store.CapReached }) == 1
  assert store.rendezvous_failures(opened, here, at) == Ok(cap)
  let assert Ok(Nil) = store.close(opened)
}

fn outbox_rows(connection: sqlight.Connection) -> Result(Int, sqlight.Error) {
  let count = {
    use rows <- decode.field(0, decode.int)
    decode.success(rows)
  }

  use found <- result.try(sqlight.query(
    "SELECT count(*) FROM outbox",
    on: connection,
    with: [],
    expecting: count,
  ))
  let assert [rows] = found as "count(*) returns one row"
  Ok(rows)
}

pub fn the_state_directory_and_files_are_private_test() {
  let mailbox = support.start_mailbox()
  let settings = support.daemon_config(mailbox, support.fresh("modes"))
  let assert Ok(_) = node.start(settings)

  let mode = fn(path) {
    let assert Ok(info) = simplifile.file_info(path)
    simplifile.file_info_permissions_octal(info)
  }

  assert mode(settings.state_dir) == 0o700
  assert mode(settings.state_dir <> "/" <> node.database_file) == 0o600
  assert mode(settings.state_dir <> "/" <> node.lock_file) == 0o600
}

pub fn a_stale_version_is_a_conflict_and_changes_nothing_test() {
  let #(opened, _) = open()
  let made = started(opened)
  let opened_offer = offer.provisioned(made)

  // Version 5 was never written.
  assert store.commit(opened, at, store.OfferRevised(opened_offer, 5))
    |> result_is_conflict
  let assert Ok(Some(record)) = offer_by_queue(opened, made)
  let assert offer.Provisioning(_) = record.offer.phase
  assert record.version == 1

  // The right version succeeds once, and then it is stale.
  let assert Ok(_) =
    store.commit(opened, at, store.OfferRevised(opened_offer, 1))
  assert store.commit(opened, at, store.OfferRevised(opened_offer, 1))
    |> result_is_conflict
  let assert Ok(Some(after)) = offer_by_queue(opened, made)
  assert after.version == 2
}

pub fn a_failed_record_rolls_the_state_back_test() {
  let #(opened, _) = open()
  let made = started(opened)
  let opened_offer = offer.provisioned(made)
  let assert Ok(_) =
    store.commit(opened, at, store.OfferRevised(opened_offer, 1))

  // A joiner commits its handshake row once.
  let assert offer.Open(stock) = opened_offer.phase
  let assert Ok(joining) =
    relationship.join(
      suite.suite(),
      stock.invitation,
      endpoint.TorOrLoopback,
      terms(),
      at,
    )
  let assert Ok(_) =
    store.commit(opened, at, store.Started(joining, "invitation"))
  let assert Ok(started_session) =
    relationship.joined(suite.suite(), joining.state, at)
  let assert Ok(_) = store.commit(opened, at, store.Revised(started_session, 1))
  let assert Ok(Some(before)) =
    store.relationship_by_contact(opened, joining.state.contact)

  // The same outbox row again violates its key after the state write. The
  // whole commit must roll back, the state write included.
  let replay = Plan(..started_session, records: started_session.records)
  assert store.commit(opened, at, store.Revised(replay, before.version))
    |> result_is_failure

  let assert Ok(Some(after)) =
    store.relationship_by_contact(opened, joining.state.contact)
  assert after.version == before.version
}

/// A joiner's relationship, committed through `Revised` at version 2, with
/// the plan that wrote it.
fn joined(opened: store.Store) {
  let made = started(opened)
  let opened_offer = offer.provisioned(made)
  let assert Ok(_) =
    store.commit(opened, at, store.OfferRevised(opened_offer, 1))
  let assert offer.Open(stock) = opened_offer.phase
  let assert Ok(joining) =
    relationship.join(
      suite.suite(),
      stock.invitation,
      endpoint.TorOrLoopback,
      terms(),
      at,
    )
  let assert Ok(_) =
    store.commit(opened, at, store.Started(joining, "invitation"))
  let assert Ok(session) = relationship.joined(suite.suite(), joining.state, at)
  let assert Ok(_) = store.commit(opened, at, store.Revised(session, 1))

  #(joining.state.contact, session)
}

fn delivery(contact, payload: BitArray) -> plan.Record {
  let assert Ok(message) = id.from_bytes(<<9:128>>)

  plan.Delivered(
    message:,
    contact:,
    content_type: "text/plain",
    payload: secret.new(payload),
    in_reply_to: None,
    status: plan.Ready,
    at:,
  )
}

pub fn a_second_delivery_of_one_message_fails_the_whole_commit_test() {
  let #(opened, _) = open()
  let #(contact, session) = joined(opened)
  let assert Ok(Some(before)) = store.relationship_by_contact(opened, contact)

  // The first delivery of the message commits.
  let first = Plan(..session, records: [delivery(contact, <<"first":utf8>>)])
  let assert Ok(_) =
    store.commit(opened, at, store.Revised(first, before.version))
  let assert Ok(Some(middle)) = store.relationship_by_contact(opened, contact)
  assert middle.version == before.version + 1

  // A second delivery of the same message must not be ignored: the commit
  // fails and its state write rolls back with it.
  let second = Plan(..session, records: [delivery(contact, <<"second":utf8>>)])
  assert store.commit(opened, at, store.Revised(second, middle.version))
    |> result_is_failure
  let assert Ok(Some(after)) = store.relationship_by_contact(opened, contact)
  assert after.version == middle.version

  // The row that was stored first is the only one.
  let assert Ok(ready) = store.ready_deliveries(opened, None, 10)
  assert list.map(ready, fn(row) { secret.expose(row.payload) })
    == [<<"first":utf8>>]
}

fn offer_by_queue(opened: store.Store, made: offer.Offer) {
  let assert offer.Provisioning(stock) = made.phase
  store.offer_by_queue(opened, stock.inbox.queue)
}

fn result_is_conflict(outcome) -> Bool {
  case outcome {
    Error(store.Conflict) -> True
    _ -> False
  }
}

fn result_is_failure(outcome) -> Bool {
  case outcome {
    Error(_) -> True
    Ok(_) -> False
  }
}

pub fn meta_and_pending_counts_round_trip_test() {
  let #(opened, _) = open()

  assert store.meta_get(opened, "k") == Ok(None)
  let assert Ok(Nil) = store.meta_put(opened, "k", <<1, 2>>)
  assert store.meta_get(opened, "k") == Ok(Some(<<1, 2>>))
  assert store.pending_count(opened) == Ok(0)
  assert config.default_accept_budget > 0
}

/// The history the core is told is the deliveries' own: an identifier is
/// used once a delivery under it commits, on that relationship only. A
/// `RepeatedMessage` record becomes an incident the operator can list.
pub fn message_history_and_incidents_test() {
  let #(opened, _) = open()
  let #(contact, session) = joined(opened)
  let assert Ok(message) = id.from_bytes(<<9:128>>)
  let assert Ok(other) = id.from_bytes(<<8:128>>)
  let assert Ok(Some(before)) = store.relationship_by_contact(opened, contact)

  assert store.message_history(opened, contact, message)
    == Ok(relationship.FreshId)

  let assert Ok(queue) = id.from_bytes(<<3:128>>)
  let assert Ok(envelope) = id.from_bytes(<<4:128>>)
  let records = [
    delivery(contact, <<"first":utf8>>),
    plan.RepeatedMessage(contact:, message:, queue:, envelope:),
  ]
  let assert Ok(_) =
    store.commit(
      opened,
      at,
      store.Revised(Plan(..session, records:), before.version),
    )

  assert store.message_history(opened, contact, message)
    == Ok(relationship.UsedId)
  assert store.message_history(opened, contact, other)
    == Ok(relationship.FreshId)

  let assert Ok([incident]) = store.incidents(opened, 10)
  assert incident.kind == store.RepeatedMessageId
  assert incident.contact == Some(contact)
  assert incident.message == Some(message)
  assert incident.envelope == envelope
  assert incident.attempts == None
  assert store.incident_count(opened) == Ok(1)
}

/// An attempt count goes up one per call, survives a reopen of the file,
/// and is cleared by the `Processed` row that settles the envelope; a
/// quarantine writes that row as dropped and an incident with the count.
pub fn attempts_count_durably_and_settle_with_the_envelope_test() {
  let #(opened, path) = open()
  let assert Ok(queue) = id.from_bytes(<<5:128>>)
  let assert Ok(envelope) = id.from_bytes(<<6:128>>)
  let ref = plan.EnvelopeRef(queue:, envelope:, digest: <<1, 2>>)

  assert store.count_attempt(opened, queue, envelope) == Ok(1)
  assert store.count_attempt(opened, queue, envelope) == Ok(2)
  let assert Ok(Nil) = store.close(opened)

  let assert Ok(opened) = store.open(path, suite.suite())
  assert store.count_attempt(opened, queue, envelope) == Ok(3)

  let assert Ok(_) =
    store.commit(
      opened,
      at,
      store.Quarantined(ref:, contact: None, attempts: 3),
    )
  assert store.processed_digest(opened, queue, envelope) == Ok(Some(<<1, 2>>))
  assert store.unacked(opened, queue) == Ok([envelope])
  let assert Ok([incident]) = store.incidents(opened, 10)
  assert incident.kind == store.QuarantinedEnvelope
  assert incident.attempts == Some(3)
  assert incident.contact == None

  // Settled, the envelope's count starts again from nothing.
  assert store.count_attempt(opened, queue, envelope) == Ok(1)
}

/// A joiner names its invitation until it closes: accepting the invitation
/// again finds it while it lives, and starts afresh once it is closed, which
/// is how an operator recovers a joiner whose `Hello` was set aside (ADR-011).
pub fn a_closed_joiner_releases_its_invitation_test() {
  let #(opened, _) = open()
  let made = started(opened)
  let opened_offer = offer.provisioned(made)
  let assert Ok(_) =
    store.commit(opened, at, store.OfferRevised(opened_offer, 1))
  let assert offer.Open(stock) = opened_offer.phase
  let invitation = stock.invitation
  let join = fn() {
    let assert Ok(joining) =
      relationship.join(
        suite.suite(),
        invitation,
        endpoint.TorOrLoopback,
        terms(),
        at,
      )
    joining
  }

  let first = join()
  let assert Ok(_) = store.commit(opened, at, store.Started(first, "first"))
  assert store.contact_by_invitation(opened, invitation.id)
    == Ok(Some(first.state.contact))

  // A second live joiner for the same invitation is refused by the index.
  let second = join()
  assert store.commit(opened, at, store.Started(second, "second"))
    |> result_is_failure

  // Closed, the first releases the invitation for a fresh joiner.
  let assert Ok(closed) = relationship.close(suite.suite(), first.state, at)
  let assert Ok(_) = store.commit(opened, at, store.Revised(closed, 1))
  assert store.contact_by_invitation(opened, invitation.id) == Ok(None)
  let assert Ok(_) = store.commit(opened, at, store.Started(second, "second"))
  assert store.contact_by_invitation(opened, invitation.id)
    == Ok(Some(second.state.contact))
}
