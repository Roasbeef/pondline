//// Pairing by spoken code (ADR-016), between real daemons and a real
//// mailbox over loopback: the honest pairing, then each way a run can end
//// without pairing, told apart on both sides with the durable count of
//// failed confirmations; a stranger who claims first; the cap on failures
//// and its window; and a daemon restarted mid-run.

import core/capability
import core/endpoint
import core/id.{type Id, type Rendezvous}
import core/limits
import core/mailbox/protocol.{RendezvousMessage}
import core/offer
import core/pairing_code
import core/rendezvous
import core/secret.{type Secret}
import daemon/api
import daemon/config
import daemon/engine
import daemon/mailbox_client
import daemon/node
import daemon/store
import daemon/support
import gleam/bit_array
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import primitives/suite as primitive_suite
import simplifile
import sqlight

// ------------------------------------------------------------- fixtures

fn text(code: Secret) -> String {
  let assert Ok(text) = bit_array.to_string(secret.expose(code))
  text
}

/// The code with its last word replaced by another word on the list: one
/// word misheard.
fn misheard(code: Secret) -> Secret {
  let assert [plate, first, second, third] = string.split(text(code), "-")
  let other = case third {
    "abandon" -> "ability"
    _ -> "abandon"
  }

  secret.new(<<plate:utf8, "-", first:utf8, "-", second:utf8, "-", other:utf8>>)
}

/// The text a daemon's failure count is kept under for a mailbox.
fn endpoint_text(mailbox: support.Mailbox) -> String {
  let assert Ok(port) = endpoint.port(mailbox.port)
  endpoint.to_string(endpoint.Loopback(port))
}

fn failures(daemon: api.Daemon, mailbox: support.Mailbox) -> Int {
  let assert Ok(count) =
    engine.rendezvous_failures(
      api.engine_handle(daemon),
      endpoint_text(mailbox),
    )
  count
}

/// How many rows a table of a SQLite file holds.
fn rows(path: String, table: String) -> Int {
  let assert Ok(connection) = sqlight.open(path)
  let assert Ok(Nil) = sqlight.exec("PRAGMA busy_timeout=5000", connection)
  let assert Ok([count]) =
    sqlight.query(
      "SELECT COUNT(*) FROM " <> table,
      on: connection,
      with: [],
      expecting: decode.field(0, decode.int, decode.success),
    )
  let assert Ok(Nil) = sqlight.close(connection)
  count
}

fn active(daemon: api.Daemon) -> Id(id.Contact) {
  support.eventually(15_000, fn() {
    let assert Ok(views) = api.contacts(daemon)

    case list.find(views, fn(view) { view.phase == api.Active }) {
      Ok(view) -> Some(view.contact)
      Error(Nil) -> None
    }
  })
}

/// One call to the mailbox from outside any daemon, as a stranger makes it.
fn raw(
  mailbox: support.Mailbox,
  request: protocol.Request,
) -> protocol.Response {
  let assert Ok(port) = endpoint.port(mailbox.port)
  let assert Ok(response) =
    mailbox_client.call(
      support.loopback_dialer(),
      endpoint.Loopback(port),
      "stranger",
      request,
      30_000,
    )
  response
}

fn capability(n: Int) -> capability.Capability(a) {
  let assert Ok(made) = capability.from_bytes(<<n:256>>)
  made
}

/// Claims the slot `code` names with a stranger's own capabilities.
fn claim_as_stranger(mailbox: support.Mailbox, code: Secret) -> Id(Rendezvous) {
  let assert Ok(parsed) = pairing_code.decode(text(code))
  let assert protocol.RendezvousClaimed(rendezvous:, ..) =
    raw(
      mailbox,
      protocol.ClaimRendezvous(
        nameplate: pairing_code.nameplate(parsed),
        read: capability(901),
        append: capability(902),
      ),
    )
  rendezvous
}

// ---------------------------------------------------------------- paired

/// The whole path a spoken code stands for: the inviter prints a code with
/// its ticket already stored, the joiner pairs with it, both relationships
/// become active and a message crosses, as a ticket's would. The inviter
/// reports paired, nothing is counted, and the slot is gone.
pub fn a_spoken_code_pairs_two_daemons_and_a_message_crosses_test() {
  let mailbox = support.start_mailbox()
  let #(a, _) = support.start_daemon(mailbox)
  let #(b, _) = support.start_daemon(mailbox)

  let assert Ok(invited) = api.invite_code(a, "by voice", offer.AutoApprove, 5)

  // The code is handed out only once the ticket's blob is stored and the
  // slot is open, so the ticket exists before any message can be read.
  assert rows(mailbox.path, "blobs") == 1
  assert rows(mailbox.path, "rendezvous") == 1
  let assert Ok(_) = pairing_code.decode(text(invited.code))

  // A typed code arrives with its newline; the CLI trims it, so here it is
  // exact.
  let assert Ok(api.Paired(contact: Some(at_b))) =
    api.accept_code(b, invited.code, None, "inviter", None)
  assert api.await_code(a, invited.run) == Ok(api.Paired(contact: None))

  let at_a = active(a)
  assert active(b) == at_b

  let assert Ok(sent) =
    api.send(a, at_a, "text/plain", secret.new(<<"hi":utf8>>), None)
  let delivered =
    support.eventually(15_000, fn() {
      let assert Ok(found) = api.receive(b, None, 10)
      case found {
        [] -> None
        [first, ..] -> Some(first)
      }
    })
  assert delivered.message == sent

  assert rows(mailbox.path, "rendezvous") == 0
  assert rows(mailbox.path, "rendezvous_messages") == 0
  assert failures(a, mailbox) == 0
  assert failures(b, mailbox) == 0

  let _ = node.stop(a)
  let _ = node.stop(b)
}

// --------------------------------------------------------------- endings

/// One misheard word: the inviter's check fails and it sends nothing, the
/// joiner's confirmation goes unanswered, and each side counts one failed
/// confirmation at the mailbox. Nobody pairs and the slot is gone.
pub fn one_wrong_word_fails_and_counts_on_both_sides_test() {
  let mailbox = support.start_mailbox()
  let #(a, _) = support.start_daemon(mailbox)
  let #(b, _) = support.start_daemon(mailbox)

  let assert Ok(invited) = api.invite_code(a, "misheard", offer.AutoApprove, 5)

  assert api.accept_code(b, misheard(invited.code), None, "x", None)
    == Ok(api.ConfirmationFailed)
  assert api.await_code(a, invited.run) == Ok(api.ConfirmationFailed)

  assert failures(a, mailbox) == 1
  assert failures(b, mailbox) == 1
  assert api.contacts(b) == Ok([])
  assert rows(mailbox.path, "rendezvous") == 0

  let _ = node.stop(a)
  let _ = node.stop(b)
}

/// A code nobody uses ends never claimed once its slot expires by the
/// mailbox's clock, and costs nothing.
pub fn a_code_nobody_claims_ends_never_claimed_test() {
  let shift = support.fresh("never_claimed")
  let mailbox = support.start_mailbox_on(support.shiftable_clock(shift))
  let #(a, _) = support.start_daemon(mailbox)

  let assert Ok(invited) = api.invite_code(a, "unused", offer.AutoApprove, 5)
  support.shift_clock(shift, limits.rendezvous_seconds + 1)

  assert api.await_code(a, invited.run) == Ok(api.NeverClaimed)
  assert failures(a, mailbox) == 0

  let _ = node.stop(a)
}

/// A joiner that claims, sends its first message and then goes silent
/// stalls the inviter when the claimed slot expires: the inviter answered
/// and never saw a confirmation, so nothing is counted.
pub fn a_joiner_that_stops_stalls_the_inviter_test() {
  let shift = support.fresh("stalled")
  let mailbox = support.start_mailbox_on(support.shiftable_clock(shift))
  let #(a, _) = support.start_daemon(mailbox)
  let suite = primitive_suite.suite()

  let assert Ok(invited) = api.invite_code(a, "stalls", offer.AutoApprove, 5)
  let assert Ok(code) = pairing_code.decode(text(invited.code))
  let run = claim_as_stranger(mailbox, invited.code)

  let assert Ok(#(_, m1)) = rendezvous.join(suite, code, run)
  assert raw(mailbox, protocol.RendezvousSend(run, capability(902), 0, m1))
    == protocol.RendezvousSent

  // The inviter's answer arrives, and then the joiner says nothing more.
  let assert protocol.RendezvousMessages([RendezvousMessage(index: 0, ..)]) =
    raw(mailbox, protocol.RendezvousFetch(run, capability(901), -1, 25))
  support.shift_clock(shift, limits.rendezvous_claimed_seconds + 1)

  assert api.await_code(a, invited.run) == Ok(api.Stalled)
  assert failures(a, mailbox) == 0

  let _ = node.stop(a)
}

/// A stranger who learns the nameplate and claims first spends the code.
/// The real joiner's claim is refused, plainly and at no cost, because the
/// first claim stands. The stranger's guess at the words fails the
/// inviter's check, which the inviter counts.
pub fn a_stranger_who_claims_first_spends_the_code_test() {
  let mailbox = support.start_mailbox()
  let #(a, _) = support.start_daemon(mailbox)
  let #(b, _) = support.start_daemon(mailbox)
  let suite = primitive_suite.suite()

  let assert Ok(invited) = api.invite_code(a, "guessed", offer.AutoApprove, 5)
  let run = claim_as_stranger(mailbox, invited.code)

  assert api.accept_code(b, invited.code, None, "x", None)
    == Error(api.Refused(
      "no code is open under that nameplate at the rendezvous; it may have expired or been used",
    ))
  assert failures(b, mailbox) == 0

  // The stranger runs the joiner's half with words of its own.
  let assert Ok(guess) = pairing_code.decode(text(misheard(invited.code)))
  let assert Ok(#(sent, m1)) = rendezvous.join(suite, guess, run)
  assert raw(mailbox, protocol.RendezvousSend(run, capability(902), 0, m1))
    == protocol.RendezvousSent
  let assert protocol.RendezvousMessages([RendezvousMessage(index: 0, body: m2)]) =
    raw(mailbox, protocol.RendezvousFetch(run, capability(901), -1, 25))
  let assert Ok(#(_, m3)) = rendezvous.joiner_confirm(suite, sent, m2)
  assert raw(mailbox, protocol.RendezvousSend(run, capability(902), 1, m3))
    == protocol.RendezvousSent

  assert api.await_code(a, invited.run) == Ok(api.ConfirmationFailed)
  assert failures(a, mailbox) == 1
  assert rows(mailbox.path, "rendezvous") == 0

  let _ = node.stop(a)
  let _ = node.stop(b)
}

// -------------------------------------------------------------------- cap

/// The refusal past the cap, which sends the operator to a ticket.
const capped =
  api.Refused(
    "too many pairing codes failed at this rendezvous recently; pair with a ticket instead (invite create --ticket) and compare fingerprints",
  )

/// Guesses reserved longer ago than the window do not count, and are
/// pruned when the next is reserved. Once `limits.max_rendezvous_failures`
/// fall inside the window, the daemon refuses codes at that endpoint both
/// to invite and to join, before anything is minted or claimed, while
/// another endpoint is unaffected.
pub fn failures_past_the_cap_refuse_codes_at_that_endpoint_test() {
  let shift = support.fresh("cap")
  let mailbox = support.start_mailbox()
  let other = support.start_mailbox()
  let directory = support.fresh("cap_state")
  let settings =
    config.Config(
      ..support.daemon_config(mailbox, directory),
      clock: support.shiftable_clock(shift),
    )
  let assert Ok(a) = node.start(settings)
  let at = endpoint_text(mailbox)
  let record = fn() {
    let assert Ok(store.Reserved(_)) =
      engine.reserve_rendezvous_guess(api.engine_handle(a), at)
    Nil
  }

  // A full cap's worth, all of it older than the window.
  support.shift_clock(shift, 0 - limits.rendezvous_failure_window_seconds - 1)
  list.each(list.repeat(Nil, limits.max_rendezvous_failures), fn(_) { record() })
  support.shift_clock(shift, 0)

  assert failures(a, mailbox) == 0
  let assert Ok(fresh) =
    api.invite_code(a, "still allowed", offer.AutoApprove, 5)

  // Reserving one now prunes the old ones; then the cap is reached, and
  // the engine refuses one more.
  record()
  assert rows(directory <> "/daemon.db", "rendezvous_failures") == 1
  list.each(list.repeat(Nil, limits.max_rendezvous_failures - 1), fn(_) {
    record()
  })
  assert failures(a, mailbox) == limits.max_rendezvous_failures
  assert engine.reserve_rendezvous_guess(api.engine_handle(a), at)
    == Ok(store.CapReached)

  let blobs = rows(mailbox.path, "blobs")
  assert api.invite_code(a, "refused", offer.AutoApprove, 5) == Error(capped)
  assert rows(mailbox.path, "blobs") == blobs
  assert api.accept_code(a, fresh.code, None, "x", None) == Error(capped)

  // Another rendezvous is counted apart: the joiner goes on to claim there,
  // and is refused only because no such code is open there.
  assert api.accept_code(a, fresh.code, Some(endpoint_text(other)), "x", None)
    == Error(api.Refused(
      "no code is open under that nameplate at the rendezvous; it may have expired or been used",
    ))

  let _ = node.stop(a)
}

/// With the cap at `N`, `N + 1` codes accepted side by side at one
/// rendezvous, each misheard, spend at most `N` guesses on each side. Every
/// joiner passes the early count, which reads zero for all of them; the
/// reservation each makes before sending `m3` is what stops the last, which
/// sends nothing and ends `Stalled`, and its inviter, never shown an `m3`,
/// stalls uncounted.
pub fn concurrent_codes_spend_at_most_the_cap_test() {
  let mailbox = support.start_mailbox()
  let #(a, _) = support.start_daemon(mailbox)
  let #(b, _) = support.start_daemon(mailbox)
  let cap = limits.max_rendezvous_failures
  let joined = process.new_subject()

  let invites =
    list.map(list.repeat(Nil, cap + 1), fn(_) {
      let assert Ok(invited) =
        api.invite_code(a, "side by side", offer.AutoApprove, 5)
      invited
    })

  list.each(invites, fn(invited) {
    process.spawn(fn() {
      process.send(
        joined,
        api.accept_code(b, misheard(invited.code), None, "x", None),
      )
    })
  })

  let joiner_endings =
    list.map(invites, fn(_) {
      let assert Ok(ending) = process.receive(joined, 120_000)
      ending
    })
  let inviter_endings =
    list.map(invites, fn(invited) { api.await_code(a, invited.run) })

  assert list.count(joiner_endings, fn(ending) {
      ending == Ok(api.ConfirmationFailed)
    })
    == cap
  assert list.count(joiner_endings, fn(ending) { ending == Ok(api.Stalled) })
    == 1
  assert list.count(inviter_endings, fn(ending) {
      ending == Ok(api.ConfirmationFailed)
    })
    == cap
  assert failures(a, mailbox) == cap
  assert failures(b, mailbox) == cap

  let _ = node.stop(a)
  let _ = node.stop(b)
}

// ------------------------------------------------------------ engine faults

/// A daemon with no faults, and the path of its database.
fn start_honest(mailbox: support.Mailbox) -> #(api.Daemon, String) {
  let #(daemon, settings) = support.start_daemon(mailbox)

  #(daemon, settings.state_dir <> "/daemon.db")
}

/// A daemon on a fresh state directory whose engine answers `fate` for the
/// one job kind `only` and runs every other job normally, so a test faults
/// the reservation or the release and nothing else, and on one side only.
fn start_faulted(
  mailbox: support.Mailbox,
  only: engine.JobKind,
  fate: engine.JobFate,
) -> #(api.Daemon, String) {
  let directory = support.fresh("faulted_state")
  let settings =
    config.Config(
      ..support.daemon_config(mailbox, directory),
      engine_faults: Some(fn(kind) {
        case kind == only {
          True -> fate
          False -> engine.Apply
        }
      }),
    )
  let assert Ok(daemon) = node.start(settings)

  #(daemon, directory <> "/daemon.db")
}

/// A joiner whose reservation fails before it applies spends nothing: the
/// run ends `Stalled`, the row was never written, and `m3` (which carries
/// `confirm_J`) is never sent. The inviter, shown no `m3`, judges nothing:
/// it ends `Stalled` rather than `ConfirmationFailed` and its own count
/// does not grow.
pub fn a_joiner_whose_reservation_fails_before_apply_never_sends_m3_test() {
  let mailbox = support.start_mailbox()
  let #(a, _) = support.start_daemon(mailbox)
  let #(b, b_database) =
    start_faulted(
      mailbox,
      engine.ReserveRendezvousGuess,
      engine.FailBeforeApply,
    )

  let assert Ok(invited) = api.invite_code(a, "faulted", offer.AutoApprove, 5)

  assert api.accept_code(b, misheard(invited.code), None, "x", None)
    == Ok(api.Stalled)
  assert api.await_code(a, invited.run) == Ok(api.Stalled)

  assert rows(b_database, "rendezvous_failures") == 0
  assert failures(b, mailbox) == 0
  assert failures(a, mailbox) == 0
  assert api.contacts(b) == Ok([])
  assert rows(mailbox.path, "rendezvous") == 0

  let _ = node.stop(a)
  let _ = node.stop(b)
}

/// A joiner whose reservation commits and then reports failure
/// (`ApplyThenFail`) cannot tell that from a failure before the apply, so
/// the run treats it as a refusal: `Stalled`, no `m3`, the inviter judges
/// nothing. The committed row stays counted, one row for a guess never
/// spent. That over-count is the conservative direction ADR-016's addendum
/// of 2026-11-28 accepts, and it is asserted here so a change to it is a
/// decision and not an accident.
pub fn a_joiner_whose_reservation_applies_then_fails_is_refused_and_counted_test() {
  let mailbox = support.start_mailbox()
  let #(a, _) = support.start_daemon(mailbox)
  let #(b, b_database) =
    start_faulted(mailbox, engine.ReserveRendezvousGuess, engine.ApplyThenFail)

  let assert Ok(invited) = api.invite_code(a, "lost ack", offer.AutoApprove, 5)

  assert api.accept_code(b, misheard(invited.code), None, "x", None)
    == Ok(api.Stalled)
  assert api.await_code(a, invited.run) == Ok(api.Stalled)

  assert rows(b_database, "rendezvous_failures") == 1
  assert failures(b, mailbox) == 1
  assert failures(a, mailbox) == 0
  assert api.contacts(b) == Ok([])

  let _ = node.stop(a)
  let _ = node.stop(b)
}

/// An inviter whose reservation fails before it applies never judges the
/// joiner's `m3`, so it never calls `inviter_release` and sends no `m4`:
/// the inviter ends `Stalled` with no row, and the joiner, which reserved
/// honestly and sent `m3`, hears no `m4`, ends `ConfirmationFailed` (its
/// guess was spent as far as it can tell), pairs with nothing and keeps its
/// one counted row.
pub fn an_inviter_whose_reservation_fails_before_apply_sends_no_m4_test() {
  let mailbox = support.start_mailbox()
  let #(a, a_database) =
    start_faulted(
      mailbox,
      engine.ReserveRendezvousGuess,
      engine.FailBeforeApply,
    )
  let #(b, b_database) = start_honest(mailbox)

  let assert Ok(invited) = api.invite_code(a, "faulted", offer.AutoApprove, 5)

  // The joiner sent `m3` and hears no `m4` before the inviter closes the
  // slot; a run that reserved its guess and sent `m3` is always counted.
  assert api.accept_code(b, invited.code, None, "x", None)
    == Ok(api.ConfirmationFailed)
  assert api.await_code(a, invited.run) == Ok(api.Stalled)

  assert rows(a_database, "rendezvous_failures") == 0
  assert failures(a, mailbox) == 0
  assert rows(b_database, "rendezvous_failures") == 1
  assert api.contacts(a) == Ok([])
  assert api.contacts(b) == Ok([])

  let _ = node.stop(a)
  let _ = node.stop(b)
}

/// A release the engine cannot make is ignored. After an honest pairing
/// whose joiner-side release fails before it applies, both daemons still
/// pair and the joiner keeps its row, one counted guess that was in fact
/// verified: the safe direction, since a release never uncounts by mistake.
/// The inviter, whose release ran, holds none.
pub fn a_failed_release_leaves_the_pairing_and_the_row_test() {
  let mailbox = support.start_mailbox()
  let #(a, a_database) = start_honest(mailbox)
  let #(b, b_database) =
    start_faulted(
      mailbox,
      engine.ReleaseRendezvousGuess,
      engine.FailBeforeApply,
    )

  let assert Ok(invited) = api.invite_code(a, "honest", offer.AutoApprove, 5)

  let assert Ok(api.Paired(contact: Some(at_b))) =
    api.accept_code(b, invited.code, None, "inviter", None)
  assert api.await_code(a, invited.run) == Ok(api.Paired(contact: None))
  assert active(b) == at_b
  let _ = active(a)

  assert rows(b_database, "rendezvous_failures") == 1
  assert rows(a_database, "rendezvous_failures") == 0

  let _ = node.stop(a)
  let _ = node.stop(b)
}

// ----------------------------------------------------------------- restart

/// A daemon stopped mid-run loses the run: after a restart the run is
/// unknown, the store holds no rendezvous rows but the failure count, and
/// nothing in the database's files spells the code or its words.
///
/// Dozens of the list's words, such as "state", are in every daemon's
/// files, because SQLite stores the text of its schema. `unlike` therefore
/// draws a code with none of the words that a second daemon's files hold
/// after the same steps. Every word of the code is then searched for, and
/// finding one means a leak.
pub fn a_restart_mid_run_leaves_nothing_of_the_run_test() {
  let #(control, _, control_database) = restarted_mid_run()
  let common = files(control_database)
  let _ = node.stop(control)
  let #(again, invited, database) = unlike(common, 10)

  assert api.await_code(again, invited.run) == Error(api.NotFound)
  assert rows(database, "rendezvous_failures") == 0

  let needles = [
    text(invited.code),
    string.join(spoken(invited.code), "-"),
    ..long_words(invited.code)
  ]

  let held = files(database)
  list.each(needles, fn(needle) {
    assert !bit_array_contains(held, <<needle:utf8>>)
  })

  let _ = node.stop(again)
}

/// Starts a daemon, stops it mid-run and starts it again, with a mailbox of
/// its own. Returns it with the run it lost and its database's path.
fn restarted_mid_run() -> #(api.Daemon, api.CodeInvite, String) {
  let #(daemon, settings) = support.start_daemon(support.start_mailbox())
  let assert Ok(invited) =
    api.invite_code(daemon, "restarted", offer.AutoApprove, 5)
  let _ = node.stop(daemon)
  let assert Ok(again) = node.start(settings)

  #(again, invited, settings.state_dir <> "/daemon.db")
}

/// `restarted_mid_run` with a code that has no long word in `common`. About
/// one code in twelve has one, so ten tries in a row do not fail by chance.
fn unlike(
  common: BitArray,
  tries: Int,
) -> #(api.Daemon, api.CodeInvite, String) {
  assert tries > 0
  let #(daemon, invited, database) = restarted_mid_run()

  let shared =
    list.any(long_words(invited.code), fn(word) {
      bit_array_contains(common, <<word:utf8>>)
    })

  // A shared word could be found with nothing leaked.
  case shared {
    False -> #(daemon, invited, database)

    True -> {
      let _ = node.stop(daemon)
      unlike(common, tries - 1)
    }
  }
}

/// A database's bytes and then its log's, if it has one.
fn files(database: String) -> BitArray {
  let assert Ok(main) = simplifile.read_bits(database)

  case simplifile.read_bits(database <> "-wal") {
    Ok(log) -> <<main:bits, log:bits>>
    Error(_) -> main
  }
}

/// A code's words, without its nameplate.
fn spoken(code: Secret) -> List(String) {
  let assert [_, ..words] = string.split(text(code), "-")
  words
}

/// The words of a code that are long enough to search for alone.
fn long_words(code: Secret) -> List(String) {
  list.filter(spoken(code), fn(word) { string.length(word) >= 4 })
}

/// Whether `haystack` holds `needle` anywhere, byte for byte.
fn bit_array_contains(haystack: BitArray, needle: BitArray) -> Bool {
  let size = bit_array.byte_size(needle)

  case haystack {
    <<prefix:bytes-size(size), _:bytes>> if prefix == needle -> True
    <<_, rest:bytes>> -> bit_array_contains(rest, needle)
    _ -> False
  }
}

/// The search the restart test relies on finds a word inside other bytes
/// and nothing that is only a prefix of it. Words of three letters are left
/// out of that search, because a random key holds any given three bytes too
/// often; the full code and the joined words are always searched.
pub fn the_store_search_finds_what_it_looks_for_test() {
  assert bit_array_contains(<<"xxcradle-noble">>, <<"cradle">>)
  assert !bit_array_contains(<<"cradl">>, <<"cradle">>)
}
