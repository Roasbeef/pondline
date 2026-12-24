//// A joiner whose `Hello` was given up on, between two real daemons.
////
//// The joiner's contact stays `awaiting_accept`, because the `Hello` may
//// have arrived and an answer may still come. Closing it would drop the
//// keys of a pairing the inviter can still approve. So the contact says
//// what is wrong with it, and an answer clears that.

import core/limits
import core/offer
import daemon/api
import daemon/config
import daemon/node
import daemon/support
import gleam/dynamic/decode
import gleam/list
import gleam/option.{None, Some}
import sqlight

/// A daemon's only contact.
fn only_contact(daemon: api.Daemon) -> api.ContactView {
  let assert Ok([view]) = api.contacts(daemon)
  view
}

/// The inviter's mailbox is down until the invitation has expired, so the
/// `Hello` can never be delivered, and the contact says so.
pub fn an_outage_past_the_deadline_is_reported_test() {
  let theirs = support.start_mailbox()
  let ours = support.start_mailbox()
  let shift = support.fresh("hello_failed")
  support.shift_clock(shift, 0)

  let #(a, _) = support.start_daemon(theirs)
  let assert Ok(b) =
    node.start(
      config.Config(
        ..support.daemon_config(ours, support.fresh("state")),
        clock: support.shiftable_clock(shift),
      ),
    )
  let assert Ok(file) = api.invite(a, "a", offer.AutoApprove, 10)
  support.stop_listener(theirs)
  let assert Ok(_) = api.accept(b, file, "a")

  // While there is still time to send it, nothing is wrong.
  support.eventually(15_000, fn() {
    support.when(only_contact(b).phase == api.AwaitingAccept)
  })
  assert only_contact(b).trouble == None

  // Every invitation has expired by then, and the next attempt gives up.
  support.shift_clock(shift, limits.invitation_window_seconds + 1)
  support.eventually(15_000, fn() {
    support.when(only_contact(b).trouble == Some(api.HelloFailed))
  })
  assert only_contact(b).phase == api.AwaitingAccept

  node.stop(a)
  node.stop(b)
}

/// The `Hello` arrived, but the joiner recorded it as failed, as it does
/// when the mailbox's answer is lost and the deadline then passes. The
/// inviter's approval still makes the contact active, and the trouble goes.
pub fn an_answer_still_activates_the_contact_test() {
  let mailbox = support.start_mailbox()
  let #(a, _) = support.start_daemon(mailbox)
  let #(b, settings) = support.start_daemon(mailbox)
  let assert Ok(file) = api.invite(a, "a", offer.OperatorApproves, 10)
  let assert Ok(_) = api.accept(b, file, "a")

  // The inviter has the `Hello`.
  let pending =
    support.eventually(15_000, fn() {
      let assert Ok(views) = api.contacts(a)

      list.find(views, fn(view) { view.phase == api.PendingApproval })
      |> option.from_result
    })

  // The row is changed only once the joiner has recorded the delivery, so
  // that record cannot come later and undo the change.
  support.eventually(15_000, fn() { support.when(mark_failed(settings) == 1) })
  assert only_contact(b).trouble == Some(api.HelloFailed)

  let assert Ok(Nil) = api.approve(a, pending.contact)
  support.eventually(15_000, fn() {
    support.when(only_contact(b).phase == api.Active)
  })
  assert only_contact(b).trouble == None

  node.stop(a)
  node.stop(b)
}

/// Marks a stored `Hello` as failed in the daemon's database, and returns
/// how many rows that changed.
fn mark_failed(settings: config.Config) -> Int {
  use connection <- sqlight.with_connection(
    settings.state_dir <> "/" <> node.database_file,
  )
  let assert Ok(Nil) = sqlight.exec("PRAGMA busy_timeout = 5000;", connection)
  let assert Ok(rows) =
    sqlight.query(
      "UPDATE outbox SET status = 'failed'
       WHERE kind = 'handshake' AND status = 'stored' RETURNING 1",
      on: connection,
      with: [],
      expecting: decode.at([0], decode.int),
    )

  list.length(rows)
}
