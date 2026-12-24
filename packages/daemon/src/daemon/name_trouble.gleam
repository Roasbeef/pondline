//// Why the mailbox has not confirmed a published name yet (ADR-017).
////
//// A name stays `publishing` until its mailbox holds its queue and key, and
//// the name keeper repeats that work until it does. Some causes end on
//// their own, such as a mailbox that is down. Others never do, such as a
//// grant with no queue left, and those need the operator. This module turns
//// the answer to one mailbox call into a cause (`of_refusal`, `of_error`),
//// and a cause into a word for programs (`to_text`) and a sentence for
//// people (`describe`).
////
//// A cause is a hint from the last attempt. `daemon/status` keeps it in
//// memory, nothing decides anything from it, and it holds nothing the
//// mailbox wrote.

import core/mailbox/protocol
import daemon/mailbox_client

/// Why the last attempt was not confirmed.
pub type Trouble {
  /// The mailbox could not be reached, or its answer was lost.
  Unreachable

  /// The mailbox answered that it cannot serve now.
  Busy

  /// The grant this daemon was given has no queue left.
  GrantUsedUp

  /// The mailbox does not accept the grant, or not the name's queue.
  NotAuthorized

  /// The mailbox did not understand the request, or this daemon did not
  /// understand the answer, as between two versions.
  NotUnderstood

  /// The mailbox refused for a reason that this work should never meet.
  RefusedOtherwise
}

/// The cause behind a refusal. A deletion's `Unauthorized` confirms it and
/// never comes here.
///
/// ## Examples
///
/// ```gleam
/// name_trouble.of_refusal(protocol.QuotaExceeded)
/// // -> GrantUsedUp
/// ```
pub fn of_refusal(reason: protocol.Refusal) -> Trouble {
  case reason {
    protocol.QuotaExceeded -> GrantUsedUp
    protocol.Unauthorized -> NotAuthorized
    protocol.Unavailable -> Busy

    // A mailbox older than named endpoints can't decode their requests.
    protocol.Malformed | protocol.UnsupportedVersion -> NotUnderstood

    protocol.Conflict
    | protocol.TooLarge
    | protocol.BadDeadline
    | protocol.BadAdmission -> RefusedOtherwise
  }
}

/// The cause behind a call that got no mailbox answer.
///
/// ## Examples
///
/// ```gleam
/// name_trouble.of_error(mailbox_client.TimedOut)
/// // -> Unreachable
/// ```
pub fn of_error(error: mailbox_client.ClientError) -> Trouble {
  case error {
    mailbox_client.CarrierRefused
    | mailbox_client.DialFailed
    | mailbox_client.TimedOut
    | mailbox_client.ConnectionClosedEarly -> Unreachable

    // A server's own failure can pass. Any other status means that the
    // route or the request is not one it knows.
    mailbox_client.HttpStatus(status:) if status >= 500 -> Busy

    mailbox_client.HttpStatus(_)
    | mailbox_client.MalformedHttp(_)
    | mailbox_client.MalformedBody(_) -> NotUnderstood
  }
}

/// The wire name of a cause.
///
/// ## Examples
///
/// ```gleam
/// name_trouble.to_text(GrantUsedUp)
/// // -> "grant_used_up"
/// ```
pub fn to_text(trouble: Trouble) -> String {
  case trouble {
    Unreachable -> "unreachable"
    Busy -> "busy"
    GrantUsedUp -> "grant_used_up"
    NotAuthorized -> "not_authorized"
    NotUnderstood -> "not_understood"
    RefusedOtherwise -> "refused"
  }
}

/// What a cause means for the operator, and what they can do about it.
///
/// ## Examples
///
/// ```gleam
/// name_trouble.describe(Unreachable)
/// // -> "the mailbox could not be reached, ..."
/// ```
pub fn describe(trouble: Trouble) -> String {
  case trouble {
    Unreachable ->
      "the mailbox could not be reached, or its answer was lost; the daemon keeps trying"

    Busy -> "the mailbox cannot serve this now; the daemon keeps trying"

    GrantUsedUp ->
      "this daemon's grant at the mailbox has no queue left; ask the mailbox's operator for a larger one"

    NotAuthorized ->
      "the mailbox does not accept this daemon's grant, or no longer has this name's queue; ask the mailbox's operator"

    NotUnderstood ->
      "the mailbox and this daemon do not understand each other; the mailbox may be an older version without published names"

    RefusedOtherwise ->
      "the mailbox refused the request; the daemon's log has the reason"
  }
}
