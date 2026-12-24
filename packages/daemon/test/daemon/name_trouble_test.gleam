//// Why a name is not confirmed: what each answer means, and that a cause is
//// shown only for the work it was met on.

import core/id
import core/mailbox/protocol
import daemon/mail
import daemon/mailbox_client
import daemon/name_trouble.{
  Busy, GrantUsedUp, NotAuthorized, NotUnderstood, RefusedOtherwise, Unreachable,
}
import daemon/status
import gleam/erlang/process
import gleam/list
import gleam/option.{None, Some}

/// A cause that needs the operator is never reported as one that passes on
/// its own, and the other way round.
pub fn answers_map_to_what_the_operator_can_do_test() {
  assert name_trouble.of_refusal(protocol.QuotaExceeded) == GrantUsedUp
  assert name_trouble.of_refusal(protocol.Unauthorized) == NotAuthorized
  assert name_trouble.of_refusal(protocol.Unavailable) == Busy
  assert name_trouble.of_refusal(protocol.Malformed) == NotUnderstood
  assert name_trouble.of_refusal(protocol.UnsupportedVersion) == NotUnderstood
  assert name_trouble.of_refusal(protocol.Conflict) == RefusedOtherwise

  assert name_trouble.of_error(mailbox_client.TimedOut) == Unreachable
  assert name_trouble.of_error(mailbox_client.DialFailed) == Unreachable
  assert name_trouble.of_error(mailbox_client.HttpStatus(503)) == Busy
  assert name_trouble.of_error(mailbox_client.HttpStatus(404)) == NotUnderstood
}

/// Every cause has a word and a sentence of its own.
pub fn every_cause_reads_differently_test() {
  let all = [
    Unreachable, Busy, GrantUsedUp, NotAuthorized, NotUnderstood,
    RefusedOtherwise,
  ]

  assert list.length(list.unique(list.map(all, name_trouble.to_text))) == 6
  assert list.length(list.unique(list.map(all, name_trouble.describe))) == 6
}

/// A cause belongs to one queue at one revision, and a confirmed call
/// removes it.
pub fn a_cause_is_kept_for_its_own_work_only_test() {
  let name = process.new_name("name_trouble_status")
  let assert Ok(_) = status.start(name, status.TorNotUsed)
  let cell = mail.direct(name)
  let assert Ok(queue) = id.from_bytes(<<1:128>>)
  let assert Ok(other) = id.from_bytes(<<2:128>>)

  status.set_name(cell, status.MailboxReachable, queue, 3, Some(GrantUsedUp))
  let seen = status.read(cell)
  assert seen.mailbox == status.MailboxReachable
  assert status.trouble_of(seen, queue, 3) == Some(GrantUsedUp)
  assert status.trouble_of(seen, queue, 4) == None
  assert status.trouble_of(seen, other, 3) == None

  status.set_name(cell, status.MailboxReachable, queue, 3, None)
  assert status.trouble_of(status.read(cell), queue, 3) == None
}
