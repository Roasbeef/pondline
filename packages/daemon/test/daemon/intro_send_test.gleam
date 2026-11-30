//// The rules of a request this daemon sends (ADR-017), as pure functions.

import core/http1
import core/id
import core/intro_key
import core/limits
import core/mailbox/codec
import core/mailbox/protocol
import core/name_record
import core/offer.{AutoApprove, OperatorApproves}
import core/secret
import core/time.{Instant}
import daemon/intro
import daemon/intro_send.{
  BeginAppend, Connect, Connected, DeadlineReached, Delivered, Expired,
  HourShorter, Model, NotSealed, NotSending, Over, Preparing, Seal, Sealed,
  Sending, Store, Tick, Unconfirmed, Whole,
}
import daemon/intro_support.{agents} as names
import daemon/mailbox_client
import daemon/send_support as sends
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import primitives
import primitives/suite

const deadline = Instant(1000)

const before = Instant(999)

/// Every state meets every event, at each side of the deadline. The table
/// here is the module doc's, written out again.
pub fn every_transition_follows_the_table_test() {
  let step = fn(state, event) {
    case intro_send.transition(Model(state, deadline), event) {
      Ok(next) -> {
        assert next.deadline == deadline
        Ok(next.state)
      }
      Error(refusal) -> Error(refusal)
    }
  }
  let rows = [
    #(
      Preparing,
      Ok(Sealed),
      Error(NotSealed),
      Error(NotSealed),
      Error(NotSending),
      Expired,
    ),
    #(
      Sealed,
      Ok(Sealed),
      Ok(Sending),
      Error(DeadlineReached),
      Error(NotSending),
      Expired,
    ),
    #(
      Sending,
      Ok(Sending),
      Ok(Sending),
      Error(DeadlineReached),
      Ok(Delivered),
      Unconfirmed,
    ),
    #(
      Delivered,
      Error(Over),
      Error(Over),
      Error(Over),
      Ok(Delivered),
      Delivered,
    ),
    #(
      Connected,
      Error(Over),
      Error(Over),
      Error(Over),
      Ok(Connected),
      Connected,
    ),
    #(
      Expired,
      Error(Over),
      Error(Over),
      Error(Over),
      Error(NotSending),
      Expired,
    ),
    #(
      Unconfirmed,
      Error(Over),
      Error(Over),
      Error(Over),
      Ok(Delivered),
      Unconfirmed,
    ),
  ]

  list.each(rows, fn(row) {
    let #(state, sealed, early, late, stored, ended) = row

    assert step(state, Seal) == sealed
    assert step(state, BeginAppend(before)) == early
    assert step(state, BeginAppend(deadline)) == late
    assert step(state, BeginAppend(Instant(1001))) == late
    assert step(state, Store) == stored
    assert step(state, Connect) == Ok(Connected)
    assert step(state, Tick(before)) == Ok(state)
    assert step(state, Tick(deadline)) == Ok(ended)
  })
}

/// The two retention deadlines are the whole one and one hour less. One
/// that is not after the present is never offered.
pub fn only_two_retentions_are_offered_test() {
  let deadline = Instant(10_000)
  let slack = limits.retention_slack_seconds

  assert intro_send.retention_deadline(deadline, Whole) == deadline
  assert intro_send.retention_deadline(deadline, HourShorter)
    == Instant(10_000 - slack)

  let offered = intro_send.retentions(deadline, _)
  assert offered(Instant(0)) == [Whole, HourShorter]
  assert offered(Instant(10_000 - slack - 1)) == [Whole, HourShorter]
  assert offered(Instant(10_000 - slack)) == [Whole]
  assert offered(Instant(9999)) == [Whole]
  assert offered(deadline) == []
}

/// The module doc's arithmetic, against the two real limits. `fast` is how
/// far the requester's clock is ahead of both the mailbox's and the named
/// daemon's. Whenever the mailbox accepts either retention at once, the
/// named daemon accepts the sealed deadline. One second past what the
/// shorter one covers, neither does, so nothing is stored that would then
/// be dropped.
pub fn what_the_mailbox_stores_the_named_daemon_accepts_test() {
  let theirs = Instant(sends.start)
  let hour = 3600
  let mailbox_accepts = fn(retention: time.Instant) {
    retention.unix_seconds > theirs.unix_seconds
    && retention.unix_seconds
    <= theirs.unix_seconds + limits.invitation_window_seconds
  }
  let accepted = fn(fast) {
    let ours = time.add(theirs, fast)
    let sealed = time.add(ours, limits.intro_request_seconds)
    let stored =
      intro_send.retentions(sealed, ours)
      |> list.filter(fn(one) {
        mailbox_accepts(intro_send.retention_deadline(sealed, one))
      })

    #(stored, intro.is_timely(sealed, now: theirs, floor: Instant(0)))
  }

  assert accepted(0) == #([Whole, HourShorter], True)
  assert accepted(hour) == #([Whole, HourShorter], True)
  assert accepted(hour + 1) == #([HourShorter], True)
  assert accepted(2 * hour) == #([HourShorter], True)
  assert accepted(2 * hour + 1) == #([], False)

  // A slow clock is accepted until the deadline itself has passed there.
  assert accepted(-22 * hour + 1) == #([Whole, HourShorter], True)
  assert accepted(-22 * hour) == #([Whole], True)
  assert accepted(-23 * hour + 1) == #([Whole], True)
  let #(stored, _) = accepted(-23 * hour)
  assert stored == []
}

// ------------------------------------------------------------- receipts

const queue_byte = 9

fn judge(answer) {
  let request = secret.new(<<"sealed bytes":utf8>>)
  intro_send.judge_append(
    suite.suite(),
    sends.queue(),
    request,
    Instant(100_000),
    answer,
  )
}

fn receipt() -> protocol.AppendReceipt {
  sends.receipt(<<"sealed bytes":utf8>>, Instant(100_000))
}

/// Only a receipt for exactly this request, queue and one of the two
/// deadlines that are ever offered is an acceptance.
pub fn a_receipt_must_match_in_every_field_test() {
  assert id.to_bytes(sends.queue()) == <<queue_byte:128>>
  let good = receipt()
  let judged = fn(receipt) { judge(Ok(protocol.Appended(receipt))) }
  let wrong = intro_send.Failed(intro_send.WrongReceipt)

  assert judged(good) == intro_send.Accepted
  let shorter =
    protocol.AppendReceipt(
      ..good,
      retention_deadline: Instant(100_000 - limits.retention_slack_seconds),
    )
  assert judged(shorter) == intro_send.Accepted

  let other = sends.receipt(<<"other bytes":utf8>>, Instant(100_000))
  let assert Ok(elsewhere) = id.from_bytes(<<1:128>>)
  list.each(
    [
      other,
      protocol.AppendReceipt(..good, queue: elsewhere),
      protocol.AppendReceipt(..good, envelope: other.envelope),
      protocol.AppendReceipt(..good, digest: other.digest),
      protocol.AppendReceipt(..good, retention_deadline: Instant(99_999)),
      protocol.AppendReceipt(..good, retention_deadline: Instant(100_001)),
      protocol.AppendReceipt(..good, retention_deadline: Instant(0)),
    ],
    fn(receipt) {
      assert judged(receipt) == wrong
    },
  )
}

/// Every refusal has its own meaning. Only `BadAdmission` asks for postage,
/// and only `BadDeadline` for a shorter deadline.
pub fn every_answer_to_an_append_is_classified_test() {
  let failed = fn(trouble) { intro_send.Failed(trouble) }
  let refusals = [
    #(protocol.BadAdmission, intro_send.PostageNeeded),
    #(protocol.BadDeadline, intro_send.DeadlineTooFar),
    #(protocol.QuotaExceeded, failed(intro_send.QueueFull)),
    #(protocol.Unauthorized, failed(intro_send.NoIntroQueue)),
    #(protocol.Conflict, failed(intro_send.RequestConflict)),
    #(protocol.Unavailable, failed(intro_send.MailboxUnavailable)),
    #(protocol.Malformed, failed(intro_send.MailboxIncompatible)),
    #(protocol.TooLarge, failed(intro_send.MailboxIncompatible)),
    #(protocol.UnsupportedVersion, failed(intro_send.MailboxIncompatible)),
  ]

  list.each(refusals, fn(row) {
    assert judge(Ok(protocol.Refused(row.0))) == row.1
  })
  list.each([protocol.Acked, protocol.Batch([])], fn(answer) {
    assert judge(Ok(answer)) == failed(intro_send.MailboxIncompatible)
  })
}

/// No client error says that a request was not stored, so each of them is a
/// reason to try again and none is a refusal.
pub fn every_client_error_is_classified_test() {
  let malformed_http = mailbox_client.MalformedHttp(http1.StatusLineMalformed)
  let malformed_body = mailbox_client.MalformedBody(codec.UnsupportedVersion)
  let rows = [
    #(
      mailbox_client.CarrierRefused,
      intro_send.CarrierForbids,
      intro_send.CarrierForbids,
    ),
    #(
      mailbox_client.DialFailed,
      intro_send.MailboxUnavailable,
      intro_send.HomeUnavailable,
    ),
    #(
      mailbox_client.TimedOut,
      intro_send.MailboxUnavailable,
      intro_send.HomeUnavailable,
    ),
    #(
      mailbox_client.ConnectionClosedEarly,
      intro_send.MailboxUnavailable,
      intro_send.HomeUnavailable,
    ),
    #(
      mailbox_client.HttpStatus(500),
      intro_send.MailboxIncompatible,
      intro_send.HomeRefused,
    ),
    #(malformed_http, intro_send.MailboxIncompatible, intro_send.HomeRefused),
    #(malformed_body, intro_send.MailboxIncompatible, intro_send.HomeRefused),
  ]
  let assert Ok(locator) = id.from_bytes(<<3:128>>)

  list.each(rows, fn(row) {
    let #(error, theirs, ours) = row
    assert judge(Error(error)) == intro_send.Failed(theirs)
    assert intro_send.judge_keys(Error(error)) == Error(theirs)
    assert intro_send.judge_blob(locator, Error(error)) == Error(ours)
  })
}

/// What the requester's own mailbox says about the invitation. A blob
/// stored under another name is not this one.
pub fn every_answer_to_the_invitation_is_classified_test() {
  let assert Ok(locator) = id.from_bytes(<<3:128>>)
  let assert Ok(other) = id.from_bytes(<<4:128>>)
  let judged = fn(answer) { intro_send.judge_blob(locator, Ok(answer)) }

  assert judged(protocol.BlobStored(locator)) == Ok(Nil)
  assert judged(protocol.BlobStored(other)) == Error(intro_send.HomeRefused)
  assert judged(protocol.Acked) == Error(intro_send.HomeRefused)

  let refused = fn(reason) { judged(protocol.Refused(reason)) }
  assert refused(protocol.Unavailable) == Error(intro_send.HomeUnavailable)
  assert refused(protocol.QuotaExceeded) == Error(intro_send.HomeFull)
  assert refused(protocol.BadDeadline) == Error(intro_send.HomeRefusedDeadline)
  list.each(
    [
      protocol.Unauthorized, protocol.Conflict, protocol.TooLarge,
      protocol.Malformed, protocol.UnsupportedVersion, protocol.BadAdmission,
    ],
    fn(reason) {
      assert refused(reason) == Error(intro_send.HomeRefused)
    },
  )
}

/// What the intro mailbox says about its documents.
pub fn every_answer_about_the_keys_is_classified_test() {
  let refused = fn(reason) {
    intro_send.judge_keys(Ok(protocol.Refused(reason)))
  }

  assert refused(protocol.Unauthorized) == Error(intro_send.NoIntroQueue)
  assert refused(protocol.Unavailable) == Error(intro_send.MailboxUnavailable)
  list.each(
    [
      protocol.Conflict, protocol.TooLarge, protocol.QuotaExceeded,
      protocol.Malformed, protocol.UnsupportedVersion, protocol.BadAdmission,
      protocol.BadDeadline,
    ],
    fn(reason) {
      assert refused(reason) == Error(intro_send.MailboxIncompatible)
    },
  )
  assert intro_send.judge_keys(Ok(protocol.Acked))
    == Error(intro_send.MailboxIncompatible)
}

/// The document is found by the record's hash alone, in either place, and
/// no other one will do.
pub fn only_the_records_own_key_is_chosen_test() {
  let real = suite.suite()
  let pair = fn() {
    let assert Ok(pair) = intro_key.generate(real)
    pair
  }
  let #(wanted, first, second) = #(pair(), pair(), pair())
  let record = sends.record_for(wanted)
  let public = intro_key.public
  let find = fn(current, previous) {
    intro_send.key_for(real, record, protocol.IntroKeys(current, previous))
  }

  assert find(public(wanted), None) == Ok(public(wanted))
  assert find(public(first), Some(public(wanted))) == Ok(public(wanted))
  assert find(public(wanted), Some(public(first))) == Ok(public(wanted))
  assert find(public(first), None) == Error(intro_send.AnotherKey)
  assert find(public(first), Some(public(second)))
    == Error(intro_send.AnotherKey)
}

// ------------------------------------------------------ names and digests

/// The contact is called by the operator's own word for the other party, or
/// by that and part of this daemon's own identifier if it is taken.
pub fn a_contact_is_named_by_what_the_operator_typed_test() {
  let assert Ok(request) = id.from_bytes(<<0xabcdef01:32, 0:96>>)
  let named = intro_send.contact_name(agents(), request, _)

  assert named([]) == "agents@example.com"
  assert named(["someone"]) == "agents@example.com"
  assert named([" Agents@Example.com "]) == "agents@example.com-abcdef01"
}

/// The digest of an idempotency key changes with each argument, and with
/// nothing else.
pub fn a_digest_covers_every_argument_test() {
  let digest = fn(name, approval, budget, description) {
    intro_send.arguments_digest(
      suite.suite(),
      name,
      approval,
      budget,
      secret.new(description),
    )
  }
  let first = digest(agents(), AutoApprove, 10, <<"hi":utf8>>)
  let others = [
    digest(names.other_name(), AutoApprove, 10, <<"hi":utf8>>),
    digest(agents(), OperatorApproves, 10, <<"hi":utf8>>),
    digest(agents(), AutoApprove, 11, <<"hi":utf8>>),
    digest(agents(), AutoApprove, 10, <<"ho":utf8>>),
    digest(agents(), AutoApprove, 10, <<>>),
  ]

  assert digest(agents(), AutoApprove, 10, <<"hi":utf8>>) == first
  assert list.unique([first, ..others]) == [first, ..others]
  assert first != primitives.sha256(<<"hi":utf8>>)
}

// -------------------------------------------------------------- troubles

fn every_trouble() -> List(intro_send.Trouble) {
  [
    intro_send.HomeUnavailable,
    intro_send.HomeRefusedDeadline,
    intro_send.HomeFull,
    intro_send.HomeRefused,
    intro_send.MailboxUnavailable,
    intro_send.NoIntroQueue,
    intro_send.AnotherKey,
    intro_send.UnusableKey,
    intro_send.NoUsablePostage([]),
    intro_send.NoUsablePostage([2, 255]),
    intro_send.DifficultyRefused(40),
    intro_send.ProofNotFound,
    intro_send.ProofsSpent,
    intro_send.PostageRefused,
    intro_send.QueueFull,
    intro_send.DeadlineRefused,
    intro_send.RequestConflict,
    intro_send.WrongReceipt,
    intro_send.MailboxIncompatible,
    intro_send.CarrierForbids,
  ]
}

/// Every trouble reads back as itself, has its own stored text and its own
/// words, and is plain printable ASCII either way.
pub fn every_trouble_is_stored_and_described_test() {
  let texts = list.map(every_trouble(), intro_send.trouble_to_text)
  let words = list.map(every_trouble(), intro_send.describe_trouble)

  list.each(every_trouble(), fn(trouble) {
    assert intro_send.trouble_from_text(intro_send.trouble_to_text(trouble))
      == Ok(trouble)
  })
  assert list.unique(texts) == texts
  assert list.unique(words) == words
  list.each(list.append(texts, words), fn(text) {
    list.each(string.to_utf_codepoints(text), fn(point) {
      let code = string.utf_codepoint_to_int(point)
      assert code >= 32 && code < 127
    })
  })

  // The kinds that were offered are in the words.
  assert string.contains(
    intro_send.describe_trouble(intro_send.NoUsablePostage([2, 255])),
    "2, 255",
  )
}

/// Anything else is a damaged row and not a trouble.
pub fn other_text_is_no_trouble_test() {
  list.each(
    [
      "", "other", "queue_full ", "QUEUE_FULL", "difficulty_refused:",
      "difficulty_refused:+4", "difficulty_refused:04", "no_usable_postage",
      "no_usable_postage:1,", "no_usable_postage:x",
    ],
    fn(text) {
      assert intro_send.trouble_from_text(text) == Error(Nil)
    },
  )
  assert intro_send.stored_trouble(None) == Ok(None)
  assert intro_send.stored_trouble(Some("x")) == Error(Nil)
  assert intro_send.stored_trouble(Some("queue_full"))
    == Ok(Some(intro_send.QueueFull))
}

/// A finding and a record are what the tests of the store use. Their parts
/// agree with the names they are looked up by.
pub fn the_fixtures_agree_test() {
  let assert Ok(pair) = intro_key.generate(suite.suite())
  let record = sends.record_for(pair)
  assert name_record.queue(record) == sends.queue()
  assert name_record.mailbox(record) == names.home_endpoint()
}
