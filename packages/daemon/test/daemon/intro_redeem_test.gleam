//// Deciding and redeeming intro requests (ADR-017), with a real named
//// daemon, a real requester and two real mailboxes. The requester's side of
//// each request is sealed and posted by `intro_support`, with a real proof
//// of work.
////
//// Every crash test ends by checking the exact state of the request, how
//// many relationships exist, and that nothing of the request's ticket is
//// left.

import core/id
import core/intro_request
import core/limits
import core/mailbox/protocol
import core/name_record
import core/offer.{AutoApprove, OperatorApproves}
import core/relationship
import core/secret
import core/time.{Instant}
import daemon/api
import daemon/config
import daemon/engine
import daemon/intro.{Doubtful, End, Final, Retry, Unreached}
import daemon/intro_support.{Call, Theirs, agents} as names
import daemon/node
import daemon/redeemer
import daemon/redemption
import daemon/scheduler
import daemon/support
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import primitives/suite
import weft/timer

/// The ticket fetches that were sent, in order.
fn fetches(world: names.World) -> List(names.Call) {
  names.calls_where(world, fn(call) {
    case call {
      Call(Theirs, protocol.GetBlob(..)) -> True
      _ -> False
    }
  })
}

/// How many relationships a daemon has ever made.
fn relationships(settings: config.Config) -> Int {
  names.count(names.database(settings), "SELECT count(*) FROM relationships")
}

/// How many tickets and descriptions a daemon still holds.
fn held_secrets(settings: config.Config) -> Int {
  names.count(
    names.database(settings),
    "SELECT count(*) FROM intro_requests
     WHERE ticket IS NOT NULL OR description IS NOT NULL",
  )
}

/// Sends a message from one daemon's only contact and waits for it.
fn crosses(from: api.Daemon, to: api.Daemon, words: String) -> Nil {
  let at = names.await_active(from).contact
  let assert Ok(sent) =
    api.send(from, at, "text/plain", secret.new(<<words:utf8>>), None)
  support.eventually(30_000, fn() {
    let assert Ok(found) = api.receive(to, None, 10)
    support.when(
      list.any(found, fn(delivery) {
        delivery.message == sent
        && secret.expose(delivery.payload) == <<words:utf8>>
      }),
    )
  })
}

/// A named daemon that holds one pending request, with what made it.
fn with_request(
  world: names.World,
  description: BitArray,
) -> #(api.Daemon, config.Config, api.Daemon, api.IntroView, secret.Secret) {
  let #(daemon, settings, record) = names.start_named(world, OperatorApproves)
  let requester = names.start_requester(world)
  names.await_fetching(world)
  let ticket = names.ask(world, requester, record, description)

  #(daemon, settings, requester, names.await_request(daemon), ticket)
}

// -------------------------------------------------------- the whole flow

/// A name, a stranger's request, the operator's approval, and then a
/// relationship like any other: both sides active and a message each way.
/// The contact is called what the operator said, with the budget the
/// operator gave. The stranger's words are in the list while the request is
/// pending, and nowhere once it ends.
pub fn a_stranger_pairs_by_name_and_messages_cross_test() {
  let world = names.start_world()
  let #(named, settings, requester, request, _) =
    with_request(world, <<"I am Alice":utf8>>)

  assert request.state == intro_request.Pending
  assert request.name == agents()
  assert names.words(request.unverified_description) == <<"I am Alice":utf8>>
  assert request.contact_description == None
  assert api.contacts(named) == Ok([])
  assert fetches(world) == []

  let assert Ok(api.IntroApproved(approved)) =
    api.intro_approve(named, request.request, Some("vendor"), Some(7))
  assert approved.state == intro_request.Approved
  assert approved.contact_description == Some("vendor")
  assert approved.budget == Some(7)

  let contact = names.await_active(named)
  assert contact.description == "vendor"
  assert contact.budget_granted == 7
  let redeemed = names.await_state(named, fn(one) { one.contact != None })
  assert redeemed.state == intro_request.Redeemed
  assert redeemed.contact == Some(contact.contact)
  assert redeemed.unverified_description == None
  assert held_secrets(settings) == 0

  crosses(requester, named, "from the stranger")
  crosses(named, requester, "from the named")

  // Approving again, with other choices, changes nothing and says so.
  let assert Ok(api.IntroAlreadyApproved(again)) =
    api.intro_approve(named, request.request, Some("someone else"), Some(1))
  assert again.contact_description == Some("vendor")
  assert again.budget == Some(7)
  assert again.contact == Some(contact.contact)
  assert relationships(settings) == 1

  let _ = node.stop(named)
  let _ = node.stop(requester)
}

/// With automatic approval the same request pairs without an operator. The
/// contact has the generated name and the small budget, whatever the
/// request says about itself.
pub fn an_automatic_approval_pairs_under_the_generated_name_test() {
  let world = names.start_world()
  let #(named, settings, record) = names.start_named(world, AutoApprove)
  let requester = names.start_requester(world)
  names.await_fetching(world)
  let _ = names.ask(world, requester, record, <<"the bank":utf8>>)

  let contact = names.await_active(named)
  let request = names.await_request(named)
  assert contact.description == intro.generated_description(request.request)
  assert string.starts_with(contact.description, "intro-")
  assert string.length(contact.description) == 14
  assert contact.budget_granted == limits.auto_approval_budget
  assert request.state == intro_request.Redeemed
  assert request.contact == Some(contact.contact)
  assert names.count(
      names.database(settings),
      "SELECT count(*) FROM relationships WHERE description LIKE '%bank%'",
    )
    == 0
  crosses(requester, named, "hello")

  let _ = node.stop(named)
  let _ = node.stop(requester)
}

/// An approval with nothing given uses the generated name and the daemon's
/// own default budget, and what the requester called itself does not reach
/// the contact.
pub fn the_default_choices_hold_nothing_of_the_stranger_test() {
  let world = names.start_world()
  let #(named, settings, requester, request, _) =
    with_request(world, <<"friend":utf8>>)
  let assert Ok(api.IntroApproved(approved)) =
    api.intro_approve(named, request.request, None, None)
  let generated = intro.generated_description(request.request)
  assert approved.contact_description == Some(generated)
  assert approved.budget == Some(config.default_accept_budget)

  let contact = names.await_active(named)
  assert contact.description == generated
  assert contact.budget_granted == config.default_accept_budget
  assert names.count(
      names.database(settings),
      "SELECT count(*) FROM relationships WHERE description = 'friend'",
    )
    == 0

  let _ = node.stop(named)
  let _ = node.stop(requester)
}

/// What an operator calls a stranger is not sent to it. The relationship
/// keeps the description that its `Hello` will carry, which is empty, apart
/// from the contact's name.
pub fn the_requester_is_not_told_what_it_is_called_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let requester = names.start_requester(world)
  let assert Ok(issued) =
    api.invite_ticket(requester, "q", offer.AutoApprove, 5)
  let assert Ok(engine.Settled) =
    engine.receive_intro(
      engine,
      name.queue,
      names.arrival_of(issued.ticket, <<"me":utf8>>, names.in(3600)),
    )
  let assert [request] = names.listed(daemon)
  let assert Ok(_) =
    api.intro_approve(daemon, request.request, Some("pushy caller"), None)
  assert redeemer.attempt(attempts(world, daemon), request.request)
    == engine.Ended

  let assert Ok([record]) = engine.contacts(engine)
  assert record.description == "pushy caller"
  let assert relationship.Joining(description: "", ..) =
    record.relationship.phase
  let _ = node.stop(daemon)
  let _ = node.stop(requester)
}

/// A request sealed to the key a record named before a rotation still
/// pairs during the overlap, and one sealed to the new key does too. After
/// the overlap the old key opens nothing.
pub fn a_request_to_the_previous_key_still_opens_test() {
  let world = names.start_world()
  let #(named, settings, first) = names.start_named(world, OperatorApproves)
  let requester = names.start_requester(world)
  names.await_fetching(world)

  // Sealed against the cached record, and sent after the switch.
  let assert Ok(issued) =
    api.invite_ticket(requester, "old", offer.AutoApprove, 10)
  let deadline = names.in(3600)
  let seal_to_first = fn(text) {
    names.seal(world, first, text, <<"old key":utf8>>, deadline)
  }
  let old = seal_to_first(issued.ticket)
  let late = seal_to_first(names.empty_ticket(1))
  let assert Ok(api.NameView(record: Some(second), ..)) =
    api.name_rotate(named, agents())
  names.append(world, name_record.queue(first), old, deadline)

  let request = names.await_request(named)
  assert names.words(request.unverified_description) == <<"old key":utf8>>
  let assert Ok(_) =
    api.intro_approve(named, request.request, Some("old"), None)
  assert names.await_active(named).description == "old"

  // And one to the new key.
  let _ = names.ask(world, requester, second, <<"new key":utf8>>)
  support.eventually(20_000, fn() {
    support.when(list.length(names.listed(named)) == 2)
  })

  // Past the overlap the old pair is gone, and what it sealed is dropped.
  names.shift_running(world, limits.intro_key_overlap_seconds + 120)
  support.eventually(20_000, fn() {
    support.when(names.only_name(named).previous == None)
  })
  names.append(world, name_record.queue(first), late, deadline)
  support.eventually(40_000, fn() {
    support.when(names.stored(world, names.only_name(named)) == [])
  })
  assert list.length(names.listed(named)) == 2
  assert relationships(settings) == 1

  let _ = node.stop(named)
  let _ = node.stop(requester)
}

// --------------------------------------------------------- the decisions

/// Declining drops the request, erases what it held, and contacts nobody. A
/// repeat of the decline is fine, and an approval after it is refused.
pub fn a_declined_request_is_erased_and_stays_declined_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let assert Ok(_) =
    engine.receive_intro(engine, name.queue, names.arrival(1, names.in(3600)))
  let assert [request] = names.listed(daemon)

  // Each fault leaves the state it says: unchanged, then declined.
  names.job(world, engine.DeclineIntro, engine.FailBeforeApply)
  assert api.intro_decline(daemon, request.request) == Error(api.Unavailable)
  assert names.listed(daemon) == [request]
  names.job(world, engine.DeclineIntro, engine.ApplyThenFail)
  assert api.intro_decline(daemon, request.request) == Error(api.Unavailable)
  names.clear_jobs(world)

  assert api.intro_decline(daemon, request.request) == Ok(Nil)
  let assert [declined] = names.listed(daemon)
  assert declined.state == intro_request.Declined
  assert declined.unverified_description == None
  assert held_secrets(settings) == 0
  let assert Error(api.Refused(_)) =
    api.intro_approve(daemon, request.request, None, None)
  assert engine.intro_ticket(engine, request.request) == Ok(None)

  let assert Ok(stranger) = id.from_bytes(<<1:128>>)
  assert api.intro_decline(daemon, stranger) == Error(api.NotFound)
  assert api.intro_approve(daemon, stranger, None, None) == Error(api.NotFound)
  let _ = node.stop(daemon)
}

/// An approval after the deadline is refused whether or not the sweep has
/// run, an expired request is gone with what it held, and an approved one
/// cannot be declined.
pub fn a_late_approval_is_refused_and_an_approved_one_stays_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  list.each([1, 2], fn(n) {
    let assert Ok(_) =
      engine.receive_intro(engine, name.queue, names.arrival(n, names.in(1000)))
  })
  let assert [late, approved] = names.listed(daemon)
  let assert Ok(_) = api.intro_approve(daemon, approved.request, None, None)
  let assert Error(api.Refused(_)) = api.intro_decline(daemon, approved.request)

  names.shift_wall(world, 2000)
  let assert Error(api.Refused(reason)) =
    api.intro_approve(daemon, late.request, None, None)
  assert string.contains(reason, "deadline")
  let assert Ok(Nil) = engine.sweep_intros(engine)
  let assert [kept] = names.listed(daemon)
  assert kept.request == approved.request
  assert kept.state == intro_request.Approved
  assert held_secrets(settings) == 1
  assert api.intro_approve(daemon, late.request, None, None)
    == Error(api.NotFound)
  let _ = node.stop(daemon)
}

/// The operator's name for a contact is checked as `rename` checks one, and
/// must not be another open contact's, compared as `--contact` compares
/// them, nor one already chosen for another approved request. A refused
/// approval leaves the request pending. A stranger who describes itself as
/// an existing contact gains nothing from it.
pub fn an_approval_checks_the_name_it_gives_test() {
  let world = names.start_world()
  let #(daemon, _, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let requester = names.start_requester(world)
  let assert Ok(file) = api.invite(requester, "q", offer.AutoApprove, 5)
  let assert Ok(contact) = api.accept(daemon, file, "Bank")

  list.each([1, 2, 3], fn(n) {
    let assert Ok(_) =
      engine.receive_intro(
        engine,
        name.queue,
        names.arrival_of(names.empty_ticket(n), <<"Bank":utf8>>, names.in(3600)),
      )
  })
  let assert [first, second, third] = names.listed(daemon)
  let refused = fn(wanted) {
    let assert Error(api.Refused(_)) =
      api.intro_approve(daemon, first.request, Some(wanted), None)
    let assert Ok(None) = engine.intro_ticket(engine, first.request)
    Nil
  }

  refused("")
  refused("two\nlines")
  refused("esc\u{1b}[2J")
  refused(string.repeat("x", limits.max_description_bytes + 1))
  refused("Bank")
  refused(" bank ")

  // With no name given, the stranger's word is not used.
  let assert Ok(api.IntroApproved(one)) =
    api.intro_approve(daemon, first.request, None, None)
  assert one.contact_description
    == Some(intro.generated_description(first.request))

  // Another approved request's name is taken before its contact exists. A
  // closed contact's is free.
  let assert Ok(_) =
    api.intro_approve(daemon, second.request, Some("carol"), None)
  let assert Error(api.Refused(_)) =
    api.intro_approve(daemon, third.request, Some("Carol"), None)
  let assert Ok(Nil) = api.close(daemon, contact)
  let assert Ok(_) =
    api.intro_approve(daemon, third.request, Some("bank"), None)

  let _ = node.stop(daemon)
  let _ = node.stop(requester)
}

// --------------------------------------------------- crashes in redeeming

/// The daemon stops after the approval committed and before anything was
/// fetched. With the approval's answer lost or heard, the restarted daemon
/// finishes it alone, with the choices that were committed.
pub fn an_approval_survives_a_crash_before_redemption_test() {
  list.each([engine.Apply, engine.ApplyThenFail], fn(fate) {
    let world = names.start_world()
    let #(named, settings, requester, request, _) =
      with_request(world, <<"x":utf8>>)

    // Nothing can be fetched until the restart.
    names.job(world, engine.IntroTicket, engine.FailBeforeApply)
    names.job(world, engine.ApproveIntro, fate)
    let answered =
      api.intro_approve(named, request.request, Some("chosen"), Some(3))
    case fate {
      engine.ApplyThenFail -> {
        assert answered == Error(api.Unavailable)
      }

      engine.Apply | engine.FailBeforeApply -> {
        let assert Ok(_) = answered
        Nil
      }
    }
    let assert [api.IntroView(state: intro_request.Approved, ..)] =
      names.listed(named)
    assert fetches(world) == []
    let _ = node.stop(named)

    names.clear_jobs(world)
    let assert Ok(named) = node.start(settings)
    let contact = names.await_active(named)
    assert contact.description == "chosen"
    assert contact.budget_granted == 3
    assert relationships(settings) == 1
    assert held_secrets(settings) == 0
    let _ = node.stop(named)
    let _ = node.stop(requester)
  })
}

/// A crash at each step of a redemption: the ticket's answer is lost, the
/// fetch is never sent, its answer is lost, and the redemption itself fails
/// before it applied. Each leaves the request approved with no
/// relationship. After a restart there is one relationship, and the request
/// says so.
pub fn a_crash_during_redemption_makes_one_relationship_test() {
  let net = fn(fault) {
    fn(world) {
      names.network(world, fn(call) {
        case call {
          Call(Theirs, protocol.GetBlob(..)) -> fault
          _ -> names.Pass
        }
      })
    }
  }
  let crashes = [
    #(
      fn(world) { names.job(world, engine.IntroTicket, engine.ApplyThenFail) },
      fn(world) { names.job_count(world, engine.IntroTicket) },
    ),
    #(net(names.Unsent), fn(world) { list.length(fetches(world)) }),
    #(net(names.Unanswered), fn(world) { list.length(fetches(world)) }),
    #(
      fn(world) { names.job(world, engine.RedeemIntro, engine.FailBeforeApply) },
      fn(world) { names.job_count(world, engine.RedeemIntro) },
    ),
  ]

  list.each(crashes, fn(crash) {
    let #(cause, reached) = crash
    let world = names.start_world()
    let #(named, settings, requester, request, _) =
      with_request(world, <<"x":utf8>>)
    cause(world)
    let assert Ok(_) = api.intro_approve(named, request.request, None, None)
    support.eventually(15_000, fn() { support.when(reached(world) > 0) })
    let assert [api.IntroView(state: intro_request.Approved, ..)] =
      names.listed(named)
    assert relationships(settings) == 0
    let _ = node.stop(named)

    names.clear_jobs(world)
    names.network(world, fn(_) { names.Pass })
    let assert Ok(named) = node.start(settings)
    let contact = names.await_active(named)
    let assert [done] = names.listed(named)
    assert done.state == intro_request.Redeemed
    assert done.contact == Some(contact.contact)
    assert relationships(settings) == 1
    assert held_secrets(settings) == 0
    let _ = node.stop(named)
    let _ = node.stop(requester)
  })
}

/// The crash that `core/intro_request` was designed around: the
/// relationship is made, the daemon stops before it hears so, and it
/// restarts after the deadline. The relationship and the request's end are
/// one commit, so the request is redeemed already. Neither the deadline nor
/// a late failure changes that, and there is one relationship.
pub fn a_relationship_made_before_a_crash_past_the_deadline_is_redeemed_test() {
  let world = names.start_world()
  let #(named, settings, requester, request, _) =
    with_request(world, <<"x":utf8>>)
  names.job(world, engine.RedeemIntro, engine.ApplyThenFail)
  let assert Ok(_) =
    api.intro_approve(named, request.request, Some("kept"), None)
  support.eventually(15_000, fn() { support.when(relationships(settings) == 1) })
  let _ = node.stop(named)

  // The restart is after the sealed deadline, and the mailbox is gone too.
  names.clear_jobs(world)
  names.shift_wall(world, 3600 + 3000)
  let offline = config.Config(..settings, dialer: Some(names.dialer(world)))
  let assert Ok(named) = node.start_offline(offline)
  let engine = api.engine_handle(named)
  let assert [redeemed] = names.listed(named)
  let assert Ok([contact]) = api.contacts(named)
  assert redeemed.state == intro_request.Redeemed
  assert redeemed.contact == Some(contact.contact)
  assert contact.description == "kept"

  list.each([Final, Doubtful, Unreached], fn(trouble) {
    assert engine.fail_intro(engine, request.request, trouble)
      == Ok(engine.Ended)
  })
  assert names.listed(named) == [redeemed]
  assert engine.approved_intros(engine) == Ok([])
  assert relationships(settings) == 1
  assert held_secrets(settings) == 0
  let _ = node.stop(named)
  let _ = node.stop(requester)
}

/// The same state reached another way: the invitation behind an approved
/// request already has a contact, and the request's deadline and the
/// invitation's have both passed. The contact is found before either
/// deadline could end the request as failed, and no second one is made.
pub fn an_existing_contact_is_found_before_a_failure_test() {
  let world = names.start_world()
  let #(named, settings, requester, request, ticket) =
    with_request(world, <<"x":utf8>>)
  let _ = node.stop(named)

  let assert Ok(named) = node.start_offline(settings)
  let engine = api.engine_handle(named)
  let assert Ok(_) =
    engine.approve_intro(engine, request.request, Some("asked"), None)
  let assert Ok(by_hand) = api.accept_ticket(named, ticket, "by hand")

  // Two days on by this daemon's clock. The mailbox still has the blob.
  names.shift_wall(world, 2 * 86_400)
  let assert Ok(file) =
    redemption.invitation_file(
      suite.suite(),
      names.named_config(world).carrier,
      ticket,
      fn(mailbox, keys) {
        let assert Ok(response) =
          names.call_at(world, mailbox, redemption.request(keys))
        redemption.read_answer(response)
      },
    )
  assert engine.redeem_intro(engine, request.request, file) == Ok(engine.Ended)
  let assert [redeemed] = names.listed(named)
  assert redeemed.state == intro_request.Redeemed
  assert redeemed.contact == Some(by_hand)
  assert relationships(settings) == 1

  // The contact keeps the name its own accept gave it.
  let assert Ok([contact]) = api.contacts(named)
  assert contact.description == "by hand"
  let _ = node.stop(named)
  let _ = node.stop(requester)
}

/// Removing the name and closing the contact, around a redemption. An
/// approved request outlives its name and still pairs. A contact closed as
/// soon as it exists leaves its request redeemed, and no second contact is
/// made for it.
pub fn a_removed_name_still_finishes_its_approved_request_test() {
  let world = names.start_world()
  let #(named, settings, requester, request, _) =
    with_request(world, <<"x":utf8>>)
  names.job(world, engine.IntroTicket, engine.FailBeforeApply)
  let assert Ok(_) =
    api.intro_approve(named, request.request, Some("late"), None)
  assert api.name_remove(named, agents()) == Ok(Nil)
  let _ = node.stop(named)

  names.clear_jobs(world)
  let assert Ok(named) = node.start(settings)
  let contact = names.await_active(named)
  assert contact.description == "late"
  let assert Ok(Nil) = api.close(named, contact.contact)
  let seen = names.job_count(world, engine.ApprovedIntros)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.ApprovedIntros) >= seen + 2)
  })
  let assert [api.IntroView(state: intro_request.Redeemed, contact: kept, ..)] =
    names.listed(named)
  assert kept == Some(contact.contact)
  assert relationships(settings) == 1
  let _ = node.stop(named)
  let _ = node.stop(requester)
}

// ------------------------------------------------------ which failures end

/// What each trouble does on each side of its bound.
pub fn a_failure_is_judged_against_the_sealed_deadline_test() {
  let deadline = Instant(100_000)
  let at = fn(trouble, seconds) {
    intro.judge(trouble, deadline:, now: time.add(deadline, seconds))
  }
  let further = limits.invitation_window_seconds

  assert at(Final, -100_000) == End
  assert at(Doubtful, -1) == Retry
  assert at(Doubtful, 0) == Retry
  assert at(Doubtful, 1) == End
  assert at(Unreached, 1) == Retry
  assert at(Unreached, further) == Retry
  assert at(Unreached, further + 1) == End
}

/// Every ticket error's class. Only an error that nothing the mailbox says
/// later could change is final.
pub fn every_ticket_error_is_classified_test() {
  assert list.map(
      [
        redemption.NotATicket,
        redemption.MailboxNotPermitted,
        redemption.NotAnInvitation,
        redemption.WrongMailbox,
      ],
      redemption.trouble,
    )
    == [Final, Final, Final, Final]
  assert list.map(
      [redemption.NoInvitation, redemption.DoesNotOpen],
      redemption.trouble,
    )
    == [Doubtful, Doubtful]
  assert list.map(
      [
        redemption.NoKeys,
        redemption.Unreachable,
        redemption.UnexpectedAnswer,
      ],
      redemption.trouble,
    )
    == [Unreached, Unreached, Unreached]
}

/// A redeemer's configuration for a daemon with no workers, so a test makes
/// each attempt itself.
fn attempts(world: names.World, daemon: api.Daemon) -> redeemer.Config {
  redeemer.Config(
    dialer: names.dialer(world),
    engine: api.engine_handle(daemon),
    suite: suite.suite(),
    now: fn() { 0 },
    timer: timer.WallClock,
  )
}

/// One approved request with ticket `n`, for a daemon with no workers.
fn approved(daemon: api.Daemon, name: intro.Name, text: secret.Secret) {
  let engine = api.engine_handle(daemon)
  let assert Ok(engine.Settled) =
    engine.receive_intro(
      engine,
      name.queue,
      names.arrival_of(text, <<"x":utf8>>, names.in(1000)),
    )
  let assert Ok([request]) = engine.intros(engine, 0, 1)
  let assert Ok(_) = engine.approve_intro(engine, request.request, None, None)
  request.request
}

/// Real attempts at a ticket that has nothing behind it. A mailbox that
/// says so is doubted until the deadline and believed after it. One that
/// cannot be reached is retried a window longer. Both end, as failed, with
/// the ticket erased. An attempt after that contacts nobody.
pub fn an_approved_request_ends_within_its_bound_test() {
  let cases = [
    #(names.Pass, 0),
    #(names.Unsent, limits.invitation_window_seconds),
    #(names.Unanswered, limits.invitation_window_seconds),
  ]

  list.each(cases, fn(one) {
    let #(fault, longer) = one
    let world = names.start_world()
    let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
    let request = approved(daemon, name, names.empty_ticket(1))
    names.network(world, fn(call) {
      case call.place {
        Theirs -> fault
        names.Home -> names.Pass
      }
    })
    let attempt = fn() { redeemer.attempt(attempts(world, daemon), request) }

    // The sweep never ends it, however late it is.
    list.each([0, longer + 900], fn(shift) {
      names.shift_wall(world, shift)
      let assert Ok(Nil) = engine.sweep_intros(api.engine_handle(daemon))
      assert attempt() == engine.StillApproved
    })
    assert held_secrets(settings) == 1

    names.shift_wall(world, longer + 1100)
    assert attempt() == engine.Ended
    let assert [failed] = names.listed(daemon)
    assert failed.state == intro_request.Failed
    assert failed.contact == None
    assert held_secrets(settings) == 0
    assert relationships(settings) == 0

    let sent = list.length(fetches(world))
    assert attempt() == engine.Ended
    assert list.length(fetches(world)) == sent
    let _ = node.stop(daemon)
  })
}

/// A ticket the policy forbids ends at once, and nothing is contacted.
pub fn a_forbidden_mailbox_fails_without_contact_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let request = approved(daemon, name, names.loopback_ticket(world))

  assert redeemer.attempt(attempts(world, daemon), request) == engine.Ended
  let assert [failed] = names.listed(daemon)
  assert failed.state == intro_request.Failed
  assert fetches(world) == []
  assert held_secrets(settings) == 0
  let _ = node.stop(daemon)
}

/// Both faults on recording a failure. It is recorded once, and a lost
/// answer is found by the next attempt.
pub fn engine_faults_in_failing_leave_one_outcome_test() {
  list.each([engine.FailBeforeApply, engine.ApplyThenFail], fn(fate) {
    let world = names.start_world()
    let #(daemon, _, name) = names.start_still(world, OperatorApproves)
    let request = approved(daemon, name, names.loopback_ticket(world))
    let config = attempts(world, daemon)

    names.job(world, engine.FailIntro, fate)
    assert redeemer.attempt(config, request) == engine.StillApproved
    names.clear_jobs(world)
    assert redeemer.attempt(config, request) == engine.Ended
    let assert [api.IntroView(state: intro_request.Failed, ..)] =
      names.listed(daemon)
    let _ = node.stop(daemon)
  })
}

/// The running redeemer starts no more attempts than its limit, however
/// many requests are approved, and backs off from mailboxes that do not
/// answer instead of calling again at once.
pub fn redemptions_are_bounded_and_back_off_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let many = redeemer.max_attempts + 3
  list.repeat(Nil, many)
  |> list.index_map(fn(_, n) {
    let assert Ok(engine.Settled) =
      engine.receive_intro(
        engine,
        name.queue,
        names.arrival(n + 1, names.in(3600)),
      )
  })
  list.each(names.listed(daemon), fn(one) {
    let assert Ok(_) = api.intro_approve(daemon, one.request, None, None)
  })
  let _ = node.stop(daemon)

  // Each call waits until the test lets it go, so the ones that wait are
  // all that run at once.
  let gate = names.start_gate()
  names.network(world, fn(call) {
    case call.place {
      names.Home -> names.Pass
      Theirs -> {
        names.wait_at(gate)
        names.Unsent
      }
    }
  })
  let assert Ok(daemon) = node.start(settings)
  support.eventually(15_000, fn() {
    support.when(list.length(fetches(world)) == redeemer.max_attempts)
  })
  let scans = names.job_count(world, engine.ApprovedIntros)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.ApprovedIntros) >= scans + 3)
  })
  assert list.length(fetches(world)) == redeemer.max_attempts

  // Opened, every request gets its first attempt before any gets a third,
  // and each has waited its backoff.
  names.open_gate(gate)
  support.eventually(15_000, fn() {
    support.when(list.length(list.unique(fetches(world))) == many)
  })
  let scans = names.job_count(world, engine.ApprovedIntros)
  support.eventually(15_000, fn() {
    support.when(names.job_count(world, engine.ApprovedIntros) >= scans + 2)
  })
  assert list.length(fetches(world)) <= 3 * many
  assert scheduler.backoff_seconds(1) == 2
  assert relationships(settings) == 0
  let _ = node.stop(daemon)
}

/// Nothing a join refuses ends a request by mistake: an expired invitation
/// before the sealed deadline leaves it approved.
pub fn an_expired_invitation_before_the_deadline_is_retried_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let requester = names.start_requester(world)
  let assert Ok(issued) =
    api.invite_ticket(requester, "x", offer.AutoApprove, 5)

  // The invitation lasts a day. The sealed deadline is within the hour of
  // allowance beyond it.
  let beyond = limits.invitation_window_seconds + 1800
  let assert Ok(engine.Settled) =
    engine.receive_intro(
      engine,
      name.queue,
      names.arrival_of(issued.ticket, <<>>, names.in(beyond)),
    )
  let assert [request] = names.listed(daemon)
  let assert Ok(_) = api.intro_approve(daemon, request.request, None, None)

  names.shift_wall(world, limits.invitation_window_seconds + 900)
  assert redeemer.attempt(attempts(world, daemon), request.request)
    == engine.StillApproved
  names.shift_wall(world, beyond + 100)
  assert redeemer.attempt(attempts(world, daemon), request.request)
    == engine.Ended
  let assert [failed] = names.listed(daemon)
  assert failed.state == intro_request.Failed
  assert relationships(settings) == 0
  let _ = node.stop(daemon)
  let _ = node.stop(requester)
}

/// A requester can seal a deadline that is earlier than its invitation's
/// own. The operator saw the sealed one, so an approval given in time makes
/// no contact after it, although the invitation could still be redeemed.
pub fn no_contact_is_made_after_the_sealed_deadline_test() {
  let world = names.start_world()
  let #(daemon, settings, name) = names.start_still(world, OperatorApproves)
  let engine = api.engine_handle(daemon)
  let requester = names.start_requester(world)
  let assert Ok(issued) =
    api.invite_ticket(requester, "x", offer.AutoApprove, 5)

  // The invitation lasts a day, and the sealed deadline is in an hour.
  let assert Ok(engine.Settled) =
    engine.receive_intro(
      engine,
      name.queue,
      names.arrival_of(issued.ticket, <<>>, names.in(3600)),
    )
  let assert [request] = names.listed(daemon)
  let assert Ok(_) = api.intro_approve(daemon, request.request, None, None)

  names.shift_wall(world, 3700)
  assert redeemer.attempt(attempts(world, daemon), request.request)
    == engine.Ended
  let assert [failed] = names.listed(daemon)
  assert failed.state == intro_request.Failed
  assert failed.contact == None
  assert relationships(settings) == 0
  assert held_secrets(settings) == 0
  let _ = node.stop(daemon)
  let _ = node.stop(requester)
}
