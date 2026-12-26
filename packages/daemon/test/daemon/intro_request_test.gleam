//// Asking a published name for pairing, from the command's own call to two
//// contacts and a message each way (ADR-017). The daemons and mailboxes are
//// real. Names resolve from a signed zone that the test makes, through the
//// resolver's own dialer, DNS client and chain verifier. The proofs of work
//// are real ones at the least difficulty.

import core/intro_key
import core/intro_request
import core/limits
import core/mailbox/protocol
import core/name_record
import core/offer
import core/secret
import core/time.{Instant}
import daemon/api.{
  IntroNeedsApproval, IntroNotResolved, IntroSaved, IntroSavedBefore,
  LiveDiffers, LiveMatches, LiveMissing, LiveUnknown, LookUp, NothingToCompare,
  SuppliedChain,
}
import daemon/config
import daemon/engine
import daemon/intro_send.{Connected, Delivered, Expired}
import daemon/intro_support.{Call, Home, Theirs, agents} as names
import daemon/lookups
import daemon/node
import daemon/resolver.{DnssecOnly, WebOriginAllowed}
import daemon/resolver/dial
import daemon/resolver/explain
import daemon/resolver_support.{
  Answers, OpenDns, OpenWeb, Stalled, Stalls, Unreachable,
} as scripted
import daemon/send_support as sends
import daemon/support
import gleam/erlang/process
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import primitives/suite
import tor

/// A lookup where both resolvers answer from the zone that publishes this
/// record.
fn signed(record: name_record.Record) {
  let zone = Answers(scripted.zone_with([name_record.encode(record)]))
  scripted.config(zone, zone, scripted.empty_origin())
}

/// A lookup where DNS gives nothing and the web origin has a document with
/// this record.
fn web_only(record: name_record.Record) {
  let nothing = Unreachable(dial.NoSidecar)
  let document = scripted.ok(<<name_record.encode_well_known(record):utf8>>)

  scripted.config(
    nothing,
    nothing,
    scripted.origin(scripted.not_found(), document),
  )
}

/// Another record for the name, at the same mailbox. Nothing listens there.
fn other_record() -> name_record.Record {
  let assert Ok(pair) = intro_key.generate(suite.suite())
  sends.record_for(pair)
}

/// A world with a named daemon, its record and a requester's settings.
fn with_named(
  approval: offer.Approval,
  act: fn(names.World, api.Daemon, config.Config, name_record.Record) -> Nil,
) -> Nil {
  let world = names.start_world()
  let #(named, settings, record) = names.start_named(world, approval)
  sends.ease(world, record)
  act(world, named, settings, record)
  node.stop(named)
}

/// Starts a requester whose names resolve by this configuration.
fn requester(
  world: names.World,
  found: resolver.Config,
) -> #(api.Daemon, config.Config, String) {
  let wall = support.fresh("requester_wall")
  let settings = sends.requester_config(world, wall, found)
  let assert Ok(daemon) = node.start(settings)
  #(daemon, settings, wall)
}

/// Asks with a key, so that a test may ask more than once.
fn request(
  daemon: api.Daemon,
  evidence: api.Evidence,
  accept: Option(name_record.ChangeId),
  key: String,
) {
  api.intro_request(daemon, sends.ask(Some(key)), evidence, accept)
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

/// How many appends to the intro queue were made.
fn appends(world: names.World) -> Int {
  list.length(
    names.calls_where(world, fn(call) {
      case call {
        Call(Home, protocol.IntroAppend(..)) -> True
        _ -> False
      }
    }),
  )
}

/// Every row that a request makes.
fn made(settings: config.Config) -> #(Int, Int, Int) {
  let path = names.database(settings)
  #(
    names.count(path, "SELECT count(*) FROM intro_pins"),
    names.count(path, "SELECT count(*) FROM intro_sends"),
    names.count(path, "SELECT count(*) FROM offers"),
  )
}

/// The web origins that were asked for a stream.
fn web_streams(log: process.Subject(scripted.Call)) -> Int {
  list.count(scripted.calls(log), fn(call) {
    case call {
      OpenWeb(_) -> True
      _ -> False
    }
  })
}

/// Waits for a requester's one request to reach a state.
fn await_sent(daemon: api.Daemon, wanted: intro_send.State) -> api.SendView {
  support.eventually(40_000, fn() {
    case api.intro_sent(daemon, 0, 10) {
      Ok([only]) if only.state == wanted -> Some(only)
      _ -> None
    }
  })
}

/// Approves the named daemon's one request, and checks that a relationship
/// follows: a contact on each side, a message each way, and the request
/// connected to the requester's contact. The requester's contact is called
/// what its operator typed. The named party's is called what its operator
/// said, and the `Hello` carried no description, so neither side chose a
/// name for the other.
fn pairs(named: api.Daemon, asker: api.Daemon, settings: config.Config) -> Nil {
  let asked = names.await_request(named)
  assert asked.state == intro_request.Pending
  assert names.words(asked.unverified_description)
    == <<"hello, I am a requester":utf8>>
  let sent = await_sent(asker, Delivered)
  assert asked.deadline == sent.deadline
  assert sent.contact == None

  let hostile = "your bank"
  let assert Ok(_) =
    api.intro_approve(named, asked.request, Some(hostile), None)
  let contact = names.await_active(asker)
  let connected = await_sent(asker, Connected)
  assert connected.contact == Some(contact.contact)
  assert connected.contact_name == contact.description
  assert contact.description == "agents@example.com"
  assert contact.budget_granted == 10
  assert names.await_active(named).description == hostile
  crosses(asker, named, "from the requester")
  crosses(named, asker, "from the named")

  assert made(settings) == #(1, 1, 1)
  assert names.count(
      names.database(settings),
      "SELECT count(*) FROM intro_sends
       WHERE ticket IS NOT NULL OR description IS NOT NULL
       OR sealed IS NOT NULL",
    )
    == 0
}

// --------------------------------------------------------- the whole path

/// DNSSEC finds the record. The request is saved at once and is sent in the
/// background, with one real proof. The mailbox stores one copy, and the
/// web origin is never contacted even though it was allowed.
pub fn a_name_found_by_dnssec_leads_to_a_contact_test() {
  use world, named, _, record <- with_named(offer.OperatorApproves)
  let #(found, log) = signed(record)
  let #(asker, settings, _) = requester(world, found)

  let assert Ok(IntroSaved(view, None)) =
    request(asker, LookUp(WebOriginAllowed), None, "k")
  assert view.name == agents()
  assert view.record == record
  assert view.vouched_by == name_record.DnssecVouched
  let now = support.now()
  let left = view.deadline.unix_seconds - now.unix_seconds
  assert left > limits.intro_request_seconds - 60
  assert left <= limits.intro_request_seconds

  pairs(named, asker, settings)
  assert appends(world) == 2
  assert web_streams(log) == 0
  node.stop(asker)
}

/// A chain the operator supplies is used alone. Nothing is looked up, and
/// it counts as DNSSEC. It works with exit streams off.
pub fn a_supplied_chain_leads_to_a_contact_without_a_lookup_test() {
  use world, named, _, record <- with_named(offer.OperatorApproves)
  let #(found, log) = web_only(other_record())
  let wall = support.fresh("requester_wall")
  let settings = sends.requester_config(world, wall, found)
  let settings =
    config.Config(
      ..settings,
      lookups: config.LookupSettings(
        ..settings.lookups,
        exit_streams: tor.ExitStreamsRefused,
      ),
    )
  let assert Ok(asker) = node.start(settings)
  let chain = scripted.chain_with([name_record.encode(record)])

  let assert Ok(IntroSaved(view, None)) =
    request(asker, SuppliedChain(chain), None, "k")
  assert view.vouched_by == name_record.DnssecVouched
  assert view.record == record
  pairs(named, asker, settings)
  assert scripted.calls(log) == []
  node.stop(asker)
}

/// A supplied chain that does not verify ends the command there. It does
/// not lead to a lookup.
pub fn a_bad_chain_leads_to_no_lookup_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(found, log) = signed(record)
  let #(asker, settings, _) = requester(world, found)

  let assert Ok(IntroNotResolved(reason)) =
    request(asker, SuppliedChain(<<"not a chain":utf8>>), None, "k")
  assert string.contains(reason.problem, "supplied")
  assert scripted.calls(log) == []
  assert made(settings) == #(0, 0, 0)
  node.stop(asker)
}

/// Without permission, the web origin is not contacted, although it has a
/// good document and DNS gives nothing. With permission it vouches, and
/// every result says so, also when the record is the one already pinned.
/// The permission is for one request and is not remembered.
pub fn the_web_origin_vouches_only_with_permission_test() {
  use world, named, _, record <- with_named(offer.OperatorApproves)
  let #(found, log) = web_only(record)
  let #(asker, settings, _) = requester(world, found)

  let assert Ok(IntroNotResolved(reason)) =
    request(asker, LookUp(DnssecOnly), None, "k")
  assert list.any(reason.next_steps, string.contains(_, "--allow-web-origin"))
  assert web_streams(log) == 0
  assert made(settings) == #(0, 0, 0)

  let assert Ok(IntroSaved(view, Some(caution))) =
    request(asker, LookUp(WebOriginAllowed), None, "k")
  assert view.vouched_by == name_record.WebOriginVouched
  assert string.contains(caution.problem, "web origin")
  assert web_streams(log) == 2
  pairs(named, asker, settings)

  // The same record again.
  let assert Ok(IntroSaved(_, Some(again))) =
    request(asker, LookUp(WebOriginAllowed), None, "second")
  assert again == caution
  let _ = web_streams(log)
  let assert Ok(IntroNotResolved(_)) =
    request(asker, LookUp(DnssecOnly), None, "third")
  assert web_streams(log) == 0
  node.stop(asker)
}

/// The operator can keep the last word. The contact then waits for an
/// approval, and the request is connected to it already.
pub fn the_requester_can_approve_the_hello_itself_test() {
  use world, _, _, record <- with_named(offer.AutoApprove)
  let #(found, _) = signed(record)
  let #(asker, _, _) = requester(world, found)
  let ask = engine.SendAsk(..sends.ask(None), approval: offer.OperatorApproves)
  let assert Ok(IntroSaved(..)) =
    api.intro_request(asker, ask, LookUp(DnssecOnly), None)

  let connected = await_sent(asker, Connected)
  let assert Ok([contact]) = api.contacts(asker)
  assert contact.phase == api.PendingApproval
  assert connected.contact == Some(contact.contact)
  let assert Ok(Nil) = api.approve(asker, contact.contact)
  let active = names.await_active(asker)
  assert active.contact == contact.contact
  node.stop(asker)
}

/// A network step of a request, for choosing which one fails.
type Step {
  StoreInvitation
  FetchKeys
  AppendUnpaid
  AppendPaid
}

fn step_of(call: names.Call) -> Option(Step) {
  case call {
    Call(Theirs, protocol.PutBlob(..)) -> Some(StoreInvitation)
    Call(Home, protocol.GetIntroKey(_)) -> Some(FetchKeys)
    Call(
      Home,
      protocol.IntroAppend(admission: protocol.ProofOfWork(<<0:64>>), ..),
    ) -> Some(AppendUnpaid)
    Call(Home, protocol.IntroAppend(..)) -> Some(AppendPaid)
    _ -> None
  }
}

/// Each network step of a request never arrives once, and once arrives with
/// its answer lost. The requester is killed each time, with real mailboxes
/// on both sides. The mailbox stores one copy, the named party gets one
/// request, and each side gets one contact.
pub fn a_request_survives_lost_answers_and_restarts_test() {
  use world, named, _, record <- with_named(offer.AutoApprove)
  let #(found, _) = signed(record)
  let failures =
    list.flat_map(
      [StoreInvitation, FetchKeys, AppendUnpaid, AppendPaid],
      fn(step) { [#(step, names.Unsent), #(step, names.Unanswered)] },
    )
  let hit = process.new_subject()
  let fail = fn(failure: #(Step, names.Fault)) {
    names.network(world, fn(call) {
      case step_of(call) == Some(failure.0) {
        True -> {
          process.send(hit, failure)
          failure.1
        }
        False -> names.Pass
      }
    })
  }

  let assert [first, ..] = failures
  fail(first)
  let #(asker, settings, _) = requester(world, found)
  let assert Ok(IntroSaved(view, _)) =
    request(asker, LookUp(DnssecOnly), None, "k")
  let asker =
    list.fold(failures, asker, fn(asker, failure) {
      fail(failure)
      await_hit(hit, failure)
      node.stop(asker)
      let assert Ok(asker) = node.start(settings)
      asker
    })
  names.network(world, fn(_) { names.Pass })

  let connected = await_sent(asker, Connected)
  assert connected.request == view.request
  assert made(settings) == #(1, 1, 1)
  let sent =
    list.filter_map(names.calls(world), fn(call) {
      case call {
        Call(Home, protocol.IntroAppend(request:, ..)) -> Ok(request)
        _ -> Error(Nil)
      }
    })
  assert list.length(sent) >= 4
  assert list.length(list.unique(sent)) == 1
  assert names.count(world.home.path, "SELECT count(*) FROM intro_admissions")
    == 1
  assert list.length(names.listed(named)) == 1
  let assert Ok([_]) = api.contacts(asker)
  let assert Ok([_]) = api.contacts(named)
  node.stop(asker)
}

/// Waits until this failure has happened. Earlier ones may have happened
/// more than once.
fn await_hit(hit: process.Subject(a), failure: a) -> Nil {
  let assert Ok(seen) = process.receive(hit, 20_000)
  case seen == failure {
    True -> Nil
    False -> await_hit(hit, failure)
  }
}

// ------------------------------------------------------------ clocks

/// Against the real mailbox and the real named daemon: a requester 1 hour
/// ahead has its whole deadline accepted, one 2 hours ahead has the shorter
/// one accepted, and the named daemon takes both requests. One 5 hours
/// ahead is refused both and told to check its clock. Nothing is stored
/// that the named daemon would drop.
pub fn a_fast_requester_is_delivered_or_told_test() {
  let hour = 3600
  use #(fast, offers) <- list.each([
    #(hour - 60, Some(1)),
    #(2 * hour - 60, Some(2)),
    #(5 * hour, None),
  ])
  use world, named, _, record <- with_named(offer.OperatorApproves)
  let #(found, _) = signed(record)
  let wall = support.fresh("fast")
  support.shift_clock(wall, fast)
  let settings = sends.requester_config(world, wall, found)
  let assert Ok(asker) = node.start(settings)
  let assert Ok(IntroSaved(..)) = request(asker, LookUp(DnssecOnly), None, "k")

  case offers {
    Some(offers) -> {
      let sent = await_sent(asker, Delivered)
      assert names.await_request(named).deadline == sent.deadline
      assert appends(world) == 2 * offers
    }
    None -> {
      support.eventually(20_000, fn() {
        case api.intro_sent(asker, 0, 1) {
          Ok([
            api.SendView(
              trouble: Some(intro_send.DeadlineRefused),
              state: intro_send.Sending,
              ..,
            ),
          ]) -> Some(Nil)
          _ -> None
        }
      })
      assert names.count(
          world.home.path,
          "SELECT count(*) FROM intro_admissions",
        )
        == 0
      assert names.listed(named) == []
    }
  }
  node.stop(asker)
}

// ------------------------------------------------------------- approvals

/// A lookup that finds a change cannot approve it. However often the
/// command runs without the identifier, nothing is committed and nothing is
/// sent. Each result has the same identifier, which is never used. Only the
/// same text, given back as the operator's own argument, approves it. It
/// works once.
pub fn a_lookup_cannot_approve_its_own_change_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(first, _) = signed(other_record())
  let dns = sends.start_dns(first)
  let #(asker, settings, wall) = requester(world, sends.switched(dns))
  let assert Ok(IntroSaved(old, None)) =
    request(asker, LookUp(DnssecOnly), None, "first")
  let assert Ok(pinned) = engine.intro_pin(api.engine_handle(asker), agents())

  let #(changed, _) = signed(record)
  sends.point(dns, changed)
  let before = made(settings)
  let sent_before = appends(world)
  let assert Ok(IntroNeedsApproval(change, name_record.NoIdGiven, None)) =
    request(asker, LookUp(DnssecOnly), None, "second")
  list.each([1, 2, 3], fn(_) {
    let assert Ok(IntroNeedsApproval(again, name_record.NoIdGiven, None)) =
      request(asker, LookUp(DnssecOnly), None, "second")
    assert again == change
  })
  assert name_record.pin_record(name_record.change_previous(change))
    == old.record
  assert name_record.change_found(change).record == record
  assert made(settings) == before
  assert engine.intro_pin(api.engine_handle(asker), agents()) == Ok(pinned)
  assert appends(world) == sent_before

  // An identifier for some other change approves nothing.
  let assert Ok(wrong) = name_record.parse_change_id(string.repeat("a", 64))
  let assert Ok(IntroNeedsApproval(again, name_record.AnotherChangeGiven, _)) =
    request(asker, LookUp(DnssecOnly), Some(wrong), "second")
  assert again == change
  assert made(settings) == before

  // The operator types it, and the lookup is done again.
  let assert Ok(typed) =
    name_record.parse_change_id(name_record.change_id(change))
  let assert Ok(IntroSaved(view, None)) =
    request(asker, LookUp(DnssecOnly), Some(typed), "second")
  assert view.record == record
  assert made(settings) == #(1, 2, 2)

  // With a new key it is not needed any more. That is refused, and the
  // operator is told where an earlier request would be.
  let assert Error(api.Refused(message)) =
    request(asker, LookUp(DnssecOnly), Some(typed), "third")
  assert string.contains(message, "pondline intro sent")
  assert made(settings) == #(1, 2, 2)
  support.shift_clock(wall, 0)
  node.stop(asker)
}

/// An identifier for a first contact, or for a record that has not changed,
/// is refused, and nothing is sent.
pub fn an_identifier_that_is_not_needed_sends_nothing_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(found, _) = signed(record)
  let #(asker, settings, _) = requester(world, found)
  let assert Ok(id) = name_record.parse_change_id(string.repeat("a", 64))

  let refused = fn(key) {
    let assert Error(api.Refused(message)) =
      request(asker, LookUp(DnssecOnly), Some(id), key)
    assert string.contains(message, "pondline intro sent")
  }
  refused("first")
  assert made(settings) == #(0, 0, 0)

  let assert Ok(IntroSaved(..)) =
    request(asker, LookUp(DnssecOnly), None, "first")
  refused("second")
  assert made(settings) == #(1, 1, 1)
  node.stop(asker)
}

/// An approved request is committed and its answer is lost, before anything
/// is sent. The daemon is killed. Its own commit is enough for it to be
/// sent. Repeating the command with its key gives that request. Without a
/// key, or with another, it is refused, and the operator is told to look at
/// what was sent. There is never a second request.
pub fn an_approved_request_lost_before_it_is_sent_is_found_test() {
  use world, named, _, record <- with_named(offer.OperatorApproves)
  let #(first, _) = signed(other_record())
  let dns = sends.start_dns(first)
  let wall = support.fresh("requester_wall")
  let found = sends.switched(dns)
  let losing = support.fresh("losing")
  let settings =
    config.Config(
      ..sends.requester_config(world, wall, found),
      engine_faults: Some(fn(kind) {
        case kind, support.fixed_clock(losing)() {
          engine.StartIntroSend, Instant(1) -> engine.ApplyThenFail
          _, _ -> engine.Apply
        }
      }),
    )

  // The first request is to a key that is not there, and it ends.
  let assert Ok(asker) = node.start_offline(settings)
  let assert Ok(IntroSaved(..)) =
    request(asker, LookUp(DnssecOnly), None, "first")
  support.shift_clock(wall, limits.intro_request_seconds)
  let #(changed, _) = signed(record)
  sends.point(dns, changed)
  let assert Ok(IntroNeedsApproval(change, ..)) =
    request(asker, LookUp(DnssecOnly), None, "second")
  let assert Ok(typed) =
    name_record.parse_change_id(name_record.change_id(change))

  support.shift_clock(losing, 1)
  assert request(asker, LookUp(DnssecOnly), Some(typed), "second")
    == Error(api.Unavailable)
  support.shift_clock(losing, 0)
  node.stop(asker)
  assert made(settings) == #(1, 2, 2)
  assert appends(world) == 0

  let assert Ok(asker) = node.start_offline(settings)
  let assert Ok(IntroSavedBefore(kept)) =
    request(asker, LookUp(DnssecOnly), Some(typed), "second")
  assert kept.record == record

  // The same arguments without the identifier are the same request.
  assert request(asker, LookUp(WebOriginAllowed), None, "second")
    == Ok(IntroSavedBefore(kept))
  let refused = fn(outcome) {
    let assert Error(api.Refused(message)) = outcome
    assert string.contains(message, "pondline intro sent")
  }
  refused(request(asker, LookUp(DnssecOnly), Some(typed), "third"))
  refused(api.intro_request(
    asker,
    sends.ask(None),
    LookUp(DnssecOnly),
    Some(typed),
  ))
  assert made(settings) == #(1, 2, 2)
  node.stop(asker)

  // With its workers it goes through the steps it has not taken. This
  // daemon's clock is a day ahead, so its deadline is refused.
  let assert Ok(asker) = node.start(settings)
  support.eventually(30_000, fn() {
    let assert Ok(all) = api.intro_sent(asker, 0, 10)
    let assert Ok(one) = list.find(all, fn(one) { one.request == kept.request })
    support.when(one.trouble == Some(intro_send.DeadlineRefused))
  })
  assert made(settings) == #(1, 2, 2)
  assert names.listed(named) == []
  node.stop(asker)
}

/// While a lookup is running, another request accepts a new pin. The first
/// one's decision is made again by the new pin. What it found is now a
/// change, so it asks, and sends nothing.
pub fn a_pin_replaced_during_a_lookup_is_decided_again_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(found, _) = signed(record)
  let moved = other_record()
  let daemon_at = process.new_subject()

  // The first stream of the lookup waits for the test, which commits a
  // first contact by another record in the meantime.
  let gate = names.start_gate()
  let opened = process.new_subject()
  let held =
    resolver.Config(
      ..found,
      dialer: dial.Dialer(..found.dialer, dns: fn(host, timeout) {
        process.send(opened, Nil)
        names.wait_at(gate)
        found.dialer.dns(host, timeout)
      }),
    )
  let #(asker, settings, _) = requester(world, held)
  process.spawn_unlinked(fn() {
    process.send(daemon_at, request(asker, LookUp(DnssecOnly), None, "waiting"))
  })
  let assert Ok(Nil) = process.receive(opened, 20_000)
  let chain = scripted.chain_with([name_record.encode(moved)])
  let assert Ok(IntroSaved(..)) =
    request(asker, SuppliedChain(chain), None, "quick")
  names.open_gate(gate)

  let assert Ok(Ok(IntroNeedsApproval(change, name_record.NoIdGiven, None))) =
    process.receive(daemon_at, 20_000)
  assert name_record.pin_record(name_record.change_previous(change)) == moved
  assert name_record.change_found(change).record == record
  assert made(settings) == #(1, 1, 1)
  node.stop(asker)
}

/// The pin changes between the decision and the commit, so the commit is
/// refused and the decision is made again. The first contact becomes a
/// change, and asks.
pub fn a_pin_replaced_before_the_commit_is_decided_again_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(found, _) = signed(record)
  let moved = other_record()
  let path = support.fresh("replaced")
  let wall = support.fresh("requester_wall")
  let base = sends.requester_config(world, wall, found)

  // Just before the first commit, a pin is written behind the engine.
  let settings =
    config.Config(
      ..base,
      engine_faults: Some(fn(kind) {
        case kind, support.fixed_clock(path)() {
          engine.StartIntroSend, Instant(0) -> {
            support.shift_clock(path, 1)
            names.execute(
              names.database(base),
              "INSERT INTO intro_pins VALUES ('agents@example.com', '"
                <> name_record.encode(moved)
                <> "', 'dnssec', 1800000000, 7)",
            )
            engine.Apply
          }
          _, _ -> engine.Apply
        }
      }),
    )
  let assert Ok(asker) = node.start(settings)
  let assert Ok(IntroNeedsApproval(change, ..)) =
    request(asker, LookUp(DnssecOnly), None, "k")
  assert name_record.pin_record(name_record.change_previous(change)) == moved
  assert made(settings) == #(1, 0, 0)
  node.stop(asker)
}

// -------------------------------------------------------- lookups

/// A name that does not resolve commits nothing. With exit streams off the
/// daemon opens nothing, whatever the resolver was adjusted to.
pub fn a_failed_lookup_commits_nothing_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(found, log) = signed(record)
  let wall = support.fresh("requester_wall")
  let base = sends.requester_config(world, wall, found)
  let off =
    config.Config(
      ..base,
      lookups: config.LookupSettings(
        ..base.lookups,
        exit_streams: tor.ExitStreamsRefused,
      ),
    )
  assert found.exit_streams == tor.ExitStreamsAllowed
  let assert Ok(asker) = node.start(off)
  let assert Ok(IntroNotResolved(reason)) =
    request(asker, LookUp(WebOriginAllowed), None, "k")
  assert reason == explain.resolve_error(resolver.ExitStreamsOff)
  assert scripted.calls(log) == []
  assert made(off) == #(0, 0, 0)

  // The same choice governs the live check, and the local part still works.
  let ours = Some(record)
  assert api.name_live(asker, [#(agents(), ours)]) == [LiveUnknown(reason)]
  assert api.name_show(asker, None) == Ok([])
  node.stop(asker)
}

/// The clock is past the deadline by the time the lookup ends. The request
/// is still made, because its own deadline starts at its commit.
pub fn a_slow_lookup_does_not_shorten_the_request_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(found, _) = signed(record)
  let wall = support.fresh("requester_wall")
  let slow =
    resolver.Config(
      ..found,
      dialer: dial.Dialer(..found.dialer, dns: fn(host, timeout) {
        support.shift_clock(wall, 170)
        found.dialer.dns(host, timeout)
      }),
    )
  let settings = sends.requester_config(world, wall, slow)
  let assert Ok(asker) = node.start_offline(settings)
  let assert Ok(IntroSaved(view, _)) =
    request(asker, LookUp(DnssecOnly), None, "k")
  assert view.deadline
    == time.add(view.created_at, limits.intro_request_seconds)
  node.stop(asker)
}

/// At most `lookups.max_lookups` lookups run. One more is refused at once
/// and opens nothing. A caller that dies gives its place back, and its
/// stream's worker dies with it. A supplied chain needs no place.
pub fn lookups_are_bounded_and_die_with_their_callers_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(stalling, log) =
    scripted.config(Stalls, Stalls, scripted.empty_origin())
  let #(asker, settings, _) = requester(world, stalling)
  let keys = list.map(list.repeat(Nil, lookups.max_lookups), fn(_) { Nil })
  let callers =
    list.index_map(keys, fn(_, index) {
      process.spawn_unlinked(fn() {
        let key = "lookup " <> string.inspect(index)
        request(asker, LookUp(DnssecOnly), None, key)
      })
    })
  let workers = list.map(keys, fn(_) { await_stalled(log) })
  assert list.length(list.unique(workers)) == lookups.max_lookups

  let assert Ok(IntroNotResolved(busy)) =
    request(asker, LookUp(DnssecOnly), None, "one more")
  assert string.contains(busy.problem, "Too many")
  assert !list.any(scripted.calls(log), fn(call) {
    case call {
      OpenDns(_) -> True
      _ -> False
    }
  })
  assert api.name_live(asker, [#(agents(), Some(record))])
    == [LiveUnknown(busy)]
  let chain = scripted.chain_with([name_record.encode(record)])
  let assert Ok(IntroSaved(..)) =
    request(asker, SuppliedChain(chain), None, "by chain")

  // One caller dies, and exactly one place is free.
  let assert [first, ..rest] = callers
  process.kill(first)
  support.eventually(10_000, fn() {
    support.when(
      list.count(workers, process.is_alive) == lookups.max_lookups - 1,
    )
  })
  let last =
    process.spawn_unlinked(fn() {
      request(asker, LookUp(DnssecOnly), None, "after a death")
    })
  let worker = await_stalled(log)
  let assert Ok(IntroNotResolved(again)) =
    request(asker, LookUp(DnssecOnly), None, "one more")
  assert again == busy

  list.each([last, ..rest], process.kill)
  support.eventually(10_000, fn() {
    support.when(!list.any([worker, ..workers], process.is_alive))
  })
  assert made(settings) == #(1, 1, 1)
  node.stop(asker)
}

/// Waits for a scripted resolver to stall, and gives the process that did.
fn await_stalled(log: process.Subject(scripted.Call)) -> process.Pid {
  case process.receive(log, 20_000) {
    Ok(Stalled(worker:)) -> worker
    Ok(_) -> await_stalled(log)
    Error(Nil) -> panic as "a lookup stalls"
  }
}

// ---------------------------------------------------------- the live check

/// Only a signed lookup that finds exactly this daemon's record is a match.
/// A web document with that record is not, and the web origin is never
/// asked. A failure, an answer without a record and a broken signature each
/// say what they are.
pub fn only_a_signed_identical_record_is_a_match_test() {
  use world, named, settings, record <- with_named(offer.OperatorApproves)
  node.stop(named)
  let compare = fn(setup: #(resolver.Config, process.Subject(scripted.Call))) {
    let #(found, log) = setup
    let assert Ok(daemon) =
      node.start_offline(
        config.Config(..settings, adjust_resolver: Some(fn(_) { found })),
      )
    let assert Ok([view]) = api.name_show(daemon, None)
    assert view.record == Some(record)
    let assert [live] = api.name_live(daemon, [#(view.name, view.record)])
    assert web_streams(log) == 0
    node.stop(daemon)
    live
  }
  let answers = fn(strings) {
    let zone = Answers(scripted.zone_with(strings))
    scripted.config(zone, zone, scripted.empty_origin())
  }
  let line = name_record.encode

  assert compare(signed(record)) == LiveMatches
  let other = other_record()
  assert compare(signed(other)) == LiveDiffers(other)
  let assert LiveMissing(_) = compare(answers(["unrelated"]))
  let assert LiveMissing(_) = compare(answers([line(record), line(other)]))
  let assert LiveUnknown(_) = compare(web_only(record))
  let broken = Answers(scripted.tampered(scripted.zone_with([line(record)])))
  let assert LiveUnknown(_) =
    compare(scripted.config(broken, broken, scripted.empty_origin()))
  let _ = world

  // The daemon that `with_named` stops at the end.
  let assert Ok(daemon) = node.start_offline(settings)
  assert api.name_live(daemon, [#(agents(), None)]) == [NothingToCompare]
  assert api.name_live(daemon, []) == []
  node.stop(daemon)
}

/// A request that cannot be delivered ends at its deadline, and the
/// running sender does it without being asked. The offer ends with it.
pub fn a_running_sender_ends_a_request_at_its_deadline_test() {
  use world, _, _, record <- with_named(offer.OperatorApproves)
  let #(found, _) = signed(record)
  let #(asker, settings, wall) = requester(world, found)
  names.network(world, fn(call) {
    case call {
      Call(Home, protocol.GetIntroKey(_)) -> names.Unsent
      _ -> names.Pass
    }
  })
  let assert Ok(IntroSaved(..)) = request(asker, LookUp(DnssecOnly), None, "k")
  support.eventually(20_000, fn() {
    case api.intro_sent(asker, 0, 1) {
      Ok([api.SendView(trouble: Some(intro_send.MailboxUnavailable), ..)]) ->
        Some(Nil)
      _ -> None
    }
  })

  support.shift_clock(wall, limits.intro_request_seconds + 1)
  let ended = await_sent(asker, Expired)
  assert ended.contact == None
  support.eventually(20_000, fn() {
    support.when(
      names.count(
        names.database(settings),
        "SELECT count(*) FROM offers WHERE phase = 'expired'",
      )
      == 1,
    )
  })
  assert appends(world) == 0
  node.stop(asker)
}
