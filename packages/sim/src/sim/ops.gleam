//// What an operator or an agent does for each op, through `daemon/api`.
////
//// Every op that calls the daemon runs in a process of its own, spawned by
//// the runner, because a call blocks: `invite` waits for the mailbox to
//// create its queue, and any call waits for an engine whose job the runner
//// has not released yet. The op's process is just one more actor in the
//// world; the runner learns how it ended from the `Finished` message the
//// body's result is sent in.
////
//// An op reads the daemon's handle from a shared table on every attempt, so
//// a call that outlives a restart retries against the new tree, as an
//// adapter that reconnects would. `send`, `invite` and `accept` retry on
//// `Unavailable` up to `attempts` times, half a virtual second apart, which
//// is what a careful adapter does with an outcome it cannot know (H4).
//// Every send carries its payload tag as its idempotency key and an accept
//// is keyed by its invitation (ADR-011), so a retry after an ambiguous
//// failure is the same message or relationship, never a second one; the
//// count of answers that were `Unavailable` still comes back in the
//// outcome, for the trace.
////
//// An input past a limit that the daemon accepts comes back as `Other`,
//// which the oracle fails: a limit is a MUST of the spec.
////
//// ## Spoken codes
////
//// A pairing by spoken code (ADR-016) is three ops. `code_invite` calls
//// `api.invite_code`, hands the code's text and the run's slot to the
//// runner with an `Issued` report, as an operator reads the code out, and
//// then waits in `api.await_code` for the run the daemon's pairing
//// registry owns. `code_accept` enters the text the runner gives it, which
//// the runner has already made exact or misheard, with `api.accept_code`.
//// `stranger` is a third claimant built from production parts: it claims
//// the slot with capabilities of its own over a dialer of its own (node
//// `s`), and if the claim stands runs `pairing.run_joiner` with words it
//// guessed, counting nothing. None of the three retries: a code is one
//// run, and an operator who wants another makes a new code.
////
//// ## Published names
////
//// `publish`, `rotate` and `unpublish` are the named party's commands
//// (ADR-017), and a printed line goes back to the runner, which publishes
//// it in the zone. `decide` lists the strangers' requests and approves or
//// refuses one. It reports its choice first with a `Choosing`, because the
//// answer can be lost after the choice took effect. `ask` is the
//// requester's side. The runner gives it a signed chain and the text of an
//// identifier that a daemon showed, if the operator copied one. Each
//// description is a label that no other request has, so the oracle can
//// find which question made a request.
////
//// ## Flow
////
//// 1. `body` maps an op to the closure its process runs.
//// 2. `send_tags`, `invite`, `accept` and `exceed` are the calls with
////    retries or limits; the rest call the API once.
//// 3. `code_invite`, `code_accept` and `stranger` are the spoken-code
////    ops, whose endings `coded` names.
//// 4. `publish`, `rotate`, `unpublish`, `decide` and `ask` are the
////    published-name ops.

import core/crypto/suite.{type Suite}
import core/field
import core/id
import core/intro_request
import core/limits
import core/mailbox/protocol
import core/name_record
import core/offer
import core/pairing_code
import core/secret
import daemon/api
import daemon/engine
import daemon/intro
import daemon/pairing
import gleam/bit_array
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import sim/internal/ffi_vm.{type Table}
import sim/seed.{type Mode, type Op, type Party}
import sim/world.{type Outcome}
import sim/zone

/// How many times `send`, `invite` and `accept` try before giving up.
pub const attempts = 3

/// How long an op waits between attempts, in virtual milliseconds.
pub const retry_ms = 500

/// What an op's process needs: where the current handles are, how to wait,
/// and the run's configuration.
pub type Env {
  Env(
    /// The current `api.Daemon` of each party, by party name.
    handles: Table(String, api.Daemon),
    /// Sleeps on the virtual clock.
    sleep: fn(Int) -> Nil,
    /// The production configuration.
    mode: Mode,
    /// Where a `CodeInvite` reports its code.
    inbox: Subject(world.Inbound),
    /// A stranger's suite and its way to the rendezvous, for the op with
    /// this index.
    stranger: fn(Int) -> Stranger,
  )
}

/// What a stranger claimant needs: entropy of its own, and one call to the
/// rendezvous mailbox over a connection of its own.
pub type Stranger {
  Stranger(suite: Suite, link: pairing.Link)
}

/// The closure an op's process runs, or `Error(Nil)` for an op that does
/// not call the API. `index` makes payload tags and labels unique; `file`
/// is the invitation an `Accept` (or a limit on one) redeems, and `code`
/// the text a `CodeAccept` enters or a `Stranger` guesses with.
///
/// ## Examples
///
/// ```gleam
/// ops.body(env, 3, seed.Consume(seed.A), Error(Nil), Error(Nil))
/// // -> Ok(fn() { .. })
/// ```
pub fn body(
  env: Env,
  index: Int,
  op: Op,
  file: Result(BitArray, Nil),
  code: Result(String, Nil),
) -> Result(fn() -> Outcome, Nil) {
  // Ops that act on the world rather than through the API have no body.
  case op {
    seed.Send(party:, contact:, size:) ->
      Ok(fn() { send_tags(env, party, contact, tags(index, 1), size) })

    seed.Burst(party:, contact:, count:) ->
      Ok(fn() { send_tags(env, party, contact, tags(index, count), 0) })

    seed.Consume(party:) -> Ok(fn() { consume(env, party) })

    seed.Invite(party:) ->
      Ok(fn() {
        invite(env, party, "invite " <> int.to_string(index), env.mode.budget)
      })

    seed.Accept(party:, pick: _) ->
      case file {
        Ok(bytes) ->
          Ok(fn() {
            accept(env, party, bytes, "accept " <> int.to_string(index))
          })
        Error(Nil) -> Error(Nil)
      }

    seed.Approve(party:) -> Ok(fn() { approve(env, party) })

    seed.End(party:, contact:, how:) ->
      Ok(fn() { end(env, party, contact, how) })

    seed.Raise(party:, contact:, by:) ->
      Ok(fn() { raise(env, party, contact, by) })

    seed.Exceed(party:, limit:) ->
      Ok(fn() { exceed(env, index, party, limit, file) })

    seed.CodeInvite(party:) -> Ok(fn() { code_invite(env, index, party) })

    // An entry with no code to enter, or a stranger with no nameplate to
    // claim, is the runner's short wait instead.
    seed.CodeAccept(party:, ..) ->
      result.map(code, fn(text) {
        fn() { code_accept(env, index, party, text) }
      })

    seed.Stranger(intent:, ..) ->
      result.map(code, fn(text) { fn() { stranger(env, index, text, intent) } })

    seed.Publish(party:, desk:) -> Ok(fn() { publish(env, party, desk) })

    seed.Rotate(party:, desk:) -> Ok(fn() { rotate(env, party, desk) })

    seed.Unpublish(party:, desk:) -> Ok(fn() { unpublish(env, party, desk) })

    seed.Decide(party:, count:, decision:) ->
      Ok(fn() { decide(env, index, party, count, decision) })

    // The runner starts these itself with `ask`, because it has the zone's
    // records and what the daemons have shown.
    seed.Ask(..) | seed.AcceptChange(..) | seed.Race(..) -> Error(Nil)

    seed.Move(..)
    | seed.Sleep(..)
    | seed.ArmJob(..)
    | seed.ArmExchange(..)
    | seed.Interrupt(..) -> Error(Nil)

    seed.Advance(..)
    | seed.ArmStore(..)
    | seed.ArmEngine(..)
    | seed.ArmLoss(..)
    | seed.ToggleMailbox
    | seed.ArmLie(..)
    | seed.SetSkew(..)
    | seed.Forge(..)
    | seed.Restart(..)
    | seed.Kill(..)
    | seed.RestoreMailbox -> Error(Nil)
  }
}

/// The payload tags of an op's messages: `p<index>.<n>`.
fn tags(index: Int, count: Int) -> List(String) {
  int.range(from: 0, to: count, with: [], run: fn(acc, n) {
    ["p" <> int.to_string(index) <> "." <> int.to_string(n), ..acc]
  })
  |> list.reverse
}

/// The payload of a message: its tag, a bar, and filler of a size class.
///
/// ## Examples
///
/// ```gleam
/// ops.payload("p1.0", 0)
/// // -> <<"p1.0|", ..>>
/// ```
pub fn payload(tag: String, size: Int) -> BitArray {
  // The size class picks the filler: tiny, a page, a frame, most of a bucket.
  let filler = case size {
    0 -> 16
    1 -> 1024
    2 -> 8192
    _ -> 30_000
  }

  <<tag:utf8, "|":utf8, string.repeat("x", filler):utf8>>
}

/// The tag a delivered payload carries, if it is one of ours.
///
/// ## Examples
///
/// ```gleam
/// ops.tag_of(<<"p1.0|xx">>)
/// // -> Ok("p1.0")
/// ```
pub fn tag_of(payload: BitArray) -> Result(String, Nil) {
  let text = bit_array.to_string(payload)

  // A payload that is not text, or has no bar, is not one of ours.
  case text {
    Ok(text) ->
      case string.split_once(text, "|") {
        Ok(#(tag, _)) -> Ok(tag)
        Error(Nil) -> Error(Nil)
      }

    Error(Nil) -> Error(Nil)
  }
}

/// The current handle of a party.
fn handle(env: Env, party: Party) -> Result(api.Daemon, api.ApiError) {
  case ffi_vm.table_get(env.handles, seed.party_name(party)) {
    Ok(daemon) -> Ok(daemon)
    Error(Nil) -> Error(api.Unavailable)
  }
}

/// Calls `call` against the current handle until it answers anything but
/// `Unavailable` or the attempts run out. Returns the last answer and how
/// many answers were `Unavailable`.
fn retrying(
  env: Env,
  party: Party,
  call: fn(api.Daemon) -> Result(a, api.ApiError),
  left: Int,
  unavailable: Int,
) -> #(Result(a, api.ApiError), Int) {
  // A daemon with no current handle is as unavailable as one that says so.
  let answer = case handle(env, party) {
    Ok(daemon) -> call(daemon)
    Error(error) -> Error(error)
  }

  // Only `Unavailable` is worth another try, and only while tries remain.
  case answer, left > 1 {
    Error(api.Unavailable), True -> {
      env.sleep(retry_ms)
      retrying(env, party, call, left - 1, unavailable + 1)
    }

    Error(api.Unavailable), False -> #(answer, unavailable + 1)

    _, _ -> #(answer, unavailable)
  }
}

/// The party's relationships in `phase`, oldest first.
fn contacts_in(
  env: Env,
  party: Party,
  phase: api.PhaseName,
) -> List(id.Id(id.Contact)) {
  // A daemon with no current handle is as unavailable as one that says so.
  let found = case handle(env, party) {
    Ok(daemon) -> api.contacts(daemon)
    Error(error) -> Error(error)
  }

  // A daemon that cannot answer has, as far as the op knows, no contacts.
  case found {
    Ok(views) ->
      views
      |> list.filter(fn(view) { view.phase == phase })
      |> list.map(fn(view) { view.contact })

    Error(_) -> []
  }
}

/// The `index`th of `contacts`, wrapping.
fn pick(contacts: List(a), index: Int) -> Result(a, Nil) {
  // An empty list has nothing to pick.
  case contacts {
    [] -> Error(Nil)
    _ -> list.drop(contacts, index % list.length(contacts)) |> list.first
  }
}

/// Sends one message per tag to the `contact`th active relationship.
fn send_tags(
  env: Env,
  party: Party,
  contact: Int,
  tags: List(String),
  size: Int,
) -> Outcome {
  // No active relationship means there is no one to send to yet.
  case pick(contacts_in(env, party, api.Active), contact) {
    Error(Nil) -> world.Done

    Ok(to) -> {
      let results =
        list.map(tags, fn(tag) {
          let #(answer, unavailable) =
            retrying(
              env,
              party,
              fn(daemon) {
                api.send_with_key(
                  daemon,
                  to,
                  tag,
                  "text/plain",
                  secret.new(payload(tag, size)),
                  None,
                )
                |> result.map(fn(message) {
                  // An agent asks how far its message got, as an adapter
                  // polling `status` would; the answer is not kept.
                  let _ = api.status(daemon, message)
                  message
                })
              },
              attempts,
              0,
            )
          #(tag, answer, unavailable)
        })

      sent_outcome(results)
    }
  }
}

/// What a series of sends came to: the tags committed, and those whose
/// send answered `Unavailable` first.
fn sent_outcome(
  results: List(#(String, Result(a, api.ApiError), Int)),
) -> Outcome {
  let committed =
    list.filter_map(results, fn(result) {
      case result.1 {
        Ok(_) -> Ok(result.0)
        Error(_) -> Error(Nil)
      }
    })
  let retried =
    list.filter_map(results, fn(result) {
      case result.2 > 0 {
        True -> Ok(result.0)
        False -> Error(Nil)
      }
    })

  world.Sent(tags: committed, retried:)
}

/// Reads up to fifty ready deliveries and acknowledges each.
fn consume(env: Env, party: Party) -> Outcome {
  // Both the handle and the read must succeed before anything is acknowledged.
  let found = case handle(env, party) {
    Ok(daemon) ->
      case api.receive(daemon, None, 50) {
        Ok(deliveries) -> Ok(#(daemon, deliveries))
        Error(error) -> Error(error)
      }

    Error(error) -> Error(error)
  }

  // Each delivery is acknowledged on its own; a failure leaves it for the
  // next consume.
  case found {
    Ok(#(daemon, deliveries)) -> {
      list.each(deliveries, fn(delivery) {
        let _ = api.acknowledge(daemon, delivery.message)
        Nil
      })

      // The operator's read-only calls ride along: the account of the
      // daemon and the latest audit entries.
      let _ = api.health(daemon)
      let _ = api.audit(daemon, None, 20)
      world.Done
    }

    Error(error) -> failure(error)
  }
}

/// Creates an invitation and waits for its file.
fn invite(env: Env, party: Party, description: String, budget: Int) -> Outcome {
  // The run's mode decides whether the joiner needs the operator's approval.
  let approval = case env.mode.approval {
    seed.Automatic -> offer.AutoApprove
    seed.ByOperator -> offer.OperatorApproves
  }

  let #(answer, unavailable) =
    retrying(
      env,
      party,
      fn(daemon) { api.invite(daemon, description, approval, budget) },
      attempts,
      0,
    )

  // A file is an invitation the other daemon can redeem.
  case answer {
    Ok(file) -> world.Invited(file:, retried: unavailable)
    Error(error) -> failure(error)
  }
}

/// Redeems an invitation file.
fn accept(
  env: Env,
  party: Party,
  file: BitArray,
  description: String,
) -> Outcome {
  let #(answer, unavailable) =
    retrying(
      env,
      party,
      fn(daemon) { api.accept(daemon, file, description) },
      attempts,
      0,
    )

  // The relationship exists once accept answers.
  case answer {
    Ok(_) -> world.Accepted(retried: unavailable)
    Error(error) -> failure(error)
  }
}

/// Approves every pending relationship.
fn approve(env: Env, party: Party) -> Outcome {
  contacts_in(env, party, api.PendingApproval)
  |> list.each(fn(contact) {
    // Each approval is independent; one that fails leaves the rest to go ahead.
    let _ = case handle(env, party) {
      Ok(daemon) -> api.approve(daemon, contact)
      Error(error) -> Error(error)
    }

    Nil
  })

  world.Done
}

/// Closes an active relationship, or declines a pending one.
fn end(env: Env, party: Party, contact: Int, how: seed.Ending) -> Outcome {
  // Closing applies to active relationships, declining to pending ones.
  let #(phase, call) = case how {
    seed.Close -> #(api.Active, api.close)
    seed.Decline -> #(api.PendingApproval, api.decline)
  }

  // Nothing in that phase means nothing to end.
  case pick(contacts_in(env, party, phase), contact), handle(env, party) {
    Ok(target), Ok(daemon) -> answered(call(daemon, target))
    Error(Nil), _ -> world.Done
    _, Error(error) -> failure(error)
  }
}

/// Raises an active relationship's budget.
fn raise(env: Env, party: Party, contact: Int, by: Int) -> Outcome {
  // Nothing active means nothing to raise.
  case pick(contacts_in(env, party, api.Active), contact), handle(env, party) {
    Ok(target), Ok(daemon) -> answered(api.raise_budget(daemon, target, by))
    Error(Nil), _ -> world.Done
    _, Error(error) -> failure(error)
  }
}

/// An input at or past a limit. At the limit it must be accepted like any
/// other; past it, it must be refused.
fn exceed(
  env: Env,
  index: Int,
  party: Party,
  limit: seed.Limit,
  file: Result(BitArray, Nil),
) -> Outcome {
  let at = limits.max_description_bytes
  let budget = env.mode.budget

  // Each limit is one call with one input at or one past its bound.
  case limit {
    seed.DescriptionAt -> invite(env, party, string.repeat("d", at), budget)

    seed.DescriptionPast ->
      past(invite(env, party, string.repeat("d", at + 1), budget))

    seed.AcceptDescriptionPast ->
      case file {
        Ok(bytes) -> past(accept(env, party, bytes, string.repeat("d", at + 1)))
        Error(Nil) -> world.Done
      }

    seed.BudgetZero -> invite(env, party, "zero budget", 0)

    seed.BudgetMax ->
      invite(env, party, "max budget", limits.max_budget_messages)

    seed.BudgetPast ->
      invite(env, party, "past budget", limits.max_budget_messages + 1)

    seed.PayloadAt -> sized_send(env, index, party, limits.max_body_bytes, 1)

    seed.PayloadPast ->
      past(sized_send(env, index, party, limits.max_body_bytes + 1, 1))

    seed.ContentTypeAt ->
      typed_send(env, index, party, limits.max_content_type_bytes)

    seed.ContentTypePast ->
      past(typed_send(env, index, party, limits.max_content_type_bytes + 1))

    seed.RaiseHuge -> raise(env, party, 0, limits.max_budget_messages + 5)
  }
}

/// A past-limit call's outcome: accepting it is the finding.
fn past(outcome: Outcome) -> Outcome {
  // Anything that committed is an input past a limit the daemon took.
  case outcome {
    world.Invited(..) | world.Accepted(..) ->
      world.Other("an input past a limit was accepted")

    world.Sent(tags: [_, ..], ..) ->
      world.Other("an input past a limit was accepted")

    world.Sent(tags: [], ..)
    | world.Done
    | world.Refused(_)
    | world.Unavailable
    | world.Other(_)
    | world.Coded(_)
    | world.Printed(_)
    | world.Asked(_) -> outcome
  }
}

/// Sends one message whose payload is `bytes` long in total, tag included.
fn sized_send(
  env: Env,
  index: Int,
  party: Party,
  bytes: Int,
  _count: Int,
) -> Outcome {
  let tag = "p" <> int.to_string(index) <> ".0"
  let head = <<tag:utf8, "|":utf8>>
  let filler = int.max(bytes - bit_array.byte_size(head), 0)
  let body = <<head:bits, string.repeat("y", filler):utf8>>

  one_send(env, party, tag, "text/plain", body)
}

/// Sends one message whose content type is `length` bytes long.
fn typed_send(env: Env, index: Int, party: Party, length: Int) -> Outcome {
  let tag = "p" <> int.to_string(index) <> ".0"

  one_send(env, party, tag, string.repeat("t", length), payload(tag, 0))
}

/// One send to the first active relationship.
fn one_send(
  env: Env,
  party: Party,
  tag: String,
  content_type: String,
  body: BitArray,
) -> Outcome {
  // No active relationship means no one to test the limit against.
  case pick(contacts_in(env, party, api.Active), 0) {
    Error(Nil) -> world.Done

    Ok(to) -> {
      let #(answer, unavailable) =
        retrying(
          env,
          party,
          fn(daemon) {
            api.send_with_key(
              daemon,
              to,
              tag,
              content_type,
              secret.new(body),
              None,
            )
          },
          attempts,
          0,
        )

      sent_outcome([#(tag, answer, unavailable)])
    }
  }
}

/// Creates an invitation with a spoken code, reports the code, and waits
/// for the run to end. The wait reads the current handle, so after a
/// restart it asks a registry that never heard of the run, which answers
/// `NotFound`: ADR-016's run does not survive its daemon.
fn code_invite(env: Env, index: Int, party: Party) -> Outcome {
  // The run's mode decides whether the joiner needs the operator's approval.
  let approval = case env.mode.approval {
    seed.Automatic -> offer.AutoApprove
    seed.ByOperator -> offer.OperatorApproves
  }

  // The label is unique to the op, so the oracle finds this run's offer.
  let invited =
    handle(env, party)
    |> result.try(fn(daemon) {
      api.invite_code(daemon, code_label(index), approval, env.mode.budget)
    })

  // Only a code that exists is read out; then the op waits for its run.
  case invited {
    Error(error) -> failure(error)

    Ok(invited) -> {
      let assert Ok(text) = bit_array.to_string(secret.expose(invited.code))
        as "a pairing code is text"
      process.send(
        env.inbox,
        world.Issued(op: index, run: id.to_bytes(invited.run), code: text),
      )

      let ended =
        handle(env, party)
        |> result.try(fn(daemon) { api.await_code(daemon, invited.run) })
      coded(ended)
    }
  }
}

/// The offer label a `CodeInvite` op gives its invitation, which is how
/// the oracle finds the offer a code run minted.
///
/// ## Examples
///
/// ```gleam
/// ops.code_label(7)
/// // -> "code 7"
/// ```
pub fn code_label(index: Int) -> String {
  "code " <> int.to_string(index)
}

/// Enters a spoken code at the joiner's daemon, against its own mailbox.
fn code_accept(env: Env, index: Int, party: Party, text: String) -> Outcome {
  let description = "code accept " <> int.to_string(index)

  handle(env, party)
  |> result.try(fn(daemon) {
    api.accept_code(daemon, secret.new(<<text:utf8>>), None, description, None)
  })
  |> coded
}

/// A third claimant on the nameplate `text` names. Its claim carries
/// capabilities only it holds. A claim that stands either walks away,
/// leaving the slot claimed and silent, or runs the joiner's half with the
/// guessed words, whose failure is counted by nobody, since a stranger
/// keeps no count. A guess that pairs is `Other`: it has one chance in
/// 2^33, so it is a finding, not luck.
fn stranger(
  env: Env,
  index: Int,
  text: String,
  intent: seed.Intent,
) -> Outcome {
  let Stranger(suite:, link:) = env.stranger(index)
  let assert Ok(guess) = pairing_code.decode(text)
    as "the runner hands a stranger a well-formed code"
  let assert Ok(read) = field.fresh_capability(suite)
    as "the stranger's suite draws a capability"
  let assert Ok(append) = field.fresh_capability(suite)
    as "the stranger's suite draws a capability"

  let claim =
    protocol.ClaimRendezvous(
      nameplate: pairing_code.nameplate(guess),
      read:,
      append:,
    )

  // A refused claim is the first claim standing, or a slot that is gone;
  // only a claim the mailbox bound to the stranger goes on to a run.
  case link.call(claim, pairing.call_ms), intent {
    Ok(protocol.RendezvousClaimed(..)), seed.WalksAway -> world.Done

    Ok(protocol.RendezvousClaimed(rendezvous:, ..)), seed.Guesses -> {
      let slot = pairing.Slot(rendezvous:, read:, append:)
      let lifetime = limits.rendezvous_claimed_seconds * 1000

      // A stranger keeps no count, so every reservation is granted.
      let uncounted =
        pairing.Ledger(reserve: fn() { Ok(Nil) }, release: fn(_) { Nil })

      // A stranger's guess that pairs is the finding; any ending is not.
      case pairing.run_joiner(suite, link, slot, guess, lifetime, uncounted) {
        Ok(_) -> world.Other("a stranger's guessed words paired")
        Error(ending) -> world.Coded(ending_of(ending))
      }
    }

    Ok(protocol.Refused(reason)), _ ->
      world.Refused("claim refused " <> string.inspect(reason))

    Ok(_), _ ->
      world.Other("the rendezvous answered a claim with something else")

    Error(Nil), _ -> world.Unavailable
  }
}

/// A spoken-code call's answer as an outcome.
fn coded(answer: Result(api.PairingOutcome, api.ApiError)) -> Outcome {
  case answer {
    Ok(api.Paired(..)) -> world.Coded(world.CodePaired)
    Ok(api.NeverClaimed) -> world.Coded(world.CodeNeverClaimed)
    Ok(api.Stalled) -> world.Coded(world.CodeStalled)
    Ok(api.ConfirmationFailed) -> world.Coded(world.CodeFailed)
    Error(error) -> failure(error)
  }
}

/// A run driver's ending as an outcome's.
fn ending_of(ending: pairing.Ending) -> world.CodeEnding {
  case ending {
    pairing.NeverClaimed -> world.CodeNeverClaimed
    pairing.Stalled -> world.CodeStalled
    pairing.ConfirmationFailed -> world.CodeFailed
  }
}

/// Creates a name, or asks for its record again, and gives back the line to
/// publish.
fn publish(env: Env, party: Party, desk: seed.Desk) -> Outcome {
  // An unstaffed desk is one that approves requests by itself.
  let approval = case desk {
    seed.Staffed -> offer.OperatorApproves
    seed.Unstaffed -> offer.AutoApprove
  }

  retrying(
    env,
    party,
    fn(daemon) { api.name_create(daemon, zone.name_of(party, desk), approval) },
    attempts,
    0,
  )
  |> fn(answer) {
    // The operator looks at the names as well. The answer is not kept.
    let _ = result.try(handle(env, party), api.name_show(_, None))
    printed(answer)
  }
}

/// Rotates a name's key and gives back the new line to publish. An operator
/// who is told that it failed tries again, which finishes the same
/// rotation.
fn rotate(env: Env, party: Party, desk: seed.Desk) -> Outcome {
  retrying(
    env,
    party,
    fn(daemon) { api.name_rotate(daemon, zone.name_of(party, desk)) },
    attempts,
    0,
  )
  |> printed
}

/// The line a command printed. A name that has no record to publish prints
/// none.
fn printed(answer: #(Result(api.NameView, api.ApiError), Int)) -> Outcome {
  case answer.0 {
    Ok(api.NameView(record: Some(record), ..)) ->
      world.Printed(name_record.encode(record))
    Ok(api.NameView(record: None, ..)) ->
      world.Other("a name was handed out with no record")
    Error(error) -> failure(error)
  }
}

/// Takes a name out of use.
fn unpublish(env: Env, party: Party, desk: seed.Desk) -> Outcome {
  let name = zone.name_of(party, desk)

  retrying(
    env,
    party,
    fn(daemon) { api.name_remove(daemon, name) },
    attempts,
    0,
  ).0
  |> answered
}

/// Decides the first `count` requests that strangers sent and that are
/// still pending. With none, the operator tries those that are already
/// decided, which must change nothing. Each choice is reported before its
/// call. The outcome is the last decision's.
fn decide(
  env: Env,
  index: Int,
  party: Party,
  count: Int,
  decision: seed.Decision,
) -> Outcome {
  let #(listed, _) =
    retrying(
      env,
      party,
      fn(daemon) { api.intro_list(daemon, 0, 50) },
      attempts,
      0,
    )

  // A daemon that cannot list its requests has none to decide.
  let found = case listed {
    Ok(views) -> {
      let pending =
        list.filter(views, fn(view) { view.state == intro_request.Pending })

      // The decided ones are only for an operator with none pending.
      case pending {
        [] -> Ok(views)
        _ -> Ok(pending)
      }
    }

    Error(error) -> Error(error)
  }

  // Nothing to decide is an answer of its own.
  case found {
    Error(error) -> failure(error)

    Ok(views) ->
      list.take(views, count)
      |> list.index_map(fn(view, n) { #(n, view.request) })
      |> list.fold(world.Done, fn(_, one) {
        let #(n, request) = one
        let name = "peer " <> int.to_string(index) <> "." <> int.to_string(n)
        decide_one(env, index, party, request, decision, name)
      })
  }
}

/// Reports and then makes one decision. A repeat after an unknown answer is
/// the same decision, so it is safe.
fn decide_one(
  env: Env,
  index: Int,
  party: Party,
  request: id.Id(intro.Request),
  decision: seed.Decision,
  name: String,
) -> Outcome {
  // Only a named approval gives the contact a name.
  let name = case decision {
    seed.ApproveNamed -> Some(name)
    seed.ApproveUnnamed | seed.Refusal -> None
  }

  process.send(
    env.inbox,
    world.Choosing(
      op: index,
      node: seed.party_name(party),
      request: id.to_bytes(request),
      decision:,
      name:,
    ),
  )

  let #(answer, _) =
    retrying(
      env,
      party,
      fn(daemon) {
        case decision {
          seed.ApproveNamed | seed.ApproveUnnamed ->
            api.intro_approve(daemon, request, name, None)
            |> result.replace(Nil)
          seed.Refusal -> api.intro_decline(daemon, request)
        }
      },
      attempts,
      0,
    )

  answered(answer)
}

/// One question for a daemon: what `intro request` is given.
pub type Inquiry {
  Inquiry(
    /// The label, which the description is and the key repeats.
    label: String,
    /// The name asked for pairing.
    name: name_record.Name,
    /// The operator's chain file.
    chain: BitArray,
    /// The identifier that the operator copied from what a daemon showed.
    typed: Option(String),
    /// Whether it has an idempotency key.
    keying: seed.Keying,
  )
}

/// Asks each question in turn. An operator who is told `Unavailable` asks
/// the same question again. It is the same request if it has a key, and
/// otherwise it is refused while the first one may exist.
///
/// ## Examples
///
/// ```gleam
/// ops.ask(env, seed.B, [inquiry])
/// // -> world.Asked([world.Saved])
/// ```
pub fn ask(env: Env, party: Party, inquiries: List(Inquiry)) -> Outcome {
  world.Asked(list.map(inquiries, fn(inquiry) { ask_one(env, party, inquiry) }))
}

/// One question, and its answer. The identifier goes from its text to a
/// `ChangeId` the way the command line's argument does, and in no other
/// way.
fn ask_one(env: Env, party: Party, inquiry: Inquiry) -> world.Answer {
  let typed =
    option.map(inquiry.typed, fn(text) {
      let assert Ok(typed) = name_record.parse_change_id(text)
        as "what a daemon showed is an identifier"
      typed
    })

  // The run's mode decides who approves the named party's `Hello`.
  let approval = case env.mode.approval {
    seed.Automatic -> offer.AutoApprove
    seed.ByOperator -> offer.OperatorApproves
  }

  let request =
    engine.SendAsk(
      name: inquiry.name,
      description: secret.new(<<inquiry.label:utf8>>),
      approval:,
      budget: env.mode.budget,
      key: case inquiry.keying {
        seed.Keyed -> Some(inquiry.label)
        seed.Unkeyed -> None
      },
    )

  let #(answer, _) =
    retrying(
      env,
      party,
      fn(daemon) {
        let evidence = api.SuppliedChain(inquiry.chain)
        api.intro_request(daemon, request, evidence, typed)
      },
      attempts,
      0,
    )

  // The operator also asks how the requests are doing, as `intro sent`
  // does. The answer is not kept.
  let _ = result.try(handle(env, party), api.intro_sent(_, 0, 50))

  // Every way the command can end has its own answer.
  case answer {
    Ok(api.IntroSaved(..)) -> world.Saved
    Ok(api.IntroSavedBefore(..)) -> world.SavedBefore
    Ok(api.IntroNeedsApproval(change:, ..)) ->
      world.Shown(name_record.change_id(change))
    Ok(api.IntroNotResolved(..)) -> world.NotResolved
    Error(error) -> world.NotSaved(string.inspect(error))
  }
}

/// A call that carries nothing back.
fn answered(answer: Result(Nil, api.ApiError)) -> Outcome {
  case answer {
    Ok(Nil) -> world.Done
    Error(error) -> failure(error)
  }
}

/// An API error as an outcome.
fn failure(error: api.ApiError) -> Outcome {
  case error {
    api.Unavailable -> world.Unavailable
    api.Refused(reason:) -> world.Refused(reason)
    api.NotFound -> world.Refused("not found")
    api.InvalidInvitation(reason:) -> world.Refused(reason)
  }
}
