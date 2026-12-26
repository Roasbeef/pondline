//// The named party's state for one pending intro request (ADR-017): the
//// whole transition table, the deadline's edge, and properties over random
//// event sequences.

import core/intro_request.{
  type Event, type Model, type State, AlreadyApproved, AlreadyDeclined,
  AlreadyExpired, AlreadyFailed, AlreadyRedeemed, Approve, Approved,
  DeadlinePassed, Decline, Declined, Expired, Failed, Model, NotApproved,
  Pending, Redeem, Redeemed, RedemptionFailed, Tick,
}
import core/time.{type Instant, Instant}
import gleam/list
import gleam/result
import qcheck

/// How many sequences each property is checked over, and its fixed seed.
const property_count = 300

const property_seed = 917

fn property(generator: qcheck.Generator(a), check: fn(a) -> Nil) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(property_count)
  |> qcheck.with_seed(qcheck.seed(property_seed))
  |> qcheck.run(generator, check)
}

const deadline = 1000

fn model(state: State) -> Model {
  Model(state:, deadline: Instant(deadline))
}

fn step(state: State, event: Event) -> Result(State, intro_request.Refusal) {
  intro_request.transition(model(state), event)
  |> result.map(fn(next) { next.state })
}

fn before() -> Instant {
  Instant(deadline - 1)
}

fn at() -> Instant {
  Instant(deadline)
}

fn after() -> Instant {
  Instant(deadline + 1)
}

// -------------------------------------------------------------- the table

/// A stored request is `Pending` with the requester's deadline.
pub fn a_new_request_is_pending_test() {
  assert intro_request.pending(Instant(5)) == Model(Pending, Instant(5))
}

/// Approving a pending request before the deadline commits it, and at the
/// deadline itself too: the deadline is still valid (`core/time.is_past`).
pub fn approval_before_or_at_the_deadline_commits_test() {
  assert step(Pending, Approve(before())) == Ok(Approved)
  assert step(Pending, Approve(at())) == Ok(Approved)
}

/// Approving after the deadline is refused and the model is untouched.
pub fn approval_after_the_deadline_is_refused_test() {
  assert step(Pending, Approve(after())) == Error(DeadlinePassed)
  assert step(Pending, Approve(Instant(deadline + 100_000)))
    == Error(DeadlinePassed)
}

/// The sweep expires an unapproved request only strictly after the
/// deadline.
pub fn the_sweep_expires_past_the_deadline_test() {
  assert step(Pending, Tick(before())) == Ok(Pending)
  assert step(Pending, Tick(at())) == Ok(Pending)
  assert step(Pending, Tick(after())) == Ok(Expired)
}

/// An approved request is never expired by the clock: redemption has begun
/// and only its outcome ends it.
pub fn the_clock_never_expires_an_approved_request_test() {
  assert step(Approved, Tick(before())) == Ok(Approved)
  assert step(Approved, Tick(after())) == Ok(Approved)
  assert step(Approved, Tick(Instant(deadline + 1_000_000))) == Ok(Approved)
}

/// The crash scenario: the operator approves, redemption commits the
/// relationship, the daemon crashes before recording `Redeem` and restarts
/// long after the deadline. The sweep leaves the request `Approved`, and
/// the resumed redemption's `Redeem` ends in `Redeemed`.
pub fn a_crash_after_redemption_resumes_to_redeemed_test() {
  let start = intro_request.pending(Instant(deadline))
  let assert Ok(approved) = intro_request.transition(start, Approve(before()))
  let assert Ok(swept) =
    intro_request.transition(approved, Tick(Instant(deadline + 1_000_000)))
  let assert Ok(done) = intro_request.transition(swept, Redeem)

  assert swept.state == Approved
  assert done.state == Redeemed
}

/// The sweep changes nothing that is final.
pub fn the_sweep_leaves_final_states_alone_test() {
  assert step(Redeemed, Tick(after())) == Ok(Redeemed)
  assert step(Declined, Tick(after())) == Ok(Declined)
  assert step(Failed, Tick(after())) == Ok(Failed)
  assert step(Expired, Tick(after())) == Ok(Expired)
  assert step(Expired, Tick(before())) == Ok(Expired)
}

/// Redemption follows approval, and an unapproved request cannot be
/// redeemed.
pub fn redemption_follows_approval_test() {
  assert step(Approved, Redeem) == Ok(Redeemed)
  assert step(Pending, Redeem) == Error(NotApproved)
  assert step(Declined, Redeem) == Error(AlreadyDeclined)
  assert step(Failed, Redeem) == Error(AlreadyFailed)
  assert step(Expired, Redeem) == Error(AlreadyExpired)
}

/// A permanent redemption failure ends an approved request as `Failed`,
/// whatever the clock says.
pub fn a_permanent_failure_ends_an_approved_request_test() {
  assert step(Approved, RedemptionFailed) == Ok(Failed)
}

/// The failure event is idempotent in its own final state.
pub fn a_repeated_failure_changes_nothing_test() {
  assert step(Failed, RedemptionFailed) == Ok(Failed)
}

/// A failure is refused from every state it cannot apply to: before
/// approval, after a success (a late failure never undoes it), and after
/// the request was dropped.
pub fn a_failure_is_refused_outside_approved_test() {
  assert step(Pending, RedemptionFailed) == Error(NotApproved)
  assert step(Redeemed, RedemptionFailed) == Error(AlreadyRedeemed)
  assert step(Declined, RedemptionFailed) == Error(AlreadyDeclined)
  assert step(Expired, RedemptionFailed) == Error(AlreadyExpired)
}

/// A failed request cannot be approved again, and cannot be declined: the
/// approval committed.
pub fn a_failed_request_is_closed_test() {
  assert step(Failed, Approve(before())) == Error(AlreadyFailed)
  assert step(Failed, Decline) == Error(AlreadyApproved)
}

/// A redemption learned after the deadline is still recorded: the
/// relationship exists whatever the clock says.
pub fn a_late_redemption_is_still_recorded_test() {
  let late = Model(Approved, Instant(deadline))

  assert intro_request.transition(late, Redeem)
    == Ok(Model(Redeemed, Instant(deadline)))
}

/// The operator can decline only before approving.
pub fn decline_is_possible_only_while_pending_test() {
  assert step(Pending, Decline) == Ok(Declined)
  assert step(Approved, Decline) == Error(AlreadyApproved)
  assert step(Redeemed, Decline) == Error(AlreadyApproved)
  assert step(Expired, Decline) == Error(AlreadyExpired)
}

/// A repeated event whose effect already holds is `Ok` and changes nothing,
/// even past the deadline for an approval that already committed.
pub fn repeats_are_idempotent_test() {
  assert step(Approved, Approve(before())) == Ok(Approved)
  assert step(Approved, Approve(after())) == Ok(Approved)
  assert step(Redeemed, Approve(after())) == Ok(Redeemed)
  assert step(Redeemed, Redeem) == Ok(Redeemed)
  assert step(Declined, Decline) == Ok(Declined)
}

/// A declined or expired request cannot be approved.
pub fn a_dropped_request_cannot_be_approved_test() {
  assert step(Declined, Approve(before())) == Error(AlreadyDeclined)
  assert step(Expired, Approve(before())) == Error(AlreadyExpired)
}

/// A refusal leaves the model unchanged: the function is pure and the
/// caller keeps its model.
pub fn a_transition_does_not_change_the_deadline_test() {
  let start = intro_request.pending(Instant(77))
  let assert Ok(next) = intro_request.transition(start, Approve(Instant(1)))

  assert next.deadline == Instant(77)
}

// ------------------------------------------------------------- properties

fn events() -> qcheck.Generator(List(Event)) {
  let event =
    qcheck.map2(
      qcheck.bounded_int(0, 4),
      qcheck.bounded_int(deadline - 50, deadline + 50),
      fn(kind, instant) {
        case kind {
          0 -> Approve(Instant(instant))
          1 -> Redeem
          2 -> Decline
          3 -> RedemptionFailed
          _ -> Tick(Instant(instant))
        }
      },
    )

  qcheck.list_from(event)
}

/// Runs the events in order, keeping the model across a refusal as the
/// caller does, and returns every `#(before, event, result)`.
fn run(
  events: List(Event),
) -> List(#(Model, Event, Result(Model, intro_request.Refusal))) {
  let start = intro_request.pending(Instant(deadline))

  list.fold(events, #(start, []), fn(acc, event) {
    let #(current, log) = acc
    let outcome = intro_request.transition(current, event)
    let next = result.unwrap(outcome, current)

    #(next, [#(current, event, outcome), ..log])
  }).1
  |> list.reverse
}

/// A request is never `Approved` by an instant past its deadline, whatever
/// the order of events.
pub fn never_approved_after_the_deadline_property_test() {
  property(events(), fn(sequence) {
    assert list.all(run(sequence), fn(entry) {
      case entry {
        #(
          Model(state: Pending, ..),
          Approve(now),
          Ok(Model(state: Approved, ..)),
        ) -> now.unix_seconds <= deadline

        _ -> True
      }
    })
  })
}

/// A request that is `Approved` or `Redeemed` at the end was approved no
/// later than the deadline, and a request that is `Declined` was never
/// approved: no sequence reaches both.
pub fn declined_and_approved_are_exclusive_property_test() {
  property(events(), fn(sequence) {
    let states = list.map(run(sequence), fn(entry) { entry.2 })
    let reached = fn(target: State) {
      list.any(states, fn(outcome) {
        case outcome {
          Ok(Model(state:, ..)) -> state == target
          Error(_) -> False
        }
      })
    }

    assert !{ reached(Declined) && reached(Approved) }
    assert !{ reached(Declined) && reached(Redeemed) }
  })
}

/// Final states are final: once `Redeemed`, `Declined` or `Expired`, the
/// state never changes again.
pub fn final_states_stay_final_property_test() {
  property(events(), fn(sequence) {
    assert list.all(run(sequence), fn(entry) {
      case entry {
        #(Model(state: Redeemed, ..), _, Ok(Model(state: next, ..))) ->
          next == Redeemed

        #(Model(state: Declined, ..), _, Ok(Model(state: next, ..))) ->
          next == Declined

        #(Model(state: Expired, ..), _, Ok(Model(state: next, ..))) ->
          next == Expired

        #(Model(state: Failed, ..), _, Ok(Model(state: next, ..))) ->
          next == Failed

        _ -> True
      }
    })
  })
}

/// Applying an event twice in a row is the same as applying it once:
/// whatever the first application returned, the second returns `Ok` of the
/// same model when the first was `Ok`.
pub fn an_accepted_event_is_idempotent_property_test() {
  property(events(), fn(sequence) {
    assert list.all(run(sequence), fn(entry) {
      let #(_, event, outcome) = entry

      case outcome {
        Ok(next) -> intro_request.transition(next, event) == Ok(next)
        Error(_) -> True
      }
    })
  })
}

/// A request that no event could expire stays at least as far along as it
/// was: the order of states only moves forward, never from `Approved` back
/// to `Pending`.
pub fn states_never_move_backwards_property_test() {
  let rank = fn(state: State) {
    case state {
      Pending -> 0
      Approved -> 1
      Redeemed | Declined | Expired | Failed -> 2
    }
  }

  property(events(), fn(sequence) {
    assert list.all(run(sequence), fn(entry) {
      case entry {
        #(before, _, Ok(next)) -> rank(next.state) >= rank(before.state)
        _ -> True
      }
    })
  })
}

/// No sequence takes a request through `Approved` into `Expired`, and none
/// reaches both `Redeemed` and `Failed`: an approved request is ended by
/// redemption's outcome alone, and a success is never undone.
pub fn approved_ends_only_by_redemption_property_test() {
  property(events(), fn(sequence) {
    assert list.all(run(sequence), fn(entry) {
      case entry {
        #(Model(state: Approved, ..), _, Ok(Model(state: next, ..))) ->
          next == Approved || next == Redeemed || next == Failed

        #(Model(state: Redeemed, ..), _, Ok(Model(state: next, ..))) ->
          next == Redeemed

        _ -> True
      }
    })
  })
}
