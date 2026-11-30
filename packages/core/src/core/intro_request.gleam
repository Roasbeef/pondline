//// The named party's state for one pending intro request (ADR-017).
////
//// A stranger's request is a ticket sealed to the named daemon's intro key.
//// The daemon opens it and holds it as pending, and does nothing visible
//// until its operator decides: approving it redeems the ticket as the
//// joiner, and declining it, or letting the requester's deadline pass,
//// drops it. The requester learns nothing from either, because no
//// relationship exists to carry a rejection. This module is that decision
//// as a pure `transition(model, event)`: time arrives in the event, so a
//// property test can drive the deadline from either side and replay any
//// interleaving of an operator, a crash and a clock.
////
//// ## States
////
//// ```text
//// Pending --Approve--> Approved --Redeem--> Redeemed
////    |                    |
////    |                    +--RedemptionFailed--> Failed
////    +--Decline--> Declined
////    +--Tick, past the deadline--> Expired
//// ```
////
//// `Approved` is the commit that precedes the first `GetBlob`: it is stored
//// before redemption begins, so a crash during redemption resumes it
//// instead of asking the operator again. Once there, the operator's choice
//// is made, a `Decline` is refused, and **only redemption's own outcome
//// ends the state**: `Redeem` when the relationship exists, or
//// `RedemptionFailed` when redemption failed for good. The clock does not
//// touch an `Approved` request. If it did, a crash after the relationship
//// committed and before `Redeem` was recorded would restart past the
//// deadline, expire the request, and refuse the resumed `Redeem`, leaving
//// a live relationship whose request says `Expired`.
////
//// `RedemptionFailed` is a permanent failure: the ticket or invitation
//// expired, was already consumed, or was refused. A retryable failure, an
//// unreachable mailbox for one, sends no event and the request stays
//// `Approved` so the daemon retries. A permanent failure ends in `Failed`
//// and not in `Expired`, because not every permanent failure is an expiry
//// and the operator should see which it was. `Redeemed`, `Declined`,
//// `Failed` and `Expired` are final.
////
//// ## The deadline
////
//// The deadline is the requester's, chosen within the invitation window and
//// carried inside the seal. `Approve` at an instant past it is refused as
//// `DeadlinePassed`, so a request is never newly `Approved` after its
//// deadline, whatever order the events arrive in. `Tick` is the sweep for
//// requests nobody approved: it moves a `Pending` request whose deadline
//// has passed to `Expired` and changes nothing else. No contact is made
//// after the deadline either, but that is not this module's check. The
//// engine compares the deadline with its clock in the job that makes the
//// contact, and the accept path compares the invitation's own (ADR-009),
//// which a custom requester can make later. An `Approved` request past its
//// deadline therefore ends in `RedemptionFailed` and `Failed`, unless its
//// invitation already has a contact. `Redeem` and `RedemptionFailed` carry no instant:
//// they report facts, which stay true however late they are learned.
////
//// ## Repeats
////
//// An event whose effect already holds is `Ok` and changes nothing:
//// `Approve` on an `Approved` or `Redeemed` request, `Redeem` on a
//// `Redeemed` one, `Decline` on a `Declined` one, `RedemptionFailed` on a
//// `Failed` one, and `Tick` on anything not `Pending`. A replayed request
//// is the same bytes under the same locator, so the store keeps one model
//// for it and every repeat lands here.

import core/time.{type Instant}

/// Where a request is in the operator's decision and the redemption.
pub type State {
  /// Stored and waiting for the operator.
  Pending

  /// The operator approved and the commit is stored; redemption has begun
  /// or will resume.
  Approved

  /// The relationship exists.
  Redeemed

  /// The operator dropped the request before approving it.
  Declined

  /// Redemption failed for good after the approval: the ticket or
  /// invitation expired, was consumed, or was refused.
  Failed

  /// The deadline passed before the operator approved the request.
  Expired
}

/// What happens to a request.
pub type Event {
  /// The operator approves at `now`.
  Approve(now: Instant)

  /// The redemption finished: the relationship exists.
  Redeem

  /// The operator drops the request.
  Decline

  /// Redemption failed permanently. A retryable failure sends no event.
  RedemptionFailed

  /// The clock moved to `now`; the sweep for unapproved requests past their
  /// deadline.
  Tick(now: Instant)
}

/// One pending request's state and the requester's deadline.
pub type Model {
  Model(
    /// Where the request is.
    state: State,
    /// The acceptance deadline the requester chose, from the seal.
    deadline: Instant,
  )
}

/// Why an event was refused. The model is unchanged.
pub type Refusal {
  /// `Approve` at an instant past the deadline. The sweep expires the
  /// request.
  DeadlinePassed

  /// The request expired; no operator choice applies to it any more.
  AlreadyExpired

  /// The operator declined it; it cannot be approved or redeemed.
  AlreadyDeclined

  /// `Redeem` on a request nobody approved.
  NotApproved

  /// `Decline` after the approval committed: redemption has begun and the
  /// choice was made.
  AlreadyApproved

  /// Redemption already failed for good; nothing applies to it any more.
  AlreadyFailed

  /// The relationship exists, so a failure cannot be recorded against it.
  AlreadyRedeemed
}

/// A request that has just been stored, waiting for its operator.
///
/// ## Examples
///
/// ```gleam
/// intro_request.pending(Instant(1_800_086_400))
/// // -> Model(Pending, Instant(1_800_086_400))
/// ```
pub fn pending(deadline: Instant) -> Model {
  Model(state: Pending, deadline:)
}

/// Applies an event, returning the new model or the reason it is refused.
/// Total: every state meets every event.
///
/// ## Examples
///
/// ```gleam
/// let model = intro_request.pending(Instant(100))
/// assert intro_request.transition(model, Approve(Instant(100)))
///   == Ok(Model(Approved, Instant(100)))
/// ```
///
/// ```gleam
/// let model = intro_request.pending(Instant(100))
/// assert intro_request.transition(model, Approve(Instant(101)))
///   == Error(DeadlinePassed)
/// ```
pub fn transition(model: Model, event: Event) -> Result(Model, Refusal) {
  case model.state, event {
    // The sweep: only a request nobody approved expires. An approved one
    // is ended by redemption's outcome, never by the clock.
    Pending, Tick(now) ->
      case time.is_past(now, deadline: model.deadline) {
        True -> Ok(Model(..model, state: Expired))
        False -> Ok(model)
      }

    Approved, Tick(_)
    | Redeemed, Tick(_)
    | Declined, Tick(_)
    | Failed, Tick(_)
    | Expired, Tick(_)
    -> Ok(model)

    // The only way into `Approved`, and it checks the deadline itself, so
    // a late approval cannot be committed.
    Pending, Approve(now) ->
      case time.is_past(now, deadline: model.deadline) {
        True -> Error(DeadlinePassed)
        False -> Ok(Model(..model, state: Approved))
      }

    // Repeats: the approval already holds.
    Approved, Approve(_) | Redeemed, Approve(_) -> Ok(model)

    Declined, Approve(_) -> Error(AlreadyDeclined)

    Failed, Approve(_) -> Error(AlreadyFailed)

    Expired, Approve(_) -> Error(AlreadyExpired)

    // Redemption follows an approval and nothing else.
    Approved, Redeem -> Ok(Model(..model, state: Redeemed))

    Redeemed, Redeem -> Ok(model)

    Pending, Redeem -> Error(NotApproved)

    Declined, Redeem -> Error(AlreadyDeclined)

    Failed, Redeem -> Error(AlreadyFailed)

    Expired, Redeem -> Error(AlreadyExpired)

    // A permanent failure ends an approved redemption, and only that: a
    // late failure can never undo a success.
    Approved, RedemptionFailed -> Ok(Model(..model, state: Failed))

    Failed, RedemptionFailed -> Ok(model)

    Pending, RedemptionFailed -> Error(NotApproved)

    Redeemed, RedemptionFailed -> Error(AlreadyRedeemed)

    Declined, RedemptionFailed -> Error(AlreadyDeclined)

    Expired, RedemptionFailed -> Error(AlreadyExpired)

    // The operator can drop a request only before approving it.
    Pending, Decline -> Ok(Model(..model, state: Declined))

    Declined, Decline -> Ok(model)

    Approved, Decline | Redeemed, Decline | Failed, Decline ->
      Error(AlreadyApproved)

    Expired, Decline -> Error(AlreadyExpired)
  }
}
