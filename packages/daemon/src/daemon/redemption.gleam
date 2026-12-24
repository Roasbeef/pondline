//// Turning a ticket into the invitation it names (ADR-009), with every way
//// that can fail kept apart.
////
//// Two callers redeem tickets. `daemon/api` does it for an operator who
//// typed one, in the caller's process, and `daemon/redeemer` for an
//// approved intro request (ADR-017), in a worker. Both must make the same
//// checks in the same order, so the checks are here once and each caller
//// passes in how it fetches. The api's fetch waits for Tor and retries for
//// minutes. The redeemer's makes one call, because it has its own backoff.
////
//// The errors are a type of their own and not `api.ApiError`. That type
//// tells an operator what to do, and puts a missing invitation, one that
//// does not open and one that is malformed under one `InvalidInvitation`.
//// The redeemer has to know which of these a later attempt could change
//// (`trouble`), and could not read that out of a message.
////
//// Nothing here writes anything. What an invitation becomes is the
//// engine's.

import core/crypto/suite.{type Suite}
import core/endpoint.{type CarrierPolicy, type Endpoint}
import core/invitation
import core/mailbox/protocol
import core/secret.{type Secret}
import core/ticket
import daemon/intro.{type Trouble}
import gleam/bit_array
import gleam/bool
import gleam/result
import gleam/string

/// Why a ticket did not give an invitation. No variant carries any bytes.
pub type TicketError {
  /// The text is not a ticket.
  NotATicket

  /// The carrier policy does not permit the ticket's mailbox. Nothing was
  /// contacted.
  MailboxNotPermitted

  /// The ticket's keys could not be derived, which a correct suite never
  /// does.
  NoKeys

  /// No answer came from the mailbox, or it is temporarily unable to serve.
  Unreachable

  /// The mailbox holds no live invitation under this ticket: it expired,
  /// was never stored, or the ticket was mistyped in a way its checksum
  /// missed.
  NoInvitation

  /// The mailbox answered something that is not an answer to a fetch.
  UnexpectedAnswer

  /// The ticket's key does not open what the mailbox returned.
  DoesNotOpen

  /// What the ticket's own key sealed is not an invitation.
  NotAnInvitation

  /// The invitation names another mailbox than its ticket.
  WrongMailbox
}

/// Fetches and checks the invitation a ticket names, as a file. The steps
/// and their order are the ones every ticket takes: decode, admit the
/// mailbox under the policy before anything is contacted, fetch, open (the
/// AEAD, then the commitment), decode, and check that the invitation names
/// the ticket's own mailbox. Surrounding whitespace is ignored, as a pasted
/// ticket has some.
///
/// ## Examples
///
/// ```gleam
/// redemption.invitation_file(suite, TorOnly, ticket_text, fetch)
/// // -> Ok(file)
/// ```
pub fn invitation_file(
  suite: Suite,
  policy: CarrierPolicy,
  text: Secret,
  fetch: fn(Endpoint, ticket.Keys) -> Result(BitArray, TicketError),
) -> Result(Secret, TicketError) {
  // The ticket is exposed only to be decoded; no error repeats it.
  use spelled <- result.try(
    bit_array.to_string(secret.expose(text)) |> result.replace_error(NotATicket),
  )
  use made <- result.try(
    ticket.decode(string.trim(spelled)) |> result.replace_error(NotATicket),
  )
  use mailbox <- result.try(
    endpoint.admit(ticket.endpoint(made), policy)
    |> result.replace_error(MailboxNotPermitted),
  )
  use keys <- result.try(
    ticket.keys(suite, made) |> result.replace_error(NoKeys),
  )
  use sealed <- result.try(fetch(mailbox, keys))
  use file <- result.try(
    ticket.open(suite, keys, sealed) |> result.replace_error(DoesNotOpen),
  )
  use offered <- result.try(
    invitation.decode(suite, file) |> result.replace_error(NotAnInvitation),
  )

  // The invitation's route and the ticket name the same mailbox; one that
  // does not is not the invitation this ticket was issued for.
  use <- bool.guard(offered.route.endpoint != mailbox, Error(WrongMailbox))

  Ok(secret.new(file))
}

/// The request that fetches a ticket's sealed invitation.
///
/// ## Examples
///
/// ```gleam
/// redemption.request(keys)
/// // -> GetBlob(..)
/// ```
pub fn request(keys: ticket.Keys) -> protocol.Request {
  protocol.GetBlob(blob: keys.locator, retrieve: keys.retrieve)
}

/// What a mailbox's answer to `request` means.
///
/// ## Examples
///
/// ```gleam
/// redemption.read_answer(protocol.Refused(protocol.Unauthorized))
/// // -> Error(NoInvitation)
/// ```
pub fn read_answer(
  response: protocol.Response,
) -> Result(BitArray, TicketError) {
  case response {
    protocol.SealedBlob(sealed:) -> Ok(sealed)

    // The mailbox's one answer for a blob that is missing, expired or not
    // this ticket's.
    protocol.Refused(protocol.Unauthorized) -> Error(NoInvitation)

    protocol.Refused(protocol.Unavailable) -> Error(Unreachable)

    protocol.Refused(protocol.Conflict)
    | protocol.Refused(protocol.QuotaExceeded)
    | protocol.Refused(protocol.TooLarge)
    | protocol.Refused(protocol.BadDeadline)
    | protocol.Refused(protocol.Malformed)
    | protocol.Refused(protocol.UnsupportedVersion)
    | protocol.Refused(protocol.BadAdmission)
    | protocol.QueueCreated(_)
    | protocol.Appended(_)
    | protocol.Batch(_)
    | protocol.Acked
    | protocol.QueueDeleted
    | protocol.BlobStored(_)
    | protocol.RendezvousOpened(..)
    | protocol.RendezvousClaimed(..)
    | protocol.RendezvousSent
    | protocol.RendezvousMessages(_)
    | protocol.RendezvousClosed
    | protocol.IntroKeyStored
    | protocol.IntroKeyServed(..) -> Error(UnexpectedAnswer)
  }
}

/// What each failure says about a later attempt (`intro.judge`).
///
/// Four are `Final` because nothing the mailbox says later can change
/// them. The ticket's text and the carrier policy are this daemon's own.
/// An invitation that opened under the ticket's key and commitment is
/// what the requester sealed, so its content will not improve. A mailbox
/// controls the bytes that do not open, so those stay in doubt.
///
/// ## Examples
///
/// ```gleam
/// redemption.trouble(NoInvitation)
/// // -> Doubtful
/// ```
pub fn trouble(error: TicketError) -> Trouble {
  case error {
    NotATicket | MailboxNotPermitted | NotAnInvitation | WrongMailbox ->
      intro.Final

    NoInvitation | DoesNotOpen -> intro.Doubtful
    NoKeys | Unreachable | UnexpectedAnswer -> intro.Unreached
  }
}
