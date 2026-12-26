//// The resolver's errors as text for an operator, with what to do next.
////
//// The errors of a lookup nest the exit's, TLS's and the DNS client's own
//// types. Lint R23 stops other modules from importing the exit's and
//// TLS's, so a CLI could not name their variants. This module is where they
//// become text, and it is under `daemon/resolver` for that reason.
////
//// ## What the text may contain
////
//// Every string here is written in this module. The only values ever
//// inserted are a resolver's place in the operator's own list and the
//// number of an HTTP status. None of the errors holds the looked-up name, a
//// host or anything a peer sent, so none of those can appear. A caller that
//// shows the name takes it from its own request.
////
//// Every `case` names its variants. A new error therefore does not compile
//// until someone has decided what to tell the operator about it.
////
//// ## What to do next
////
//// `resolve_error` gives the advice that fits what happened:
////
//// - A signature that has expired or is not valid yet, or a TLS certificate
////   outside its dates, means the clock comes first, whatever else failed. A
////   wrong clock looks like an attack and is easy to fix.
//// - If no resolver answered at all, the advice is about Tor and trying
////   again. If one did answer, trying again is less likely to help, and the
////   advice is to ask the name's owner about its signed record.
//// - `FallbackNotAllowed` says which flag allows the web origin and what
////   allowing it costs. That is always the last step, after the ways to get
////   a signed answer, so that it does not read as the fix.

import core/dns/assembly
import core/dns/message
import core/dnssec/chain
import core/http1
import core/name_record.{type RecordError}
import daemon/resolver.{
  type ChainSource, type ConfigError, type FetchFailure, type NoChain,
  type OriginChainFailure, type OriginFailure, type ResolveError,
  type ResolverFailure,
}
import daemon/resolver/dial.{type DialError}
import daemon/resolver/dns
import daemon/resolver/web
import gleam/int
import gleam/list
import gleam/string
import tor/exit
import tor/exit/tls
import tor/stream.{type StreamError}

/// An error as text.
pub type Explanation {
  Explanation(
    /// What went wrong, in one sentence.
    problem: String,
    /// What each source did, in the order they were asked. It may be empty.
    details: List(String),
    /// What the operator can do, most useful first. It is never empty.
    next_steps: List(String),
  )
}

const check_clock =
  "Check this machine's date and time, and then try again. A signature or certificate was outside its dates, which is what a wrong clock causes."

const try_again =
  "Check that Tor is connected, and then try again. Each attempt uses new circuits."

const ask_owner =
  "Ask the name's owner to check that its record is published and signed with DNSSEC."

const supply_chain =
  "Or get the name's DNSSEC chain some other way, and pass it with --chain-file. That needs no lookup."

const allow_origin =
  "Or allow the web origin for this request with --allow-web-origin. Anyone who can block DNS can force this choice. The record is then vouched for only by a web certificate, and the origin learns which user was looked up. The flag does not accept a changed pin."

const install_roots =
  "Configure a PEM file of trusted certificates for the web origin. The machine's own certificates are never used."

// ------------------------------------------------------------------- errors

/// Why a lookup failed and what to do about it.
///
/// ## Examples
///
/// ```gleam
/// explain.resolve_error(resolver.ExitStreamsOff).problem
/// // -> "Name lookups need Tor exit streams, and they are turned off."
/// ```
pub fn resolve_error(error: ResolveError) -> Explanation {
  case error {
    resolver.ExitStreamsOff ->
      Explanation(
        "Name lookups need Tor exit streams, and they are turned off.",
        [],
        ["Turn exit streams on in the daemon's configuration.", supply_chain],
      )

    resolver.SignedRecordUnusable(source:, error:) ->
      Explanation(
        "The name's zone signed an answer with no usable Pondline record.",
        [source_text(source) <> ": " <> record_text(error)],
        [
          "Ask the name's owner to correct the record. This is the zone's own "
          <> "answer, so nothing else was asked, and the web origin cannot "
          <> "replace it.",
        ],
      )

    resolver.SuppliedChainRefused(error:) ->
      Explanation(
        "The supplied DNSSEC chain did not verify. Nothing was looked up.",
        [chain_text(error)],
        clock_first(chain_clock(error), [
          "Get a fresh chain for exactly this name. The file holds only the "
          <> "records, without RFC 9102's two-byte lifetime.",
        ]),
      )

    resolver.FallbackNotAllowed(dns:) ->
      Explanation(
        "No DNS resolver gave an answer that DNSSEC proves, and this request "
          <> "does not allow the web origin, so it was not asked.",
        resolver_details(dns),
        list.append(dns_steps(dns, resolver_clock(dns)), [allow_origin]),
      )

    resolver.NotResolved(dns:, origin:) ->
      Explanation(
        "Neither DNSSEC nor the web origin resolved the name.",
        list.append(resolver_details(dns), origin_details(origin)),
        origin_steps(dns, origin),
      )

    resolver.LookupTimedOut ->
      Explanation("The lookup ran out of time.", [], [try_again, supply_chain])

    resolver.LookupCrashed ->
      Explanation("The lookup stopped because of a fault in the daemon.", [], [
        "Try again. If it happens again, report it with the daemon's log.",
      ])
  }
}

/// Why a record is vouched for only by the web origin. Show it with the
/// result.
///
/// ## Examples
///
/// ```gleam
/// explain.web_origin(without).problem
/// // -> "Only the web origin's certificate vouches for this record. ..."
/// ```
pub fn web_origin(without: NoChain) -> Explanation {
  let details =
    list.append(resolver_details(without.dns), [
      origin_chain_text(without.origin),
    ])

  // The clock matters here too. A wrong one makes every chain fail, and
  // makes this weaker result look like the best there is.
  Explanation(
    "Only the web origin's certificate vouches for this record. DNSSEC "
      <> "does not.",
    details,
    clock_first(
      either(resolver_clock(without.dns), origin_chain_clock(without.origin)),
      [
        "Compare fingerprints with the other party once you are paired, "
        <> "before you rely on this contact.",
      ],
    ),
  )
}

/// Why a resolver configuration was refused.
///
/// ## Examples
///
/// ```gleam
/// explain.config_error(resolver.BadResolver(1)).problem
/// // -> "DNS resolver 2 is not an IPv4 address or a DNS name."
/// ```
pub fn config_error(error: ConfigError) -> Explanation {
  case error {
    resolver.NoResolvers ->
      Explanation("No DNS resolver is configured.", [], [
        "Configure at least one DNS resolver, or remove the setting to use "
        <> "the default ones. The web origin is never the only source.",
      ])

    resolver.BadResolver(position:) ->
      Explanation(
        "DNS resolver "
          <> int.to_string(position + 1)
          <> " is not an IPv4 address or a DNS name.",
        [],
        [
          "Write each resolver as an IPv4 address or a lowercase DNS name, "
          <> "without a port.",
        ],
      )

    resolver.BadWebRoots(reason:) ->
      Explanation(
        "The certificate file for web origins cannot be used.",
        origin_details(reason),
        [
          "Name a PEM file of trusted certificates that this daemon can "
          <> "read, or remove the setting. Without it, only DNSSEC can "
          <> "vouch for a name.",
        ],
      )
  }
}

/// An explanation as one text: the problem, then each detail and each next
/// step on a line of its own. Like every string here, it holds nothing that
/// anyone sent.
///
/// ## Examples
///
/// ```gleam
/// explain.to_text(explain.resolve_error(resolver.LookupTimedOut))
/// ```
pub fn to_text(explanation: Explanation) -> String {
  let Explanation(problem:, details:, next_steps:) = explanation

  string.join(
    [
      problem,
      ..list.append(
        list.map(details, fn(detail) { "  " <> detail }),
        list.map(next_steps, fn(step) { "- " <> step }),
      )
    ],
    "\n",
  )
}

// --------------------------------------------------------------- next steps

/// Whether anything that failed could have failed because of this
/// machine's clock.
type Clock {
  /// Something was outside its dates.
  Doubted

  /// Nothing points at the clock.
  NotDoubted
}

/// The steps, with the clock before them if it is doubted.
fn clock_first(clock: Clock, steps: List(String)) -> List(String) {
  case clock {
    Doubted -> [check_clock, ..steps]
    NotDoubted -> steps
  }
}

/// One doubt is enough.
fn either(first: Clock, second: Clock) -> Clock {
  case first, second {
    NotDoubted, NotDoubted -> NotDoubted
    Doubted, NotDoubted | NotDoubted, Doubted | Doubted, Doubted -> Doubted
  }
}

/// How to get an answer that DNSSEC proves. The clock comes first if it
/// could be the cause. The next step depends on whether any resolver
/// answered.
fn dns_steps(failures: List(ResolverFailure), clock: Clock) -> List(String) {
  // An answer from any resolver shows that the network works.
  let next = case list.any(failures, has_answered) {
    True -> ask_owner
    False -> no_answer_step(failures)
  }

  clock_first(clock, [next, supply_chain])
}

/// What to do when no resolver answered. Exit streams that are off, and a
/// missing sidecar, are settings. Trying again cannot change either.
fn no_answer_step(failures: List(ResolverFailure)) -> String {
  let dials = list.filter_map(failures, dial_failure)
  let exits_off = dial.ExitFailed(exit.Refused(exit.ExitDisabled))

  // Without a sidecar there is no switch to change, so it is judged first.
  case list.contains(dials, dial.NoSidecar), list.contains(dials, exits_off) {
    True, _ -> "Start the daemon with Tor. Lookups never use any other network."
    False, True -> "Turn exit streams on in the daemon's configuration."
    False, False -> try_again
  }
}

/// The advice when the web origin was allowed too. Its certificate or its
/// chain can put the clock in doubt even when no resolver did.
fn origin_steps(
  dns: List(ResolverFailure),
  origin: OriginFailure,
) -> List(String) {
  let steps = fn(clock) { dns_steps(dns, either(resolver_clock(dns), clock)) }

  // What the origin did adds to the advice about DNSSEC and never replaces
  // it.
  case origin {
    resolver.NoRootsConfigured
    | resolver.RootsUnreadable
    | resolver.RootsRefused(..) ->
      list.append(steps(NotDoubted), [install_roots])

    resolver.NotAnOrigin -> steps(NotDoubted)

    resolver.DocumentNotFetched(origin:, failure:) ->
      steps(either(origin_chain_clock(origin), fetch_clock(failure)))

    resolver.DocumentRefused(origin:, error: _) ->
      list.append(steps(origin_chain_clock(origin)), [
        "Ask the name's owner to correct the document on its web site.",
      ])
  }
}

/// Whether a resolver sent anything that was read as a response.
fn has_answered(failure: ResolverFailure) -> Bool {
  case failure {
    resolver.ChainRefused(..) -> True
    resolver.ResolverTimedOut | resolver.ResolverCrashed -> False
    resolver.NoChainFetched(error:) ->
      case error {
        dns.Stopped(..) | dns.FramingRefused(..) -> True
        dns.DialFailed(..) | dns.StreamFailed(..) | dns.NoRandomness -> False
      }
  }
}

/// The dial error of a resolver that could not be reached.
fn dial_failure(failure: ResolverFailure) -> Result(DialError, Nil) {
  case failure {
    resolver.NoChainFetched(error: dns.DialFailed(reason:)) -> Ok(reason)
    resolver.NoChainFetched(..)
    | resolver.ChainRefused(..)
    | resolver.ResolverTimedOut
    | resolver.ResolverCrashed -> Error(Nil)
  }
}

/// Whether any resolver's chain points at the clock.
fn resolver_clock(failures: List(ResolverFailure)) -> Clock {
  list.fold(failures, NotDoubted, fn(clock, failure) {
    case failure {
      resolver.ChainRefused(error:) -> either(clock, chain_clock(error))
      resolver.NoChainFetched(..)
      | resolver.ResolverTimedOut
      | resolver.ResolverCrashed -> clock
    }
  })
}

/// Whether a signature failed because of its dates.
fn chain_clock(error: chain.ChainError) -> Clock {
  case error {
    chain.Rejected(reason: chain.Expired, ..)
    | chain.Rejected(reason: chain.NotYetValid, ..) -> Doubted
    chain.Rejected(..)
    | chain.Malformed(..)
    | chain.InvalidName
    | chain.AliasRefused
    | chain.MissingRecordSet(..)
    | chain.AnchorMismatch
    | chain.DsMismatch
    | chain.TooManyZones
    | chain.TooMuchWork -> NotDoubted
  }
}

/// Whether the origin's chain, or the certificate it was fetched under,
/// failed because of its dates.
fn origin_chain_clock(failure: OriginChainFailure) -> Clock {
  case failure {
    resolver.OriginChainRefused(error:) -> chain_clock(error)
    resolver.ChainNotFetched(failure:) -> fetch_clock(failure)
  }
}

/// Whether a fetch failed because of the dates on a certificate.
fn fetch_clock(failure: FetchFailure) -> Clock {
  let dates =
    resolver.FetchFailed(web.DialFailed(dial.TlsFailed(tls.CertificateExpired)))

  // Every other failure of a fetch has nothing to do with the clock.
  case failure == dates {
    True -> Doubted
    False -> NotDoubted
  }
}

// ------------------------------------------------------------------ details

/// One line for each resolver, numbered as the operator listed them.
fn resolver_details(failures: List(ResolverFailure)) -> List(String) {
  list.index_map(failures, fn(failure, index) {
    "DNS resolver " <> int.to_string(index + 1) <> ": " <> failure_text(failure)
  })
}

/// What one resolver did.
fn failure_text(failure: ResolverFailure) -> String {
  case failure {
    resolver.NoChainFetched(error:) -> dns_text(error)
    resolver.ChainRefused(error:) -> chain_text(error)
    resolver.ResolverTimedOut -> "it did not finish in time"
    resolver.ResolverCrashed -> "the attempt stopped because of a fault"
  }
}

/// One line for the certificate file or the domain, or one line each for the
/// chain file and the document.
fn origin_details(failure: OriginFailure) -> List(String) {
  case failure {
    resolver.NoRootsConfigured -> [
      "Web origin: not asked, because no certificate file is configured",
    ]
    resolver.RootsUnreadable -> [
      "Web origin: not asked, because the certificate file could not be read",
    ]
    resolver.RootsRefused(error: tls.NoCertificates) -> [
      "Web origin: not asked, because the certificate file is empty",
    ]
    resolver.RootsRefused(error: tls.MalformedBundle) -> [
      "Web origin: not asked, because the certificate file has an entry "
      <> "that is not a certificate",
    ]
    resolver.NotAnOrigin -> [
      "Web origin: not asked, because the domain cannot be a web host",
    ]
    resolver.DocumentNotFetched(origin:, failure:) -> [
      origin_chain_text(origin),
      "Web document: " <> fetch_text(failure),
    ]
    resolver.DocumentRefused(origin:, error:) -> [
      origin_chain_text(origin),
      "Web document: " <> record_text(error),
    ]
  }
}

/// One line for the origin's chain file.
fn origin_chain_text(failure: OriginChainFailure) -> String {
  "Web origin's DNSSEC chain: "
  <> case failure {
    resolver.ChainNotFetched(failure:) -> fetch_text(failure)
    resolver.OriginChainRefused(error:) -> chain_text(error)
  }
}

/// Where a verified chain came from.
fn source_text(source: ChainSource) -> String {
  case source {
    resolver.FromResolver -> "Chain from a DNS resolver"
    resolver.FromOrigin -> "Chain from the web origin"
    resolver.FromOperator -> "Supplied chain"
  }
}

/// Why a resolver gave no chain. A stop also says which kind of RRset it
/// happened at.
fn dns_text(error: dns.FetchError) -> String {
  case error {
    dns.DialFailed(reason:) -> dial_text(reason)
    dns.StreamFailed(reason:) -> stream_text(reason)
    dns.FramingRefused(reason: message.MessageTooLarge) ->
      "its response is too large"
    dns.FramingRefused(reason: message.UnexpectedBytes) ->
      "it sent more than one response"
    dns.Stopped(stop: assembly.Stop(at:, reason:)) ->
      stop_text(reason) <> " (" <> kind_text(at) <> ")"
    dns.NoRandomness -> "this machine gave no random bytes for the query"
  }
}

/// The kind of RRset a conversation stopped at.
fn kind_text(kind: message.Kind) -> String {
  case kind {
    message.Text -> "the name's TXT record"
    message.ZoneKeys -> "a zone's keys"
    message.Delegation -> "a zone's delegation"
  }
}

/// Why a conversation stopped.
fn stop_text(reason: assembly.StopReason) -> String {
  case reason {
    assembly.ResponseRefused(error:) -> response_text(error)
    assembly.NoRecords -> "it has no such record"
    assembly.Unsigned -> "the answer is not signed"
    assembly.SignersDisagree -> "the answer's signatures name different zones"
    assembly.SignerNotAllowed -> "the answer is signed by the wrong zone"
    assembly.TooManyZones -> "the name crosses too many zones"
    assembly.ChainTooLarge -> "the answers are too large"
  }
}

/// A refused response. Only the cases an operator can act on are told
/// apart. The rest are one resolver's broken or hostile answers.
fn response_text(error: message.ResponseError) -> String {
  case error {
    message.ServerAnswered(error: message.NoSuchName) ->
      "it says the name does not exist, which it cannot prove"
    message.ServerAnswered(error: message.ServerFailed) ->
      "it could not look the name up"
    message.ServerAnswered(error: message.QueryRefused) ->
      "it refused the query"
    message.ServerAnswered(error: message.OtherCode) ->
      "it answered with an error code"
    message.AliasRefused -> "the record is an alias, which is not followed"

    message.Truncated
    | message.WrongId
    | message.NotAResponse
    | message.WrongOpcode
    | message.TruncationFlagged
    | message.WrongQuestion
    | message.TooManyAnswers
    | message.PointerNotBackward
    | message.TooManyPointers
    | message.ReservedLabelType
    | message.BadName
    | message.BadRecord(..)
    | message.UnexpectedRecord
    | message.BadOpt
    | message.TrailingBytes -> "its response is malformed"
  }
}

/// Why a chain did not verify, and where in the chain if that is known.
fn chain_text(error: chain.ChainError) -> String {
  case error {
    chain.Rejected(role:, reason:) ->
      reject_text(reason) <> " (" <> role_text(role) <> ")"
    chain.MissingRecordSet(role:) ->
      "the chain is missing a part (" <> role_text(role) <> ")"
    chain.Malformed(..) -> "the chain is malformed or too large"
    chain.InvalidName -> "the name cannot be checked"
    chain.AliasRefused -> "the chain holds an alias, which is not followed"
    chain.AnchorMismatch ->
      "the chain does not start at a root key this release trusts"
    chain.DsMismatch -> "a zone's keys do not match its delegation"
    chain.TooManyZones -> "the chain crosses too many zones"
    chain.TooMuchWork -> "the chain takes too much work to check"
  }
}

/// The part of a chain that an error is about.
fn role_text(role: chain.Role) -> String {
  case role {
    chain.Answer -> "the name's TXT record"
    chain.ZoneKeys -> "a zone's keys"
    chain.Delegation -> "a zone's delegation"
  }
}

/// Why a signature was refused. The two about dates say whose clock was
/// used.
fn reject_text(reason: chain.RejectReason) -> String {
  case reason {
    chain.NoSignature -> "there is no signature"
    chain.SignerNotAncestor -> "the signature is by the wrong zone"
    chain.WildcardRefused -> "the answer is from a wildcard, which is refused"
    chain.LabelsExceedOwner -> "the signature does not fit the name"
    chain.UnsupportedAlgorithm -> "the signature's algorithm is not supported"
    chain.NotYetValid -> "a signature is not valid yet by this machine's clock"
    chain.Expired -> "a signature has expired by this machine's clock"
    chain.NoMatchingKey -> "no trusted key made the signature"
    chain.BadSignature -> "the signature is wrong"
  }
}

/// Why a fetch gave no body.
fn fetch_text(failure: FetchFailure) -> String {
  case failure {
    resolver.FetchFailed(error:) -> web_text(error)
    resolver.FetchTimedOut -> "the fetch did not finish in time"
    resolver.FetchCrashed -> "the fetch stopped because of a fault"
  }
}

/// Why a fetch failed. A status is only its number.
fn web_text(error: web.FetchError) -> String {
  case error {
    web.DialFailed(reason:) -> dial_text(reason)
    web.StreamFailed(reason:) -> stream_text(reason)
    web.HttpRefused(reason:) -> http_text(reason)
    web.NotOk(status:) ->
      "the web server answered with status "
      <> int.to_string(status)
      <> ", and only 200 is accepted"
  }
}

/// A refused HTTP response. A missing length and chunked encoding are told
/// apart from the rest, because the site's owner can fix them.
fn http_text(error: http1.HttpError) -> String {
  case error {
    http1.TransferEncodingRefused ->
      "the response is chunked, and it must have a Content-Length instead"
    http1.ContentLengthMissing -> "the response has no Content-Length"
    http1.BodyTooLarge -> "the response is too large"

    http1.StatusLineMalformed
    | http1.HeaderBlockTooLarge
    | http1.TooManyHeaderLines
    | http1.HeaderMalformed
    | http1.ContentLengthDuplicated
    | http1.ContentLengthInvalid
    | http1.TrailingBytes -> "the response is not plain HTTP/1.1"
  }
}

/// What is wrong with a record.
fn record_text(error: RecordError) -> String {
  case error {
    name_record.NoRecord -> "there is no Pondline record"
    name_record.MultipleRecords -> "there is more than one Pondline record"
    name_record.NotARecord -> "it is not a Pondline record"
    name_record.UnknownVersion ->
      "the Pondline record's version is not supported"
    name_record.TooLong -> "the Pondline record is too long"
    name_record.MissingKey -> "the Pondline record is missing a field"
    name_record.DuplicateKey -> "the Pondline record repeats a field"
    name_record.BadMailbox | name_record.MailboxNotOnion ->
      "the Pondline record's mailbox is not a v3 onion address and port"
    name_record.BadQueue -> "the Pondline record's queue is malformed"
    name_record.BadKeyHash -> "the Pondline record's key hash is malformed"
    name_record.Malformed -> "the Pondline record is malformed"
  }
}

/// Why a stream did not open.
fn dial_text(error: DialError) -> String {
  case error {
    dial.NoSidecar -> "the daemon is not running Tor"
    dial.ExitFailed(reason:) -> exit_text(reason)
    dial.TlsFailed(reason:) -> tls_text(reason)
  }
}

/// Why an exit stream did not open.
fn exit_text(error: exit.ExitError) -> String {
  case error {
    exit.SidecarUnreachable(..) -> "the Tor sidecar did not answer"
    exit.HandshakeViolation -> "the Tor sidecar gave an unexpected answer"
    exit.Refused(reason:) -> refusal_text(reason)
  }
}

/// Why the sidecar refused. The requests this code never makes share one
/// line.
fn refusal_text(reason: exit.ExitRefusal) -> String {
  case reason {
    exit.ExitDisabled -> "exit streams are turned off"
    exit.NotBootstrapped -> "Tor is not connected yet"
    exit.Busy -> "Tor has too many streams open"
    exit.ConnectTimedOut -> "no Tor exit connected in time"
    exit.ConnectFailed -> "no Tor exit could connect"
    exit.ForbiddenTarget -> "Tor refused the address"
    exit.RefusedOnionHost
    | exit.RefusedBadHost
    | exit.RefusedBadPort
    | exit.BadRequest
    | exit.UnknownRefusal -> "the Tor sidecar refused the request"
  }
}

/// Why a verified connection did not open.
fn tls_text(error: tls.TlsError) -> String {
  case error {
    tls.NotADnsName -> "the web host is an address and not a name"
    tls.ExitFailed(reason:) -> exit_text(reason)
    tls.HandshakeTimedOut -> "the TLS handshake did not finish in time"
    tls.UnknownAuthority ->
      "no certificate in the configured file vouches for the web server"
    tls.CertificateExpired ->
      "the web server's certificate is outside its dates by this machine's "
      <> "clock"
    tls.HostnameMismatch -> "the web server's certificate is for another name"
    tls.CertificateRefused -> "the web server's certificate was refused"
    tls.HandshakeFailed -> "the TLS handshake failed"
  }
}

/// How an open stream failed.
fn stream_text(error: StreamError) -> String {
  case error {
    stream.Closed -> "the connection closed before the whole answer arrived"
    stream.Timeout -> "the answer stopped arriving"
    stream.Failed -> "the connection failed"
  }
}
