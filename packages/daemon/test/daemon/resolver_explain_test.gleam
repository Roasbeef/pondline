//// The resolver's errors as text: the advice for each situation an operator
//// can meet, in order, and text that never holds anything but this
//// package's own words.

import core/dns/assembly
import core/dns/message
import core/dnssec/chain
import core/dnssec/wire
import core/http1
import core/name_record
import daemon/resolver.{
  type OriginFailure, type ResolveError, type ResolverFailure, BadResolver,
  ChainNotFetched, ChainRefused, DocumentNotFetched, DocumentRefused,
  ExitStreamsOff, FallbackNotAllowed, FetchCrashed, FetchFailed, FetchTimedOut,
  FromOperator, FromOrigin, FromResolver, LookupCrashed, LookupTimedOut, NoChain,
  NoChainFetched, NoResolvers, NoRootsConfigured, NotAnOrigin, NotResolved,
  OriginChainRefused, ResolverCrashed, ResolverTimedOut, RootsRefused,
  RootsUnreadable, SignedRecordUnusable, SuppliedChainRefused,
}
import daemon/resolver/dial.{NoSidecar}
import daemon/resolver/dns
import daemon/resolver/explain.{type Explanation}
import daemon/resolver/web
import daemon/resolver_support as support
import gleam/list
import gleam/string
import tor/exit
import tor/exit/tls
import tor/stream

/// Whether the step at this place holds each of these words.
fn step_says(explanation: Explanation, place: Int, words: List(String)) -> Nil {
  let assert [step, ..] = list.drop(explanation.next_steps, place)
  list.each(words, fn(word) {
    assert string.contains(step, word)
  })
}

/// Whether any step holds this word.
fn mentions(explanation: Explanation, word: String) -> Bool {
  list.any(explanation.next_steps, string.contains(_, word))
}

fn rejected(reason: chain.RejectReason) -> ResolverFailure {
  ChainRefused(chain.Rejected(chain.ZoneKeys, reason))
}

fn stopped(reason: assembly.StopReason) -> ResolverFailure {
  NoChainFetched(dns.Stopped(assembly.Stop(message.Text, reason)))
}

fn unreachable() -> ResolverFailure {
  NoChainFetched(
    dns.DialFailed(dial.ExitFailed(exit.Refused(exit.ConnectFailed))),
  )
}

fn absent() -> resolver.OriginChainFailure {
  ChainNotFetched(FetchFailed(web.NotOk(404)))
}

// ------------------------------------------------------------------- advice

/// A date problem from any resolver puts the clock first, wherever it is in
/// the list, and the line for that resolver says what was wrong.
pub fn a_wrong_clock_is_the_first_advice_test() {
  list.each([chain.Expired, chain.NotYetValid], fn(reason) {
    list.each(
      [[rejected(reason), unreachable()], [unreachable(), rejected(reason)]],
      fn(failures) {
        let only = explain.resolve_error(FallbackNotAllowed(failures))
        step_says(only, 0, ["date and time", "clock"])

        let both =
          explain.resolve_error(NotResolved(failures, NoRootsConfigured))
        step_says(both, 0, ["date and time", "clock"])
      },
    )
  })

  let explanation =
    explain.resolve_error(
      FallbackNotAllowed([rejected(chain.Expired), unreachable()]),
    )
  let assert [one, two] = explanation.details
  assert string.contains(one, "DNS resolver 1: a signature has expired")
  assert string.contains(two, "DNS resolver 2: no Tor exit could connect")
}

/// The origin's chain or its certificate can put the clock in doubt too,
/// and so can a supplied chain. A result vouched for by the web origin shows
/// the same advice, because that is when a wrong clock costs the most.
pub fn every_date_problem_puts_the_clock_first_test() {
  let expired = chain.Rejected(chain.Answer, chain.Expired)
  let dates =
    FetchFailed(web.DialFailed(dial.TlsFailed(tls.CertificateExpired)))
  let record = name_record.NotARecord

  list.each(
    [
      SuppliedChainRefused(expired),
      NotResolved(
        [unreachable()],
        DocumentNotFetched(OriginChainRefused(expired), FetchTimedOut),
      ),
      NotResolved(
        [unreachable()],
        DocumentNotFetched(ChainNotFetched(dates), FetchTimedOut),
      ),
      NotResolved([unreachable()], DocumentNotFetched(absent(), dates)),
      NotResolved(
        [unreachable()],
        DocumentRefused(OriginChainRefused(expired), record),
      ),
    ],
    fn(error) { step_says(explain.resolve_error(error), 0, ["date and time"]) },
  )

  list.each(
    [
      NoChain([rejected(chain.NotYetValid)], absent()),
      NoChain([unreachable()], OriginChainRefused(expired)),
    ],
    fn(without) { step_says(explain.web_origin(without), 0, ["date and time"]) },
  )
}

/// Nothing else blames the clock.
pub fn other_failures_do_not_blame_the_clock_test() {
  list.each(
    [
      FallbackNotAllowed([unreachable(), rejected(chain.BadSignature)]),
      SuppliedChainRefused(chain.AnchorMismatch),
      NotResolved([unreachable()], DocumentNotFetched(absent(), FetchTimedOut)),
      NotResolved(
        [unreachable()],
        DocumentNotFetched(
          absent(),
          FetchFailed(web.DialFailed(dial.TlsFailed(tls.UnknownAuthority))),
        ),
      ),
      ExitStreamsOff,
    ],
    fn(error) {
      assert !mentions(explain.resolve_error(error), "date and time")
    },
  )
}

/// With no answer from any resolver, the advice is about Tor. One answer of
/// any kind makes it about the name's record.
pub fn no_answer_from_any_resolver_is_about_tor_test() {
  list.each(
    [
      [unreachable(), ResolverTimedOut],
      [NoChainFetched(dns.StreamFailed(stream.Closed)), unreachable()],
    ],
    fn(failures) {
      let explanation = explain.resolve_error(FallbackNotAllowed(failures))
      step_says(explanation, 0, ["Tor is connected", "try again"])
      step_says(explanation, 1, ["--chain-file"])
    },
  )

  let answered = [
    stopped(assembly.Unsigned),
    stopped(
      assembly.ResponseRefused(message.ServerAnswered(message.NoSuchName)),
    ),
    NoChainFetched(dns.FramingRefused(message.MessageTooLarge)),
    rejected(chain.BadSignature),
  ]
  list.each(answered, fn(failure) {
    let explanation =
      explain.resolve_error(FallbackNotAllowed([unreachable(), failure]))
    step_says(explanation, 0, ["name's owner", "DNSSEC"])
  })
}

/// Exit streams that are off are a setting, wherever they are found to be
/// off: by this daemon's own check, or by the sidecar. Trying again is never
/// the advice.
pub fn exit_streams_off_says_to_turn_them_on_test() {
  let refused =
    NoChainFetched(
      dns.DialFailed(dial.ExitFailed(exit.Refused(exit.ExitDisabled))),
    )

  list.each([ExitStreamsOff, FallbackNotAllowed([refused, refused])], fn(error) {
    let explanation = explain.resolve_error(error)
    step_says(explanation, 0, ["Turn exit streams on"])
    step_says(explanation, 1, ["--chain-file"])
    assert !mentions(explanation, "try again")
  })
}

pub fn a_missing_sidecar_says_to_start_with_tor_test() {
  let missing = NoChainFetched(dns.DialFailed(NoSidecar))
  let explanation =
    explain.resolve_error(FallbackNotAllowed([missing, missing]))

  step_says(explanation, 0, ["Start the daemon with Tor"])
}

/// Each problem with the certificate file says to configure one, and that
/// the machine's own certificates are never used.
pub fn a_missing_certificate_file_says_to_configure_one_test() {
  list.each(
    [
      NoRootsConfigured,
      RootsUnreadable,
      RootsRefused(tls.NoCertificates),
      RootsRefused(tls.MalformedBundle),
    ],
    fn(failure) {
      let explanation =
        explain.resolve_error(NotResolved([unreachable()], failure))
      let assert Ok(last) = list.last(explanation.next_steps)

      assert string.contains(last, "Configure a PEM file")
      assert string.contains(last, "never used")
    },
  )
}

/// Only a lookup that did not allow the web origin names the flag. The flag
/// is the last step, with what it costs, and is kept apart from a pin change.
pub fn only_a_refused_fallback_names_its_flag_test() {
  list.each(
    [
      [unreachable()],
      [rejected(chain.Expired)],
      [stopped(assembly.Unsigned)],
      [NoChainFetched(dns.DialFailed(NoSidecar))],
    ],
    fn(failures) {
      let explanation = explain.resolve_error(FallbackNotAllowed(failures))
      let assert Ok(last) = list.last(explanation.next_steps)
      let uses =
        list.filter(explanation.next_steps, string.contains(
          _,
          "--allow-web-origin",
        ))

      assert uses == [last]
      assert list.length(explanation.next_steps) >= 3
      assert string.contains(last, "can force this choice")
      assert string.contains(last, "does not accept a changed pin")
      assert string.contains(explanation.problem, "does not allow")
    },
  )

  list.each(errors(), fn(error) {
    let flagged = mentions(explain.resolve_error(error), "--allow-web-origin")
    case error {
      FallbackNotAllowed(..) -> {
        assert flagged
      }
      _ -> {
        assert !flagged
      }
    }
  })
}

/// A signed answer is final, so the advice never says to use another source.
pub fn a_signed_unusable_record_offers_no_other_source_test() {
  list.each([FromResolver, FromOrigin, FromOperator], fn(source) {
    let explanation =
      explain.resolve_error(SignedRecordUnusable(source, name_record.NoRecord))

    step_says(explanation, 0, ["name's owner", "cannot replace it"])
    assert !mentions(explanation, "--")
  })
}

pub fn a_refused_configuration_says_which_resolver_test() {
  let empty = explain.config_error(NoResolvers)
  step_says(empty, 0, ["at least one"])

  let bad = explain.config_error(BadResolver(1))
  assert string.starts_with(bad.problem, "DNS resolver 2 ")
}

// ---------------------------------------------------------------- safe text

fn responses() -> List(message.ResponseError) {
  [
    message.Truncated,
    message.WrongId,
    message.NotAResponse,
    message.WrongOpcode,
    message.TruncationFlagged,
    message.ServerAnswered(message.ServerFailed),
    message.ServerAnswered(message.NoSuchName),
    message.ServerAnswered(message.QueryRefused),
    message.ServerAnswered(message.OtherCode),
    message.WrongQuestion,
    message.TooManyAnswers,
    message.PointerNotBackward,
    message.TooManyPointers,
    message.ReservedLabelType,
    message.BadName,
    message.BadRecord(wire.NameCompressed),
    message.AliasRefused,
    message.UnexpectedRecord,
    message.BadOpt,
    message.TrailingBytes,
  ]
}

fn chains() -> List(chain.ChainError) {
  let reasons = [
    chain.NoSignature,
    chain.SignerNotAncestor,
    chain.WildcardRefused,
    chain.LabelsExceedOwner,
    chain.UnsupportedAlgorithm,
    chain.NotYetValid,
    chain.Expired,
    chain.NoMatchingKey,
    chain.BadSignature,
  ]

  list.flatten([
    list.map(reasons, chain.Rejected(chain.Answer, _)),
    [
      chain.Rejected(chain.Delegation, chain.BadSignature),
      chain.MissingRecordSet(chain.ZoneKeys),
      chain.Malformed(wire.TooLarge),
      chain.InvalidName,
      chain.AliasRefused,
      chain.AnchorMismatch,
      chain.DsMismatch,
      chain.TooManyZones,
      chain.TooMuchWork,
    ],
  ])
}

fn dials() -> List(dial.DialError) {
  let refusals = [
    exit.RefusedOnionHost,
    exit.RefusedBadHost,
    exit.RefusedBadPort,
    exit.BadRequest,
    exit.ExitDisabled,
    exit.Busy,
    exit.NotBootstrapped,
    exit.ForbiddenTarget,
    exit.ConnectTimedOut,
    exit.ConnectFailed,
    exit.UnknownRefusal,
  ]
  let tls_errors = [
    tls.NotADnsName,
    tls.ExitFailed(exit.HandshakeViolation),
    tls.HandshakeTimedOut,
    tls.UnknownAuthority,
    tls.CertificateExpired,
    tls.HostnameMismatch,
    tls.CertificateRefused,
    tls.HandshakeFailed,
  ]

  list.flatten([
    [NoSidecar, dial.ExitFailed(exit.SidecarUnreachable(stream.Failed))],
    list.map(refusals, fn(reason) { dial.ExitFailed(exit.Refused(reason)) }),
    list.map(tls_errors, dial.TlsFailed),
  ])
}

fn resolver_failures() -> List(ResolverFailure) {
  let stops = [
    assembly.NoRecords,
    assembly.Unsigned,
    assembly.SignersDisagree,
    assembly.SignerNotAllowed,
    assembly.TooManyZones,
    assembly.ChainTooLarge,
  ]
  let streams = [stream.Closed, stream.Timeout, stream.Failed]

  list.flatten([
    [ResolverTimedOut, ResolverCrashed, NoChainFetched(dns.NoRandomness)],
    list.map(chains(), ChainRefused),
    list.map(stops, stopped),
    list.map(responses(), fn(error) { stopped(assembly.ResponseRefused(error)) }),
    list.map(dials(), fn(reason) { NoChainFetched(dns.DialFailed(reason)) }),
    list.map(streams, fn(reason) { NoChainFetched(dns.StreamFailed(reason)) }),
    [
      NoChainFetched(dns.FramingRefused(message.MessageTooLarge)),
      NoChainFetched(dns.FramingRefused(message.UnexpectedBytes)),
    ],
  ])
}

fn fetches() -> List(resolver.FetchFailure) {
  let http = [
    http1.StatusLineMalformed,
    http1.HeaderBlockTooLarge,
    http1.TooManyHeaderLines,
    http1.HeaderMalformed,
    http1.TransferEncodingRefused,
    http1.ContentLengthMissing,
    http1.ContentLengthDuplicated,
    http1.ContentLengthInvalid,
    http1.BodyTooLarge,
    http1.TrailingBytes,
  ]

  list.flatten([
    [FetchTimedOut, FetchCrashed, FetchFailed(web.NotOk(301))],
    list.map(http, fn(reason) { FetchFailed(web.HttpRefused(reason)) }),
    list.map(dials(), fn(reason) { FetchFailed(web.DialFailed(reason)) }),
    [FetchFailed(web.StreamFailed(stream.Closed))],
  ])
}

fn records() -> List(name_record.RecordError) {
  [
    name_record.TooLong,
    name_record.NotARecord,
    name_record.Malformed,
    name_record.UnknownVersion,
    name_record.MissingKey,
    name_record.DuplicateKey,
    name_record.BadMailbox,
    name_record.BadQueue,
    name_record.BadKeyHash,
    name_record.NoRecord,
    name_record.MultipleRecords,
    name_record.MailboxNotOnion,
  ]
}

fn origins() -> List(OriginFailure) {
  list.flatten([
    [
      NoRootsConfigured,
      RootsUnreadable,
      RootsRefused(tls.NoCertificates),
      RootsRefused(tls.MalformedBundle),
      NotAnOrigin,
    ],
    list.map(fetches(), DocumentNotFetched(absent(), _)),
    list.map(fetches(), fn(failure) {
      DocumentNotFetched(ChainNotFetched(failure), FetchTimedOut)
    }),
    list.map(chains(), fn(error) {
      DocumentNotFetched(OriginChainRefused(error), FetchTimedOut)
    }),
    list.map(records(), DocumentRefused(absent(), _)),
  ])
}

/// An error for every variant of every nested type.
fn errors() -> List(ResolveError) {
  list.flatten([
    [ExitStreamsOff, LookupTimedOut, LookupCrashed],
    list.map(resolver_failures(), fn(failure) { FallbackNotAllowed([failure]) }),
    list.map(origins(), NotResolved([unreachable()], _)),
    list.map(chains(), SuppliedChainRefused),
    list.map(records(), SignedRecordUnusable(FromResolver, _)),
  ])
}

/// Every error has a problem and at least one thing to do. The text is
/// printable ASCII and never names a host, a name or a path, because no
/// error holds one. Nothing is left as the code's own spelling.
pub fn every_explanation_is_whole_and_safe_test() {
  let explanations =
    list.flatten([
      list.map(errors(), explain.resolve_error),
      list.map(resolver_failures(), fn(failure) {
        explain.web_origin(NoChain([failure], absent()))
      }),
      [explain.config_error(NoResolvers), explain.config_error(BadResolver(0))],
    ])

  list.each(explanations, fn(explanation) {
    assert explanation.next_steps != []
    list.each(
      [
        explanation.problem,
        ..list.append(explanation.details, explanation.next_steps)
      ],
      fn(text) {
        assert text != ""
        assert list.all(string.to_utf_codepoints(text), fn(codepoint) {
          let code = string.utf_codepoint_to_int(codepoint)
          code >= 0x20 && code <= 0x7e
        })
        list.each(
          [support.name_text, "example", ".onion", "1.1.1.1", "/", "(Some"],
          fn(forbidden) {
            assert !string.contains(text, forbidden)
              || string.contains(text, "HTTP/1.1")
          },
        )
      },
    )
  })
}

/// Different failures of one resolver read differently, except the
/// malformed responses and the refusals that an operator cannot tell apart
/// usefully.
pub fn most_failures_have_their_own_text_test() {
  let lines =
    list.flat_map(resolver_failures(), fn(failure) {
      explain.resolve_error(FallbackNotAllowed([failure])).details
    })

  assert list.length(lines) == list.length(resolver_failures())
  assert list.length(list.unique(lines)) >= 45
}
