//// Resolves a published name to its record, and says who vouched for it
//// (ADR-017, "How a record is trusted"; spec §4.1 and §6.1).
////
//// There are two ways a record can be trusted. A DNSSEC chain proves itself
//// against the root anchors the release ships, whoever handed it over. A
//// document from the name's web origin is only as good as that origin's
//// TLS certificate. This module asks for DNSSEC. It turns to the web origin
//// only if DNSSEC gave no answer and the operator allowed that for this one
//// request. It returns a type in which the two cannot be mistaken for each
//// other.
////
//// It keeps no state. It neither reads nor writes pins, stores nothing,
//// calls no mailbox and writes no log line. A caller turns the result into
//// a `name_record.Finding` with `finding`, and gives that to
//// `name_record.check_pin` before it uses the record.
//// `daemon/resolver/explain` turns an error into text.
////
//// ## The web origin needs permission
////
//// Anyone who can block DNS can force the fallback, and so can a wrong clock
//// on this machine. A warning does not protect a script. `resolve` therefore
//// takes an `OriginPolicy` as an argument. It has no default, and it is not
//// in `Config`, because the operator allows the fallback for one request
//// (`--allow-web-origin`) and not for the daemon.
////
//// Under `DnssecOnly` the origin is never contacted, not even for its
//// `.dnssec` file, because any request tells it which user was looked up.
//// The certificate file is not read either. A lookup that DNSSEC cannot
//// settle ends as `FallbackNotAllowed`, with every resolver's failure. An
//// expired signature, which can mean that this machine's clock is wrong, is
//// one of them and is never hidden.
////
//// This permission and the approval of a pin change are separate. The policy
//// decides whether the origin may be asked. A `name_record.ChangeId`
//// approves one change to the pin. Neither type can stand in for
//// the other, so a caller reads each from its own flag and passes each to
//// its own function. A pin by the web origin does not allow the next
//// request to contact the origin.
////
//// ## Flow
////
//// `new` builds a configuration, and `parse_resolvers` refuses one without
//// a resolver. `check_web_roots` checks its certificate file when the
//// operator sets it. `resolve` checks that exit streams are on, then runs
//// `look_up` under the whole deadline. `look_up` runs `ask_resolvers`, and
//// then `ask_origin` only if no resolver settled the name and the policy
//// allows it. `ask_origin` runs `ask_origin_chain`, and
//// `ask_document` only if that did not settle it either. Every chain goes
//// through `judge`, wherever it came from. `from_chain` is `judge` alone, for
//// a chain the operator supplies.
////
//// ## What is final, and what falls back
////
//// The rule is that only a *verified* chain ends the search, and it always
//// ends it. Until a chain verifies, everything a resolver says is an
//// unproved claim from a party that could say anything, so it counts as no
//// answer (ADR-017: "An answer with no valid chain is treated as no
//// answer"). Once a chain verifies, the zone itself has answered, and
//// nothing weaker may contradict it.
////
//// | Outcome | What happens next |
//// |---|---|
//// | A chain verifies and holds one good record | `Dnssec`, at once |
//// | A chain verifies and its TXT RRset holds no `pondline:` record, several, or one that is malformed | `SignedRecordUnusable`, at once. No other resolver is asked, and the web origin is not |
//// | A chain from a resolver does not verify, for any reason | the next resolver |
//// | A resolver cannot be reached, stalls, answers with an error code (NXDOMAIN included), sends an alias, an unsigned RRset or anything malformed, or would exceed a limit | the next resolver |
//// | No resolver settled the name, under `DnssecOnly` | `FallbackNotAllowed`. No web stream is opened and no certificate file is read |
//// | No resolver settled the name, under `WebOriginAllowed` | the origin's `.dnssec` file |
//// | The origin's `.dnssec` file is absent, cannot be fetched, or does not verify | the well-known document |
//// | The document is fetched and holds one good record | `WebOrigin` |
//// | Anything else from the origin | `NotResolved` |
////
//// There is always at least one resolver, because a `Config` cannot hold
//// none. The origin is never the only source.
////
//// Three of those choices need their reasons stated:
////
//// - **A signed RRset with no `pondline:` record is final.** It is the
////   zone's own answer, and not a missing one (ADR-017). An RRSIG covers
////   its whole RRset, so a verified RRset shows everything the zone
////   publishes at that name. Falling back would let the web origin add what
////   the zone left out.
//// - **`.dnssec` is fetched before the document, and the document is not
////   fetched if the chain settles the name.** A chain and a document that
////   disagree are then never both in hand, and the chain is always the one
////   used. It is the stronger proof. A document that disagrees with it is
////   either out of date or forged, and this code could not tell which.
//// - **An unverified `.dnssec` falls back to the document**, as ADR-017
////   says. An origin could leave the file out just as easily, so refusing a
////   bad one would gain nothing against a hostile origin. It would break
////   names whose chain file has expired.
////
//// ## What an attacker can still force
////
//// Anyone who can stop the DNS path can stop a `DnssecOnly` lookup, and can
//// force the web path if the operator allowed it. That could be each
//// stream's exit relay, every resolver acting together, or someone between
//// them. A wrong clock does the same. Nothing can prevent that, because
//// absence is never proved. Such an attacker still needs a certificate for
//// the name's domain to supply a record of its own, and the result then says
//// `WebOrigin`. An origin, or an attacker with a certificate for it, can
//// always withhold `.dnssec`.
////
//// Every stream has a circuit of its own (ADR-001, "one circuit for each
//// exit stream"). Each resolver attempt and each fetch opens its own stream,
//// so one hostile exit blocks only the stream it carries. Arti may still
//// pick the same relay for two circuits.
////
//// A signed RRset can also be replayed until its signatures expire, which
//// is often a week or two. A resolver or an origin can therefore hold a
//// name at an earlier record for that long.
////
//// ## Deadlines and cleanup
////
//// Each source runs as its own `weft` run with its own deadline, so one that
//// stalls, or sends a byte at a time, cannot use the time meant for the
//// next. The whole lookup is one more run around those. All of them take
//// their timers from the configuration. A run that is out of time is killed
//// with its worker. The worker owns its stream, so the stream closes with
//// it. The scopes are linked from the caller down, so a caller that dies
//// ends the lookup in the same way. A TLS stream may take up to five more
//// seconds to close (`tor/exit/tls`).

import core/dnssec/anchors.{type Anchor}
import core/dnssec/chain.{type ChainError, type Verifier}
import core/dnssec/wire
import core/limits
import core/name_record.{
  type Finding, type Name, type Record, type RecordError, DnssecVouched, Finding,
  WebOriginVouched,
}
import core/time.{type Instant}
import daemon/resolver/dial.{type Dialer}
import daemon/resolver/dns
import daemon/resolver/web
import gleam/bool
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import primitives
import primitives/dnssec_verifier
import simplifile
import tor
import tor/exit.{type ExitHost}
import tor/exit/tls.{type TrustStore}
import weft
import weft/timer

/// The recursive resolvers to give `new` when the operator names none, in
/// order. ADR-017 fixes them.
pub const default_resolvers = ["1.1.1.1", "9.9.9.9"]

/// How long one resolver has for its whole conversation, in milliseconds.
/// The sidecar gives an exit stream 30 seconds to open, which includes
/// building a circuit for that stream alone. A chain for a name with three zones then takes six round trips over Tor, and the most
/// any name can take is sixteen.
pub const dns_attempt_ms = 45_000

/// How long one fetch from the web origin has, in milliseconds: the same 30
/// seconds to open, then a TLS handshake, one request and a small response.
pub const web_fetch_ms = 45_000

/// How long a whole lookup has, in milliseconds. It is the sum of the
/// attempts in a default configuration (two resolvers, and two fetches when
/// the web origin is allowed), so each one can use its full time. An operator who adds resolvers does not
/// extend it.
pub const lookup_ms = 180_000

/// The suffix that turns the well-known path into the path of the optional
/// chain file.
pub const chain_suffix = ".dnssec"

/// What a chain is verified against. It holds everything `from_chain`
/// needs and nothing that can reach a network.
pub type Trust {
  Trust(
    /// The signature and hash primitives. Production:
    /// `dnssec_verifier.new()`.
    verifier: Verifier,
    /// The root anchors. Production: `anchors.root()`, which the release
    /// ships.
    anchors: List(Anchor),
    /// The clock that signature windows are judged by.
    clock: fn() -> Instant,
  )
}

/// How lookups run. `new` fills every field with its production value, and
/// only a test changes `trust`, `dialer`, `random` or `timer` afterwards.
pub type Config {
  Config(
    /// What chains are verified against.
    trust: Trust,
    /// How streams are opened.
    dialer: Dialer,
    /// The operator's choice about exit traffic. It is the value given to
    /// the sidecar with `tor.with_exit_streams`. Under
    /// `ExitStreamsRefused`, `resolve` opens nothing.
    exit_streams: tor.ExitStreams,
    /// The recursive resolvers, asked in order.
    resolvers: Resolvers,
    /// A PEM file of the certificates a web origin is verified against, or
    /// `None`. There is no default, and the host's own store is never used.
    /// Without a file the web path fails as `NoRootsConfigured` and the
    /// DNS path is unaffected. Naming a file here does not allow the
    /// fallback, and the file is read only when the fallback is allowed and
    /// needed.
    web_roots: Option(String),
    /// Where transaction ids come from: that many random bytes.
    random: fn(Int) -> BitArray,
    /// Where every deadline of a lookup is armed.
    timer: timer.Source,
  )
}

/// At least one recursive resolver. A lookup without one would leave only
/// the web origin, so a configuration cannot hold none.
pub type Resolvers {
  Resolvers(first: ExitHost, rest: List(ExitHost))
}

/// Why a configuration could not be built.
pub type ConfigError {
  /// The list of resolvers is empty.
  NoResolvers

  /// The resolver at this place in the list, counting from zero, is neither
  /// an IPv4 address nor a DNS name an exit accepts.
  BadResolver(position: Int)

  /// The certificate file cannot be used, for this reason.
  BadWebRoots(reason: OriginFailure)
}

/// Whether one lookup may contact the name's web origin. The operator
/// decides this for each request.
pub type OriginPolicy {
  /// Only DNSSEC may vouch for the record. The origin is never contacted.
  DnssecOnly

  /// If DNSSEC gives no answer, the origin may be asked for its `.dnssec`
  /// file and then for its document. This does not accept a pin change.
  WebOriginAllowed
}

/// A resolved record and who vouched for it.
///
/// `record` is deliberately not in the same position in both variants. If
/// it were, Gleam would allow `resolution.record` on either one, and a
/// caller could use a record without ever asking who vouched for it. As it
/// is, the only way to a record is to match on the variant.
pub type Resolution {
  /// The zone's signatures vouch for the record, up to the root anchors.
  Dnssec(record: Record, source: ChainSource)

  /// Only the web origin's certificate vouches for the record. It is never
  /// equivalent to `Dnssec`, and the operator must be shown the difference.
  /// `without` says why there was no verified chain.
  WebOrigin(without: NoChain, record: Record)
}

/// Where a verified chain came from. This is for an operator to read. It
/// does not change how far the record is trusted.
pub type ChainSource {
  /// A recursive resolver.
  FromResolver

  /// The `.dnssec` file on the name's web origin.
  FromOrigin

  /// The operator, through `from_chain`.
  FromOperator
}

/// Why no chain verified for a name that resolved by its web origin.
pub type NoChain {
  NoChain(
    /// One failure for each configured resolver, in order.
    dns: List(ResolverFailure),
    /// Why the origin's `.dnssec` file gave no verified chain.
    origin: OriginChainFailure,
  )
}

/// Why one resolver gave no verified chain.
pub type ResolverFailure {
  /// The resolver gave no chain.
  NoChainFetched(error: dns.FetchError)

  /// The chain did not verify. `chain.TooMuchWork`, `Expired` and
  /// `NotYetValid` are among its reasons. The last two on every chain
  /// suggest that this machine's clock is wrong.
  ChainRefused(error: ChainError)

  /// The resolver used all of its time.
  ResolverTimedOut

  /// The process doing the work crashed.
  ResolverCrashed
}

/// Why the origin's `.dnssec` file gave no verified chain.
pub type OriginChainFailure {
  /// The file could not be fetched. `NotOk(404)` is an origin without one.
  ChainNotFetched(failure: FetchFailure)

  /// The file was fetched and is not a chain that verifies.
  OriginChainRefused(error: ChainError)
}

/// Why one fetch from the web origin gave no body.
pub type FetchFailure {
  /// The fetch itself failed.
  FetchFailed(error: web.FetchError)

  /// The fetch used all of its time.
  FetchTimedOut

  /// The process doing the work crashed.
  FetchCrashed
}

/// Why the web origin could not resolve a name.
pub type OriginFailure {
  /// No certificate file is configured. No web stream was opened.
  NoRootsConfigured

  /// The configured certificate file could not be read. No web stream
  /// was opened.
  RootsUnreadable

  /// The configured file holds no certificate, or one that does not decode.
  /// No web stream was opened.
  RootsRefused(error: tls.TrustStoreError)

  /// An exit does not accept the name's domain as a host, because its last
  /// label has no letter in it. `name_record.parse_name` refuses a last
  /// label that is a number, but not one such as `1-2`. No web stream was
  /// opened.
  NotAnOrigin

  /// No chain verified, and the document could not be fetched.
  DocumentNotFetched(origin: OriginChainFailure, failure: FetchFailure)

  /// No chain verified, and the document is not a record.
  DocumentRefused(origin: OriginChainFailure, error: RecordError)
}

/// Why a name did not resolve. No variant carries the name or anything a
/// resolver, an exit relay or an origin sent, so every one of them is safe
/// to show or log.
pub type ResolveError {
  /// The operator has turned exit streams off. Nothing was opened. A chain
  /// obtained some other way still works, through `from_chain`.
  ExitStreamsOff

  /// A chain verified and its TXT RRset has no usable record: none, several,
  /// or a malformed one. This is the zone's own answer, so nothing else was
  /// asked after it.
  SignedRecordUnusable(source: ChainSource, error: RecordError)

  /// The chain the operator supplied did not verify. Nothing else was
  /// tried.
  SuppliedChainRefused(error: ChainError)

  /// No resolver gave a chain that verifies, and this lookup was
  /// `DnssecOnly`, so the web origin was not asked. There is one failure for
  /// each configured resolver, in order. This does not prove that the name
  /// has no record.
  FallbackNotAllowed(dns: List(ResolverFailure))

  /// No resolver gave a chain that verifies, and the web origin did not
  /// resolve the name either. There is one failure for each configured
  /// resolver, in order, and then the web origin's. This does not prove that
  /// the name has no record.
  NotResolved(dns: List(ResolverFailure), origin: OriginFailure)

  /// The whole lookup used all of its time.
  LookupTimedOut

  /// The process doing the lookup crashed.
  LookupCrashed
}

/// What a chain turned out to be.
type Verdict {
  /// It verified and holds one good record.
  Vouched(record: Record)

  /// It verified and holds no usable record. This is final.
  Unusable(error: RecordError)

  /// It did not verify, so it counts as no answer.
  Unverified(error: ChainError)
}

/// Where one part of a lookup stands: settled for good, or not settled,
/// with what the next part needs to know.
type Progress(unsettled) {
  Settled(outcome: Result(Resolution, ResolveError))
  Unsettled(reason: unsettled)
}

/// How a bounded run ended without its work's own result.
type Lost {
  OutOfTime
  Crashed
}

/// What the web path needs before it opens anything.
type Origin {
  Origin(host: ExitHost, path: String, roots: TrustStore)
}

/// A production configuration. It has the release's anchors and verifier,
/// the operating system's randomness, real timers, and a dialer that reaches
/// everything through a Tor exit. `sidecar` gives the running sidecar and is
/// asked on every dial. There is no argument for another dialer, so nothing
/// this function makes can reach clearnet.
///
/// `resolvers` is what the operator configured, or `default_resolvers`. An
/// empty list is an error. It never means the defaults, because an operator
/// who wrote one meant something by it.
///
/// ## Examples
///
/// ```gleam
/// resolver.new(
///   fn() { carrier.sidecar(handle) },
///   config.system_clock(),
///   tor.ExitStreamsAllowed,
///   resolver.default_resolvers,
///   Some("/opt/pondline/priv/web-roots.pem"),
/// )
/// // -> Ok(Config(..))
/// ```
pub fn new(
  sidecar: fn() -> Result(tor.Tor, Nil),
  clock: fn() -> Instant,
  exit_streams: tor.ExitStreams,
  resolvers: List(String),
  web_roots: Option(String),
) -> Result(Config, ConfigError) {
  use resolvers <- result.map(parse_resolvers(resolvers))

  Config(
    trust: production_trust(clock),
    dialer: dial.over_tor(sidecar),
    exit_streams:,
    resolvers:,
    web_roots:,
    random: primitives.random_bytes,
    timer: timer.WallClock,
  )
}

/// Checks the certificate file that a configuration names, if it names one,
/// so that a command can refuse to save a bad one. The daemon does not
/// check it when it starts. A lookup reads the file again, and only if the
/// web origin is allowed and needed.
///
/// ## Examples
///
/// ```gleam
/// resolver.check_web_roots(config)
/// // -> Error(RootsUnreadable)
/// ```
pub fn check_web_roots(config: Config) -> Result(Nil, ConfigError) {
  case config.web_roots {
    None -> Ok(Nil)
    Some(file) ->
      read_roots(file)
      |> result.replace(Nil)
      |> result.map_error(BadWebRoots)
  }
}

/// Reads the configured resolvers. Each must be a host an exit accepts, and
/// there must be at least one.
fn parse_resolvers(texts: List(String)) -> Result(Resolvers, ConfigError) {
  let indexed = list.index_map(texts, fn(text, position) { #(text, position) })
  use hosts <- result.try(
    list.try_map(indexed, fn(entry) {
      exit.parse_host(entry.0) |> result.replace_error(BadResolver(entry.1))
    }),
  )

  // Only a list with a first resolver makes a configuration.
  case hosts {
    [first, ..rest] -> Ok(Resolvers(first:, rest:))
    [] -> Error(NoResolvers)
  }
}

/// What production verifies chains against: OpenSSL, the anchors the
/// release ships, and the given clock.
///
/// ## Examples
///
/// ```gleam
/// resolver.production_trust(config.system_clock())
/// // -> Trust(..)
/// ```
pub fn production_trust(clock: fn() -> Instant) -> Trust {
  Trust(verifier: dnssec_verifier.new(), anchors: anchors.root(), clock:)
}

// ------------------------------------------------------------------ lookups

/// Resolves a name over the network. It blocks the calling process for at
/// most `lookup_ms` on the configured timers. `policy` is the operator's
/// choice for this request alone. It decides whether the web origin may be
/// contacted, and nothing else does.
///
/// On return, the worker that did the lookup has exited and every DNS
/// stream it opened is closed. If the calling process dies first, the
/// lookup is cancelled.
///
/// ## Examples
///
/// ```gleam
/// resolver.resolve(config, name, resolver.DnssecOnly)
/// // -> Ok(Dnssec(record, FromResolver))
/// ```
pub fn resolve(
  config: Config,
  name: Name,
  policy: OriginPolicy,
) -> Result(Resolution, ResolveError) {
  use <- bool.guard(
    config.exit_streams == tor.ExitStreamsRefused,
    Error(ExitStreamsOff),
  )

  // The lookup's own result is what its work returned. Only a run that was
  // lost has another.
  case bounded(config, lookup_ms, fn() { Ok(look_up(config, name, policy)) }) {
    Ok(outcome) -> outcome
    Error(Gone(OutOfTime)) -> Error(LookupTimedOut)
    Error(Gone(Crashed)) | Error(Returned(Nil)) -> Error(LookupCrashed)
  }
}

/// What a resolution found, for `name_record.check_pin`. The variant alone
/// decides who vouched. A chain counts as DNSSEC wherever it came from, and
/// a document never does. `name` is the one that was resolved.
///
/// ## Examples
///
/// ```gleam
/// resolver.finding(name, Dnssec(record, FromOrigin))
/// // -> Finding(name, record, DnssecVouched)
/// ```
pub fn finding(name: Name, resolution: Resolution) -> Finding {
  case resolution {
    Dnssec(record:, source: _) ->
      Finding(name:, record:, vouched_by: DnssecVouched)
    WebOrigin(without: _, record:) ->
      Finding(name:, record:, vouched_by: WebOriginVouched)
  }
}

/// Verifies a chain the operator supplied for a name, exactly as one from a
/// resolver is verified. It can open no stream, because `Trust` has nothing
/// to open one with. A chain that fails therefore cannot lead to a lookup
/// or a fallback.
///
/// The chain is the records alone, without the two-byte lifetime that
/// RFC 9102 puts before them in its TLS extension.
///
/// ## Examples
///
/// ```gleam
/// resolver.from_chain(config.trust, name, bytes)
/// // -> Ok(Dnssec(record, FromOperator))
/// ```
pub fn from_chain(
  trust: Trust,
  name: Name,
  supplied: BitArray,
) -> Result(Resolution, ResolveError) {
  case judge(trust, name, supplied) {
    Vouched(record:) -> Ok(Dnssec(record:, source: FromOperator))
    Unusable(error:) -> Error(SignedRecordUnusable(FromOperator, error))
    Unverified(error:) -> Error(SuppliedChainRefused(error:))
  }
}

/// Runs the two paths in order. This is the only call of `ask_origin`, so
/// the policy is applied before anything of the web path is prepared.
fn look_up(
  config: Config,
  name: Name,
  policy: OriginPolicy,
) -> Result(Resolution, ResolveError) {
  let resolvers = [config.resolvers.first, ..config.resolvers.rest]

  // The resolvers' failures are kept whatever the policy decides. They may
  // be what shows that this machine's clock is wrong.
  case ask_resolvers(config, name, resolvers, []), policy {
    Settled(outcome:), DnssecOnly | Settled(outcome:), WebOriginAllowed ->
      outcome
    Unsettled(reason: dns), DnssecOnly -> Error(FallbackNotAllowed(dns:))
    Unsettled(reason: dns), WebOriginAllowed -> ask_origin(config, name, dns)
  }
}

/// Verifies a chain and reads its record. Every chain goes through here, so
/// one from a resolver, one from the origin and one from the operator are
/// judged by the same rules at the same clock.
fn judge(trust: Trust, name: Name, bytes: BitArray) -> Verdict {
  let verified =
    chain.verify(
      trust.verifier,
      trust.anchors,
      bytes,
      name_record.owner_name(name),
      trust.clock(),
    )

  // The record is read only from a chain that verified. From here on, even
  // an error is the zone's own answer.
  case verified {
    Error(error) -> Unverified(error:)
    Ok(strings) ->
      case name_record.from_txt_strings(strings) {
        Ok(record) -> Vouched(record:)
        Error(error) -> Unusable(error:)
      }
  }
}

/// What a verdict means for a lookup. A verified chain settles it, and an
/// unverified one leaves it unsettled.
fn settle(verdict: Verdict, source: ChainSource) -> Progress(ChainError) {
  case verdict {
    Vouched(record:) -> Settled(Ok(Dnssec(record:, source:)))
    Unusable(error:) -> Settled(Error(SignedRecordUnusable(source:, error:)))
    Unverified(error:) -> Unsettled(error)
  }
}

// ----------------------------------------------------------------- DNS path

/// Asks each resolver in turn until one gives a chain that verifies.
/// `failures` holds the resolvers that did not, newest first. They are
/// returned in the order they were asked if none does.
fn ask_resolvers(
  config: Config,
  name: Name,
  resolvers: List(ExitHost),
  failures: List(ResolverFailure),
) -> Progress(List(ResolverFailure)) {
  case resolvers {
    [] -> Unsettled(list.reverse(failures))
    [resolver, ..rest] ->
      case ask_resolver(config, name, resolver) {
        Settled(outcome:) -> Settled(outcome)
        Unsettled(reason: failure) ->
          ask_resolvers(config, name, rest, [failure, ..failures])
      }
  }
}

/// Runs one resolver's conversation and judges its chain, all within
/// `dns_attempt_ms`. The verifier's work therefore counts against the
/// resolver that caused it.
fn ask_resolver(
  config: Config,
  name: Name,
  resolver: ExitHost,
) -> Progress(ResolverFailure) {
  let work = fn() {
    // A parsed name's owner name always fits the DNS grammar, which is
    // stricter than this parser. The error is the verifier's own.
    use owner <- result.try(
      wire.parse_name(name_record.owner_name(name))
      |> result.replace_error(ChainRefused(chain.InvalidName)),
    )
    use bytes <- result.map(
      dns.fetch_chain(
        config.dialer,
        resolver,
        owner,
        config.random,
        dns_attempt_ms,
      )
      |> result.map_error(NoChainFetched),
    )

    judge(config.trust, name, bytes)
  }

  // Only a verdict can settle the name. Every other ending is this
  // resolver's failure, and the next one is asked.
  case bounded(config, dns_attempt_ms, work) {
    Ok(verdict) ->
      case settle(verdict, FromResolver) {
        Settled(outcome:) -> Settled(outcome)
        Unsettled(reason: error) -> Unsettled(ChainRefused(error))
      }
    Error(Returned(failure)) -> Unsettled(failure)
    Error(Gone(OutOfTime)) -> Unsettled(ResolverTimedOut)
    Error(Gone(Crashed)) -> Unsettled(ResolverCrashed)
  }
}

// ----------------------------------------------------------------- web path

/// Asks the web origin, after every resolver has failed and when the policy
/// allows it: its `.dnssec` file first, and its document only if that did not settle the name.
fn ask_origin(
  config: Config,
  name: Name,
  dns: List(ResolverFailure),
) -> Result(Resolution, ResolveError) {
  use origin <- result.try(
    prepare_origin(config, name)
    |> result.map_error(NotResolved(dns, _)),
  )

  // The document is not fetched when the chain settles the name, so the two
  // are never compared.
  case ask_origin_chain(config, name, origin) {
    Settled(outcome:) -> outcome
    Unsettled(reason: failure) -> ask_document(config, origin, dns, failure)
  }
}

/// Fetches the origin's chain file and judges it. A missing file and an
/// unverified chain both leave the name unsettled.
fn ask_origin_chain(
  config: Config,
  name: Name,
  origin: Origin,
) -> Progress(OriginChainFailure) {
  let path = origin.path <> chain_suffix

  // The origin is only where the chain was found. Its certificate has no
  // part in what the chain proves.
  case fetch(config, origin, path, limits.max_dnssec_chain_bytes) {
    Error(failure) -> Unsettled(ChainNotFetched(failure))
    Ok(bytes) ->
      case settle(judge(config.trust, name, bytes), FromOrigin) {
        Settled(outcome:) -> Settled(outcome)
        Unsettled(reason: error) -> Unsettled(OriginChainRefused(error))
      }
  }
}

/// Fetches the document. This is the only function that makes a
/// `WebOrigin`, and it needs the reasons there was no chain to make one.
fn ask_document(
  config: Config,
  origin: Origin,
  dns: List(ResolverFailure),
  failure: OriginChainFailure,
) -> Result(Resolution, ResolveError) {
  use body <- result.try(
    fetch(config, origin, origin.path, limits.max_well_known_bytes)
    |> result.map_error(fn(lost) {
      NotResolved(dns, DocumentNotFetched(failure, lost))
    }),
  )
  use record <- result.map(
    name_record.decode_well_known(body)
    |> result.map_error(fn(error) {
      NotResolved(dns, DocumentRefused(failure, error))
    }),
  )

  WebOrigin(without: NoChain(dns:, origin: failure), record:)
}

/// Finds everything the web path needs before it opens a stream: an origin
/// an exit accepts, and a trust store that is not empty. The file is read
/// here, when it is needed. `check_web_roots` read it when it was set, but
/// it may have changed since, and then only the web path fails.
///
/// A parsed name's domain is never an address. `tor/exit/tls` would refuse
/// one anyway.
fn prepare_origin(config: Config, name: Name) -> Result(Origin, OriginFailure) {
  let #(domain, path) = split_url(name)
  use host <- result.try(
    exit.parse_host(domain) |> result.replace_error(NotAnOrigin),
  )

  // There is no default file, so a configuration without one stops here.
  use file <- result.try(option.to_result(config.web_roots, NoRootsConfigured))
  use roots <- result.map(read_roots(file))

  Origin(host:, path:, roots:)
}

/// Reads a certificate file.
fn read_roots(file: String) -> Result(TrustStore, OriginFailure) {
  use pem <- result.try(
    simplifile.read_bits(file) |> result.replace_error(RootsUnreadable),
  )

  tls.trust_store(pem) |> result.map_error(RootsRefused)
}

/// One bounded fetch from the origin.
fn fetch(
  config: Config,
  origin: Origin,
  path: String,
  max_body: Int,
) -> Result(BitArray, FetchFailure) {
  let work = fn() {
    web.fetch(
      config.dialer,
      origin.host,
      origin.roots,
      path,
      max_body,
      web_fetch_ms,
    )
  }

  bounded(config, web_fetch_ms, work)
  |> result.map_error(fn(ending) {
    case ending {
      Returned(error) -> FetchFailed(error)
      Gone(OutOfTime) -> FetchTimedOut
      Gone(Crashed) -> FetchCrashed
    }
  })
}

/// The domain and the path of a name's well-known URL. Both come from
/// `name_record.well_known_url`, so there is one definition of where the
/// document is. A parsed name has no slash in it, so the first one after the
/// scheme ends the domain. The fallback is unreachable, and it has an empty
/// domain, which `exit.parse_host` refuses.
fn split_url(name: Name) -> #(String, String) {
  // The scheme is the same for every name.
  let rest = case name_record.well_known_url(name) {
    "https://" <> rest -> rest
    _ -> ""
  }

  // The slash is cut off with the domain and belongs to the path.
  case string.split_once(rest, "/") {
    Ok(#(domain, path)) -> #(domain, "/" <> path)
    Error(Nil) -> #("", "")
  }
}

// -------------------------------------------------------------- bounded work

/// How a bounded run failed: its work returned an error, or it ended
/// without one.
type Ending(error) {
  Returned(error: error)
  Gone(reason: Lost)
}

/// Runs work in a process of its own for at most `within` milliseconds on
/// the configured timers. When this returns, that process has exited, so the
/// streams it owned are closed or closing.
fn bounded(
  config: Config,
  within: Int,
  work: fn() -> Result(value, error),
) -> Result(value, Ending(error)) {
  let outcomes =
    weft.new([work])
    |> weft.deadline(within)
    |> weft.with_timer_source(config.timer)
    |> weft.start

  // One task has one outcome. The two managed-task outcomes cannot occur,
  // because this task has no owner to publish.
  case outcomes {
    [weft.Completed(value:, ..)] -> Ok(value)
    [weft.Failed(error:, ..)] -> Error(Returned(error))
    [weft.Abandoned(..)] | [weft.NeverStarted(..)] -> Error(Gone(OutOfTime))
    [weft.Crashed(..)]
    | [weft.DrainProofLost(..)]
    | [weft.CancellationUnconfirmed(..)]
    | []
    | [_, _, ..] -> Error(Gone(Crashed))
  }
}
