//// Every row of the resolver's decision table, with the exact calls each
//// one makes, and what happens when time runs out or a process dies.
////
//// The peers are scripted (`resolver_support`). The DNS client, the chain
//// assembly, the chain verifier, the HTTP parser and the record decoder are
//// the real ones.

import core/dns/assembly
import core/dns/message
import core/dnssec/anchors
import core/dnssec/chain
import core/dnssec/wire
import core/http1
import core/limits
import core/name_record
import core/time.{Instant}
import daemon/resolver.{
  BadResolver, ChainNotFetched, ChainRefused, Dnssec, DnssecOnly,
  DocumentNotFetched, DocumentRefused, ExitStreamsOff, FallbackNotAllowed,
  FetchCrashed, FetchFailed, FetchTimedOut, FromOperator, FromOrigin,
  FromResolver, LookupCrashed, LookupTimedOut, NoChain, NoChainFetched,
  NoResolvers, NoRootsConfigured, NotAnOrigin, NotResolved, OriginChainRefused,
  ResolverCrashed, ResolverTimedOut, Resolvers, RootsRefused, RootsUnreadable,
  SignedRecordUnusable, SuppliedChainRefused, WebOrigin, WebOriginAllowed,
}
import daemon/resolver/dial.{NoSidecar}
import daemon/resolver/dns
import daemon/resolver/web
import daemon/resolver_support.{
  Answers, Close, Crashes, Fails, Get, Hangs, OpenDns, OpenWeb, Query, Refuses,
  Responds, Says, Sends, Stalled, Stalls, Trickles, Unreachable,
} as support
import gleam/erlang/process
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import simplifile
import tor
import tor/exit
import tor/exit/tls
import tor/stream
import weft/timer

const first = "1.1.1.1"

const second = "9.9.9.9"

/// A good zone, whose record has key hash 1.
fn good() -> support.Resolver {
  Answers(support.zone_with([support.line(1)]))
}

/// A failure to reach a resolver, and what it is reported as.
fn down() -> support.Resolver {
  Unreachable(NoSidecar)
}

fn down_failure() -> resolver.ResolverFailure {
  NoChainFetched(dns.DialFailed(NoSidecar))
}

fn both_down() -> List(resolver.ResolverFailure) {
  [down_failure(), down_failure()]
}

/// The calls of a lookup in which neither resolver can be dialled.
fn both_opened() -> List(support.Call) {
  [OpenDns(first), OpenDns(second)]
}

/// A document with key hash 2, so a record tells which source it is from.
fn document() -> support.Reply {
  support.ok(<<support.line(2):utf8, "\n":utf8>>)
}

// ---------------------------------------------------------------- DNS path

pub fn the_first_resolver_settles_the_name_test() {
  let #(config, log) =
    support.config(
      good(),
      good(),
      support.origin(
        support.ok(support.chain_with([support.line(3)])),
        document(),
      ),
    )

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Ok(Dnssec(support.record(1), FromResolver))
  assert support.calls(log) == support.whole_walk(first)
}

/// A response that arrives one byte at a time is the same response.
pub fn a_trickling_resolver_is_still_read_test() {
  let records = support.zone_with([support.line(1)])
  let #(config, log) =
    support.config(Trickles(records), down(), support.empty_origin())

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Ok(Dnssec(support.record(1), FromResolver))
  assert support.calls(log) == support.whole_walk(first)
}

/// Other TXT records at the name belong to something else.
pub fn other_strings_at_the_name_are_ignored_test() {
  let strings = ["v=spf1 -all", support.line(1), "pond"]
  let #(config, _) =
    support.config(
      Answers(support.zone_with(strings)),
      down(),
      support.empty_origin(),
    )

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Ok(Dnssec(support.record(1), FromResolver))
}

/// Everything a resolver can do short of a chain that verifies, with the
/// failure each is reported as and the calls it makes.
fn resolver_failures() -> List(
  #(support.Resolver, resolver.ResolverFailure, List(support.Call)),
) {
  let records = support.zone_with([support.line(1)])
  let at_text = fn(reason) {
    NoChainFetched(dns.Stopped(assembly.Stop(message.Text, reason)))
  }
  let refused = fn(error) { at_text(assembly.ResponseRefused(error)) }
  let code = fn(flags) { Says(support.respond(_, flags, records)) }
  let unsigned =
    list.filter(records, fn(record) { wire.rdata_type(record.data) != 46 })
  let without_delegation =
    list.filter(records, fn(record) { wire.rdata_type(record.data) != 43 })
  let assert Ok(text) = list.first(records)
  let alias = wire.Record(..text, data: wire.Alias(5, <<0>>))
  let expired = support.zone_at([support.line(1)], support.now - 100_000)
  let once = support.one_query(first)
  let walk = support.whole_walk(first)

  [
    #(down(), down_failure(), [OpenDns(first)]),
    #(
      Fails(stream.Closed),
      NoChainFetched(dns.StreamFailed(stream.Closed)),
      once,
    ),
    #(
      Fails(stream.Timeout),
      NoChainFetched(dns.StreamFailed(stream.Timeout)),
      once,
    ),

    // Response codes. None is proof, NXDOMAIN included.
    #(code(0x8183), refused(message.ServerAnswered(message.NoSuchName)), once),
    #(code(0x8182), refused(message.ServerAnswered(message.ServerFailed)), once),
    #(code(0x8185), refused(message.ServerAnswered(message.QueryRefused)), once),

    // Answers that are not what was asked for.
    #(Answers([]), at_text(assembly.NoRecords), once),
    #(Answers(unsigned), at_text(assembly.Unsigned), once),
    #(Answers([alias]), refused(message.AliasRefused), once),
    #(Says(echoed_header), refused(message.NotAResponse), once),
    #(
      Says(fn(_) { <<0xff, 0xff>> }),
      NoChainFetched(dns.FramingRefused(message.MessageTooLarge)),
      once,
    ),
    #(
      Says(fn(query) { <<support.respond(query, 0x8180, records):bits, 0>> }),
      NoChainFetched(dns.FramingRefused(message.UnexpectedBytes)),
      once,
    ),

    // A zone its parent does not sign for ends at the DS RRset.
    #(
      Answers(without_delegation),
      NoChainFetched(
        dns.Stopped(assembly.Stop(message.Delegation, assembly.NoRecords)),
      ),
      [
        OpenDns(first),
        Query(16, support.owner),
        Query(48, "example.com"),
        Query(43, "example.com"),
        Close,
      ],
    ),

    // Whole chains that do not verify.
    #(
      Answers(support.tampered(records)),
      ChainRefused(chain.Rejected(chain.Answer, chain.BadSignature)),
      walk,
    ),
    #(Answers(expired), expired_failure(expired), walk),
  ]
}

/// A header with the query's own id and nothing else set, so that only the
/// response bit is wrong.
fn echoed_header(query: BitArray) -> BitArray {
  let assert <<_:size(16), id:size(16), _:bytes>> = query
  <<0, 12, id:size(16), 0:size(80)>>
}

/// What the verifier says of a zone whose signatures have all expired.
/// Which RRset it names is its own choice, so this asks it.
fn expired_failure(records: List(wire.Record)) -> resolver.ResolverFailure {
  let trust = support.trust()
  let assert Error(error) =
    chain.verify(
      trust.verifier,
      trust.anchors,
      wire.encode(records),
      support.owner,
      Instant(support.now),
    )

  ChainRefused(error)
}

/// Whatever the first resolver does wrong, the second is asked next, and
/// the web origin is not asked at all.
pub fn every_resolver_failure_moves_to_the_next_resolver_test() {
  list.each(resolver_failures(), fn(row) {
    let #(behaviour, _, made) = row
    let #(config, log) =
      support.config(
        behaviour,
        good(),
        support.origin(support.not_found(), document()),
      )

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Ok(Dnssec(support.record(1), FromResolver))
    assert support.calls(log) == list.append(made, support.whole_walk(second))
  })
}

/// With the other resolver down, each failure falls back to the web origin.
/// The result says `WebOrigin`, and it carries the failure exactly.
pub fn every_resolver_failure_can_end_at_the_web_origin_test() {
  list.each(resolver_failures(), fn(row) {
    let #(behaviour, failure, made) = row
    let #(config, log) =
      support.config(
        behaviour,
        down(),
        support.origin(support.not_found(), document()),
      )

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Ok(WebOrigin(
        NoChain(
          [failure, down_failure()],
          ChainNotFetched(FetchFailed(web.NotOk(404))),
        ),
        support.record(2),
      ))
    assert support.calls(log)
      == list.flatten([
        made,
        [OpenDns(second)],
        support.one_get(support.document_path <> ".dnssec"),
        support.one_get(support.document_path),
      ])
  })
}

/// The TXT RRsets that verify and hold no usable record, and why.
fn unusable_sets() -> List(#(List(String), name_record.RecordError)) {
  [
    #(["v=spf1 -all"], name_record.NoRecord),
    #([support.line(1), support.line(2)], name_record.MultipleRecords),
    #(["pondline:v=1;mb=x"], name_record.MissingKey),
    #(["pondline:v=2"], name_record.UnknownVersion),
    #(["pondline:"], name_record.UnknownVersion),
    #([support.line(1) <> ";"], name_record.Malformed),
  ]
}

/// A chain that verifies is the zone's answer even when it is no use. The
/// other resolver and the web origin would both give a good record, and
/// neither is asked.
pub fn a_verified_unusable_record_is_final_test() {
  list.each(unusable_sets(), fn(entry) {
    let #(strings, error) = entry
    let #(config, log) =
      support.config(
        Answers(support.zone_with(strings)),
        good(),
        support.origin(
          support.ok(support.chain_with([support.line(3)])),
          document(),
        ),
      )

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Error(SignedRecordUnusable(FromResolver, error))
    assert support.calls(log) == support.whole_walk(first)
  })
}

// ------------------------------------------------------------- DNSSEC only

@external(erlang, "daemon_trace_ffi", "files_read_during")
fn files_read_during(run: fn() -> a) -> List(String)

/// An origin that would resolve the name at once, by its chain or by its
/// document, and a certificate file that is good.
fn willing_origin() -> fn(String) -> support.Reply {
  support.origin(support.ok(support.chain_with([support.line(3)])), document())
}

/// With DNSSEC alone, every failure of a resolver ends the lookup with each
/// resolver's failure. The origin is never contacted, not even for its
/// chain, which would have settled the name.
pub fn dnssec_only_never_contacts_the_origin_test() {
  list.each(resolver_failures(), fn(row) {
    let #(behaviour, failure, made) = row
    let #(config, log) = support.config(behaviour, down(), willing_origin())

    assert resolver.resolve(config, support.name(), DnssecOnly)
      == Error(FallbackNotAllowed([failure, down_failure()]))
    assert support.calls(log) == list.append(made, [OpenDns(second)])
  })
}

/// An expired chain from every resolver stays visible, in order, because it
/// is what shows that this machine's clock may be wrong.
pub fn dnssec_only_reports_expired_signatures_test() {
  let late = support.zone_at([support.line(1)], support.now - 100_000)
  let early = support.zone_at([support.line(1)], support.now + 100_000)
  let #(config, log) =
    support.config(Answers(late), Answers(early), willing_origin())

  let assert Error(FallbackNotAllowed([
    ChainRefused(chain.Rejected(_, chain.Expired)),
    ChainRefused(chain.Rejected(_, chain.NotYetValid)),
  ])) = resolver.resolve(config, support.name(), DnssecOnly)
  assert support.calls(log)
    == list.append(support.whole_walk(first), support.whole_walk(second))
}

/// The policy changes nothing when DNSSEC settles the name, whichever
/// resolver does it and whether or not the record is usable.
pub fn dnssec_only_accepts_what_dnssec_settles_test() {
  let #(config, _) = support.config(down(), good(), willing_origin())
  assert resolver.resolve(config, support.name(), DnssecOnly)
    == Ok(Dnssec(support.record(1), FromResolver))

  list.each(unusable_sets(), fn(entry) {
    let #(strings, error) = entry
    let #(config, log) =
      support.config(
        Answers(support.zone_with(strings)),
        good(),
        willing_origin(),
      )

    assert resolver.resolve(config, support.name(), DnssecOnly)
      == Error(SignedRecordUnusable(FromResolver, error))
    assert support.calls(log) == support.whole_walk(first)
  })
}

/// With DNSSEC alone the certificate file is not read, even when its result
/// would not matter. With the fallback allowed it is read, which shows that
/// the trace would have seen it, and only after the resolvers fail.
pub fn the_certificate_file_is_read_only_for_the_fallback_test() {
  let reads = fn(resolver_one, policy) {
    let #(config, _) = support.config(resolver_one, down(), willing_origin())
    files_read_during(fn() { resolver.resolve(config, support.name(), policy) })
    |> list.filter(string.ends_with(_, support.roots_file))
  }

  assert reads(down(), DnssecOnly) == []
  assert reads(good(), DnssecOnly) == []
  assert reads(good(), WebOriginAllowed) == []
  assert reads(down(), WebOriginAllowed) != []
}

/// A file that is missing or not configured makes no difference under
/// DNSSEC alone. The error is about the resolvers, and not about a file that
/// was not needed.
pub fn dnssec_only_ignores_the_certificate_file_test() {
  list.each([None, Some("test/daemon/fixtures/absent.pem")], fn(web_roots) {
    let #(config, _) = support.config(down(), down(), willing_origin())
    let config = resolver.Config(..config, web_roots:)

    assert resolver.resolve(config, support.name(), DnssecOnly)
      == Error(FallbackNotAllowed(both_down()))
  })
}

/// Permission is for one lookup. The same configuration allows the fallback
/// for one and not for the next.
pub fn permission_is_for_one_lookup_test() {
  let #(config, log) = support.config(down(), down(), willing_origin())
  let resolve = resolver.resolve(config, support.name(), _)

  assert resolve(WebOriginAllowed) == Ok(Dnssec(support.record(3), FromOrigin))
  assert list.contains(support.calls(log), OpenWeb("example.com"))

  assert resolve(DnssecOnly) == Error(FallbackNotAllowed(both_down()))
  assert support.calls(log) == both_opened()
}

/// A single resolver is enough for a configuration, and the rule holds
/// for it.
pub fn dnssec_only_holds_with_one_resolver_test() {
  let #(config, log) = support.config(down(), good(), willing_origin())
  let Resolvers(first: only, rest: _) = config.resolvers
  let config =
    resolver.Config(..config, resolvers: Resolvers(first: only, rest: []))

  assert resolver.resolve(config, support.name(), DnssecOnly)
    == Error(FallbackNotAllowed([down_failure()]))
  assert support.calls(log) == [OpenDns(first)]
}

// ---------------------------------------------------------------- findings

/// Who vouched for a finding follows from the variant alone. Every source
/// of a chain is DNSSEC, the origin's `.dnssec` file included, and only a
/// document is the web origin's.
pub fn a_finding_says_who_vouched_test() {
  let record = support.record(1)
  let found = fn(resolution) { resolver.finding(support.name(), resolution) }

  list.each([FromResolver, FromOrigin, FromOperator], fn(source) {
    assert found(Dnssec(record, source))
      == name_record.Finding(support.name(), record, name_record.DnssecVouched)
  })

  let without =
    NoChain(both_down(), ChainNotFetched(FetchFailed(web.NotOk(404))))
  assert found(WebOrigin(without, record))
    == name_record.Finding(support.name(), record, name_record.WebOriginVouched)
}

// ---------------------------------------------------------------- web path

/// The origin's chain verifies and its document says something else. The
/// record is the chain's, it is vouched for by DNSSEC, and the document is
/// not fetched.
pub fn a_verified_origin_chain_outranks_the_document_test() {
  let chain = support.ok(support.chain_with([support.line(3)]))
  let #(config, log) =
    support.config(down(), down(), support.origin(chain, document()))

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Ok(Dnssec(support.record(3), FromOrigin))
  assert support.calls(log)
    == list.append(
      both_opened(),
      support.one_get(support.document_path <> ".dnssec"),
    )
}

/// The rule for an unusable record holds for the origin's chain too.
pub fn a_verified_unusable_origin_chain_is_final_test() {
  list.each(unusable_sets(), fn(entry) {
    let #(strings, error) = entry
    let chain = support.ok(support.chain_with(strings))
    let #(config, log) =
      support.config(down(), down(), support.origin(chain, document()))

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Error(SignedRecordUnusable(FromOrigin, error))
    assert support.calls(log)
      == list.append(
        both_opened(),
        support.one_get(support.document_path <> ".dnssec"),
      )
  })
}

/// Chain files that give no verified chain. Each leaves the document alone
/// to vouch for the name, and none is ever reported as DNSSEC.
pub fn an_unverified_origin_chain_falls_back_to_the_document_test() {
  let records = support.zone_with([support.line(3)])
  let too_big = limits.max_dnssec_chain_bytes + 1
  let cases = [
    #(
      support.ok(wire.encode(support.tampered(records))),
      OriginChainRefused(chain.Rejected(chain.Answer, chain.BadSignature)),
    ),
    #(
      support.ok(<<>>),
      OriginChainRefused(chain.MissingRecordSet(chain.Answer)),
    ),
    #(
      support.ok(<<0xc0, 0>>),
      OriginChainRefused(chain.Malformed(wire.NameCompressed)),
    ),
    #(support.not_found(), ChainNotFetched(FetchFailed(web.NotOk(404)))),
    #(
      support.ok(<<0:size({ too_big * 8 })>>),
      ChainNotFetched(FetchFailed(web.HttpRefused(http1.BodyTooLarge))),
    ),
    #(
      Sends(<<"HTTP/1.0 200 OK\r\n\r\n":utf8>>),
      ChainNotFetched(FetchFailed(web.HttpRefused(http1.StatusLineMalformed))),
    ),
  ]

  list.each(cases, fn(entry) {
    let #(chain, failure) = entry
    let #(config, log) =
      support.config(down(), down(), support.origin(chain, document()))

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Ok(WebOrigin(NoChain(both_down(), failure), support.record(2)))
    assert support.calls(log)
      == list.flatten([
        both_opened(),
        support.one_get(support.document_path <> ".dnssec"),
        support.one_get(support.document_path),
      ])
  })
}

/// Responses that give no document. None is followed anywhere: each case
/// makes the same two requests and opens nothing else.
pub fn a_document_that_cannot_be_used_ends_the_lookup_test() {
  let absent = ChainNotFetched(FetchFailed(web.NotOk(404)))
  let not_fetched = fn(error) { DocumentNotFetched(absent, FetchFailed(error)) }
  let refused = fn(error) { not_fetched(web.HttpRefused(error)) }
  let elsewhere = "Location: https://other.example/record\r\n"
  let body = <<support.line(2):utf8>>
  let big = limits.max_well_known_bytes + 1
  let head = fn(lines) {
    Sends(<<"HTTP/1.1 200 OK\r\n":utf8, lines:utf8, "\r\n":utf8, body:bits>>)
  }

  let cases = [
    // A redirect is a status like any other, even with a good body.
    #(Responds(301, elsewhere, body), not_fetched(web.NotOk(301))),
    #(Responds(302, elsewhere, body), not_fetched(web.NotOk(302))),
    #(Responds(307, elsewhere, body), not_fetched(web.NotOk(307))),
    #(Responds(308, elsewhere, body), not_fetched(web.NotOk(308))),

    // So is every other success.
    #(Responds(201, "", body), not_fetched(web.NotOk(201))),
    #(Responds(206, "", body), not_fetched(web.NotOk(206))),
    #(Responds(404, "", body), not_fetched(web.NotOk(404))),
    #(Responds(500, "", body), not_fetched(web.NotOk(500))),

    // A body that is too large, or not framed by one length.
    #(support.ok(<<0:size({ big * 8 })>>), refused(http1.BodyTooLarge)),
    #(head(""), refused(http1.ContentLengthMissing)),
    #(
      head("Transfer-Encoding: chunked\r\n"),
      refused(http1.TransferEncodingRefused),
    ),
    #(
      head("X: " <> string.repeat("a", http1.max_header_bytes) <> "\r\n"),
      refused(http1.HeaderBlockTooLarge),
    ),
    #(
      head(string.repeat("X: a\r\n", http1.max_header_lines + 1)),
      refused(http1.TooManyHeaderLines),
    ),

    // A body that is not a record.
    #(support.ok(<<>>), DocumentRefused(absent, name_record.NotARecord)),
    #(
      support.ok(<<"<html></html>":utf8>>),
      DocumentRefused(absent, name_record.NotARecord),
    ),
    #(
      support.ok(<<body:bits, "\n\n":utf8>>),
      DocumentRefused(absent, name_record.Malformed),
    ),
  ]

  list.each(cases, fn(entry) {
    let #(reply, failure) = entry
    let #(config, log) =
      support.config(down(), down(), support.origin(support.not_found(), reply))

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Error(NotResolved(both_down(), failure))
    assert support.calls(log)
      == list.flatten([
        both_opened(),
        support.one_get(support.document_path <> ".dnssec"),
        support.one_get(support.document_path),
      ])
  })
}

/// An origin whose certificate is refused gives nothing, and each fetch
/// says why.
pub fn a_refused_certificate_ends_the_lookup_test() {
  let refusal = dial.TlsFailed(tls.HostnameMismatch)
  let #(config, log) =
    support.config(down(), down(), fn(_) { Refuses(refusal) })
  let failure = FetchFailed(web.DialFailed(refusal))

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(NotResolved(
      both_down(),
      DocumentNotFetched(ChainNotFetched(failure), failure),
    ))
  assert support.calls(log)
    == list.append(both_opened(), [
      OpenWeb("example.com"),
      OpenWeb("example.com"),
    ])
}

/// Every byte of a request. It names the path and the host, and nothing
/// about this client.
pub fn a_request_has_exactly_these_bytes_test() {
  let sent = process.new_subject()
  let opened = process.new_subject()
  let dialer =
    dial.Dialer(dns: fn(_, _) { Error(NoSidecar) }, web: fn(host, _, timeout) {
      process.send(opened, #(exit.host_text(host), timeout))
      Ok(
        dial.Stream(
          send: fn(bytes) {
            process.send(sent, bytes)
            Ok(Nil)
          },
          receive: fn(_) { Ok(support.http(200, "", <<"body":utf8>>)) },
          close: fn() { Nil },
        ),
      )
    })
  let assert Ok(host) = exit.parse_host("example.com")
  let assert Ok(pem) = simplifile.read_bits(support.roots_file)
  let assert Ok(roots) = tls.trust_store(pem)

  assert web.fetch(dialer, host, roots, "/a/b", 4, 1234) == Ok(<<"body":utf8>>)
  assert process.receive(opened, 0) == Ok(#("example.com", 1234))
  assert process.receive(sent, 0)
    == Ok(<<
      "GET /a/b HTTP/1.1\r\n":utf8,
      "Host: example.com\r\n":utf8,
      "Accept-Encoding: identity\r\n":utf8,
      "Connection: close\r\n\r\n":utf8,
    >>)
  assert process.receive(sent, 0) == Error(Nil)
}

// ----------------------------------------------------- certificates and names

/// Without a certificate file the web path opens nothing and says so.
pub fn no_certificate_file_is_its_own_error_test() {
  let #(config, log) =
    support.config(
      down(),
      down(),
      support.origin(support.not_found(), document()),
    )
  let config = resolver.Config(..config, web_roots: None)

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(NotResolved(both_down(), NoRootsConfigured))
  assert support.calls(log) == both_opened()
}

/// A missing, empty or broken file opens nothing. The host's own
/// certificates never stand in for it.
pub fn a_bad_certificate_file_opens_nothing_test() {
  let cases = [
    #("test/daemon/fixtures/absent.pem", RootsUnreadable),
    #("test/daemon/fixtures", RootsUnreadable),
    #("gleam.toml", RootsRefused(tls.NoCertificates)),
    #("/dev/null", RootsRefused(tls.NoCertificates)),
  ]

  list.each(cases, fn(entry) {
    let #(file, failure) = entry
    let #(config, log) =
      support.config(
        down(),
        down(),
        support.origin(support.not_found(), document()),
      )
    let config = resolver.Config(..config, web_roots: Some(file))

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Error(NotResolved(both_down(), failure))
    assert support.calls(log) == both_opened()
  })
}

/// The DNS path needs no certificate file, whatever is configured.
pub fn the_dns_path_needs_no_certificate_file_test() {
  list.each([None, Some("test/daemon/fixtures/absent.pem")], fn(web_roots) {
    let #(config, log) = support.config(good(), down(), support.empty_origin())
    let config = resolver.Config(..config, web_roots:)

    assert resolver.resolve(config, support.name(), WebOriginAllowed)
      == Ok(Dnssec(support.record(1), FromResolver))
    assert support.calls(log) == support.whole_walk(first)
  })
}

/// With exit streams off nothing is opened.
pub fn exit_streams_off_opens_nothing_test() {
  let #(config, log) = support.config(good(), good(), support.empty_origin())
  let config = resolver.Config(..config, exit_streams: tor.ExitStreamsRefused)

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(ExitStreamsOff)
  assert support.calls(log) == []
}

/// Only a name that ends in the label `onion` is an onion name.
pub fn a_domain_that_only_contains_onion_is_looked_up_test() {
  list.each(["agents@onion.example", "agents@notonion.com"], fn(text) {
    let #(config, log) = support.config(down(), down(), support.empty_origin())
    let assert Error(NotResolved(..)) =
      resolver.resolve(config, support.parsed(text), WebOriginAllowed)

    assert list.take(support.calls(log), 2) == both_opened()
  })
}

/// The name grammar allows a last label with digits and hyphens but no
/// letter. An exit does not accept one, so it is never fetched from.
pub fn a_domain_that_is_no_origin_is_not_fetched_test() {
  list.each(["agents@example.1-2", "agents@1.1.1.1-1"], fn(text) {
    let #(config, log) =
      support.config(
        down(),
        down(),
        support.origin(support.not_found(), document()),
      )

    assert resolver.resolve(config, support.parsed(text), WebOriginAllowed)
      == Error(NotResolved(both_down(), NotAnOrigin))
    assert support.calls(log) == both_opened()
  })
}

// ----------------------------------------------------------- supplied chains

/// A supplied chain is verified as one from a resolver is. `from_chain`
/// takes a `Trust`, which holds nothing that can open a stream.
pub fn a_supplied_chain_is_verified_test() {
  let bytes = support.chain_with([support.line(1)])

  assert resolver.from_chain(support.trust(), support.name(), bytes)
    == Ok(Dnssec(support.record(1), FromOperator))
}

pub fn a_supplied_chain_that_fails_is_refused_test() {
  let check = fn(name, bytes) {
    resolver.from_chain(support.trust(), name, bytes)
  }
  let records = support.zone_with([support.line(1)])
  let too_big = limits.max_dnssec_chain_bytes + 1

  assert check(support.name(), wire.encode(support.tampered(records)))
    == Error(
      SuppliedChainRefused(chain.Rejected(chain.Answer, chain.BadSignature)),
    )
  assert check(support.name(), <<0:size({ too_big * 8 })>>)
    == Error(SuppliedChainRefused(chain.Malformed(wire.TooLarge)))

  // A chain for another name does not vouch for this one.
  assert check(support.parsed("other@example.com"), wire.encode(records))
    == Error(SuppliedChainRefused(chain.MissingRecordSet(chain.Answer)))
}

/// The injected clock judges a supplied chain, on both sides of its window.
pub fn a_supplied_chain_is_judged_by_the_injected_clock_test() {
  let bytes = support.chain_with([support.line(1)])
  let at = fn(seconds) {
    let clock = fn() { Instant(seconds) }
    let trust = resolver.Trust(..support.trust(), clock:)
    resolver.from_chain(trust, support.name(), bytes)
  }

  let assert Ok(_) = at(support.now - 3600)
  let assert Ok(_) = at(support.now + 3600)
  let assert Error(SuppliedChainRefused(_)) = at(support.now - 3601)
  let assert Error(SuppliedChainRefused(_)) = at(support.now + 3601)
}

pub fn a_supplied_chain_with_an_unusable_record_is_refused_test() {
  list.each(unusable_sets(), fn(entry) {
    let #(strings, error) = entry

    assert resolver.from_chain(
        support.trust(),
        support.name(),
        support.chain_with(strings),
      )
      == Error(SignedRecordUnusable(FromOperator, error))
  })
}

/// Production trusts the release's anchors, so it refuses the test zone,
/// whose root is not the real one.
pub fn production_trust_refuses_the_test_zone_test() {
  let trust = resolver.production_trust(fn() { Instant(support.now) })
  let bytes = support.chain_with([support.line(1)])

  assert trust.anchors == anchors.root()
  let assert Error(SuppliedChainRefused(_)) =
    resolver.from_chain(trust, support.name(), bytes)
}

// ------------------------------------------------------------- configuration

pub fn the_defaults_are_the_ones_the_record_names_test() {
  let config =
    resolver.new(
      fn() { Error(Nil) },
      fn() { Instant(support.now) },
      tor.ExitStreamsAllowed,
      resolver.default_resolvers,
      None,
    )
  let assert Ok(config) = config
  let Resolvers(first: one, rest:) = config.resolvers

  assert list.map([one, ..rest], exit.host_text) == ["1.1.1.1", "9.9.9.9"]
  assert config.trust.anchors == anchors.root()
  assert config.timer == timer.WallClock
  assert config.web_roots == None
}

/// A configuration needs a resolver, and each one must be a host. The empty
/// list never means the defaults.
pub fn a_configuration_needs_resolvers_test() {
  let build = fn(resolvers) {
    resolver.new(
      fn() { Error(Nil) },
      fn() { Instant(support.now) },
      tor.ExitStreamsAllowed,
      resolvers,
      Some(support.roots_file),
    )
  }

  assert build([]) == Error(NoResolvers)
  assert build([""]) == Error(BadResolver(0))
  assert build(["1.1.1.1", "1.1.1.1:53"]) == Error(BadResolver(1))
  assert build(["1.1.1.1", "dns.example", "x.onion"]) == Error(BadResolver(2))

  let assert Ok(config) = build(["dns.example", "8.8.8.8"])
  let Resolvers(first: one, rest:) = config.resolvers
  assert list.map([one, ..rest], exit.host_text) == ["dns.example", "8.8.8.8"]
}

/// The production dialer with no sidecar opens nothing, and the failure
/// says so for each resolver.
pub fn without_a_sidecar_every_dial_fails_test() {
  let asked = process.new_subject()
  let sidecar = fn() {
    process.send(asked, Nil)
    Error(Nil)
  }
  let config =
    resolver.new(
      sidecar,
      fn() { Instant(support.now) },
      tor.ExitStreamsAllowed,
      resolver.default_resolvers,
      Some(support.roots_file),
    )
  let assert Ok(config) = config
  let failure = FetchFailed(web.DialFailed(NoSidecar))

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(NotResolved(
      both_down(),
      DocumentNotFetched(ChainNotFetched(failure), failure),
    ))

  // Two resolvers and two fetches each asked for the handle afresh.
  assert list.length(drain(asked)) == 4
}

fn drain(subject: process.Subject(a)) -> List(a) {
  case process.receive(subject, 0) {
    Ok(item) -> [item, ..drain(subject)]
    Error(Nil) -> []
  }
}

/// Every query's id is two fresh bytes from the injected source.
pub fn query_ids_come_from_the_injected_source_test() {
  let drawn = process.new_subject()
  let #(config, _) = support.config(good(), down(), support.empty_origin())
  let random = fn(count) {
    let bytes = <<0xabcd:size({ count * 8 })>>
    process.send(drawn, count)
    bytes
  }
  let ids = process.new_subject()
  let records = support.zone_with([support.line(1)])
  let watching =
    dial.Dialer(..config.dialer, dns: fn(_, _) {
      let replies = process.new_subject()
      Ok(
        dial.Stream(
          send: fn(query) {
            let assert <<_:size(16), id:size(16), _:bytes>> = query
            process.send(ids, id)
            process.send(replies, support.respond(query, 0x8180, records))
            Ok(Nil)
          },
          receive: fn(_) {
            process.receive(replies, 0)
            |> result.replace_error(stream.Timeout)
          },
          close: fn() { Nil },
        ),
      )
    })
  let config = resolver.Config(..config, random:, dialer: watching)

  let assert Ok(Dnssec(..)) =
    resolver.resolve(config, support.name(), WebOriginAllowed)
  assert drain(ids) == [0xabcd, 0xabcd, 0xabcd, 0xabcd]

  // One before the first query, and one with each of the four responses.
  assert drain(drawn) == [2, 2, 2, 2, 2]
}

/// A source that returns the wrong number of bytes sends no query.
pub fn a_broken_randomness_source_opens_nothing_test() {
  let #(config, log) = support.config(good(), good(), support.empty_origin())
  let config =
    resolver.Config(..config, web_roots: None, random: fn(_) { <<1>> })
  let failure = NoChainFetched(dns.NoRandomness)

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(NotResolved([failure, failure], NoRootsConfigured))
  assert support.calls(log) == []
}

// ------------------------------------------------------- deadlines and deaths

/// One deadline a lookup armed, and the wake that fires it.
type Armed {
  Armed(within: Int, wake: fn() -> Nil)
}

/// A timer source on which nothing fires until a test says so.
fn manual_timers() -> #(timer.Source, process.Subject(Armed)) {
  let armed = process.new_subject()

  #(
    timer.Injected(after: fn(within, wake) {
      process.send(armed, Armed(within:, wake:))
    }),
    armed,
  )
}

/// The wait for an event that must arrive. Nothing is expected to take this
/// long.
const patient = 5000

fn next_armed(armed: process.Subject(Armed), within: Int) -> Armed {
  let assert Ok(arming) = process.receive(armed, patient)
  assert arming.within == within
  arming
}

/// Waits for the stall, and for nothing but these calls before it.
fn await_stall(
  log: process.Subject(support.Call),
  before: List(support.Call),
) -> process.Pid {
  let seen = list.map(before, fn(_) { process.receive(log, patient) })
  assert seen == list.map(before, Ok)

  let assert Ok(Stalled(worker:)) = process.receive(log, patient)
  worker
}

/// Asserts that a process has died or dies now.
fn assert_dies(pid: process.Pid) -> Nil {
  let monitor = process.monitor(pid)
  let selector =
    process.new_selector()
    |> process.select_specific_monitor(monitor, fn(down) { down })
  let assert Ok(_) = process.selector_receive(selector, patient)
  Nil
}

/// Runs a lookup in a process of its own, on manual timers. The calls go to
/// this process, and so does the outcome.
fn start_lookup(
  config: resolver.Config,
) -> #(
  process.Pid,
  process.Subject(Result(resolver.Resolution, resolver.ResolveError)),
  process.Subject(Armed),
) {
  let #(source, armed) = manual_timers()
  let config = resolver.Config(..config, timer: source)
  let done = process.new_subject()
  let pid =
    process.spawn_unlinked(fn() {
      process.send(
        done,
        resolver.resolve(config, support.name(), WebOriginAllowed),
      )
    })

  #(pid, done, armed)
}

/// A resolver that stalls costs its own time and no more. Its process is
/// dead before the next resolver is asked.
pub fn a_stalled_resolver_gives_way_to_the_next_test() {
  let #(config, log) = support.config(Stalls, good(), support.empty_origin())
  let #(_, done, armed) = start_lookup(config)

  let _whole = next_armed(armed, resolver.lookup_ms)
  let attempt = next_armed(armed, resolver.dns_attempt_ms)
  let worker = await_stall(log, [OpenDns(first), Query(16, support.owner)])

  // Nothing moves until the deadline fires.
  assert process.receive(done, 0) == Error(Nil)
  attempt.wake()

  assert process.receive(done, patient)
    == Ok(Ok(Dnssec(support.record(1), FromResolver)))
  assert_dies(worker)
  assert support.calls(log) == support.whole_walk(second)
}

/// Both resolvers stall and each is reported as having done so.
pub fn two_stalled_resolvers_fall_back_to_the_origin_test() {
  let #(config, log) =
    support.config(
      Stalls,
      Stalls,
      support.origin(support.not_found(), document()),
    )
  let #(_, done, armed) = start_lookup(config)
  let _whole = next_armed(armed, resolver.lookup_ms)

  list.each([first, second], fn(host) {
    let attempt = next_armed(armed, resolver.dns_attempt_ms)
    let worker = await_stall(log, [OpenDns(host), Query(16, support.owner)])
    attempt.wake()
    assert_dies(worker)
  })

  // The two fetches arm a deadline each, and neither is needed.
  let _chain = next_armed(armed, resolver.web_fetch_ms)
  let _document = next_armed(armed, resolver.web_fetch_ms)
  let absent = ChainNotFetched(FetchFailed(web.NotOk(404)))
  assert process.receive(done, patient)
    == Ok(
      Ok(WebOrigin(
        NoChain([ResolverTimedOut, ResolverTimedOut], absent),
        support.record(2),
      )),
    )
}

/// A fetch that stalls ends at its own deadline, for the chain file and for
/// the document.
pub fn a_stalled_origin_ends_each_fetch_test() {
  let #(config, log) =
    support.config(down(), down(), support.origin(Hangs, Hangs))
  let #(_, done, armed) = start_lookup(config)
  let _whole = next_armed(armed, resolver.lookup_ms)
  let _first = next_armed(armed, resolver.dns_attempt_ms)
  let _second = next_armed(armed, resolver.dns_attempt_ms)

  let chain_path = support.document_path <> ".dnssec"
  let fetch = next_armed(armed, resolver.web_fetch_ms)
  let worker =
    await_stall(
      log,
      list.append(both_opened(), [OpenWeb("example.com"), Get(chain_path)]),
    )
  fetch.wake()
  assert_dies(worker)

  let fetch = next_armed(armed, resolver.web_fetch_ms)
  let worker =
    await_stall(log, [OpenWeb("example.com"), Get(support.document_path)])
  fetch.wake()
  assert_dies(worker)

  assert process.receive(done, patient)
    == Ok(
      Error(NotResolved(
        both_down(),
        DocumentNotFetched(ChainNotFetched(FetchTimedOut), FetchTimedOut),
      )),
    )
}

/// The whole deadline ends a lookup wherever it is, and the process that
/// held the stream is dead.
pub fn the_whole_deadline_ends_the_lookup_test() {
  let #(config, log) = support.config(Stalls, good(), support.empty_origin())
  let #(_, done, armed) = start_lookup(config)
  let whole = next_armed(armed, resolver.lookup_ms)
  let _attempt = next_armed(armed, resolver.dns_attempt_ms)
  let worker = await_stall(log, [OpenDns(first), Query(16, support.owner)])

  whole.wake()
  assert process.receive(done, patient) == Ok(Error(LookupTimedOut))
  assert_dies(worker)
  assert support.calls(log) == []
}

/// The same in the middle of a fetch from the origin.
pub fn the_whole_deadline_ends_a_fetch_test() {
  let #(config, log) =
    support.config(down(), down(), support.origin(Hangs, document()))
  let #(_, done, armed) = start_lookup(config)
  let whole = next_armed(armed, resolver.lookup_ms)
  let worker =
    await_stall(
      log,
      list.append(both_opened(), [
        OpenWeb("example.com"),
        Get(support.document_path <> ".dnssec"),
      ]),
    )

  whole.wake()
  assert process.receive(done, patient) == Ok(Error(LookupTimedOut))
  assert_dies(worker)
  assert support.calls(log) == []
}

/// A caller that dies takes the lookup with it. The process that holds the
/// stream dies, and nothing else is opened.
pub fn a_dead_caller_cancels_the_lookup_test() {
  let #(config, log) = support.config(Stalls, good(), support.empty_origin())
  let #(caller, done, armed) = start_lookup(config)
  let _whole = next_armed(armed, resolver.lookup_ms)
  let _attempt = next_armed(armed, resolver.dns_attempt_ms)
  let worker = await_stall(log, [OpenDns(first), Query(16, support.owner)])

  process.kill(caller)
  assert_dies(worker)
  assert process.receive(done, 0) == Error(Nil)
  assert support.calls(log) == []
}

/// A crash while asking a resolver is that resolver's failure. It ends
/// neither the lookup nor the caller.
pub fn a_crash_is_one_resolvers_failure_test() {
  let #(config, log) =
    support.config(Crashes, down(), support.origin(Hangs, document()))
  let config = resolver.Config(..config, web_roots: None)

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(NotResolved([ResolverCrashed, down_failure()], NoRootsConfigured))
  assert support.calls(log) == both_opened()
}

/// A crash during a fetch is that fetch's failure.
pub fn a_crash_in_a_fetch_is_that_fetches_failure_test() {
  let #(config, _) = support.config(down(), down(), support.empty_origin())
  let crashing =
    dial.Dialer(..config.dialer, web: fn(_, _, _) {
      process.kill(process.self())
      Error(NoSidecar)
    })
  let config = resolver.Config(..config, dialer: crashing)

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(NotResolved(
      both_down(),
      DocumentNotFetched(ChainNotFetched(FetchCrashed), FetchCrashed),
    ))
}

/// The process that runs the whole lookup dies, and the caller gets an error
/// and lives. The origin's chain is judged in that process, outside any
/// attempt's own run, so a clock that kills its reader there kills the
/// lookup. The clock is an ordinary injected one.
pub fn a_crash_of_the_whole_lookup_is_its_own_error_test() {
  let #(config, log) =
    support.config(
      down(),
      down(),
      support.origin(
        support.ok(support.chain_with([support.line(3)])),
        document(),
      ),
    )
  let clock = fn() {
    process.kill(process.self())
    Instant(support.now)
  }
  let trust = resolver.Trust(..config.trust, clock:)
  let config = resolver.Config(..config, trust:)

  assert resolver.resolve(config, support.name(), WebOriginAllowed)
    == Error(LookupCrashed)
  assert support.calls(log)
    == list.append(
      both_opened(),
      support.one_get(support.document_path <> ".dnssec"),
    )
}
