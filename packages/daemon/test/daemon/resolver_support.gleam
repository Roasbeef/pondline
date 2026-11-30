//// A signed zone, two scripted resolvers and a scripted web origin for the
//// resolver's tests.
////
//// The zone signs with a stand-in for a signature: a hash of the key and
//// the data, checked by a `Verifier` that computes the same hash. The real
//// chain verifier then runs on it, with every rule it has, over records
//// whose content a test can choose. Real signatures are covered by `core`'s
//// captured chains and by the network test.
////
//// A scripted peer answers from a record set, as a real one does, and every
//// stream reports what is done with it. A test can then assert the exact
//// calls a lookup made. Nothing here sleeps. A peer that stalls blocks for
//// ever, and only a fired timer or a death ends it.

import core/dnssec/anchors.{type Anchor, Anchor}
import core/dnssec/canonical
import core/dnssec/chain
import core/dnssec/wire.{type Name, type Record, Record}
import core/name_record
import core/time.{Instant}
import daemon/resolver
import daemon/resolver/dial.{type DialError, Stream}
import gleam/bit_array
import gleam/erlang/process.{type Pid, type Subject}
import gleam/int
import gleam/list
import gleam/option.{Some}
import gleam/string
import primitives
import tor
import tor/exit
import tor/stream.{type StreamError}

/// The published name the tests resolve.
pub const name_text = "agents@example.com"

/// The owner name of its record.
pub const owner = "agents.user._pondline.example.com"

/// The path of its document.
pub const document_path = "/.well-known/pondline/agents"

/// The instant the tests run at, inside every signature's window.
pub const now = 1_800_000_000

const onion = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion"

/// A PEM file whose one certificate was made for these tests. Its key was
/// discarded. No test connects with it, so its dates do not matter.
pub const roots_file = "test/daemon/fixtures/resolver_test_root.pem"

/// The parsed name.
pub fn name() -> name_record.Name {
  parsed(name_text)
}

/// Any name.
pub fn parsed(text: String) -> name_record.Name {
  let assert Ok(name) = name_record.parse_name(text)
  name
}

/// A good record line. Each `byte` gives another key hash.
pub fn line(byte: Int) -> String {
  let hash =
    bit_array.base16_encode(bit_array.concat(list.repeat(<<byte>>, 32)))

  "pondline:v=1;mb="
  <> onion
  <> ":9000;q="
  <> string.repeat("ab", 16)
  <> ";ik="
  <> string.lowercase(hash)
}

/// The record `line` says.
pub fn record(byte: Int) -> name_record.Record {
  let assert Ok(record) = name_record.decode(line(byte))
  record
}

// --------------------------------------------------------------- the zone

/// The zone whose records the name lives in. The root is its parent.
const zone = "example.com."

fn wire_name(text: String) -> Name {
  let assert Ok(name) = wire.parse_name(text)
  name
}

fn key_of(zone: String) -> BitArray {
  primitives.sha256(<<"key ":utf8, zone:utf8>>)
}

fn dnskey(zone: String) -> wire.Rdata {
  wire.Dnskey(flags: 257, protocol: 3, algorithm: 15, public_key: key_of(zone))
}

/// The stand-in signature, 64 bytes long as an Ed25519 one is.
fn seal(key: BitArray, data: BitArray) -> BitArray {
  let half = primitives.sha256(<<key:bits, data:bits>>)
  <<half:bits, half:bits>>
}

/// A verifier for `seal` that accepts nothing else.
fn verifier() -> chain.Verifier {
  chain.Verifier(
    rsa_sha256_verify: fn(_, _, _, _) { False },
    ecdsa_p256_sha256_verify: fn(_, _, _) { False },
    ed25519_verify: fn(key, data, signature) { signature == seal(key, data) },
    sha256: primitives.sha256,
    sha384: fn(_) { <<>> },
  )
}

fn digest(zone: String) -> #(Int, BitArray) {
  let rdata = wire.rdata_bytes(dnskey(zone))
  let input = canonical.ds_digest_input(wire_name(zone), rdata)
  #(canonical.key_tag(rdata), primitives.sha256(input))
}

/// The anchor for the test root.
fn anchor() -> Anchor {
  let #(key_tag, hash) = digest(".")
  Anchor(key_tag:, algorithm: 15, digest_type: 2, digest: hash)
}

/// What the tests' chains are verified against.
pub fn trust() -> resolver.Trust {
  resolver.Trust(verifier: verifier(), anchors: [anchor()], clock: fn() {
    Instant(now)
  })
}

/// An RRset and its RRSIG by `signer`, valid for an hour each side of
/// `at`.
fn signed(
  signer: String,
  owner: String,
  data: List(wire.Rdata),
  at: Int,
) -> List(Record) {
  let assert [first, ..] = data
  let at_owner = wire_name(owner)
  let fields =
    wire.RrsigFields(
      covered: wire.rdata_type(first),
      algorithm: 15,
      labels: canonical.label_count(at_owner),
      original_ttl: 300,
      expiration: at + 3600,
      inception: at - 3600,
      key_tag: canonical.key_tag(wire.rdata_bytes(dnskey(signer))),
      signer: wire_name(signer),
      signature: <<>>,
    )
  let covered =
    canonical.signed_data(fields, at_owner, list.map(data, wire.rdata_bytes))
  let signature = seal(key_of(signer), covered)

  list.append(list.map(data, Record(at_owner, 300, _)), [
    Record(at_owner, 300, wire.Rrsig(wire.RrsigFields(..fields, signature:))),
  ])
}

/// Every record a resolver needs to answer for the name, when its TXT RRset
/// holds these strings and the signatures are valid around `at`.
pub fn zone_at(strings: List(String), at: Int) -> List(Record) {
  let text =
    list.map(strings, fn(string) { wire.Txt([bit_array.from_string(string)]) })
  let #(key_tag, hash) = digest(zone)
  let ds = wire.Ds(key_tag:, algorithm: 15, digest_type: 2, digest: hash)

  list.flatten([
    signed(zone, owner, text, at),
    signed(zone, zone, [dnskey(zone)], at),
    signed(".", zone, [ds], at),
    signed(".", ".", [dnskey(".")], at),
  ])
}

/// `zone_at` around the instant the tests run at.
pub fn zone_with(strings: List(String)) -> List(Record) {
  zone_at(strings, now)
}

/// The same records as a chain.
pub fn chain_with(strings: List(String)) -> BitArray {
  wire.encode(zone_with(strings))
}

/// The records with every signature over a TXT RRset made invalid.
pub fn tampered(records: List(Record)) -> List(Record) {
  list.map(records, fn(record) {
    case record.data {
      wire.Rrsig(fields:) if fields.covered == 16 -> {
        let fields = wire.RrsigFields(..fields, signature: <<0:size(512)>>)
        Record(..record, data: wire.Rrsig(fields))
      }
      wire.Rrsig(..)
      | wire.Txt(..)
      | wire.Dnskey(..)
      | wire.Ds(..)
      | wire.Alias(..) -> record
    }
  })
}

// ------------------------------------------------------------------- calls

/// What a lookup did to the world, in order.
pub type Call {
  /// A DNS stream was asked for.
  OpenDns(host: String)

  /// A query was sent, for this type and name.
  Query(kind: Int, name: String)

  /// A web stream was asked for.
  OpenWeb(host: String)

  /// A request for this path was sent.
  Get(path: String)

  /// A stream was closed by the lookup.
  Close

  /// A peer has stalled. The process that is now blocked is given, so a test
  /// can watch it.
  Stalled(worker: Pid)
}

/// The calls so far, in order.
pub fn calls(log: Subject(Call)) -> List(Call) {
  case process.receive(log, 0) {
    Ok(call) -> [call, ..calls(log)]
    Error(Nil) -> []
  }
}

/// The calls of one resolver's whole conversation about the name.
pub fn whole_walk(host: String) -> List(Call) {
  [
    OpenDns(host),
    Query(16, owner),
    Query(48, "example.com"),
    Query(43, "example.com"),
    Query(48, ""),
    Close,
  ]
}

/// The calls of one resolver that is asked once and stops there.
pub fn one_query(host: String) -> List(Call) {
  [OpenDns(host), Query(16, owner), Close]
}

/// The calls of one fetch.
pub fn one_get(path: String) -> List(Call) {
  [OpenWeb("example.com"), Get(path), Close]
}

// --------------------------------------------------------------- resolvers

/// How a scripted resolver behaves.
pub type Resolver {
  /// Answers every query from these records.
  Answers(records: List(Record))

  /// Answers from these records, one byte to a read.
  Trickles(records: List(Record))

  /// Answers every query with these raw bytes.
  Says(bytes: fn(BitArray) -> BitArray)

  /// Cannot be reached.
  Unreachable(reason: DialError)

  /// Takes a query and then fails every read this way.
  Fails(reason: StreamError)

  /// Takes a query and never answers.
  Stalls

  /// Crashes the process that dials it.
  Crashes
}

/// A whole response, framed, to a query: these flags, and the records at
/// its name that are of its type or cover its type.
pub fn respond(query: BitArray, flags: Int, records: List(Record)) -> BitArray {
  let #(kind, name) = asked(query)
  let answers =
    list.filter(records, fn(record) {
      canonical.name_wire(record.owner) == canonical.name_wire(wire_name(name))
      && case record.data {
        wire.Rrsig(fields:) -> fields.covered == kind
        wire.Alias(..) -> True
        wire.Txt(..) | wire.Dnskey(..) | wire.Ds(..) ->
          wire.rdata_type(record.data) == kind
      }
    })
  let assert <<_length:size(16), id:size(16), _:bytes-size(10), rest:bytes>> =
    query

  // The question is everything after the header, except the OPT record's
  // eleven bytes at the end.
  let question_size = bit_array.byte_size(rest) - 11
  let assert Ok(question) = bit_array.slice(rest, 0, question_size)
  let message = <<
    id:size(16),
    flags:size(16),
    1:size(16),
    { list.length(answers) }:size(16),
    0:size(32),
    question:bits,
    wire.encode(answers):bits,
  >>

  <<{ bit_array.byte_size(message) }:size(16), message:bits>>
}

/// The type and name a framed query asks about. The root is the empty name.
fn asked(query: BitArray) -> #(Int, String) {
  let assert <<_:bytes-size(14), rest:bytes>> = query
  read_question(rest, [])
}

fn read_question(bytes: BitArray, labels: List(String)) -> #(Int, String) {
  case bytes {
    <<0, kind:size(16), _:bytes>> -> #(
      kind,
      string.join(list.reverse(labels), "."),
    )
    <<length, label:bytes-size(length), rest:bytes>> -> {
      let assert Ok(text) = bit_array.to_string(label)
      read_question(rest, [text, ..labels])
    }
    _ -> panic as "a query holds a whole question"
  }
}

/// A stream whose sends go to `on_send`, which may queue chunks for later
/// reads. An empty queue reads as `when_empty` says.
fn scripted(
  log: Subject(Call),
  on_send: fn(BitArray) -> List(BitArray),
  when_empty: fn() -> Result(BitArray, StreamError),
) -> dial.Stream {
  let queue = process.new_subject()

  Stream(
    send: fn(bytes) {
      list.each(on_send(bytes), process.send(queue, _))
      Ok(Nil)
    },
    receive: fn(_) {
      case process.receive(queue, 0) {
        Ok(chunk) -> Ok(chunk)
        Error(Nil) -> when_empty()
      }
    },
    close: fn() { process.send(log, Close) },
  )
}

/// Blocks for ever, having said so. Nothing but a kill ends it.
fn stall(log: Subject(Call)) -> Result(BitArray, StreamError) {
  process.send(log, Stalled(process.self()))
  process.sleep_forever()
  Error(stream.Timeout)
}

fn bytes_of(bytes: BitArray) -> List(BitArray) {
  case bytes {
    <<byte, rest:bytes>> -> [<<byte>>, ..bytes_of(rest)]
    _ -> []
  }
}

/// Dials a scripted resolver.
fn dial_resolver(
  log: Subject(Call),
  behaviour: Resolver,
) -> Result(dial.Stream, DialError) {
  let timed_out = fn() { Error(stream.Timeout) }
  let answering = fn(answer, when_empty) {
    Ok(scripted(
      log,
      fn(query) {
        let #(kind, name) = asked(query)
        process.send(log, Query(kind, name))
        answer(query)
      },
      when_empty,
    ))
  }

  case behaviour {
    Answers(records:) ->
      answering(fn(query) { [respond(query, 0x8180, records)] }, timed_out)
    Trickles(records:) ->
      answering(
        fn(query) { bytes_of(respond(query, 0x8180, records)) },
        timed_out,
      )
    Says(bytes:) -> answering(fn(query) { [bytes(query)] }, timed_out)
    Unreachable(reason:) -> Error(reason)
    Fails(reason:) -> answering(fn(_) { [] }, fn() { Error(reason) })
    Stalls -> answering(fn(_) { [] }, fn() { stall(log) })

    // A kill is a death like any other to the run, and unlike a panic it
    // prints no crash report over the test's output.
    Crashes -> {
      process.kill(process.self())
      Error(dial.NoSidecar)
    }
  }
}

// ------------------------------------------------------------------ origin

/// What a scripted origin says to a request.
pub type Reply {
  /// A response with this status, these extra header lines and this body.
  Responds(status: Int, headers: String, body: BitArray)

  /// These raw bytes.
  Sends(bytes: BitArray)

  /// The stream cannot be opened.
  Refuses(reason: DialError)

  /// The request is taken and never answered.
  Hangs
}

/// A 200 with this body.
pub fn ok(body: BitArray) -> Reply {
  Responds(200, "", body)
}

/// What an origin without the file says.
pub fn not_found() -> Reply {
  Responds(404, "", <<"not here\n":utf8>>)
}

/// Dials the scripted origin. `reply` is asked for what it says to each
/// path. A refused dial is the same for every path, so it is asked for the
/// document's.
fn dial_origin(
  log: Subject(Call),
  reply: fn(String) -> Reply,
) -> Result(dial.Stream, DialError) {
  case reply(document_path) {
    Refuses(reason:) -> Error(reason)
    Responds(..) | Sends(..) | Hangs ->
      Ok(
        scripted(
          log,
          fn(request) {
            let assert Ok(text) = bit_array.to_string(request)
            let assert Ok(#("GET", rest)) = string.split_once(text, " ")
            let assert Ok(#(path, _)) = string.split_once(rest, " ")
            process.send(log, Get(path))

            case reply(path) {
              Responds(status:, headers:, body:) -> [
                http(status, headers, body),
              ]
              Sends(bytes:) -> [bytes]
              Refuses(..) | Hangs -> []
            }
          },
          fn() { stall(log) },
        ),
      )
  }
}

/// An HTTP response whose body is framed by its length.
pub fn http(status: Int, headers: String, body: BitArray) -> BitArray {
  <<
    "HTTP/1.1 ":utf8,
    int.to_string(status):utf8,
    " X\r\n":utf8,
    headers:utf8,
    "Content-Length: ":utf8,
    int.to_string(bit_array.byte_size(body)):utf8,
    "\r\n\r\n":utf8,
    body:bits,
  >>
}

/// An origin with these two files.
pub fn origin(chain: Reply, document: Reply) -> fn(String) -> Reply {
  fn(path) {
    case path == document_path, path == document_path <> ".dnssec" {
      True, _ -> document
      _, True -> chain
      False, False -> panic as "an unexpected path was asked for"
    }
  }
}

/// An origin with no files.
pub fn empty_origin() -> fn(String) -> Reply {
  origin(not_found(), not_found())
}

// ------------------------------------------------------------------ config

/// A configuration in which resolver `1.1.1.1` behaves as `first`, resolver
/// `9.9.9.9` as `second`, and the origin as `web`. Every call goes to the
/// subject returned with it.
pub fn config(
  first: Resolver,
  second: Resolver,
  web: fn(String) -> Reply,
) -> #(resolver.Config, Subject(Call)) {
  let log = process.new_subject()
  let dialer =
    dial.Dialer(
      dns: fn(host, _) {
        process.send(log, OpenDns(exit.host_text(host)))
        case exit.host_text(host) {
          "1.1.1.1" -> dial_resolver(log, first)
          _ -> dial_resolver(log, second)
        }
      },
      web: fn(host, _, _) {
        process.send(log, OpenWeb(exit.host_text(host)))
        dial_origin(log, web)
      },
    )
  let assert Ok(base) =
    resolver.new(
      fn() { Error(Nil) },
      fn() { Instant(now) },
      tor.ExitStreamsAllowed,
      resolver.default_resolvers,
      Some(roots_file),
    )

  #(resolver.Config(..base, dialer:, trust: trust()), log)
}
