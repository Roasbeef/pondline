//// Shared fixtures and builders for the DNS client's tests.
////
//// The recordings are the raw messages `fixtures/capture_responses.py` took
//// from two public resolvers, compression included. They show that this
//// client agrees with real servers. The builders write responses that no
//// real server would send, uncompressed unless a test says otherwise, and
//// are what the refusals are tested with.

import core/dns/message.{type Kind, type QueryId, type Question}
import core/dnssec/wire.{type Name, type Record, Record}
import core/time.{type Instant, Instant}
import gleam/bit_array
import gleam/dynamic.{type Dynamic}
import gleam/int
import gleam/list
import gleam/string

@external(erlang, "file", "read_file")
fn read_file(path: String) -> Result(BitArray, Dynamic)

/// One recorded question: its label in the file, and the two messages.
pub type Exchange {
  Exchange(asked: String, query: BitArray, response: BitArray)
}

/// A recorded conversation and when it took place.
pub type Recording {
  Recording(captured: Instant, exchanges: List(Exchange))
}

/// Reads `fixtures/<file>`. An absent or malformed fixture stops the test
/// and never passes vacuously.
pub fn recording(file: String) -> Recording {
  let assert Ok(raw) = read_file("test/core/dns/fixtures/" <> file)
    as "the fixture is present"
  let assert Ok(text) = bit_array.to_string(raw) as "the fixture is text"
  let lines = string.split(text, "\n")
  let captured =
    list.filter_map(lines, fn(line) {
      case line {
        "# captured_unix: " <> seconds -> int.parse(seconds)
        _ -> Error(Nil)
      }
    })
  let assert [seconds] = captured as "the fixture records one capture time"

  Recording(captured: Instant(seconds), exchanges: exchanges(lines))
}

fn exchanges(lines: List(String)) -> List(Exchange) {
  case lines {
    ["@ " <> asked, "> " <> query, "< " <> response, ..rest] -> [
      Exchange(asked:, query: hex(query), response: hex(response)),
      ..exchanges(rest)
    ]
    [_, ..rest] -> exchanges(rest)
    [] -> []
  }
}

/// Bytes from lowercase hex.
pub fn hex(text: String) -> BitArray {
  let assert Ok(bytes) = bit_array.base16_decode(string.uppercase(text))
    as "the text is hex"
  bytes
}

/// A name from text.
pub fn name(text: String) -> Name {
  let assert Ok(name) = wire.parse_name(text) as "the name parses"
  name
}

/// A transaction id from a number.
pub fn id(value: Int) -> QueryId {
  let assert Ok(id) = message.query_id(<<value:size(16)>>)
    as "sixteen bits make an id"
  id
}

/// The id a query message carries.
pub fn id_of(query: BitArray) -> Int {
  let assert <<id:size(16), _:bytes>> = query as "a query has an id"
  id
}

/// The type number of a kind.
pub fn type_of(kind: Kind) -> Int {
  case kind {
    message.Text -> 16
    message.ZoneKeys -> 48
    message.Delegation -> 43
  }
}

/// A response's parts, in wire form, so that a test can change any of
/// them alone.
pub type Parts {
  Parts(
    id: Int,
    flags: Int,
    questions: List(BitArray),
    answers: List(BitArray),
    authorities: List(BitArray),
    additionals: List(BitArray),
  )
}

/// A correct response to a question, with these records as its answer.
pub fn reply(question: Question, id: Int, answers: List(Record)) -> Parts {
  Parts(
    id:,
    // QR, RD and RA.
    flags: 0x8180,
    questions: [question_bytes(question)],
    answers: list.map(answers, wire.encode_record),
    authorities: [],
    additionals: [opt(0)],
  )
}

/// A question section entry.
pub fn question_bytes(question: Question) -> BitArray {
  <<
    wire.name_wire(question.name):bits,
    type_of(question.kind):size(16),
    1:size(16),
  >>
}

/// An OPT record with this extended response code.
pub fn opt(extended: Int) -> BitArray {
  <<0, 41:size(16), 1232:size(16), extended, 0, 0x8000:size(16), 0:size(16)>>
}

/// The message the parts describe, with the section counts they imply.
pub fn write(parts: Parts) -> BitArray {
  write_counting(parts, list.length(parts.answers))
}

/// `write`, with the answer count the header claims given separately.
pub fn write_counting(parts: Parts, answers: Int) -> BitArray {
  bit_array.concat([
    <<
      parts.id:size(16),
      parts.flags:size(16),
      { list.length(parts.questions) }:size(16),
      answers:size(16),
      { list.length(parts.authorities) }:size(16),
      { list.length(parts.additionals) }:size(16),
    >>,
    ..list.flatten([
      parts.questions,
      parts.answers,
      parts.authorities,
      parts.additionals,
    ])
  ])
}

/// A TXT record with one string.
pub fn txt(owner: String, text: String) -> Record {
  Record(name(owner), 300, wire.Txt([bit_array.from_string(text)]))
}

/// A DNSKEY record. Its key is not a real one.
pub fn dnskey(owner: String) -> Record {
  Record(name(owner), 300, wire.Dnskey(257, 3, 15, <<1:size(256)>>))
}

/// A DS record. Its digest is not a real one.
pub fn ds(owner: String) -> Record {
  Record(name(owner), 300, wire.Ds(1, 15, 2, <<2:size(256)>>))
}

/// An RRSIG that claims `signer` made it. Its signature is not a real one,
/// because assembly does not check signatures.
pub fn rrsig(owner: String, covered: Int, signer: String) -> Record {
  let fields =
    wire.RrsigFields(
      covered:,
      algorithm: 15,
      labels: 2,
      original_ttl: 300,
      expiration: 2_000_000_000,
      inception: 1_000_000_000,
      key_tag: 1,
      signer: name(signer),
      signature: <<3:size(512)>>,
    )

  Record(name(owner), 300, wire.Rrsig(fields))
}

/// The integers from `first` to `last`, both included. Empty when `last` is
/// below `first`.
pub fn range(first: Int, last: Int) -> List(Int) {
  case first > last {
    True -> []
    False -> [first, ..range(first + 1, last)]
  }
}
