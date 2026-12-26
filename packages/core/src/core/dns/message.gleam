//// DNS messages as the resolver client speaks them (ADR-017, "Resolution
//// queries DNS over TCP"): one query encoder, the two-byte length framing
//// of DNS over TCP (RFC 7766), and a total decoder for responses.
////
//// This module exists beside `core/dnssec/wire` because the two read
//// different things. `wire` reads an RFC 9102 chain, where a compression
//// pointer is forbidden, and it refuses one. A resolver's response is
//// compressed, so something has to follow pointers, and following them is
//// the one part of reading DNS that has a history of loops and unbounded
//// work. Keeping that in its own module leaves the chain decoder with no
//// pointer code at all.
////
//// The resolver, and the exit relay in front of it, are untrusted. Nothing
//// here decides whether an answer is true. `core/dnssec/chain` does that
//// from signatures. This module only makes reading an answer safe and
//// bounded, and refuses one that does not answer the question asked.
////
//// ## Reading a name
////
//// A pointer must target an offset strictly before the start of the run of
//// labels it was reached from, and not inside the twelve-byte header. The
//// targets therefore strictly decrease, which makes a loop impossible
//// whatever the bytes say. Comparing a target with the pointer's own offset
//// would not be enough. A label followed by a pointer back to that label
//// also points backwards, and it repeats for ever. The name's 255-byte bound
//// and `limits.max_dns_name_pointers` then bound one name, and
//// `limits.max_dns_answer_records` bounds how many names are read.
////
//// ## Reading the records
////
//// Only the answer section is decoded. Each answer's owner name is
//// expanded, the record is rebuilt without compression, and `wire.decode`
//// reads it. One decoder therefore judges every record's data, whether it
//// arrived in a response or in a chain. No type this client accepts may hold
//// a compressed name in its data. TXT, DNSKEY and DS hold no name, and an
//// RRSIG's signer must not be compressed (RFC 4034 section 3.1.7). A
//// compressed signer is refused as a malformed RRSIG and not expanded,
//// because no correct server sends one. CNAME and DNAME data may be
//// compressed and are never read. Their presence alone refuses the answer
//// (ADR-017).
////
//// The authority and additional sections are walked for their lengths
//// alone, without following a pointer. The exception is the OPT record
//// (RFC 6891), whose TTL field holds the upper eight bits of the response
//// code: a response whose header says success can still be an error.

import core/dnssec/canonical
import core/dnssec/wire.{type Name, type Record, type WireError}
import core/limits
import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result

/// The size of a DNS message's header, which no name may point into.
const header_bytes = 12

/// The OPT pseudo-record's type (RFC 6891).
const type_opt = 41

/// A query's transaction id. It is built only from two random bytes, so a
/// caller cannot pass a counter by mistake.
pub opaque type QueryId {
  QueryId(value: Int)
}

/// The RRsets a chain is made of, which are the only ones this client asks
/// for.
pub type Kind {
  /// The TXT RRset at the name being resolved.
  Text

  /// A zone's DNSKEY RRset.
  ZoneKeys

  /// The DS RRset that delegates to a zone, served by its parent.
  Delegation
}

/// One question: an RRset's owner and its type. The class is always IN.
pub type Question {
  Question(name: Name, kind: Kind)
}

/// An RRSIG in an answer, beside the name of the zone it says made it. The
/// signer is untrusted until `core/dnssec/chain` has checked the signature.
pub type Signature {
  Signature(record: Record, signer: Name)
}

/// What an accepted response holds: the RRset that was asked for and the
/// RRSIGs that cover it, all at the owner that was asked about. Either list
/// may be empty. An empty one is the resolver's unproved claim that it has
/// nothing.
pub type Answer {
  Answer(data: List(Record), signatures: List(Signature))
}

/// A response code other than success. None of them is authenticated, so
/// even `NoSuchName` is a claim and not a proof.
pub type ServerError {
  /// SERVFAIL (2).
  ServerFailed

  /// NXDOMAIN (3).
  NoSuchName

  /// REFUSED (5).
  QueryRefused

  /// Any other code, the extended codes included.
  OtherCode
}

/// Why a response was refused. No variant carries any byte of it.
pub type ResponseError {
  /// A field, a name or a record ran past the end of the message.
  Truncated

  /// The transaction id is not the query's.
  WrongId

  /// The QR bit is clear, so this is not a response.
  NotAResponse

  /// The opcode is not QUERY.
  WrongOpcode

  /// The TC bit is set. It has no meaning over TCP, and a partial answer is
  /// no use here.
  TruncationFlagged

  /// The server answered with an error code.
  ServerAnswered(error: ServerError)

  /// There is not exactly one question, or it is not the one asked.
  WrongQuestion

  /// The answer section has more than `limits.max_dns_answer_records`.
  TooManyAnswers

  /// A compression pointer does not point strictly backwards, or points
  /// into the header.
  PointerNotBackward

  /// A name follows more than `limits.max_dns_name_pointers` pointers.
  TooManyPointers

  /// A label's length byte has a reserved high bit pattern.
  ReservedLabelType

  /// A name is longer than 255 bytes, or a label is one `wire` refuses.
  BadName

  /// An answer's record is not one `core/dnssec/wire` accepts. A class
  /// other than IN and a compressed RRSIG signer end here.
  BadRecord(reason: WireError)

  /// The answer holds a CNAME or DNAME, which v1 refuses (ADR-017).
  AliasRefused

  /// The answer holds a record that is neither in the RRset asked for nor
  /// an RRSIG that covers it.
  UnexpectedRecord

  /// There is more than one OPT record, or its owner is not the root or
  /// its version is not 0.
  BadOpt

  /// Bytes follow the last record the header counts.
  TrailingBytes
}

/// Why the framing of a response was refused.
pub type FrameError {
  /// The length prefix is above `limits.max_dns_message_bytes`.
  MessageTooLarge

  /// More bytes arrived than the length prefix declared. One query is
  /// outstanding at a time, so nothing may follow its response.
  UnexpectedBytes
}

/// What `feed` made of the bytes so far.
pub type Framing {
  /// The message is incomplete; feed more bytes to the new framer.
  NeedMore(framer: Framer)

  /// One whole message, without its length prefix.
  Complete(message: BitArray)
}

/// The framer's state. It is opaque so that `feed`, which applies the
/// bounds, is the only way to advance it.
pub opaque type Framer {
  /// Fewer than the two length bytes have arrived.
  ReadingLength(seen: BitArray)

  /// The length is known. Chunks are kept newest first and joined once at
  /// the end, so a message sent one byte at a time costs linear time.
  ReadingMessage(declared: Int, chunks: List(BitArray), received: Int)
}

// ------------------------------------------------------------------- query

/// A transaction id from exactly two random bytes.
///
/// ## Examples
///
/// ```gleam
/// assert message.query_id(<<1, 2, 3>>) == Error(Nil)
/// ```
pub fn query_id(random: BitArray) -> Result(QueryId, Nil) {
  case random {
    <<value:size(16)>> -> Ok(QueryId(value:))
    _ -> Error(Nil)
  }
}

/// A query message without its length prefix: recursion desired, one
/// question, and an OPT record with the DO bit set, which asks for the
/// RRSIGs (RFC 3225). The size OPT advertises has no effect over TCP, so it
/// is simply the largest message this client reads.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(id) = message.query_id(<<0, 7>>)
/// message.encode_query(Question(wire.root(), ZoneKeys), id)
/// // -> <<0, 7, 1, 0, 0, 1, ...>>
/// ```
pub fn encode_query(question: Question, id: QueryId) -> BitArray {
  <<
    // The header: RD set, one question, one additional record.
    id.value:size(16),
    0x0100:size(16),
    1:size(16),
    0:size(16),
    0:size(16),
    1:size(16),
    // The question.
    wire.name_wire(question.name):bits,
    type_number(question.kind):size(16),
    wire.class_in:size(16),
    // OPT: the root name, the size, extended code 0, version 0, DO, and no
    // options.
    0,
    type_opt:size(16),
    limits.max_dns_message_bytes:size(16),
    0,
    0,
    0x8000:size(16),
    0:size(16),
  >>
}

/// A message with the two-byte length that DNS over TCP puts before it.
/// `encode_query` makes at most 282 bytes, so the length always fits.
///
/// ## Examples
///
/// ```gleam
/// assert message.frame(<<1, 2, 3>>) == <<0, 3, 1, 2, 3>>
/// ```
pub fn frame(message: BitArray) -> BitArray {
  <<bit_array.byte_size(message):size(16), message:bits>>
}

/// The record type a question asks for.
fn type_number(kind: Kind) -> Int {
  case kind {
    Text -> wire.type_txt
    ZoneKeys -> wire.type_dnskey
    Delegation -> wire.type_ds
  }
}

// ----------------------------------------------------------------- framing

/// A framer for one response.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(message.NeedMore(_)) =
///   message.feed(message.new_framer(), <<0>>)
/// ```
pub fn new_framer() -> Framer {
  ReadingLength(seen: <<>>)
}

/// Gives the framer the next bytes from the resolver. Any split of the same
/// bytes reaches the same result. An error is final. After `Complete`, the
/// next response needs a new framer.
///
/// ## Examples
///
/// ```gleam
/// assert message.feed(message.new_framer(), <<0, 2, 8, 9>>)
///   == Ok(message.Complete(<<8, 9>>))
/// ```
pub fn feed(framer: Framer, bytes: BitArray) -> Result(Framing, FrameError) {
  case framer {
    ReadingLength(seen:) -> read_length(bit_array.append(seen, bytes))
    ReadingMessage(declared:, chunks:, received:) ->
      read_message(
        declared,
        [bytes, ..chunks],
        received + bit_array.byte_size(bytes),
      )
  }
}

/// Reads the length prefix once both of its bytes are here. A length over
/// the bound is refused before any of the message is kept.
fn read_length(seen: BitArray) -> Result(Framing, FrameError) {
  case seen {
    <<declared:size(16), _:bytes>> if declared > limits.max_dns_message_bytes ->
      Error(MessageTooLarge)
    <<declared:size(16), rest:bytes>> ->
      read_message(declared, [rest], bit_array.byte_size(rest))
    _ -> Ok(NeedMore(ReadingLength(seen:)))
  }
}

/// Decides whether the declared length has arrived, is still owed, or has
/// been passed.
fn read_message(
  declared: Int,
  chunks: List(BitArray),
  received: Int,
) -> Result(Framing, FrameError) {
  case received == declared, received > declared {
    True, _ -> Ok(Complete(bit_array.concat(list.reverse(chunks))))
    False, True -> Error(UnexpectedBytes)
    False, False -> Ok(NeedMore(ReadingMessage(declared:, chunks:, received:)))
  }
}

// ---------------------------------------------------------------- response

/// The counts of a header that has passed every check that needs nothing
/// but the header.
type Counts {
  Counts(answers: Int, authorities: Int, additionals: Int)
}

/// Decodes the response to `question`, which was sent under `id`. The
/// function is total: any bytes give an `Answer` or a `ResponseError`, and
/// the work is linear in the message plus a bounded expansion for each
/// answer record.
///
/// What the caller may rely on: every record returned is at the owner that
/// was asked about (compared as DNS compares names), is class IN, and is
/// either of the type asked for or an RRSIG that covers that type. Nothing
/// about the records has been verified.
///
/// ## Examples
///
/// ```gleam
/// message.decode_response(<<>>, question, id)
/// // -> Error(Truncated)
/// ```
pub fn decode_response(
  message: BitArray,
  question: Question,
  id: QueryId,
) -> Result(Answer, ResponseError) {
  use counts <- result.try(check_header(message, id))
  use at <- result.try(check_question(message, question))
  use #(records, at) <- result.try(
    read_answers(message, at, counts.answers, []),
  )
  use #(_, at) <- result.try(skip_records(message, at, counts.authorities, None))
  use #(extended, at) <- result.try(skip_records(
    message,
    at,
    counts.additionals,
    None,
  ))

  // The header counts every record, so a message with bytes left over has
  // something in it that neither side agreed on.
  use <- bool.guard(at != bit_array.byte_size(message), Error(TrailingBytes))
  use Nil <- result.try(check_extended(extended))

  sort_answer(records, question)
}

/// Checks the header's fields in the order that gives the most useful
/// error. The response code comes before the question, because a server
/// that could not parse a query may answer with no question at all.
fn check_header(
  message: BitArray,
  id: QueryId,
) -> Result(Counts, ResponseError) {
  // AA, RD, RA, Z, AD and CD are not read. None of them changes what is
  // accepted, and AD in particular is an untrusted resolver's claim.
  case message {
    <<
      found:size(16),
      response:size(1),
      opcode:size(4),
      _authoritative:size(1),
      truncated:size(1),
      _other:size(5),
      code:size(4),
      questions:size(16),
      answers:size(16),
      authorities:size(16),
      additionals:size(16),
      _:bytes,
    >> -> {
      use <- bool.guard(found != id.value, Error(WrongId))
      use <- bool.guard(response != 1, Error(NotAResponse))
      use <- bool.guard(opcode != 0, Error(WrongOpcode))
      use <- bool.guard(truncated != 0, Error(TruncationFlagged))
      use Nil <- result.try(check_code(code))
      use <- bool.guard(questions != 1, Error(WrongQuestion))
      use <- bool.guard(
        answers > limits.max_dns_answer_records,
        Error(TooManyAnswers),
      )

      Ok(Counts(answers:, authorities:, additionals:))
    }
    _ -> Error(Truncated)
  }
}

/// Success, or the typed error for a response code.
fn check_code(code: Int) -> Result(Nil, ResponseError) {
  case code {
    0 -> Ok(Nil)
    2 -> Error(ServerAnswered(ServerFailed))
    3 -> Error(ServerAnswered(NoSuchName))
    5 -> Error(ServerAnswered(QueryRefused))
    _ -> Error(ServerAnswered(OtherCode))
  }
}

/// Checks that the one question is the one asked, and returns the offset
/// after it. The name is compared without case, as DNS compares names.
fn check_question(
  message: BitArray,
  question: Question,
) -> Result(Int, ResponseError) {
  use #(name, at) <- result.try(read_name(message, header_bytes))

  // The type and the class follow the name.
  case message {
    <<_:bytes-size(at), kind:size(16), class:size(16), _:bytes>> ->
      case
        canonical.name_wire(name) == canonical.name_wire(question.name)
        && kind == type_number(question.kind)
        && class == wire.class_in
      {
        True -> Ok(at + 4)
        False -> Error(WrongQuestion)
      }
    _ -> Error(Truncated)
  }
}

/// Decodes the answer records in turn. `check_header` has bounded how many
/// there can be.
fn read_answers(
  message: BitArray,
  at: Int,
  left: Int,
  reversed: List(Record),
) -> Result(#(List(Record), Int), ResponseError) {
  // `left` is never negative, because it starts as a count from the header.
  case left {
    0 -> Ok(#(list.reverse(reversed), at))
    _ -> {
      use #(record, at) <- result.try(read_record(message, at))
      read_answers(message, at, left - 1, [record, ..reversed])
    }
  }
}

/// Decodes one answer record: expands its owner, rebuilds it uncompressed
/// and has `wire` read it. A record of a type `wire` does not model is not
/// part of any answer this client asks for.
fn read_record(
  message: BitArray,
  at: Int,
) -> Result(#(Record, Int), ResponseError) {
  use #(owner, at) <- result.try(read_name(message, at))

  // The type, class, TTL, data length and data are copied as they stand,
  // because only the owner can be compressed.
  use #(rest, next) <- result.try(case message {
    <<
      _:bytes-size(at),
      fixed:bytes-size(8),
      length:size(16),
      rdata:bytes-size(length),
      _:bytes,
    >> -> Ok(#(<<fixed:bits, length:size(16), rdata:bits>>, at + 10 + length))
    _ -> Error(Truncated)
  })

  // One record in gives one record out. `wire` refuses everything else.
  case wire.decode(<<wire.name_wire(owner):bits, rest:bits>>) {
    Ok([record]) -> Ok(#(record, next))
    Ok([]) | Ok([_, _, ..]) -> Error(UnexpectedRecord)
    Error(wire.TypeUnsupported) -> Error(UnexpectedRecord)
    Error(reason) -> Error(BadRecord(reason:))
  }
}

/// Walks past records without decoding them and returns the OPT record's
/// extended response code if there is one. Each record takes at least
/// eleven bytes, so the size of the message bounds the walk.
fn skip_records(
  message: BitArray,
  at: Int,
  left: Int,
  extended: Option(Int),
) -> Result(#(Option(Int), Int), ResponseError) {
  use <- bool.guard(left == 0, Ok(#(extended, at)))
  use after <- result.try(skip_name(message, at))

  // An OPT record's owner is the root, a single byte. Its class is a size
  // and its TTL is the extended code, the version and the flags.
  case message {
    <<
      _:bytes-size(after),
      kind:size(16),
      _class:size(16),
      code,
      version,
      _flags:size(16),
      length:size(16),
      _:bytes-size(length),
      _:bytes,
    >> -> {
      let next = after + 10 + length

      // A second OPT is refused, so there is never a choice of which code
      // to believe.
      case kind == type_opt, extended {
        False, _ -> skip_records(message, next, left - 1, extended)
        True, None if version == 0 && after == at + 1 ->
          skip_records(message, next, left - 1, Some(code))
        True, _ -> Error(BadOpt)
      }
    }
    _ -> Error(Truncated)
  }
}

/// An extended response code above zero is an error, whatever the header's
/// four bits said (RFC 6891 section 6.1.3).
fn check_extended(extended: Option(Int)) -> Result(Nil, ResponseError) {
  case extended {
    None | Some(0) -> Ok(Nil)
    Some(_) -> Error(ServerAnswered(OtherCode))
  }
}

/// Separates the RRset from its signatures. The answer is refused if it
/// holds an alias or a record that is neither. An alias is looked for
/// first, so a resolver that followed one is reported as having done so and
/// not by the target records it added.
fn sort_answer(
  records: List(Record),
  question: Question,
) -> Result(Answer, ResponseError) {
  use <- bool.guard(list.any(records, is_alias), Error(AliasRefused))

  let owner = canonical.name_wire(question.name)
  let wanted = type_number(question.kind)

  // Every record must be at the owner asked about. Its type then says which
  // of the two lists it belongs to, or that it belongs to neither.
  list.try_fold(records, Answer(data: [], signatures: []), fn(answer, record) {
    use <- bool.guard(
      canonical.name_wire(record.owner) != owner,
      Error(UnexpectedRecord),
    )

    // An RRSIG belongs if it covers the type asked for, and any other
    // record if it is of that type.
    case record.data {
      wire.Rrsig(fields:) if fields.covered == wanted ->
        Ok(
          Answer(..answer, signatures: [
            Signature(record:, signer: fields.signer),
            ..answer.signatures
          ]),
        )
      wire.Rrsig(..) -> Error(UnexpectedRecord)
      wire.Txt(..) | wire.Dnskey(..) | wire.Ds(..) | wire.Alias(..) ->
        case wire.rdata_type(record.data) == wanted {
          True -> Ok(Answer(..answer, data: [record, ..answer.data]))
          False -> Error(UnexpectedRecord)
        }
    }
  })
}

/// Whether a record is a CNAME or a DNAME.
fn is_alias(record: Record) -> Bool {
  case record.data {
    wire.Alias(..) -> True
    wire.Txt(..) | wire.Dnskey(..) | wire.Ds(..) | wire.Rrsig(..) -> False
  }
}

// ------------------------------------------------------------------- names

/// Where a name being read has got to.
type Cursor {
  Cursor(
    /// The offset of the next length byte.
    at: Int,
    /// Where the current run of labels started. The next pointer must
    /// target an offset before it.
    run: Int,
    /// The labels so far, newest first.
    reversed: List(BitArray),
    /// The name's uncompressed size so far, its final zero byte included.
    used: Int,
    /// How many more pointers may be followed.
    pointers: Int,
    /// The offset after the name's own bytes, once the first pointer has
    /// moved `at` elsewhere.
    after: Option(Int),
  )
}

/// Reads a name that may be compressed, and returns it with the offset
/// after its own bytes.
fn read_name(
  message: BitArray,
  at: Int,
) -> Result(#(Name, Int), ResponseError) {
  read_labels(
    message,
    Cursor(
      at:,
      run: at,
      reversed: [],
      used: 1,
      pointers: limits.max_dns_name_pointers,
      after: None,
    ),
  )
}

/// Reads one length byte and what it introduces. The top two bits choose
/// among a label, a pointer and the reserved types.
fn read_labels(
  message: BitArray,
  cursor: Cursor,
) -> Result(#(Name, Int), ResponseError) {
  let at = cursor.at

  // The patterns run from the shortest form to the fallbacks, so a pointer
  // or a label cut short by the end of the message reaches `Truncated`.
  case message {
    // The root label ends the name.
    <<_:bytes-size(at), 0, _:bytes>> ->
      wire.from_labels(list.reverse(cursor.reversed))
      |> result.replace_error(BadName)
      |> result.map(fn(name) { #(name, option.unwrap(cursor.after, at + 1)) })

    <<_:bytes-size(at), 3:size(2), target:size(14), _:bytes>> ->
      follow(message, cursor, target)

    <<_:bytes-size(at), 1:size(2), _:size(6), _:bytes>>
    | <<_:bytes-size(at), 2:size(2), _:size(6), _:bytes>> ->
      Error(ReservedLabelType)

    <<
      _:bytes-size(at),
      0:size(2),
      length:size(6),
      label:bytes-size(length),
      _:bytes,
    >> -> {
      let used = cursor.used + 1 + length

      // The size is checked before the label is kept, so no name grows
      // past 255 bytes however its pointers are arranged.
      case used > 255 {
        True -> Error(BadName)
        False ->
          read_labels(
            message,
            Cursor(
              ..cursor,
              at: at + 1 + length,
              reversed: [label, ..cursor.reversed],
              used:,
            ),
          )
      }
    }

    _ -> Error(Truncated)
  }
}

/// Moves to a pointer's target. The target must be before the current run
/// of labels and after the header. The target becomes the start of the next
/// run, so every later pointer must go further back still.
fn follow(
  message: BitArray,
  cursor: Cursor,
  target: Int,
) -> Result(#(Name, Int), ResponseError) {
  use <- bool.guard(
    target >= cursor.run || target < header_bytes,
    Error(PointerNotBackward),
  )
  use <- bool.guard(cursor.pointers == 0, Error(TooManyPointers))

  // Only the first pointer decides where the name's own bytes end.
  let after = option.unwrap(cursor.after, cursor.at + 2)

  read_labels(
    message,
    Cursor(
      ..cursor,
      at: target,
      run: target,
      pointers: cursor.pointers - 1,
      after: Some(after),
    ),
  )
}

/// The offset after a name in a section that is not decoded. A pointer ends
/// the name's own bytes and is not followed, so this only moves forwards.
fn skip_name(message: BitArray, at: Int) -> Result(Int, ResponseError) {
  case message {
    <<_:bytes-size(at), 0, _:bytes>> -> Ok(at + 1)
    <<_:bytes-size(at), 3:size(2), _:size(14), _:bytes>> -> Ok(at + 2)
    <<_:bytes-size(at), 1:size(2), _:size(6), _:bytes>>
    | <<_:bytes-size(at), 2:size(2), _:size(6), _:bytes>> ->
      Error(ReservedLabelType)
    <<_:bytes-size(at), 0:size(2), length:size(6), _:bytes>> ->
      skip_name(message, at + 1 + length)
    _ -> Error(Truncated)
  }
}
