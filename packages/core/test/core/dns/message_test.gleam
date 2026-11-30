//// The DNS message layer: query bytes, TCP framing and the response
//// decoder, with every refusal, hostile compression, and arbitrary bytes.

import core/dns/message.{
  AliasRefused, Answer, BadName, BadOpt, BadRecord, Complete, Delegation,
  MessageTooLarge, NeedMore, NoSuchName, NotAResponse, OtherCode,
  PointerNotBackward, QueryRefused, Question, ReservedLabelType, ServerAnswered,
  ServerFailed, Text, TooManyAnswers, TooManyPointers, TrailingBytes, Truncated,
  TruncationFlagged, UnexpectedBytes, UnexpectedRecord, WrongId, WrongOpcode,
  WrongQuestion, ZoneKeys,
}
import core/dns/support.{Parts}
import core/dnssec/wire.{Record}
import core/limits
import gleam/bit_array
import gleam/dynamic.{type Dynamic}
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import qcheck

const owner = "agents.user._pondline.example.com"

fn question() -> message.Question {
  Question(support.name(owner), Text)
}

fn decode(bytes: BitArray) -> Result(message.Answer, message.ResponseError) {
  message.decode_response(bytes, question(), support.id(7))
}

/// A good answer: one TXT record and its RRSIG.
fn good() -> support.Parts {
  support.reply(question(), 7, [
    support.txt(owner, "pondline:v=1"),
    support.rrsig(owner, 16, "example.com"),
  ])
}

fn size_of(parts: support.Parts) -> Int {
  bit_array.byte_size(support.write(parts))
}

// ------------------------------------------------------------------- query

pub fn a_query_id_is_exactly_two_bytes_test() {
  assert message.query_id(<<>>) == Error(Nil)
  assert message.query_id(<<1>>) == Error(Nil)
  assert message.query_id(<<1, 2, 3>>) == Error(Nil)
  let assert Ok(_) = message.query_id(<<1, 2>>)
}

/// Every byte of a query: RD alone in the flags, one question, and an OPT
/// record with DO set.
pub fn a_query_has_exactly_these_bytes_test() {
  let question = Question(support.name("a.example"), Delegation)

  assert message.encode_query(question, support.id(0xbeef))
    == <<
      0xbe, 0xef, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, "a":utf8, 7, "example":utf8,
      0, 0, 43, 0, 1, 0, 0, 41, 0x40, 0, 0, 0, 0x80, 0, 0, 0,
    >>
}

/// The queries are byte for byte the ones an independent client sent to
/// the real resolvers that answered them.
pub fn a_query_matches_the_recorded_ones_test() {
  let recorded = support.recording("cloudflare_com_ecdsa.dns").exchanges
  let questions = [
    Question(support.name("_dmarc.cloudflare.com"), Text),
    Question(support.name("cloudflare.com"), ZoneKeys),
    Question(support.name("cloudflare.com"), Delegation),
    Question(support.name("com"), ZoneKeys),
    Question(support.name("com"), Delegation),
    Question(support.name("."), ZoneKeys),
  ]

  assert list.length(recorded) == 6
  list.each(list.zip(questions, recorded), fn(pair) {
    let id = support.id(support.id_of({ pair.1 }.query))
    assert message.encode_query(pair.0, id) == { pair.1 }.query
  })
}

pub fn the_longest_query_fits_its_frame_test() {
  let label = string.repeat("a", 61)
  let assert Ok(longest) =
    wire.parse_name(string.join([label, label, label, label], "."))
  let query = message.encode_query(Question(longest, Text), support.id(1))

  let assert <<length:size(16), rest:bytes>> = message.frame(query)
  assert rest == query
  assert length == bit_array.byte_size(query)
}

// ----------------------------------------------------------------- framing

/// Any split of a framed message gives the same message, down to one byte
/// at a time.
pub fn framing_does_not_depend_on_chunks_test() {
  let framed = message.frame(<<1, 2, 3, 4, 5>>)

  list.each([1, 2, 3, 6, 7], fn(size) {
    assert feed_in_chunks(message.new_framer(), framed, size)
      == Ok(Complete(<<1, 2, 3, 4, 5>>))
  })
}

fn feed_in_chunks(
  framer: message.Framer,
  bytes: BitArray,
  size: Int,
) -> Result(message.Framing, message.FrameError) {
  let taken = int.min(size, bit_array.byte_size(bytes))
  let assert <<chunk:bytes-size(taken), rest:bytes>> = bytes
  case message.feed(framer, chunk) {
    Ok(NeedMore(next)) if rest != <<>> -> feed_in_chunks(next, rest, size)
    other -> other
  }
}

pub fn an_empty_chunk_changes_nothing_test() {
  let assert Ok(NeedMore(framer)) = message.feed(message.new_framer(), <<>>)
  assert message.feed(framer, <<0, 1, 9>>) == Ok(Complete(<<9>>))
}

/// The largest length is accepted and one more is refused by its prefix
/// alone, before a byte of the message arrives.
pub fn a_length_above_the_limit_is_refused_by_its_prefix_test() {
  let limit = limits.max_dns_message_bytes

  let assert Ok(NeedMore(_)) =
    message.feed(message.new_framer(), <<limit:size(16)>>)
  assert message.feed(message.new_framer(), <<{ limit + 1 }:size(16)>>)
    == Error(MessageTooLarge)
}

pub fn bytes_after_the_message_are_refused_test() {
  assert message.feed(message.new_framer(), <<0, 1, 9, 9>>)
    == Error(UnexpectedBytes)

  let assert Ok(NeedMore(framer)) =
    message.feed(message.new_framer(), <<0, 2, 9>>)
  assert message.feed(framer, <<9, 9>>) == Error(UnexpectedBytes)
}

// ---------------------------------------------------------------- accepted

pub fn a_good_answer_is_decoded_test() {
  let text = support.txt(owner, "pondline:v=1")
  let signature = support.rrsig(owner, 16, "example.com")

  assert decode(support.write(good()))
    == Ok(
      Answer(data: [text], signatures: [
        message.Signature(signature, support.name("example.com")),
      ]),
    )
}

/// The question is compared as DNS compares names, and so is an owner.
pub fn names_are_compared_without_case_test() {
  let upper = string.uppercase(owner)
  let parts =
    support.reply(Question(support.name(upper), Text), 7, [
      support.txt(upper, "x"),
    ])

  let assert Ok(Answer(data: [_], signatures: [])) =
    decode(support.write(parts))
}

/// Success with no answer is an answer with nothing in it. It is the
/// assembly that treats it as a failure.
pub fn an_empty_answer_is_not_an_error_test() {
  assert decode(support.write(Parts(..good(), answers: [])))
    == Ok(Answer(data: [], signatures: []))
}

/// A compressed owner is expanded, through one pointer and through a label
/// followed by a pointer.
pub fn compressed_owners_are_expanded_test() {
  // The owner is a pointer to the question's name at offset 12.
  let whole = <<0xc00c:size(16), txt_rest("a"):bits>>

  // The same name written as its first label and a pointer to the rest.
  let split = <<6, "agents":utf8, 0xc013:size(16), txt_rest("b"):bits>>
  let parts = Parts(..good(), answers: [whole, split])

  let assert Ok(Answer(data: [second, first], signatures: [])) =
    decode(support.write(parts))
  assert first == support.txt(owner, "a")
  assert second == support.txt(owner, "b")
}

/// Everything after the owner of a TXT record with one string.
fn txt_rest(text: String) -> BitArray {
  let length = string.byte_size(text)
  <<
    16:size(16),
    1:size(16),
    300:size(32),
    { length + 1 }:size(16),
    length,
    text:utf8,
  >>
}

/// The authority and additional sections are walked and not read: a record
/// of any type and class, with any pointer for an owner, is skipped.
pub fn other_sections_are_walked_and_not_read_test() {
  // The second owner points forwards. That would be refused if followed.
  let soa = <<0, 6:size(16), 1:size(16), 0:size(32), 3:size(16), 1, 2, 3>>
  let wild = <<
    0xffff:size(16),
    99:size(16),
    4:size(16),
    0:size(32),
    0:size(16),
  >>
  let parts =
    Parts(..good(), authorities: [soa, wild], additionals: [
      wild,
      support.opt(0),
      soa,
    ])

  let assert Ok(_) = decode(support.write(parts))
}

pub fn a_response_without_opt_is_accepted_test() {
  let assert Ok(_) = decode(support.write(Parts(..good(), additionals: [])))
}

// ------------------------------------------------------------ header checks

pub fn header_refusals_test() {
  let cases = [
    #(Parts(..good(), id: 8), WrongId),
    #(Parts(..good(), flags: 0x0180), NotAResponse),
    #(Parts(..good(), flags: 0x8980), WrongOpcode),
    #(Parts(..good(), flags: 0x8380), TruncationFlagged),
    #(Parts(..good(), flags: 0x8181), ServerAnswered(OtherCode)),
    #(Parts(..good(), flags: 0x8182), ServerAnswered(ServerFailed)),
    #(Parts(..good(), flags: 0x8183), ServerAnswered(NoSuchName)),
    #(Parts(..good(), flags: 0x8185), ServerAnswered(QueryRefused)),
  ]

  list.each(cases, fn(entry) {
    assert decode(support.write(entry.0)) == Error(entry.1)
  })
}

/// Any four-bit code but zero is an error, so a new one cannot read as
/// success.
pub fn every_nonzero_code_is_an_error_test() {
  list.each(support.range(1, 15), fn(code) {
    let parts = Parts(..good(), flags: 0x8180 + code)
    let assert Error(ServerAnswered(_)) = decode(support.write(parts))
  })
}

/// A server that could not parse the query may answer without a question,
/// and is still reported by its code.
pub fn a_code_is_reported_without_a_question_test() {
  let parts = Parts(..good(), flags: 0x8181, questions: [], answers: [])
  assert decode(support.write(parts)) == Error(ServerAnswered(OtherCode))
}

pub fn question_refusals_test() {
  let right = support.question_bytes(question())
  let other_name =
    support.question_bytes(Question(support.name("example.com"), Text))
  let other_type =
    support.question_bytes(Question(support.name(owner), Delegation))
  let assert Ok(prefix) =
    bit_array.slice(right, 0, bit_array.byte_size(right) - 2)
  let other_class = <<prefix:bits, 3:size(16)>>

  list.each(
    [[], [right, right], [other_name], [other_type], [other_class]],
    fn(questions) {
      assert decode(support.write(Parts(..good(), questions:)))
        == Error(WrongQuestion)
    },
  )
}

// ---------------------------------------------------------- record refusals

/// The limit is accepted, and one more is refused from the count alone: the
/// message holds no answer at all.
pub fn the_answer_count_is_checked_before_any_record_test() {
  let limit = limits.max_dns_answer_records
  let record = wire.encode_record(support.txt(owner, "x"))
  let full = Parts(..good(), answers: list.repeat(record, limit))
  let empty = Parts(..good(), answers: [])

  let assert Ok(Answer(data:, ..)) = decode(support.write(full))
  assert list.length(data) == limit
  assert decode(support.write_counting(empty, limit + 1))
    == Error(TooManyAnswers)
}

pub fn unexpected_records_are_refused_test() {
  let records = [
    // Another owner, a parent and a child included.
    support.txt("example.com", "x"),
    support.txt("a." <> owner, "x"),
    // Another type at the right owner.
    support.dnskey(owner),
    support.ds(owner),
    // A signature that covers something else.
    support.rrsig(owner, 48, "example.com"),
    support.rrsig("example.com", 16, "example.com"),
  ]

  list.each(records, fn(record) {
    let parts = support.reply(question(), 7, [support.txt(owner, "x"), record])
    assert decode(support.write(parts)) == Error(UnexpectedRecord)
  })
}

/// A type the verifier does not model is refused in an answer, and so is an
/// OPT record.
pub fn an_unmodelled_type_is_refused_test() {
  let owner_bytes = wire.name_wire(support.name(owner))
  let address = <<
    owner_bytes:bits,
    1:size(16),
    1:size(16),
    0:size(32),
    4:size(16),
    1,
    1,
    1,
    1,
  >>

  assert decode(support.write(Parts(..good(), answers: [address])))
    == Error(UnexpectedRecord)

  // An OPT record's class is a size, so it is refused by its class first.
  assert decode(support.write(Parts(..good(), answers: [support.opt(0)])))
    == Error(BadRecord(wire.ClassNotIn))
}

/// An alias anywhere refuses the answer by name, whatever came with it. A
/// resolver that follows one adds the target's records.
pub fn an_alias_is_refused_test() {
  let alias = fn(at, rtype) {
    Record(support.name(at), 300, wire.Alias(rtype, <<0>>))
  }
  let target = support.txt("elsewhere.example", "x")

  list.each(
    [
      [alias(owner, 5)],
      [alias(owner, 5), target],
      [target, alias(owner, 5)],
      [alias("example.com", 39), alias(owner, 5), target],
      [alias("example.com", 39)],
    ],
    fn(answers) {
      let parts = support.reply(question(), 7, answers)
      assert decode(support.write(parts)) == Error(AliasRefused)
    },
  )
}

/// The data of a CNAME may be compressed. It is never read, so even data
/// that is not a name is only an alias.
pub fn an_alias_is_refused_without_reading_its_target_test() {
  let compressed = <<
    0xc00c:size(16),
    5:size(16),
    1:size(16),
    0:size(32),
    2:size(16),
    0xc00c:size(16),
  >>

  assert decode(support.write(Parts(..good(), answers: [compressed])))
    == Error(AliasRefused)
}

pub fn a_class_other_than_in_is_refused_test() {
  let chaos = <<
    0xc00c:size(16),
    16:size(16),
    3:size(16),
    0:size(32),
    2:size(16),
    1,
    "x":utf8,
  >>

  assert decode(support.write(Parts(..good(), answers: [chaos])))
    == Error(BadRecord(wire.ClassNotIn))
}

/// RFC 4034 forbids compressing an RRSIG's signer. One that points at a
/// perfectly good name is still refused.
pub fn a_compressed_signer_is_refused_test() {
  let fixed = <<
    16:size(16),
    15,
    5,
    300:size(32),
    2_000_000_000:size(32),
    1_000_000_000:size(32),
    1:size(16),
  >>

  // The pointer names `example.com` inside the question, so expanding it
  // would have given the right signer.
  let rdata = <<fixed:bits, 0xc022:size(16), 3:size(512)>>
  let record = <<
    0xc00c:size(16),
    46:size(16),
    1:size(16),
    300:size(32),
    { bit_array.byte_size(rdata) }:size(16),
    rdata:bits,
  >>
  let parts = Parts(..good(), answers: [record])
  let assert Ok(<<7, "example":utf8>>) =
    bit_array.slice(support.write(parts), 0x22, 8)

  assert decode(support.write(parts)) == Error(BadRecord(wire.RrsigMalformed))
}

pub fn malformed_data_is_refused_test() {
  let record = fn(rtype, rdata: BitArray) {
    <<
      0xc00c:size(16),
      rtype:size(16),
      1:size(16),
      0:size(32),
      { bit_array.byte_size(rdata) }:size(16),
      rdata:bits,
    >>
  }
  let cases = [
    #(record(16, <<>>), wire.TxtMalformed),
    #(record(16, <<5, 1>>), wire.TxtMalformed),
    #(record(48, <<1, 1, 3, 8>>), wire.DnskeyMalformed),
    #(record(43, <<1, 1, 8, 2>>), wire.DsMalformed),
    #(record(46, <<16:size(16)>>), wire.RrsigMalformed),
  ]

  list.each(cases, fn(entry) {
    assert decode(support.write(Parts(..good(), answers: [entry.0])))
      == Error(BadRecord(entry.1))
  })
}

// --------------------------------------------------------------------- OPT

/// The upper bits of the response code are in the OPT record, so a header
/// that says success can still be an error.
pub fn an_extended_code_is_an_error_test() {
  assert decode(support.write(Parts(..good(), additionals: [support.opt(1)])))
    == Error(ServerAnswered(OtherCode))
}

pub fn bad_opt_records_are_refused_test() {
  let version_one = <<
    0,
    41:size(16),
    1232:size(16),
    0,
    1,
    0:size(16),
    0:size(16),
  >>
  let named = <<
    1,
    "a":utf8,
    0,
    41:size(16),
    1232:size(16),
    0,
    0,
    0:size(16),
    0:size(16),
  >>

  list.each(
    [
      [support.opt(0), support.opt(0)],
      [support.opt(0), support.opt(1)],
      [version_one],
      [named],
    ],
    fn(additionals) {
      assert decode(support.write(Parts(..good(), additionals:)))
        == Error(BadOpt)
    },
  )
}

// ------------------------------------------------------------------- sizes

/// Every proper prefix of a real response is refused, and so is the whole
/// response with one more byte.
pub fn every_prefix_of_a_response_is_refused_test() {
  let assert [first, ..] = support.recording("torproject_org_rsa.dns").exchanges
  let question = Question(support.name("_dmarc.torproject.org"), Text)
  let id = support.id(support.id_of(first.query))
  let read = message.decode_response(_, question, id)
  let size = bit_array.byte_size(first.response)

  let assert Ok(_) = read(first.response)
  list.each(support.range(0, size - 1), fn(length) {
    let assert Ok(prefix) = bit_array.slice(first.response, 0, length)
    assert read(prefix) == Error(Truncated)
  })
  assert read(<<first.response:bits, 0>>) == Error(TrailingBytes)
}

pub fn a_record_past_the_end_is_truncated_test() {
  let record = <<
    0xc00c:size(16),
    16:size(16),
    1:size(16),
    0:size(32),
    200:size(16),
    0,
  >>
  let parts =
    Parts(..good(), answers: [record], additionals: [], authorities: [])
  assert decode(support.write(parts)) == Error(Truncated)

  let parts =
    Parts(..good(), answers: [], authorities: [record], additionals: [])
  assert decode(support.write(parts)) == Error(Truncated)
}

// ------------------------------------------------------------- compression

/// A response whose one answer has this owner, followed by a TXT record's
/// remaining fields.
fn with_owner(owner_bytes: BitArray) -> BitArray {
  let record = <<owner_bytes:bits, txt_rest("x"):bits>>
  support.write(Parts(..good(), answers: [record], additionals: []))
}

/// The offset of the first answer in a response from `with_owner`.
fn answer_at() -> Int {
  size_of(Parts(..good(), answers: [], additionals: []))
}

pub fn a_pointer_to_itself_is_refused_test() {
  let target = answer_at()
  assert decode(with_owner(<<3:size(2), target:size(14)>>))
    == Error(PointerNotBackward)
}

/// The pointer targets an offset before its own, but it targets the label
/// that it follows. A check against the pointer's own offset would loop.
pub fn a_pointer_into_its_own_labels_is_refused_test() {
  let target = answer_at()
  assert decode(with_owner(<<1, "a":utf8, 3:size(2), target:size(14)>>))
    == Error(PointerNotBackward)
}

/// The target holds the very name that would be accepted, so only its
/// position can refuse it.
pub fn a_forward_pointer_is_refused_test() {
  let name_bytes = wire.name_wire(support.name(owner))
  let size = bit_array.byte_size(name_bytes)

  // The owner points past the record's twelve fixed bytes and the length
  // of its one string, whose bytes are the wanted name.
  let target = answer_at() + 13
  let record = <<
    3:size(2),
    target:size(14),
    16:size(16),
    1:size(16),
    300:size(32),
    { size + 1 }:size(16),
    size,
    name_bytes:bits,
  >>
  let bytes = support.write(Parts(..good(), answers: [record], additionals: []))

  assert bit_array.slice(bytes, target, size) == Ok(name_bytes)
  assert decode(bytes) == Error(PointerNotBackward)
}

pub fn a_pointer_into_the_header_is_refused_test() {
  list.each([0, 4, 11], fn(target) {
    assert decode(with_owner(<<3:size(2), target:size(14)>>))
      == Error(PointerNotBackward)
  })
}

/// A question's name has nothing before it but the header, so it cannot be
/// compressed at all.
pub fn a_compressed_question_is_refused_test() {
  let compressed = <<0xc00c:size(16), 16:size(16), 1:size(16)>>
  assert decode(support.write(Parts(..good(), questions: [compressed])))
    == Error(PointerNotBackward)
}

/// Pointers that all go backwards are followed up to the limit and no
/// further. Each hop is two bytes and adds no label, so without the limit
/// the chain could be as long as the message.
pub fn a_long_chain_of_pointers_is_refused_test() {
  let limit = limits.max_dns_name_pointers

  let assert Ok(Answer(data: [_, _], ..)) = decode(pointer_chain(limit - 1))
  assert decode(pointer_chain(limit)) == Error(TooManyPointers)
  assert decode(pointer_chain(2000)) == Error(TooManyPointers)
}

/// A response with two answers. The first is a TXT record whose one data
/// string is `hops` pointers: the first to the question's name, and each
/// later one to the pointer before it. The second answer's owner points at
/// the last of them, so reading it follows `hops + 1` pointers.
fn pointer_chain(hops: Int) -> BitArray {
  let first_answer = answer_at()

  // The data follows a two-byte owner and ten fixed bytes. Strings hold an
  // even number of bytes, so every pointer is whole inside one string.
  let data = first_answer + 12
  let per_string = 127
  let position = fn(index) { data + index * 2 + index / per_string + 1 }
  let pointer = fn(index) {
    let target = case index {
      0 -> 12
      _ -> position(index - 1)
    }
    <<3:size(2), target:size(14)>>
  }
  let strings =
    support.range(0, hops - 1)
    |> list.map(pointer)
    |> list.sized_chunk(per_string)
    |> list.map(fn(chunk) {
      <<{ list.length(chunk) * 2 }, bit_array.concat(chunk):bits>>
    })
    |> bit_array.concat
  let carrier = <<
    0xc00c:size(16),
    16:size(16),
    1:size(16),
    300:size(32),
    { bit_array.byte_size(strings) }:size(16),
    strings:bits,
  >>
  let last = <<
    3:size(2),
    { position(hops - 1) }:size(14),
    txt_rest("x"):bits,
  >>

  support.write(Parts(..good(), answers: [carrier, last], additionals: []))
}

pub fn reserved_label_types_are_refused_test() {
  list.each([0x40, 0x7f, 0x80, 0xbf], fn(length) {
    assert decode(with_owner(<<length, 0>>)) == Error(ReservedLabelType)

    let record = <<length, 0, txt_rest("x"):bits>>
    let parts = Parts(..good(), authorities: [record])
    assert decode(support.write(parts)) == Error(ReservedLabelType)
  })
}

/// Expansion cannot make a name longer than 255 bytes, though both halves
/// are legal alone.
pub fn an_expanded_name_over_the_limit_is_refused_test() {
  let label = <<60, string.repeat("a", 60):utf8>>
  let long = bit_array.concat([label, label, label, label])
  assert decode(with_owner(<<long:bits, 0xc00c:size(16)>>)) == Error(BadName)
}

pub fn an_unprintable_label_is_refused_test() {
  assert decode(with_owner(<<1, 7, 0>>)) == Error(BadName)
  assert decode(with_owner(<<3, "a.b":utf8, 0>>)) == Error(BadName)
}

// -------------------------------------------------------------- total, work

/// The qcheck seed for the decoder's random inputs. It is fixed so that a
/// failure is the same on every machine.
const decoder_seed = 1712

fn property(
  count: Int,
  generator: qcheck.Generator(a),
  check: fn(a) -> Nil,
) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(count)
  |> qcheck.with_seed(qcheck.seed(decoder_seed))
  |> qcheck.run(generator, check)
}

/// Arbitrary bytes after a header that passes every check, so the bytes
/// are read as a question and records. Anything but a crash is a pass.
pub fn arbitrary_bytes_never_crash_the_decoder_test() {
  let counts = qcheck.bounded_int(0, 3)
  let generator = qcheck.tuple3(qcheck.byte_aligned_bit_array(), counts, counts)

  property(2000, generator, fn(input) {
    let #(body, answers, additionals) = input
    let _ = decode(body)
    let _ =
      decode(<<
        7:size(16),
        0x8180:size(16),
        1:size(16),
        answers:size(16),
        answers:size(16),
        additionals:size(16),
        support.question_bytes(question()):bits,
        body:bits,
      >>)

    Nil
  })
}

/// A real response with one byte replaced is decoded or refused, and a
/// record that is accepted is still at the owner that was asked about.
pub fn a_changed_byte_never_crashes_the_decoder_test() {
  let assert [first, ..] = support.recording("ietf_org_mixed.dns").exchanges
  let asked = support.name("_dmarc.ietf.org")
  let id = support.id(support.id_of(first.query))
  let last = bit_array.byte_size(first.response) - 1
  let generator =
    qcheck.tuple2(qcheck.bounded_int(0, last), qcheck.bounded_int(0, 255))

  property(2000, generator, fn(change) {
    let #(at, byte) = change
    let assert <<before:bytes-size(at), _, after:bytes>> = first.response
    let changed = <<before:bits, byte, after:bits>>

    // Only the case of a letter may differ from the name asked about.
    case message.decode_response(changed, Question(asked, Text), id) {
      Error(_) -> Nil
      Ok(answer) ->
        list.each(answer.data, fn(record) {
          assert bit_array.byte_size(wire.name_wire(record.owner))
            == bit_array.byte_size(wire.name_wire(asked))
        })
    }
  })
}

/// The generators reach what the properties are about: some changed
/// responses are accepted, and many different refusals occur.
pub fn changed_bytes_reach_many_outcomes_test() {
  let assert [first, ..] = support.recording("ietf_org_mixed.dns").exchanges
  let asked = Question(support.name("_dmarc.ietf.org"), Text)
  let id = support.id(support.id_of(first.query))
  let size = bit_array.byte_size(first.response)

  let outcomes =
    support.range(0, size - 1)
    |> list.flat_map(fn(at) {
      let assert <<before:bytes-size(at), byte, after:bytes>> = first.response
      list.map([0xff, 0x40], fn(mask) {
        let flipped = int.bitwise_exclusive_or(byte, mask)
        message.decode_response(<<before:bits, flipped, after:bits>>, asked, id)
      })
    })
  let refusals =
    list.filter_map(outcomes, fn(outcome) {
      case outcome {
        Ok(_) -> Error(Nil)
        Error(reason) -> Ok(reason)
      }
    })

  assert list.any(outcomes, result.is_ok)
  assert list.length(list.unique(refusals)) >= 8
}

@external(erlang, "erlang", "self")
fn self() -> Dynamic

type Item {
  Reductions
}

@external(erlang, "erlang", "process_info")
fn process_info(process: Dynamic, item: Item) -> #(Item, Int)

/// The worst message this decoder will read: as many records as the limits
/// allow in both kinds of section, where every answer's owner follows as
/// many pointers as it may. Reductions count the VM's work, not time, so the
/// bound does not depend on the machine's load. The one observed on
/// 2026-11-29 was under 40,000.
pub fn the_worst_response_costs_bounded_work_test() {
  let hops = limits.max_dns_name_pointers - 1
  let assert <<_:bytes-size(6), _:size(16), _:bytes-size(4), body:bytes>> =
    pointer_chain(hops)

  // The last record's owner is the end of the pointer chain. Repeating that
  // record makes every owner cost as much as one can.
  let record_size = 2 + bit_array.byte_size(txt_rest("x"))
  let assert Ok(last) =
    bit_array.slice(body, bit_array.byte_size(body) - record_size, record_size)
  let answers = limits.max_dns_answer_records
  let copies = bit_array.concat(list.repeat(last, answers - 2))
  let used = bit_array.byte_size(body) + bit_array.byte_size(copies) + 12

  // The authority section takes what is left of the largest message, at
  // the least that a record can occupy.
  let skipped = { limits.max_dns_message_bytes - used } / 11
  let filler = <<0, 1:size(16), 1:size(16), 0:size(32), 0:size(16)>>
  let message = <<
    7:size(16),
    0x8180:size(16),
    1:size(16),
    answers:size(16),
    skipped:size(16),
    0:size(16),
    body:bits,
    copies:bits,
    bit_array.concat(list.repeat(filler, skipped)):bits,
  >>

  let #(_, before) = process_info(self(), Reductions)
  let outcome = decode(message)
  let #(_, after) = process_info(self(), Reductions)

  let assert Ok(Answer(data:, ..)) = outcome
  assert list.length(data) == answers
  assert after - before < 400_000
}
