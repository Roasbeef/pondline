//// Published names and their record line (ADR-017, spec §4.1): the name
//// grammar, the owner name, the line's codec and every class of malformed
//// line, the TXT RRset and well-known wrappers, and the pin comparison.

import core/endpoint.{Loopback, Onion}
import core/id
import core/intro_key
import core/limits
import core/name_record.{
  type Record, Changed, DuplicateKey, Fresh, Malformed, MissingKey,
  MultipleRecords, NoRecord, NotARecord, Pin, Same, TooLong, UnknownVersion,
}
import core/time.{Instant}
import gleam/bit_array
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import qcheck

/// How many values each property is checked over, and its fixed seed.
const property_count = 200

const property_seed = 353

fn property(generator: qcheck.Generator(a), check: fn(a) -> Nil) -> Nil {
  qcheck.default_config()
  |> qcheck.with_test_count(property_count)
  |> qcheck.with_seed(qcheck.seed(property_seed))
  |> qcheck.run(generator, check)
}

fn repeat(text: String, count: Int) -> String {
  string.repeat(text, count)
}

/// `count` copies of one byte.
fn run(value: Int, count: Int) -> BitArray {
  bit_array.concat(list.repeat(<<value>>, count))
}

fn name(text: String) -> name_record.Name {
  let assert Ok(name) = name_record.parse_name(text)
  name
}

/// A record from a 32-byte onion key and checksum, a port, a queue and a
/// key hash, all drawn.
fn record_from(
  onion: BitArray,
  port: Int,
  queue: BitArray,
  hash: BitArray,
) -> Record {
  let assert <<key:bytes-size(32), checksum:bytes-size(2)>> = onion
  let assert Ok(address) =
    endpoint.onion_from_bytes(<<key:bits, checksum:bits, 3>>)
  let assert Ok(port) = endpoint.port(port)
  let assert Ok(queue) = id.from_bytes(queue)
  let assert Ok(hash) = intro_key.hash_from_bytes(hash)
  let assert Ok(record) = name_record.record(Onion(address, port), queue, hash)
  record
}

fn records() -> qcheck.Generator(Record) {
  qcheck.map4(
    qcheck.fixed_size_byte_aligned_bit_array(34),
    qcheck.bounded_int(1, 65_535),
    qcheck.fixed_size_byte_aligned_bit_array(16),
    qcheck.fixed_size_byte_aligned_bit_array(32),
    record_from,
  )
}

fn sample() -> Record {
  record_from(run(7, 34), 9000, run(0x0A, 16), run(0x0B, 32))
}

/// The sample record's line, to be altered by a test.
fn line() -> String {
  name_record.encode(sample())
}

fn host() -> String {
  let assert Onion(address:, ..) = name_record.mailbox(sample())
  endpoint.onion_host(address)
}

fn decodes(text: String) -> Result(Record, name_record.RecordError) {
  name_record.decode(text)
}

// -------------------------------------------------------------------- names

/// The owner name is `<user>.user._pondline.<domain>`, mirroring BIP 353.
/// This pins the exact string: dropping the `user` label changes it.
pub fn the_owner_name_is_pinned_test() {
  assert name_record.owner_name(name("agents@example.com"))
    == "agents.user._pondline.example.com"
}

/// A name prints in its one spelling, and its fallback URL is the well-known
/// path of the domain.
pub fn a_name_prints_and_has_a_fallback_url_test() {
  let agents = name("agents@example.com")

  assert name_record.name_to_string(agents) == "agents@example.com"
  assert name_record.well_known_url(agents)
    == "https://example.com/.well-known/pondline/agents"
}

/// Names the grammar accepts: A-labels as written, digits and inner
/// hyphens, deep domains.
pub fn names_that_parse_test() {
  let accepted = [
    "agents@example.com", "a@b.c", "a-b-c@x1.example.org",
    "support@xn--bcher-kva.example", "0@0.0", "a@localhost",
  ]

  assert list.all(accepted, fn(text) {
    case name_record.parse_name(text) {
      Ok(parsed) -> name_record.name_to_string(parsed) == text
      Error(_) -> False
    }
  })
}

/// Names the grammar refuses, each by its class: uppercase, wrong `@`
/// count, empty or hyphen-edged labels, non-ASCII, whitespace, a trailing
/// dot, an empty label.
pub fn names_that_do_not_parse_test() {
  let parse = name_record.parse_name

  assert parse("Agents@example.com") == Error(name_record.BadUser)
  assert parse("agents@Example.com") == Error(name_record.BadDomain)
  assert parse("agents@example.COM") == Error(name_record.BadDomain)
  assert parse("agentsexample.com") == Error(name_record.NotAName)
  assert parse("a@b@example.com") == Error(name_record.NotAName)
  assert parse("@example.com") == Error(name_record.BadUser)
  assert parse("agents@") == Error(name_record.BadDomain)
  assert parse("-a@example.com") == Error(name_record.BadUser)
  assert parse("a-@example.com") == Error(name_record.BadUser)
  assert parse("a.b@example.com") == Error(name_record.BadUser)
  assert parse("a_b@example.com") == Error(name_record.BadUser)
  assert parse("a b@example.com") == Error(name_record.BadUser)
  assert parse("é@example.com") == Error(name_record.BadUser)
  assert parse("a@exämple.com") == Error(name_record.BadDomain)
  assert parse("a@example.com.") == Error(name_record.BadDomain)
  assert parse("a@.example.com") == Error(name_record.BadDomain)
  assert parse("a@exa..mple.com") == Error(name_record.BadDomain)
  assert parse("a@-example.com") == Error(name_record.BadDomain)
  assert parse("a@example-.com") == Error(name_record.BadDomain)
  assert parse("a@exa_mple.com") == Error(name_record.BadDomain)
  assert parse("") == Error(name_record.NotAName)
}

/// A label is at most 63 bytes, in the user and in the domain alike.
pub fn a_label_is_at_most_63_bytes_test() {
  let parse = name_record.parse_name

  assert parse(repeat("u", 63) <> "@example.com") != Error(name_record.BadUser)
  assert parse(repeat("u", 64) <> "@example.com") == Error(name_record.BadUser)
  assert parse("a@" <> repeat("d", 63) <> ".com")
    != Error(name_record.BadDomain)
  assert parse("a@" <> repeat("d", 64) <> ".com")
    == Error(name_record.BadDomain)
}

/// The owner name must fit 255 bytes in wire form, which is its text plus
/// two. With a one-letter user the domain may be 236 bytes and not 237.
pub fn the_owner_name_fits_255_bytes_in_wire_form_test() {
  let domain = fn(last: Int) {
    repeat(repeat("d", 63) <> ".", 3) <> repeat("x", last)
  }
  let exact = "a@" <> domain(44)
  let over = "a@" <> domain(45)
  let assert Ok(fits) = name_record.parse_name(exact)

  assert string.byte_size(name_record.owner_name(fits)) + 2 == 255
  assert name_record.parse_name(over) == Error(name_record.NameTooLong)
}

// ------------------------------------------------------------ the line codec

/// A line is `pondline:v=1;mb=<host>:<port>;q=<hex>;ik=<hex>` and is far
/// below one TXT character-string.
pub fn a_line_has_the_documented_shape_test() {
  let text = line()

  assert string.starts_with(text, "pondline:v=1;mb=" <> host() <> ":9000;q=")
  assert string.contains(text, ";q=0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a;ik=0b0b")
  assert string.byte_size(text) <= limits.max_name_record_bytes
}

/// Every record encodes to a line that decodes to it, through the line,
/// the TXT strings and the well-known document, and the line re-encodes to
/// itself.
pub fn a_record_round_trips_property_test() {
  property(records(), fn(record) {
    let text = name_record.encode(record)

    assert string.byte_size(text) <= limits.max_name_record_bytes
    assert decodes(text) == Ok(record)
    assert name_record.from_txt_strings([<<text:utf8>>]) == Ok(record)
    assert name_record.decode_well_known(<<
        name_record.encode_well_known(record):utf8,
      >>)
      == Ok(record)
    assert name_record.decode_well_known(<<text:utf8>>) == Ok(record)
  })
}

/// A record's accessors return what it was built from.
pub fn a_record_exposes_its_parts_test() {
  let record = sample()
  let assert Ok(queue) = id.from_bytes(run(0x0A, 16))
  let assert Ok(hash) = intro_key.hash_from_bytes(run(0x0B, 32))

  assert name_record.queue(record) == queue
  assert name_record.key_hash(record) == hash
  assert name_record.mailbox(record) == name_record.mailbox(sample())
}

/// A record cannot name a loopback mailbox.
pub fn a_loopback_mailbox_has_no_record_test() {
  let assert Ok(port) = endpoint.port(80)
  let assert Ok(queue) = id.from_bytes(<<0:128>>)
  let assert Ok(hash) = intro_key.hash_from_bytes(<<0:256>>)

  assert name_record.record(Loopback(port), queue, hash)
    == Error(name_record.MailboxNotOnion)
}

/// An unknown version fails closed, whatever else the line says, and the
/// version must come first.
pub fn an_unknown_version_is_refused_test() {
  let rest = string.drop_start(line(), string.length("pondline:v=1"))

  assert decodes("pondline:v=2" <> rest) == Error(UnknownVersion)
  assert decodes("pondline:v=" <> rest) == Error(UnknownVersion)
  assert decodes("pondline:v=10" <> rest) == Error(UnknownVersion)
  assert decodes("pondline:v=0" <> rest) == Error(UnknownVersion)
  assert decodes("pondline:v=2;nonsense") == Error(UnknownVersion)
  assert decodes("pondline:mb=x;v=1") == Error(UnknownVersion)
}

/// Text that is not a line at all.
pub fn text_without_the_prefix_is_not_a_record_test() {
  assert decodes("") == Error(NotARecord)
  assert decodes("Pondline:v=1") == Error(NotARecord)
  assert decodes(" pondline:v=1") == Error(NotARecord)
  assert decodes("pondline;v=1") == Error(NotARecord)
}

/// Each required key is required.
pub fn a_missing_key_is_refused_test() {
  let without = fn(prefix: String) {
    line()
    |> string.split(";")
    |> list.filter(fn(field) { !string.starts_with(field, prefix) })
    |> string.join(";")
  }

  assert decodes(without("mb=")) == Error(MissingKey)
  assert decodes(without("q=")) == Error(MissingKey)
  assert decodes(without("ik=")) == Error(MissingKey)
}

/// A repeated key is refused, the version and an unknown key included.
pub fn a_repeated_key_is_refused_test() {
  assert decodes(line() <> ";q=" <> string.repeat("0", 32))
    == Error(DuplicateKey)
  assert decodes(line() <> ";v=1") == Error(DuplicateKey)
  assert decodes(line() <> ";x=1;x=2") == Error(DuplicateKey)
}

/// Fields that are empty, have no `=`, an empty key or an empty value.
pub fn malformed_fields_are_refused_test() {
  assert decodes(line() <> ";") == Error(Malformed)
  assert decodes(line() <> ";;x=1") == Error(Malformed)
  assert decodes(line() <> ";x") == Error(Malformed)
  assert decodes(line() <> ";=1") == Error(Malformed)
  assert decodes(line() <> ";x=") == Error(Malformed)
}

/// Unknown optional keys are ignored: the same record decodes, and they
/// come after the version in any position.
pub fn an_unknown_optional_key_is_ignored_test() {
  let record = sample()
  let rest = string.drop_start(line(), string.length("pondline:v=1"))

  assert decodes(line() <> ";rv=abc") == Ok(record)
  assert decodes("pondline:v=1;rv=abc" <> rest) == Ok(record)
  assert decodes(line() <> ";rv=a=b;z=1") == Ok(record)
}

/// The mailbox must be a v3 onion in its one spelling: not loopback, not a
/// public host, not an uppercase or short or v2 name, and a port that is
/// plain decimal in range.
pub fn a_bad_mailbox_is_refused_test() {
  let with_mailbox = fn(mailbox: String) {
    decodes(
      "pondline:v=1;mb="
      <> mailbox
      <> ";q="
      <> string.repeat("0", 32)
      <> ";ik="
      <> string.repeat("0", 64),
    )
  }
  assert with_mailbox("127.0.0.1:9000") == Error(name_record.BadMailbox)
  assert with_mailbox("localhost:9000") == Error(name_record.BadMailbox)
  assert with_mailbox("example.com:9000") == Error(name_record.BadMailbox)
  assert with_mailbox("example.onion:9000") == Error(name_record.BadMailbox)
  assert with_mailbox(host()) == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":0") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":65536") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":065535") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":09000") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":+9000") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":-1") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":90a0") == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":9000:1") == Error(name_record.BadMailbox)
  assert with_mailbox(string.uppercase(host()) <> ":9000")
    == Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":65535") != Error(name_record.BadMailbox)
  assert with_mailbox(host() <> ":1") != Error(name_record.BadMailbox)
}

/// The queue and the key hash are lowercase hex of exactly their length.
pub fn bad_hex_is_refused_test() {
  let with = fn(queue: String, hash: String) {
    decodes(
      "pondline:v=1;mb=" <> host() <> ":9000;q=" <> queue <> ";ik=" <> hash,
    )
  }
  let queue = string.repeat("a", 32)
  let hash = string.repeat("b", 64)

  assert with(queue, hash) != Error(name_record.BadQueue)
  assert with(string.uppercase(queue), hash) == Error(name_record.BadQueue)
  assert with(string.repeat("a", 31), hash) == Error(name_record.BadQueue)
  assert with(string.repeat("a", 33), hash) == Error(name_record.BadQueue)
  assert with(string.repeat("g", 32), hash) == Error(name_record.BadQueue)
  assert with(queue, string.uppercase(hash)) == Error(name_record.BadKeyHash)
  assert with(queue, string.repeat("b", 63)) == Error(name_record.BadKeyHash)
  assert with(queue, string.repeat("b", 65)) == Error(name_record.BadKeyHash)
  assert with(queue, string.repeat("z", 64)) == Error(name_record.BadKeyHash)
}

/// A line is at most one character-string, and one byte more is refused
/// however well formed it is.
pub fn a_long_line_is_refused_test() {
  let padding = limits.max_name_record_bytes - string.byte_size(line()) - 3
  let at_limit = line() <> ";x=" <> string.repeat("a", padding)

  assert string.byte_size(at_limit) == limits.max_name_record_bytes
  assert decodes(at_limit) == Ok(sample())
  assert decodes(at_limit <> "a") == Error(TooLong)
}

/// Only printable ASCII is accepted: a space, a tab, a line break, a NUL, a
/// DEL or a non-ASCII byte anywhere is refused, unknown values included.
pub fn only_printable_ascii_is_accepted_test() {
  assert decodes(line() <> ";x=a b") == Error(Malformed)
  assert decodes(line() <> ";x=a\tb") == Error(Malformed)
  assert decodes(line() <> ";x=a\nb") == Error(Malformed)
  assert decodes(line() <> ";x=a\r") == Error(Malformed)
  assert decodes(line() <> ";x=a\u{0}") == Error(Malformed)
  assert decodes(line() <> ";x=a\u{7f}") == Error(Malformed)
  assert decodes(line() <> ";x=é") == Error(Malformed)
  assert decodes(line() <> "\n") == Error(Malformed)
}

/// A line that is a valid record with one random byte changed either is
/// refused or decodes to a record that re-encodes to the changed line: the
/// decoder has no spelling it accepts and re-encodes differently.
pub fn what_decodes_re_encodes_property_test() {
  let generator =
    qcheck.tuple2(
      qcheck.bounded_int(0, string.byte_size(line()) - 1),
      qcheck.bounded_int(0x21, 0x7e),
    )

  property(generator, fn(change) {
    let #(at, byte) = change
    let assert Ok(text) =
      bit_array.to_string(<<
        string.slice(line(), 0, at):utf8,
        byte,
        string.drop_start(line(), at + 1):utf8,
      >>)

    case decodes(text) {
      Ok(record) -> {
        assert name_record.encode(record) == text
      }
      Error(_) -> Nil
    }
  })
}

// -------------------------------------------------------------- TXT strings

/// From a TXT RRset, the one `pondline:` string is the record and the other
/// strings are ignored, bytes that are not text included.
pub fn the_one_pondline_string_is_the_record_test() {
  let record = sample()
  let ours = <<line():utf8>>

  assert name_record.from_txt_strings([ours]) == Ok(record)
  assert name_record.from_txt_strings([<<"v=spf1 -all":utf8>>, ours, <<255, 0>>])
    == Ok(record)
}

/// Zero `pondline:` strings is `NoRecord`, several are `MultipleRecords`
/// even when they are identical, and a lookalike prefix is not one.
pub fn zero_or_several_pondline_strings_are_refused_test() {
  let ours = <<line():utf8>>

  assert name_record.from_txt_strings([]) == Error(NoRecord)
  assert name_record.from_txt_strings([<<"v=spf1":utf8>>]) == Error(NoRecord)
  assert name_record.from_txt_strings([<<"Pondline:v=1":utf8>>])
    == Error(NoRecord)
  assert name_record.from_txt_strings([ours, ours]) == Error(MultipleRecords)
  assert name_record.from_txt_strings([ours, <<"pondline:v=2":utf8>>])
    == Error(MultipleRecords)
}

/// The one string that is not text, or is not a record, is refused by the
/// line's own decoder.
pub fn the_one_string_must_decode_test() {
  assert name_record.from_txt_strings([<<"pondline:v=2":utf8>>])
    == Error(UnknownVersion)
  assert name_record.from_txt_strings([<<"pondline:", 255>>])
    == Error(Malformed)
}

// --------------------------------------------------------------- well-known

/// A well-known document is the line and at most one newline.
pub fn a_well_known_document_allows_one_final_newline_test() {
  let record = sample()
  let text = line()

  assert name_record.decode_well_known(<<text:utf8>>) == Ok(record)
  assert name_record.decode_well_known(<<text:utf8, "\n":utf8>>) == Ok(record)
  assert name_record.encode_well_known(record) == text <> "\n"
}

/// A second newline, a carriage return, a leading newline, an embedded
/// newline, or text that is not UTF-8 is refused.
pub fn a_well_known_document_is_one_line_test() {
  let text = line()
  let decode = name_record.decode_well_known

  assert decode(<<text:utf8, "\n\n":utf8>>) == Error(Malformed)
  assert decode(<<text:utf8, "\r\n":utf8>>) == Error(Malformed)
  assert decode(<<"\n":utf8, text:utf8>>) == Error(NotARecord)
  assert decode(<<text:utf8, "\n":utf8, "x":utf8>>) == Error(Malformed)
  assert decode(<<text:utf8, 255>>) == Error(Malformed)
  assert decode(<<>>) == Error(NotARecord)
}

/// The document is at most `max_well_known_bytes`, and the line's own limit
/// still applies inside it.
pub fn a_well_known_document_is_bounded_test() {
  let big = <<line():utf8, ";x=":utf8, string.repeat("a", 1024):utf8>>

  assert bit_array.byte_size(big) > limits.max_well_known_bytes
  assert name_record.decode_well_known(big) == Error(TooLong)
  assert name_record.decode_well_known(<<
      line():utf8,
      ";x=":utf8,
      string.repeat("a", 300):utf8,
    >>)
    == Error(TooLong)
}

// --------------------------------------------------------------------- pins

fn hash(byte: Int) -> intro_key.KeyHash {
  let assert Ok(hash) = intro_key.hash_from_bytes(<<byte:size(256)>>)
  hash
}

/// First contact is `Fresh`, the pinned hash is `Same`, and any other hash
/// is `Changed` with the pinned hash and its date.
pub fn a_pin_is_fresh_same_or_changed_test() {
  let pin = Pin(name("a@b.c"), hash(1), Instant(1_800_000_000))

  assert name_record.check_pin(None, hash(1)) == Fresh
  assert name_record.check_pin(Some(pin), hash(1)) == Same
  assert name_record.check_pin(Some(pin), hash(2))
    == Changed(previous: hash(1), pinned_at: Instant(1_800_000_000))
}
