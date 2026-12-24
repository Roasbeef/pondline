//// Published names and their record line (ADR-017, spec §4.1): the name
//// grammar, the owner name, the line's codec and every class of malformed
//// line, the TXT RRset and well-known wrappers, and the pin comparison.

import core/dnssec/support as dnssec
import core/endpoint.{Loopback, Onion}
import core/id
import core/intro_key
import core/limits
import core/name_record.{
  type Change, type ChangeId, type Finding, type Pin, type PinCheck,
  type PinError, type Record, type VouchedBy, AnotherChangeGiven,
  ApprovalNotNeeded, Approved, BadChangeId, Causes, DnssecVouched, DuplicateKey,
  Finding, FirstContact, KeyChanged, MailboxChanged, Malformed, MissingKey,
  MovedToWebOrigin, MultipleRecords, NeedsApproval, NoIdGiven, NoRecord,
  NotARecord, NumericDomain, OnionDomain, PinForAnotherName, PinRow, PinWrite,
  QueueChanged, SameRecord, SingleLabelDomain, TooLong, UnknownVersion, Updated,
  WebOriginVouched,
}
import core/time.{Instant}
import gleam/bit_array
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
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
    "support@xn--bcher-kva.example", "0@0.a", "a@1.2.3.4a", "a@onion.example",
    "a@notonion.com",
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

/// Domains that fit the grammar and must never be looked up, each under its
/// own error.
pub fn domains_that_are_never_looked_up_test() {
  let refused = fn(domains: List(String), error) {
    list.each(domains, fn(domain) {
      assert name_record.parse_name("agents@" <> domain) == Error(error)
    })
  }

  // `onion` alone is also a single label, and is reported as the onion.
  let address = repeat("a", 55) <> "d"
  refused(
    ["onion", "example.onion", "a.b.onion", "1.onion", address <> ".onion"],
    OnionDomain,
  )

  refused(
    ["localhost", "com", "a", "1", "xn--p1ai", "4294967295"],
    SingleLabelDomain,
  )

  // `0x` and hex digits read as a number too, and so does `0x` alone.
  refused(
    [
      "1.2.3.0x4", "0x7f.0x0.0x0.0x1", "0x7f.1.0x0", "example.0x", "example.0x0",
      "example.0xabcdef", "example.0x0123456789", "1.0xff",
    ],
    NumericDomain,
  )

  // IPv4 addresses, shorthands for them, numbers too large for one, and
  // names that only end in a number.
  refused(
    [
      "1.1.1.1", "127.0.0.1", "0.0.0.0", "255.255.255.255", "127.1", "1.2.3",
      "0.0", "256.256.256.256", "1.2.3.4.5", "0177.0.0.01", "example.com.1",
      "a.0",
    ],
    NumericDomain,
  )
}

/// Last labels that are close to a number and are not one. Only the last
/// label decides, so a number before it is accepted.
pub fn domains_that_almost_end_in_a_number_parse_test() {
  list.each(
    [
      "example.0xg", "example.0xfg", "example.x0", "example.xff", "example.a0x1",
      "example.00x1", "example.1x2", "example.0x-1", "example.0x1-a",
      "example.ff", "example.1a", "example.1-2", "0x1.example", "1.example",
      "0x.com",
    ],
    fn(domain) {
      let text = "agents@" <> domain
      let assert Ok(parsed) = name_record.parse_name(text)
      assert name_record.name_to_string(parsed) == text
    },
  )
}

/// The grammar is judged first, so another spelling of a refused domain is
/// refused too.
pub fn other_spellings_of_refused_domains_do_not_parse_test() {
  list.each(
    [
      "a@example.ONION", "a@example.Onion", "a@example.onion.", "a@1.1.1.1.",
      "a@[::1]", "a@::1", "a@1.1.1.1:53", "a@example.0X1", "a@example.0xF",
    ],
    fn(text) {
      assert name_record.parse_name(text) == Error(name_record.BadDomain)
    },
  )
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

/// Whether a field of a finding is the pin's or another value.
type Field {
  Kept
  Other
}

/// Every combination of who vouched before and after, and of the key, the
/// mailbox and the queue each kept or changed.
fn combinations() -> List(#(VouchedBy, VouchedBy, Field, Field, Field)) {
  let vouchers = [DnssecVouched, WebOriginVouched]
  let fields = [Kept, Other]

  use before <- list.flat_map(vouchers)
  use after <- list.flat_map(vouchers)
  use key <- list.flat_map(fields)
  use mailbox <- list.flat_map(fields)
  use queue <- list.map(fields)
  #(before, after, key, mailbox, queue)
}

const pinned_at = Instant(1_800_000_000)

const now = Instant(1_800_000_500)

fn agents() -> name_record.Name {
  name("agents@example.com")
}

/// A record whose fields are the sample's, or other ones.
fn variant(key: Field, mailbox: Field, queue: Field) -> Record {
  let byte = fn(field, kept, other) {
    case field {
      Kept -> kept
      Other -> other
    }
  }

  record_from(
    run(byte(mailbox, 7, 8), 34),
    9000,
    run(byte(queue, 0x0A, 0x1A), 16),
    run(byte(key, 0x0B, 0x1B), 32),
  )
}

fn found(record: Record, vouched_by: VouchedBy) -> Finding {
  Finding(name: agents(), record:, vouched_by:)
}

/// `check_pin` with the real SHA-256, at `now`.
fn check(
  pin: Option(Pin),
  finding: Finding,
  approval: Option(ChangeId),
) -> Result(PinCheck, PinError) {
  name_record.check_pin(dnssec.verifier().sha256, pin, finding, approval, now)
}

/// A pin of the finding, made as a caller makes one: by first contact.
fn pin_of(finding: Finding) -> Pin {
  let assert Ok(FirstContact(PinWrite(replaces: None, pin:))) =
    name_record.check_pin(
      dnssec.verifier().sha256,
      None,
      finding,
      None,
      pinned_at,
    )
  pin
}

/// The change from a pin to a finding, which must need approval.
fn change_from(pin: Pin, after: Finding) -> Change {
  let assert Ok(NeedsApproval(change, NoIdGiven)) =
    check(Some(pin), after, None)
  change
}

/// The change between two findings, which must need approval.
fn change_between(before: Finding, after: Finding) -> Change {
  change_from(pin_of(before), after)
}

/// The identifier an operator types after being shown a change.
fn typed(change: Change) -> ChangeId {
  let assert Ok(id) = name_record.parse_change_id(name_record.change_id(change))
  id
}

/// The pin after the operator approves this change.
fn approved(pin: Pin, after: Finding) -> Pin {
  let approval = typed(change_from(pin, after))
  let assert Ok(Approved(PinWrite(replaces:, pin: accepted))) =
    check(Some(pin), after, Some(approval))

  assert replaces == Some(pin)
  accepted
}

/// What ADR-017 says of one combination.
type Expected {
  Same
  Update
  Ask(causes: List(String))
}

/// Who vouched before and after, and then the key, the mailbox and the
/// queue.
type Combination =
  #(VouchedBy, VouchedBy, Field, Field, Field)

/// All 32 combinations and their results, written out one by one. This is
/// data and not rules, so a mistake in the code's rules is not repeated
/// here.
fn table() -> List(#(Combination, Expected)) {
  [
    // DNSSEC before and after.
    #(#(DnssecVouched, DnssecVouched, Kept, Kept, Kept), Same),
    #(#(DnssecVouched, DnssecVouched, Kept, Kept, Other), Ask(["queue"])),
    #(#(DnssecVouched, DnssecVouched, Kept, Other, Kept), Ask(["mailbox"])),
    #(
      #(DnssecVouched, DnssecVouched, Kept, Other, Other),
      Ask(["mailbox", "queue"]),
    ),
    #(#(DnssecVouched, DnssecVouched, Other, Kept, Kept), Ask(["key"])),
    #(
      #(DnssecVouched, DnssecVouched, Other, Kept, Other),
      Ask(["key", "queue"]),
    ),
    #(
      #(DnssecVouched, DnssecVouched, Other, Other, Kept),
      Ask(["key", "mailbox"]),
    ),
    #(
      #(DnssecVouched, DnssecVouched, Other, Other, Other),
      Ask(["key", "mailbox", "queue"]),
    ),
    // From DNSSEC to the web origin.
    #(#(DnssecVouched, WebOriginVouched, Kept, Kept, Kept), Ask(["move"])),
    #(
      #(DnssecVouched, WebOriginVouched, Kept, Kept, Other),
      Ask(["move", "queue"]),
    ),
    #(
      #(DnssecVouched, WebOriginVouched, Kept, Other, Kept),
      Ask(["move", "mailbox"]),
    ),
    #(
      #(DnssecVouched, WebOriginVouched, Kept, Other, Other),
      Ask(["move", "mailbox", "queue"]),
    ),
    #(
      #(DnssecVouched, WebOriginVouched, Other, Kept, Kept),
      Ask(["key", "move"]),
    ),
    #(
      #(DnssecVouched, WebOriginVouched, Other, Kept, Other),
      Ask(["key", "move", "queue"]),
    ),
    #(
      #(DnssecVouched, WebOriginVouched, Other, Other, Kept),
      Ask(["key", "move", "mailbox"]),
    ),
    #(
      #(DnssecVouched, WebOriginVouched, Other, Other, Other),
      Ask(["key", "move", "mailbox", "queue"]),
    ),
    // From the web origin to DNSSEC.
    #(#(WebOriginVouched, DnssecVouched, Kept, Kept, Kept), Update),
    #(#(WebOriginVouched, DnssecVouched, Kept, Kept, Other), Ask(["queue"])),
    #(#(WebOriginVouched, DnssecVouched, Kept, Other, Kept), Ask(["mailbox"])),
    #(
      #(WebOriginVouched, DnssecVouched, Kept, Other, Other),
      Ask(["mailbox", "queue"]),
    ),
    #(#(WebOriginVouched, DnssecVouched, Other, Kept, Kept), Ask(["key"])),
    #(
      #(WebOriginVouched, DnssecVouched, Other, Kept, Other),
      Ask(["key", "queue"]),
    ),
    #(
      #(WebOriginVouched, DnssecVouched, Other, Other, Kept),
      Ask(["key", "mailbox"]),
    ),
    #(
      #(WebOriginVouched, DnssecVouched, Other, Other, Other),
      Ask(["key", "mailbox", "queue"]),
    ),
    // The web origin before and after.
    #(#(WebOriginVouched, WebOriginVouched, Kept, Kept, Kept), Same),
    #(#(WebOriginVouched, WebOriginVouched, Kept, Kept, Other), Ask(["queue"])),
    #(
      #(WebOriginVouched, WebOriginVouched, Kept, Other, Kept),
      Ask(["mailbox"]),
    ),
    #(
      #(WebOriginVouched, WebOriginVouched, Kept, Other, Other),
      Ask(["mailbox", "queue"]),
    ),
    #(#(WebOriginVouched, WebOriginVouched, Other, Kept, Kept), Ask(["key"])),
    #(
      #(WebOriginVouched, WebOriginVouched, Other, Kept, Other),
      Ask(["key", "queue"]),
    ),
    #(
      #(WebOriginVouched, WebOriginVouched, Other, Other, Kept),
      Ask(["key", "mailbox"]),
    ),
    #(
      #(WebOriginVouched, WebOriginVouched, Other, Other, Other),
      Ask(["key", "mailbox", "queue"]),
    ),
  ]
}

/// A cause's name, once its old and new values are known to be the ones
/// that changed.
fn cause_name(
  cause: name_record.Cause,
  before: Record,
  after: Record,
) -> String {
  case cause {
    KeyChanged(from:, to:) -> {
      assert from == name_record.key_hash(before)
      assert to == name_record.key_hash(after)
      "key"
    }
    MovedToWebOrigin -> "move"
    MailboxChanged(from:, to:) -> {
      assert from == name_record.mailbox(before)
      assert to == name_record.mailbox(after)
      "mailbox"
    }
    QueueChanged(from:, to:) -> {
      assert from == name_record.queue(before)
      assert to == name_record.queue(after)
      "queue"
    }
  }
}

/// The table holds every combination exactly once.
pub fn the_pin_table_is_complete_test() {
  let rows = list.map(table(), fn(row) { row.0 })

  assert list.length(rows) == 32
  assert list.length(list.unique(rows)) == 32
  assert list.all(combinations(), list.contains(rows, _))
}

/// Every combination against the table, with every cause of each and the
/// exact pin that the one automatic update stores.
pub fn every_pin_combination_follows_the_table_test() {
  list.each(table(), fn(row) {
    let #(#(before, after, key, mailbox, queue), expected) = row
    let old = variant(Kept, Kept, Kept)
    let new = variant(key, mailbox, queue)
    let pin = pin_of(found(old, before))
    let finding = found(new, after)

    let actual = case check(Some(pin), finding, None) {
      Ok(SameRecord(kept)) -> {
        assert kept == pin
        Same
      }
      Ok(Updated(PinWrite(replaces:, pin: updated))) -> {
        assert replaces == Some(pin)
        assert name_record.pin_to_row(updated)
          == PinRow(
            ..name_record.pin_to_row(pin_of(finding)),
            pinned_at: now.unix_seconds,
            revision: 2,
          )
        Update
      }
      Ok(NeedsApproval(change, NoIdGiven)) -> {
        assert name_record.change_previous(change) == pin
        assert name_record.change_found(change) == finding
        let Causes(first, rest) = name_record.change_causes(change)
        Ask(list.map([first, ..rest], cause_name(_, old, new)))
      }
      Ok(NeedsApproval(_, AnotherChangeGiven)) | Ok(Approved(_)) ->
        panic as "no identifier was given"
      Ok(FirstContact(_)) -> panic as "there was a pin"
      Error(_) -> panic as "the pin is for this name, and no id was given"
    }

    assert actual == expected
  })
}

/// The replay attack. DNSSEC vouches for mailbox A and then for B, which the
/// operator approves. An old signed record for A is then replayed. It must
/// ask, and neither identifier the operator has seen approves it.
pub fn a_replayed_dnssec_record_asks_test() {
  let in_a = found(variant(Kept, Kept, Kept), DnssecVouched)
  let in_b = found(variant(Kept, Other, Kept), DnssecVouched)
  let at_a = pin_of(in_a)
  let first = typed(change_from(at_a, in_b))
  let at_b = approved(at_a, in_b)

  let back = change_from(at_b, in_a)
  assert name_record.change_causes(back)
    == Causes(
      MailboxChanged(
        name_record.mailbox(in_b.record),
        name_record.mailbox(in_a.record),
      ),
      [],
    )
  assert check(Some(at_b), in_a, Some(first))
    == Ok(NeedsApproval(back, AnotherChangeGiven))
}

/// First contact stores what was found, by whoever vouched for it, and
/// replaces nothing.
pub fn first_contact_stores_the_finding_test() {
  list.each([DnssecVouched, WebOriginVouched], fn(vouched_by) {
    let pin = pin_of(found(sample(), vouched_by))

    assert name_record.pin_name(pin) == agents()
    assert name_record.pin_record(pin) == sample()
    assert name_record.pin_vouched_by(pin) == vouched_by
    assert name_record.pin_date(pin) == pinned_at
  })
}

/// The mailbox is its address and its port, so another port is another
/// mailbox, whoever vouches for it.
pub fn another_port_is_another_mailbox_test() {
  let moved = record_from(run(7, 34), 9001, run(0x0A, 16), run(0x0B, 32))

  list.each([DnssecVouched, WebOriginVouched], fn(vouched_by) {
    let change =
      change_between(found(sample(), vouched_by), found(moved, vouched_by))

    assert name_record.change_causes(change)
      == Causes(
        MailboxChanged(
          name_record.mailbox(sample()),
          name_record.mailbox(moved),
        ),
        [],
      )
  })
}

/// A pin for another name never matches, whatever it holds, and an
/// identifier does not change that.
pub fn a_pin_for_another_name_is_an_error_test() {
  let finding = found(sample(), DnssecVouched)
  let other = pin_of(Finding(..finding, name: name("help@example.com")))

  assert check(Some(other), finding, None) == Error(PinForAnotherName)
  assert check(Some(other), finding, Some(typed(whole_change())))
    == Error(PinForAnotherName)
}

// ---------------------------------------------------------------- approvals

/// A change that has every cause, and so the most to get wrong.
fn whole_change() -> Change {
  change_between(
    found(variant(Kept, Kept, Kept), DnssecVouched),
    found(variant(Other, Other, Other), WebOriginVouched),
  )
}

/// Every change the table asks about, one for each combination.
fn all_changes() -> List(Change) {
  list.filter_map(table(), fn(row) {
    let #(#(before, after, key, mailbox, queue), expected) = row
    let pin = pin_of(found(variant(Kept, Kept, Kept), before))
    let finding = found(variant(key, mailbox, queue), after)

    case expected {
      Ask(_) -> Ok(change_from(pin, finding))
      Same | Update -> Error(Nil)
    }
  })
}

/// The exact text of the whole change and its identifier. Neither came from
/// this code. A Python script joined these lines with newlines, encoding the
/// onion hosts with `base64.b32encode`, and hashed them with
/// `hashlib.sha256`. The hash function given here refuses any other text.
pub fn a_changes_text_and_identifier_are_pinned_test() {
  let text =
    string.join(
      [
        "pin-change-v1",
        "agents@example.com",
        "pondline:v=1;mb=a4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyha4dqobyd.onion:9000;q=0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a;ik=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "dnssec",
        "1800000000",
        "1",
        "pondline:v=1;mb=baeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcad.onion:9000;q=1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a;ik=1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b",
        "web-origin",
      ],
      "\n",
    )
  let sha256 = fn(hashed) {
    assert hashed == <<text:utf8>>
    dnssec.verifier().sha256(hashed)
  }
  let pin = pin_of(found(variant(Kept, Kept, Kept), DnssecVouched))
  let finding = found(variant(Other, Other, Other), WebOriginVouched)
  let assert Ok(NeedsApproval(change, NoIdGiven)) =
    name_record.check_pin(sha256, Some(pin), finding, None, now)

  assert name_record.change_id(change)
    == "85bd337565ee11cbf8b6bcbeba317c8f9b556db12eaf8f754b7481d702f50ce5"
}

/// The text has one reading: for any records, dates and revisions there are
/// exactly eight nonempty lines, each with only the bytes its field allows.
/// The "hash" checks the text it is given and returns a fixed digest.
pub fn a_changes_text_always_has_eight_lines_test() {
  let dates = qcheck.bounded_int(-10, 2_000_000_000)
  let revisions = qcheck.bounded_int(1, 1_000_000)
  let generator = qcheck.tuple4(records(), records(), dates, revisions)
  let only = fn(line: String, allowed: String) {
    line != ""
    && list.all(string.to_graphemes(line), string.contains(allowed, _))
  }
  let letters = "abcdefghijklmnopqrstuvwxyz0123456789"

  property(generator, fn(drawn) {
    let #(old, new, date, revision) = drawn
    let row = name_record.pin_to_row(pin_of(found(old, WebOriginVouched)))
    let assert Ok(pin) =
      name_record.pin_from_row(PinRow(..row, pinned_at: date, revision:))

    let sha256 = fn(hashed) {
      let assert Ok(text) = bit_array.to_string(hashed)
      let assert [version, who, old_line, by, at, number, new_line, now_by] =
        string.split(text, "\n")

      assert version == "pin-change-v1"
      assert only(who, letters <> "-.@")
      assert only(old_line, letters <> ":;=.")
      assert only(new_line, letters <> ":;=.")
      assert #(by, now_by) == #("web-origin", "dnssec")
      assert only(at, "-0123456789")
      assert only(number, "0123456789")
      <<0:size(256)>>
    }

    // Two records that happen to be the same change nothing, so only a
    // change calls the function.
    let check =
      name_record.check_pin(
        sha256,
        Some(pin),
        found(new, DnssecVouched),
        None,
        now,
      )
    case check {
      Ok(NeedsApproval(_, NoIdGiven)) -> Nil
      Ok(Updated(_)) -> {
        assert old == new
      }
      _ -> panic as "there are only two outcomes"
    }
  })
}

/// An identifier is exactly 64 lowercase hex digits with nothing around
/// them. Parsing and printing one gives the same text.
pub fn an_identifier_has_one_spelling_test() {
  let id = name_record.change_id(whole_change())
  let assert Ok(parsed) = name_record.parse_change_id(id)
  assert name_record.change_id_to_text(parsed) == id
  assert string.length(id) == 64

  // Every shorter prefix is refused, the empty one included.
  list.each(list.repeat(Nil, 64) |> list.index_map(fn(_, n) { n }), fn(size) {
    assert name_record.parse_change_id(string.slice(id, 0, size))
      == Error(BadChangeId)
  })

  let rest = string.drop_start(id, 1)
  list.each(
    [
      string.uppercase(id),
      "A" <> rest,
      "g" <> rest,
      "-" <> rest,
      "é" <> string.drop_start(id, 2),
      " " <> rest,
      id <> "0",
      id <> "\n",
      " " <> id,
      id <> " ",
      "0x" <> id,
      "sha256:" <> id,
      "\"" <> id <> "\"",
    ],
    fn(text) {
      assert name_record.parse_change_id(text) == Error(BadChangeId)
    },
  )
}

/// A change's identifier is always one the parser accepts, and no two of
/// the changes share one.
pub fn every_change_has_its_own_identifier_test() {
  let ids = list.map(all_changes(), name_record.change_id)

  assert list.length(ids) == 29
  assert list.length(list.unique(ids)) == 29
  assert list.all(ids, fn(id) {
    name_record.parse_change_id(id)
    |> result.map(name_record.change_id_to_text)
    == Ok(id)
  })
}

/// Approving the change that was shown accepts the whole finding, on a later
/// lookup that finds the same thing. It replaces exactly the pin that was
/// shown, and the next lookup has nothing to ask about.
pub fn an_approved_change_is_accepted_test() {
  list.each(all_changes(), fn(change) {
    let previous = name_record.change_previous(change)
    let finding = name_record.change_found(change)
    let pin = approved(previous, finding)

    assert name_record.pin_record(pin) == finding.record
    assert name_record.pin_vouched_by(pin) == finding.vouched_by
    assert name_record.pin_date(pin) == now
    assert name_record.pin_to_row(pin).revision == 2
    assert check(Some(pin), finding, None) == Ok(SameRecord(pin))
  })
}

/// For every pair of changes, the identifier of one never accepts the other.
/// When it does not, the change found now is returned whole, to be shown
/// with its own identifier.
pub fn an_identifier_accepts_no_other_change_test() {
  let changes = all_changes()

  list.each(changes, fn(shown) {
    list.each(changes, fn(change) {
      let pin = Some(name_record.change_previous(change))
      let finding = name_record.change_found(change)

      case check(pin, finding, Some(typed(shown))) {
        Ok(Approved(_)) -> {
          assert change == shown
        }
        Ok(NeedsApproval(asked, AnotherChangeGiven)) -> {
          assert asked == change
          assert change != shown
        }
        _ -> panic as "each of these needs approval"
      }
    })
  })
}

/// A well-formed identifier that differs from the right one in one digit,
/// at the start or at the end, accepts nothing. A match is on the whole.
pub fn a_nearly_right_identifier_accepts_nothing_test() {
  let change = whole_change()
  let pin = Some(name_record.change_previous(change))
  let finding = name_record.change_found(change)
  let id = name_record.change_id(change)
  let other = fn(digit) {
    case digit {
      "0" -> "1"
      _ -> "0"
    }
  }
  let first = string.slice(id, 0, 1)
  let last = string.slice(id, 63, 1)

  list.each(
    [
      other(first) <> string.drop_start(id, 1),
      string.drop_end(id, 1) <> other(last),
      string.repeat("0", 64),
    ],
    fn(text) {
      let assert Ok(wrong) = name_record.parse_change_id(text)
      assert check(pin, finding, Some(wrong))
        == Ok(NeedsApproval(change, AnotherChangeGiven))
    },
  )
}

/// An identifier is for one pin as well as one finding. It is no use for
/// the same finding once anything about the pin is different, or for
/// another name that has the same records.
pub fn an_identifier_is_for_one_pin_test() {
  let shown = whole_change()
  let approval = typed(shown)
  let finding = name_record.change_found(shown)
  let row = name_record.pin_to_row(name_record.change_previous(shown))
  let refused = fn(row, finding) {
    let assert Ok(pin) = name_record.pin_from_row(row)
    let assert Ok(NeedsApproval(_, AnotherChangeGiven)) =
      check(Some(pin), finding, Some(approval))
    Nil
  }

  refused(PinRow(..row, pinned_at: row.pinned_at + 1), finding)
  refused(PinRow(..row, revision: row.revision + 1), finding)
  refused(PinRow(..row, vouched_by: "web-origin"), finding)
  list.each(
    [
      variant(Other, Kept, Kept),
      variant(Kept, Other, Kept),
      variant(Kept, Kept, Other),
    ],
    fn(record) {
      refused(PinRow(..row, record: name_record.encode(record)), finding)
    },
  )
  refused(
    PinRow(..row, name: "help@example.com"),
    Finding(..finding, name: name("help@example.com")),
  )
}

/// An identifier that nothing needed is refused in each case that would
/// otherwise proceed: first contact, the same record by either voucher, and
/// the automatic update. The same call without it proceeds.
pub fn an_identifier_that_nothing_needed_is_refused_test() {
  let approval = Some(typed(whole_change()))
  let dnssec = found(sample(), DnssecVouched)
  let web = found(sample(), WebOriginVouched)

  list.each(
    [
      #(None, dnssec),
      #(None, web),
      #(Some(pin_of(dnssec)), dnssec),
      #(Some(pin_of(web)), web),
      #(Some(pin_of(web)), dnssec),
    ],
    fn(entry) {
      let #(pin, finding) = entry
      assert check(pin, finding, approval) == Error(ApprovalNotNeeded)

      case check(pin, finding, None) {
        Ok(FirstContact(_)) | Ok(SameRecord(_)) | Ok(Updated(_)) -> Nil
        _ -> panic as "this needs no approval"
      }
    },
  )
}

/// A hash of the wrong size gives an identifier that nobody can type, so it
/// approves nothing and does not fail open.
pub fn a_hash_of_the_wrong_size_approves_nothing_test() {
  list.each([<<>>, <<1, 2, 3>>, <<0:size(512)>>], fn(digest) {
    let pin = pin_of(found(variant(Kept, Kept, Kept), DnssecVouched))
    let finding = found(variant(Other, Kept, Kept), DnssecVouched)
    let assert Ok(NeedsApproval(change, NoIdGiven)) =
      name_record.check_pin(fn(_) { digest }, Some(pin), finding, None, now)

    assert name_record.parse_change_id(name_record.change_id(change))
      == Error(BadChangeId)
  })
}

// ---------------------------------------------------------------- revisions

/// The pin moves away and comes back to the same record within one second,
/// so its record, its voucher and its date are all what they were. Only the
/// revision differs. It stops the first identifier from working again, and
/// it makes the two pins different to a compare-and-swap.
pub fn a_pin_that_moves_away_and_back_is_another_pin_test() {
  let in_a = found(variant(Kept, Kept, Kept), DnssecVouched)
  let in_b = found(variant(Kept, Other, Kept), DnssecVouched)
  let start = PinRow(..name_record.pin_to_row(pin_of(in_a)), revision: 1)
  let assert Ok(start) =
    name_record.pin_from_row(PinRow(..start, pinned_at: now.unix_seconds))
  let first = typed(change_from(start, in_b))

  let returned = start |> approved(in_b) |> approved(in_a)
  assert name_record.pin_to_row(returned)
    == PinRow(..name_record.pin_to_row(start), revision: 3)
  assert returned != start

  let again = change_from(returned, in_b)
  assert check(Some(returned), in_b, Some(first))
    == Ok(NeedsApproval(again, AnotherChangeGiven))
}

/// Two requests start from the same pin. Whatever each accepts, both writes
/// expect that pin, and neither stores it again. Once one is stored, the
/// other no longer finds the pin it expects.
pub fn two_writes_from_one_pin_cannot_both_apply_test() {
  let pin = pin_of(found(variant(Kept, Kept, Kept), WebOriginVouched))
  let writes =
    list.map(
      [
        found(variant(Kept, Kept, Kept), DnssecVouched),
        found(variant(Kept, Other, Kept), DnssecVouched),
        found(variant(Other, Kept, Kept), WebOriginVouched),
      ],
      fn(finding) {
        case check(Some(pin), finding, None) {
          Ok(Updated(write)) -> write
          Ok(NeedsApproval(change, NoIdGiven)) -> {
            let assert Ok(Approved(write)) =
              check(Some(pin), finding, Some(typed(change)))
            write
          }
          _ -> panic as "each of these replaces the pin"
        }
      },
    )

  list.each(writes, fn(write) {
    assert write.replaces == Some(pin)
    assert Some(write.pin) != write.replaces
    list.each(writes, fn(second) {
      assert second.replaces != Some(write.pin)
    })
  })
}

/// After one of two identical approvals is stored, the other starts again
/// and finds nothing to approve, so its identifier is refused.
pub fn the_same_approval_twice_is_refused_the_second_time_test() {
  let change = whole_change()
  let finding = name_record.change_found(change)
  let stored = approved(name_record.change_previous(change), finding)

  assert check(Some(stored), finding, Some(typed(change)))
    == Error(ApprovalNotNeeded)
}

// ------------------------------------------------------------- stored pins

pub fn a_pin_round_trips_through_its_row_test() {
  property(records(), fn(record) {
    list.each([DnssecVouched, WebOriginVouched], fn(vouched_by) {
      let pin = pin_of(found(record, vouched_by))
      assert name_record.pin_from_row(name_record.pin_to_row(pin)) == Ok(pin)
    })
  })
}

pub fn a_pins_row_is_pinned_test() {
  assert name_record.pin_to_row(pin_of(found(sample(), DnssecVouched)))
    == PinRow("agents@example.com", line(), "dnssec", 1_800_000_000, 1)
  assert name_record.pin_to_row(pin_of(found(sample(), WebOriginVouched)))
    == PinRow("agents@example.com", line(), "web-origin", 1_800_000_000, 1)
}

/// Every field of a row is checked. The name is held to the same rules as
/// one that is typed in, and the record must be exactly what `encode` writes.
pub fn a_row_that_is_not_a_pin_is_refused_test() {
  let row = name_record.pin_to_row(pin_of(found(sample(), DnssecVouched)))
  let read = name_record.pin_from_row

  list.each(
    ["", "Agents@example.com", "a@x.onion", "a@1.1.1.1", "a@localhost"],
    fn(name) {
      assert read(PinRow(..row, name:)) == Error(name_record.BadPinName)
    },
  )
  list.each(["", "pondline:v=2", line() <> ";x=1", line() <> "\n"], fn(record) {
    assert read(PinRow(..row, record:)) == Error(name_record.BadPinRecord)
  })
  list.each(["", "web", "DNSSEC", "dnssec "], fn(vouched_by) {
    assert read(PinRow(..row, vouched_by:)) == Error(name_record.BadPinVouching)
  })
  list.each([0, -1], fn(revision) {
    assert read(PinRow(..row, revision:)) == Error(name_record.BadPinRevision)
  })
}
