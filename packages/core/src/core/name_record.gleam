//// Published names and the record that points at an intro endpoint
//// (ADR-017, spec §4.1).
////
//// An operator who opts in publishes `user@domain` for one daemon. The name
//// is not an invitation and not a prekey bundle: it resolves to an *intro
//// endpoint*, a v3 onion mailbox, an intro queue there, and the SHA-256 of
//// the long-term intro key (`core/intro_key`). This module is the grammar
//// of that name and of the one line of text that carries the endpoint. It
//// does no resolution, no DNS and no trust decision; it reads and writes
//// text, so every path that can deliver the line, a TXT RRset or a
//// well-known document, is decoded by one function and nothing can be said
//// on one path that cannot be said on the other.
////
//// ## The name
////
//// `user@domain`, with the user one lowercase letter-digit-hyphen DNS label
//// and the domain a lowercase ASCII name whose labels are the same. A-labels
//// are taken as written: there is no IDNA mapping in v1, and anything else,
//// uppercase included, is refused, so two spellings of one name can never
//// resolve differently or pin separately. The owner name of the TXT record
//// is `<user>.user._pondline.<domain>`, mirroring BIP 353's
//// `user._bitcoin-payment`.
////
//// ## The line
////
//// ```text
//// pondline:v=1;mb=<v3 onion>.onion:<port>;q=<intro queue id, hex>;ik=<key hash, hex>
//// ```
////
//// It is at most `limits.max_name_record_bytes`, one TXT character-string.
//// `v` comes first, so a later version fails closed as `UnknownVersion`
//// before anything else is read. Unknown optional keys are ignored and
//// grant nothing (spec §6.1), which is the room left for later fields. The
//// mailbox must be a v3 onion, because §6.1 keeps mailbox operations on
//// onion endpoints and a record does not change that; `Record` holds an
//// onion address and a port, not an `Endpoint`, so a record naming anything
//// else cannot be built. The decoder accepts printable ASCII only, one
//// spelling of each field (lowercase hex, a port without sign or leading
//// zero), and re-encodes what it accepts, unknown keys aside, to the same
//// text.
////
//// From a TXT RRset the line is the one string beginning `pondline:`. Zero
//// or several are refused, as BIP 353 refuses several `bitcoin:` records.
//// The well-known document at `https://<domain>/.well-known/pondline/<user>`
//// is the same line and at most one final newline.
////
//// ## Pins
////
//// A requester pins the first verified key hash per name and shows a later
//// different one to its operator. `check_pin` is that comparison, pure: the
//// caller looks the pin up by name and passes it in.

import core/endpoint.{type OnionAddress, type Port, Onion}
import core/id.{type Id, type Queue}
import core/intro_key.{type KeyHash}
import core/limits
import core/time.{type Instant}
import gleam/bit_array
import gleam/bool
import gleam/dict
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string

/// The two labels between the user and the domain in the owner name, in
/// order: `user`, which mirrors BIP 353, then `_pondline`.
pub const owner_labels = "user._pondline"

/// The longest DNS name in wire form (RFC 1035 §3.1), which the owner name
/// must fit. The wire form of a name in presentation form without a
/// trailing dot is two bytes longer than its text: a length byte for the
/// first label and the root's zero byte.
pub const max_owner_wire_bytes = 255

/// The longest DNS label.
pub const max_label_bytes = 63

/// The text every record begins with.
pub const record_prefix = "pondline:"

/// A published name: a user label and a domain, both lowercase ASCII. Built
/// only by `parse_name`.
pub opaque type Name {
  Name(user: String, domain: String)
}

/// What a name points at: an onion mailbox, the intro queue there, and the
/// hash of the intro key. Built only by `record` or `decode`, so the
/// mailbox is an onion and the hash has 32 bytes.
pub opaque type Record {
  Record(address: OnionAddress, port: Port, queue: Id(Queue), key_hash: KeyHash)
}

/// The key hash a requester pinned for a name on first contact, and when.
/// The caller keys it by `name`.
pub type Pin {
  Pin(
    /// The name the hash was pinned for.
    name: Name,
    /// The first verified key hash for the name.
    key_hash: KeyHash,
    /// When that hash was pinned, shown to the operator beside a change.
    pinned_at: Instant,
  )
}

/// What a freshly resolved key hash is against the name's pin.
pub type PinCheck {
  /// No pin exists: this is first contact, and the hash should be pinned
  /// once it has been verified.
  Fresh

  /// The hash is the pinned one.
  Same

  /// The hash differs from the pin. The requester seals to it only after
  /// its operator has acknowledged the change.
  Changed(
    /// The pinned hash.
    previous: KeyHash,
    /// When it was pinned.
    pinned_at: Instant,
  )
}

/// Why text is not a name. No variant carries any of the text.
pub type NameError {
  /// There is not exactly one `@`.
  NotAName

  /// The user is not one lowercase letter-digit-hyphen label of 1 to 63
  /// bytes that neither starts nor ends with a hyphen.
  BadUser

  /// The domain is not dot-separated labels of that kind.
  BadDomain

  /// The owner name would be longer than `max_owner_wire_bytes` in wire
  /// form.
  NameTooLong
}

/// Why text is not a record. No variant carries any of the text.
pub type RecordError {
  /// The text is longer than the limit for its carrier.
  TooLong

  /// The text does not begin with `pondline:`.
  NotARecord

  /// A byte is outside printable ASCII, a field is empty, has no `=`, or
  /// has an empty key or value.
  Malformed

  /// The first field is not `v=1`: another version, or none.
  UnknownVersion

  /// One of `mb`, `q` and `ik` is absent.
  MissingKey

  /// A key appears twice.
  DuplicateKey

  /// `mb` is not `<v3 onion>.onion:<port>` in its one spelling.
  BadMailbox

  /// `q` is not 32 lowercase hex digits.
  BadQueue

  /// `ik` is not 64 lowercase hex digits.
  BadKeyHash

  /// A TXT RRset holds no string beginning `pondline:`.
  NoRecord

  /// A TXT RRset holds more than one string beginning `pondline:`.
  MultipleRecords

  /// The mailbox given to `record` is not an onion endpoint.
  MailboxNotOnion
}

// -------------------------------------------------------------------- name

/// Reads `user@domain`. Strict: lowercase ASCII only, and the owner name
/// must fit a DNS name.
///
/// ## Examples
///
/// ```gleam
/// name_record.parse_name("Agents@example.com")
/// // -> Error(BadUser)
/// ```
pub fn parse_name(text: String) -> Result(Name, NameError) {
  // Exactly one `@` separates the user from the domain.
  use #(user, domain) <- result.try(case string.split(text, "@") {
    [user, domain] -> Ok(#(user, domain))
    _ -> Error(NotAName)
  })

  use <- bool.guard(!is_label(user), Error(BadUser))
  use <- bool.guard(
    !list.all(string.split(domain, "."), is_label),
    Error(BadDomain),
  )

  let name = Name(user:, domain:)

  // The DNS limit applies to the owner name, which is longer than the
  // domain by the user and the two fixed labels. Every label is already
  // at most 63 bytes, so only the total can be too long.
  case string.byte_size(owner_name(name)) + 2 > max_owner_wire_bytes {
    True -> Error(NameTooLong)
    False -> Ok(name)
  }
}

/// The name as `user@domain`, its one spelling.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = name_record.parse_name("agents@example.com")
/// assert name_record.name_to_string(name) == "agents@example.com"
/// ```
pub fn name_to_string(name: Name) -> String {
  name.user <> "@" <> name.domain
}

/// The owner name of the name's TXT record,
/// `<user>.user._pondline.<domain>`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = name_record.parse_name("agents@example.com")
/// assert name_record.owner_name(name) == "agents.user._pondline.example.com"
/// ```
pub fn owner_name(name: Name) -> String {
  name.user <> "." <> owner_labels <> "." <> name.domain
}

/// The URL of the name's well-known document, the HTTPS fallback.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = name_record.parse_name("agents@example.com")
/// assert name_record.well_known_url(name)
///   == "https://example.com/.well-known/pondline/agents"
/// ```
pub fn well_known_url(name: Name) -> String {
  "https://" <> name.domain <> "/.well-known/pondline/" <> name.user
}

// ------------------------------------------------------------------ record

/// The record for an intro endpoint. The mailbox must be an onion endpoint.
///
/// ## Examples
///
/// ```gleam
/// name_record.record(Loopback(port), queue, hash)
/// // -> Error(MailboxNotOnion)
/// ```
pub fn record(
  mailbox: endpoint.Endpoint,
  queue: Id(Queue),
  key_hash: KeyHash,
) -> Result(Record, RecordError) {
  case mailbox {
    Onion(address:, port:) -> Ok(Record(address:, port:, queue:, key_hash:))
    endpoint.Loopback(..) -> Error(MailboxNotOnion)
  }
}

/// The record's mailbox, always an onion endpoint.
///
/// ## Examples
///
/// ```gleam
/// name_record.mailbox(record)
/// // -> Onion(address, port)
/// ```
pub fn mailbox(record: Record) -> endpoint.Endpoint {
  Onion(address: record.address, port: record.port)
}

/// The intro queue's identifier at the mailbox.
///
/// ## Examples
///
/// ```gleam
/// name_record.queue(record)
/// // -> Id(Queue)
/// ```
pub fn queue(record: Record) -> Id(Queue) {
  record.queue
}

/// The hash of the intro key the record names.
///
/// ## Examples
///
/// ```gleam
/// name_record.key_hash(record)
/// // -> KeyHash
/// ```
pub fn key_hash(record: Record) -> KeyHash {
  record.key_hash
}

/// The record's line, `pondline:v=1;mb=...;q=...;ik=...`. It fits one TXT
/// character-string by construction: an onion host, a five-digit port and
/// two hex fields come to 187 bytes.
///
/// ## Examples
///
/// ```gleam
/// name_record.encode(record)
/// // -> "pondline:v=1;mb=...onion:9000;q=...;ik=..."
/// ```
pub fn encode(record: Record) -> String {
  record_prefix
  <> "v=1;mb="
  <> endpoint.onion_host(record.address)
  <> ":"
  <> int.to_string(endpoint.port_number(record.port))
  <> ";q="
  <> id.to_hex(record.queue)
  <> ";ik="
  <> intro_key.hash_to_hex(record.key_hash)
}

/// The well-known document: the line and one final newline.
///
/// ## Examples
///
/// ```gleam
/// name_record.encode_well_known(record)
/// // -> "pondline:v=1;...\n"
/// ```
pub fn encode_well_known(record: Record) -> String {
  encode(record) <> "\n"
}

/// Reads a record's line. Total and strict, and a decoder for the line
/// alone: the TXT RRset and the well-known document wrap it.
///
/// ## Examples
///
/// ```gleam
/// name_record.decode("pondline:v=2;")
/// // -> Error(UnknownVersion)
/// ```
pub fn decode(text: String) -> Result(Record, RecordError) {
  use <- bool.guard(
    string.byte_size(text) > limits.max_name_record_bytes,
    Error(TooLong),
  )
  use fields <- result.try(split_fields(text))
  use pairs <- result.try(list.try_map(fields, split_pair))

  // Duplicates are refused over every key, unknown ones included, so a
  // line cannot carry two answers to one question.
  use <- bool.guard(
    dict.size(dict.from_list(pairs)) != list.length(pairs),
    Error(DuplicateKey),
  )

  let values = dict.from_list(pairs)

  use mailbox <- result.try(required(values, "mb"))
  use queue <- result.try(required(values, "q"))
  use hash <- result.try(required(values, "ik"))
  use #(address, port) <- result.try(parse_mailbox(mailbox))
  use queue <- result.try(
    hex_bytes(queue, id.id_bytes)
    |> result.try(id.from_bytes)
    |> result.replace_error(BadQueue),
  )
  use key_hash <- result.try(
    hex_bytes(hash, intro_key.hash_bytes)
    |> result.try(intro_key.hash_from_bytes)
    |> result.replace_error(BadKeyHash),
  )

  Ok(Record(address:, port:, queue:, key_hash:))
}

/// Reads the record out of a TXT RRset's character-strings. Exactly one
/// string must begin `pondline:`; the others, whatever they are, belong to
/// other uses of the name and are ignored.
///
/// ## Examples
///
/// ```gleam
/// name_record.from_txt_strings([<<"v=spf1 -all":utf8>>])
/// // -> Error(NoRecord)
/// ```
pub fn from_txt_strings(
  strings: List(BitArray),
) -> Result(Record, RecordError) {
  case list.filter(strings, is_pondline_string) {
    [] -> Error(NoRecord)

    [only] ->
      bit_array.to_string(only)
      |> result.replace_error(Malformed)
      |> result.try(decode)

    _ -> Error(MultipleRecords)
  }
}

/// Reads a well-known document: the line and at most one final newline,
/// within `limits.max_well_known_bytes`. A carriage return, a second
/// newline or any other control byte is `Malformed`.
///
/// ## Examples
///
/// ```gleam
/// name_record.decode_well_known(<<"pondline:v=2;\\n":utf8>>)
/// // -> Error(UnknownVersion)
/// ```
pub fn decode_well_known(body: BitArray) -> Result(Record, RecordError) {
  use <- bool.guard(
    bit_array.byte_size(body) > limits.max_well_known_bytes,
    Error(TooLong),
  )

  let size = bit_array.byte_size(body)

  // One final newline is the file's, not the line's, and it is cut as a
  // byte: a grapheme-wise cut would take a carriage return with it, since
  // CR LF is one grapheme. A second newline stays and fails the printable
  // check.
  let line = case bit_array.slice(body, size - 1, 1) {
    Ok(<<10>>) -> bit_array.slice(body, 0, size - 1)
    _ -> Ok(body)
  }

  use line <- result.try(line |> result.replace_error(Malformed))
  use text <- result.try(
    bit_array.to_string(line) |> result.replace_error(Malformed),
  )

  decode(text)
}

// --------------------------------------------------------------------- pin

/// Compares a freshly verified key hash with the name's pin. The caller
/// looks the pin up by name, so a pin for another name is a caller's error
/// this function cannot see.
///
/// ## Examples
///
/// ```gleam
/// name_record.check_pin(None, hash)
/// // -> Fresh
/// ```
pub fn check_pin(pin: Option(Pin), resolved: KeyHash) -> PinCheck {
  case pin {
    None -> Fresh

    Some(Pin(key_hash:, pinned_at:, ..)) ->
      case key_hash == resolved {
        True -> Same
        False -> Changed(previous: key_hash, pinned_at:)
      }
  }
}

// ------------------------------------------------------------ line parsing

/// The line's fields after `pondline:`, with the version first. `v=1` is
/// checked before any other field is read, so another version's grammar
/// fails as `UnknownVersion` and not as whatever its first different field
/// happens to trip.
fn split_fields(text: String) -> Result(List(String), RecordError) {
  // The prefix is case-sensitive, and everything after it is the fields.
  use rest <- result.try(case text {
    "pondline:" <> rest -> Ok(rest)
    _ -> Error(NotARecord)
  })

  // Printable ASCII only: no space, no control byte, no newline, so a
  // document with a stray line break cannot hide a second line.
  use <- bool.guard(!is_printable(<<rest:utf8>>), Error(Malformed))

  // The version decides before any other field is looked at.
  case string.split(rest, ";") {
    ["v=1", ..fields] -> Ok(["v=1", ..fields])
    ["v=" <> _, ..] -> Error(UnknownVersion)
    _ -> Error(UnknownVersion)
  }
}

/// A field as `#(key, value)`, split at its first `=`. Both must be
/// nonempty, so `;;`, a trailing `;` and `k=` are refused.
fn split_pair(field: String) -> Result(#(String, String), RecordError) {
  case string.split_once(field, "=") {
    Ok(#(key, value)) if key != "" && value != "" -> Ok(#(key, value))
    _ -> Error(Malformed)
  }
}

/// The value of a required key, or `MissingKey`.
fn required(
  values: dict.Dict(String, String),
  key: String,
) -> Result(String, RecordError) {
  dict.get(values, key) |> result.replace_error(MissingKey)
}

/// `<v3 onion>.onion:<port>` as an address and a port, in the one spelling
/// `encode` writes: a lowercase host and a decimal port with no sign and no
/// leading zero.
fn parse_mailbox(text: String) -> Result(#(OnionAddress, Port), RecordError) {
  // A host and a port, one colon between them: an onion host has no colon.
  use #(host, port_text) <- result.try(case string.split(text, ":") {
    [host, port_text] -> Ok(#(host, port_text))
    _ -> Error(BadMailbox)
  })

  use address <- result.try(
    endpoint.parse_onion(host) |> result.replace_error(BadMailbox),
  )

  // `parse_onion` folds case; the record does not, so a host that changed
  // under folding is another spelling of the same mailbox and is refused.
  use <- bool.guard(endpoint.onion_host(address) != host, Error(BadMailbox))
  use port <- result.try(parse_port(port_text))

  Ok(#(address, port))
}

/// A port in decimal digits alone, without a leading zero.
fn parse_port(text: String) -> Result(Port, RecordError) {
  let digits = string.byte_size(text) >= 1 && string.byte_size(text) <= 5
  let canonical = digits && !string.starts_with(text, "0")

  use <- bool.guard(
    !canonical || !all_bytes(<<text:utf8>>, is_digit_byte),
    Error(BadMailbox),
  )
  use number <- result.try(int.parse(text) |> result.replace_error(BadMailbox))

  endpoint.port(number) |> result.replace_error(BadMailbox)
}

/// `count` bytes from lowercase hex of exactly `2 * count` digits. Upper
/// case is refused: the base16 decoder would take it, and the record has
/// one spelling.
fn hex_bytes(text: String, count: Int) -> Result(BitArray, Nil) {
  let shaped =
    string.byte_size(text) == 2 * count && all_bytes(<<text:utf8>>, is_hex_byte)

  // The decoder is case-insensitive, which is why the shape is checked
  // first and the upper-casing happens only after it.
  case shaped {
    True -> bit_array.base16_decode(string.uppercase(text))
    False -> Error(Nil)
  }
}

/// Whether a TXT string begins `pondline:`.
fn is_pondline_string(candidate: BitArray) -> Bool {
  case candidate {
    <<"pondline:":utf8, _:bytes>> -> True
    _ -> False
  }
}

// ------------------------------------------------------------- characters

/// Whether the text is one DNS label of the kind a name allows: 1 to 63
/// lowercase letters, digits and hyphens, not starting or ending with a
/// hyphen. Checked byte by byte, so a multi-byte character is never one of
/// them.
fn is_label(text: String) -> Bool {
  let size = string.byte_size(text)

  size >= 1
  && size <= max_label_bytes
  && !string.starts_with(text, "-")
  && !string.ends_with(text, "-")
  && all_bytes(<<text:utf8>>, is_label_byte)
}

/// A lowercase ASCII letter, a digit or a hyphen.
fn is_label_byte(byte: Int) -> Bool {
  is_digit_byte(byte) || byte == 0x2d || { byte >= 0x61 && byte <= 0x7a }
}

fn is_digit_byte(byte: Int) -> Bool {
  byte >= 0x30 && byte <= 0x39
}

fn is_hex_byte(byte: Int) -> Bool {
  is_digit_byte(byte) || { byte >= 0x61 && byte <= 0x66 }
}

/// Whether every byte is printable ASCII, 0x21 to 0x7e.
fn is_printable(bytes: BitArray) -> Bool {
  all_bytes(bytes, fn(byte) { byte >= 0x21 && byte <= 0x7e })
}

/// Whether every byte satisfies the predicate.
fn all_bytes(bytes: BitArray, ok: fn(Int) -> Bool) -> Bool {
  case bytes {
    <<>> -> True
    <<byte, rest:bytes>> -> ok(byte) && all_bytes(rest, ok)
    _ -> False
  }
}
