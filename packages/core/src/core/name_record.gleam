//// Published names and the record that points at an intro endpoint
//// (ADR-017, spec §4.1).
////
//// An operator who opts in publishes `user@domain` for one daemon. The name
//// is not an invitation and not a prekey bundle: it resolves to an *intro
//// endpoint*, a v3 onion mailbox, an intro queue there, and the SHA-256 of
//// the long-term intro key (`core/intro_key`). This module is the grammar
//// of that name and of the one line of text that carries the endpoint, and
//// of the pin that a requester keeps for a name. It does no resolution and
//// no DNS. Every path that can deliver the line, a TXT RRset or a
//// well-known document, is decoded by one function, so nothing can be said
//// on one path that cannot be said on the other. Who vouched for a record
//// is the resolver's answer, and the pin rules compare it.
////
//// ## Flow
////
//// `parse_name` → `from_txt_strings` or `decode_well_known` → `check_pin`
//// → `accept_change`
////
//// 1. `parse_name` reads a name, and `check_domain` refuses a domain that
////    must not be looked up.
//// 2. `owner_name` and `well_known_url` say where its record is.
//// 3. `from_txt_strings` and `decode_well_known` take the line out of what
////    was found there, and both give it to `decode`.
//// 4. `check_pin` compares the finding with the pin. `causes_of` collects
////    every reason the operator must be asked, with `route_causes` for the
////    mailbox and the queue.
//// 5. `change_text` is stored when a change is shown, `approve` makes an
////    approval from that text, and `accept_change` accepts that exact change.
//// 6. `pin_to_row` and `pin_from_row` carry a pin to a store and back.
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
//// ## Domains that are never looked up
////
//// `parse_name` is the only way to make a `Name`, and it refuses four kinds
//// of domain that fit the grammar. A `Name` can therefore always be looked
//// up, and no code after it has to check again.
////
//// - `onion` and every name under it, which must never reach the DNS
////   (RFC 7686): a query would show the onion address to the exit relay
////   and the resolver.
//// - A domain of one label.
//// - Any domain whose last label is all digits. This covers every IPv4
////   address, and forms such as `1.2` that some programs read as one.
////
//// ## Pins
////
//// A requester pins what it first resolved for a name: the mailbox, the
//// queue, the key hash, who vouched for them, and when. A key hash alone
//// would miss a web record that keeps the key and names another mailbox.
//// Whoever runs that mailbox cannot read the requests, but can drop them
//// and see when they arrive.
////
//// `check_pin` compares a lookup's `Finding` with the pin. This is the whole
//// table. "Route" means the mailbox and the queue, and either one differing
//// makes the route different. With each of them the same or different, its
//// 16 rows are all 32 combinations:
////
//// | Pinned by | Found by | Key | Route | Result |
//// |---|---|---|---|---|
//// | DNSSEC | DNSSEC | same | same | `SameRecord` |
//// | DNSSEC | DNSSEC | same | different | `Updated` |
//// | DNSSEC | DNSSEC | different | same | key |
//// | DNSSEC | DNSSEC | different | different | key |
//// | DNSSEC | web origin | same | same | move |
//// | DNSSEC | web origin | same | different | move, route |
//// | DNSSEC | web origin | different | same | key, move |
//// | DNSSEC | web origin | different | different | key, move, route |
//// | web origin | DNSSEC | same | same | `Updated` |
//// | web origin | DNSSEC | same | different | `Updated` |
//// | web origin | DNSSEC | different | same | key |
//// | web origin | DNSSEC | different | different | key |
//// | web origin | web origin | same | same | `SameRecord` |
//// | web origin | web origin | same | different | route |
//// | web origin | web origin | different | same | key |
//// | web origin | web origin | different | different | key, route |
////
//// A row that lists causes is `NeedsApproval` with all of them: "key" is
//// `KeyChanged`, "move" is `MovedToWebOrigin`, and "route" is
//// `MailboxChanged`, `QueueChanged` or both. The route is a cause only when
//// the web origin vouches for it, because a new route that DNSSEC vouches
//// for is the zone owner's own change. Accepting a change accepts the whole
//// finding. A caller must therefore show both whole records, and not only
//// the causes.
////
//// ## How a change is approved
////
//// A `Change` can become a pin only through `accept_change`, which needs an
//// `Approval`. An approval covers one exact change, the one the operator was
//// shown:
////
//// 1. A lookup gives `NeedsApproval(change)`. The caller shows the change,
////    stores `change_text(change)` for the name, and sends nothing.
//// 2. The operator says yes. That ends in a new request, and so in a new
////    lookup and a new `check_pin`.
//// 3. If that gives a change too, the caller makes an `Approval` from the
////    text stored in step 1, never from the new change. `accept_change`
////    compares the two. If the new change differs in any way, or the pin has
////    been replaced since, it is refused as `DifferentChange`, and the caller
////    goes back to step 1 with the new change.
////
//// The text holds the whole pin, with its date, and the whole finding. An
//// approval that was used no longer matches anything, because the pin it
//// names has been replaced by one with a later date. The caller deletes the
//// stored text anyway, for the case where both dates are the same second.
////
//// Every result that stores a pin carries a `PinWrite`: the pin to store,
//// and the one it replaces. The caller writes it in the transaction that
//// commits its own decision (the request it is about to seal, and the
//// deletion of the stored text), and only if the stored pin is still the one
//// being replaced. If it is not, another request got there first, and this
//// one starts again at `check_pin`. The record to use is the pin's, from
//// `pin_record`. `NeedsApproval` has no pin, so a caller that takes the
//// record from a pin cannot use one that nobody accepted.
////
//// A pin change and the web fallback are two separate permissions, and
//// nothing here grants the second. A lookup takes its own policy
//// (`daemon/resolver`), from its own flag, and `accept_change` takes an
//// `Approval`. Neither function accepts the other's argument. An accepted
//// move to the web origin is therefore remembered, but the next request
//// still contacts the origin only if its operator allows that again.
////
//// A pin does not protect the first lookup of a name.

import core/endpoint.{type OnionAddress, type Port, Onion}
import core/id.{type Id, type Queue}
import core/intro_key.{type KeyHash}
import core/limits
import core/time.{type Instant, Instant}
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

/// Who vouched for a record. Whatever a DNSSEC chain came from (a
/// resolver, the web origin's `.dnssec` file or the operator) it proves
/// itself, so all three are `DnssecVouched`.
pub type VouchedBy {
  /// The zone's signatures, up to the root anchors.
  DnssecVouched

  /// The web origin's certificate alone.
  WebOriginVouched
}

/// What a lookup found for a name. `daemon/resolver.finding` makes one from
/// a lookup's result, so that who vouched is never chosen by hand.
pub type Finding {
  Finding(name: Name, record: Record, vouched_by: VouchedBy)
}

/// What a requester has accepted for a name. Only `check_pin`,
/// `accept_change` and `pin_from_row` make one, and the last reads back
/// what `pin_to_row` wrote. A finding therefore becomes a pin only by the
/// rules above.
pub opaque type Pin {
  Pin(accepted: Finding, pinned_at: Instant)
}

/// A pin as plain values, for a store to keep. `pin_from_row` reads it back
/// and checks every field. It is never made from a lookup.
pub type PinRow {
  PinRow(
    /// The name in its one spelling, which is also the key to store it under.
    name: String,
    /// The record's line, as `encode` writes it.
    record: String,
    /// `dnssec` or `web-origin`.
    vouched_by: String,
    /// When it was pinned, in Unix seconds.
    pinned_at: Int,
  )
}

/// Why a stored row is not a pin. No variant carries any of the row.
pub type PinRowError {
  /// The name is not one `parse_name` accepts.
  BadPinName

  /// The record is not a line exactly as `encode` writes it.
  BadPinRecord

  /// `vouched_by` is neither of its two values.
  BadPinVouching
}

/// A pin to store. Store it in the same transaction as the decision it
/// belongs to, and only if the name's stored pin is still `replaces`.
pub type PinWrite {
  PinWrite(
    /// The pin that must still be stored, or `None` if there must be none.
    replaces: Option(Pin),
    /// The pin to store.
    pin: Pin,
  )
}

/// What a lookup's finding is against the name's pin.
pub type PinCheck {
  /// There was no pin, so this is first contact.
  FirstContact(write: PinWrite)

  /// The finding is exactly what is pinned. There is nothing to store.
  SameRecord(pin: Pin)

  /// The finding differs in a way that DNSSEC vouches for, and it updates
  /// the pin without asking.
  Updated(write: PinWrite)

  /// The operator must accept this exact change before anything is sent.
  NeedsApproval(change: Change)
}

/// A change that needs approval: the pin, the finding that differs from it,
/// and why that needs approval. Opaque, so it has at least one cause and
/// only `accept_change` can turn it into a pin.
pub opaque type Change {
  Change(previous: Pin, found: Finding, causes: Causes)
}

/// Every cause of one change. There is always a first one.
pub type Causes {
  Causes(first: Cause, rest: List(Cause))
}

/// One reason a change needs approval, with the old and new values.
pub type Cause {
  /// The intro key is another one.
  KeyChanged(from: KeyHash, to: KeyHash)

  /// DNSSEC vouched for the pin, and only the web origin vouches for this.
  MovedToWebOrigin

  /// The web origin names another mailbox.
  MailboxChanged(from: endpoint.Endpoint, to: endpoint.Endpoint)

  /// The web origin names another queue.
  QueueChanged(from: Id(Queue), to: Id(Queue))
}

/// The operator's approval of one exact change, made by `approve`.
pub opaque type Approval {
  Approval(text: String)
}

/// Why an approval did not accept a change.
pub type ApprovalError {
  /// The change is not the one that was approved. The operator must be
  /// shown this one.
  DifferentChange
}

/// Why a finding could not be compared with a pin.
pub type PinError {
  /// The pin is for another name, which is a mistake in the caller.
  PinForAnotherName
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

  /// The domain is `onion` or under it, which must never be looked up in
  /// the DNS (RFC 7686).
  OnionDomain

  /// The domain is a single label.
  SingleLabelDomain

  /// The domain's last label is all digits. It is an IPv4 address, or a
  /// program might read it as one.
  NumericDomain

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

/// Reads `user@domain`. Strict: lowercase ASCII only, the owner name must
/// fit a DNS name, and the domain must be one that may be looked up (see
/// the module doc).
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
  let labels = string.split(domain, ".")
  use <- bool.guard(!list.all(labels, is_label), Error(BadDomain))
  use Nil <- result.try(check_domain(list.reverse(labels)))

  let name = Name(user:, domain:)

  // The DNS limit applies to the owner name, which is longer than the
  // domain by the user and the two fixed labels. Every label is already
  // at most 63 bytes, so only the total can be too long.
  case string.byte_size(owner_name(name)) + 2 > max_owner_wire_bytes {
    True -> Error(NameTooLong)
    False -> Ok(name)
  }
}

/// Refuses a well-formed domain that must not be looked up. The labels are
/// given last first, because the last one decides. `onion` alone is also a
/// single label, and it is reported as the more serious of the two.
fn check_domain(reversed: List(String)) -> Result(Nil, NameError) {
  case reversed {
    ["onion", ..] -> Error(OnionDomain)
    [] | [_] -> Error(SingleLabelDomain)
    [last, _, ..] ->
      case all_bytes(<<last:utf8>>, is_digit_byte) {
        True -> Error(NumericDomain)
        False -> Ok(Nil)
      }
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

/// Compares what a lookup found at `at` with the name's pin, by the table in
/// the module doc. The caller looks the pin up by name. A pin for another
/// name is an error, and never a match.
///
/// ## Examples
///
/// ```gleam
/// name_record.check_pin(None, finding, now)
/// // -> Ok(FirstContact(PinWrite(replaces: None, pin:)))
/// ```
pub fn check_pin(
  pin: Option(Pin),
  found: Finding,
  at: Instant,
) -> Result(PinCheck, PinError) {
  case pin {
    None ->
      Ok(FirstContact(PinWrite(replaces: None, pin: Pin(found, pinned_at: at))))

    Some(previous) if previous.accepted.name != found.name ->
      Error(PinForAnotherName)

    // Every cause is collected before anything is accepted, so no cause can
    // hide another. With none, only a finding equal to the pin leaves
    // nothing to store.
    Some(previous) ->
      case causes_of(previous.accepted, found) {
        [first, ..rest] ->
          Ok(NeedsApproval(Change(previous, found, Causes(first, rest))))
        [] if previous.accepted == found -> Ok(SameRecord(previous))
        [] -> Ok(Updated(PinWrite(Some(previous), Pin(found, pinned_at: at))))
      }
  }
}

/// Every reason the finding needs approval. Each rule looks at its own field
/// and reads no other rule's answer.
fn causes_of(before: Finding, after: Finding) -> List(Cause) {
  // Another key is a cause whoever vouches for it.
  let key = case key_hash(before.record), key_hash(after.record) {
    from, to if from == to -> []
    from, to -> [KeyChanged(from:, to:)]
  }

  // Only this move gives up a proof. The opposite one gains it.
  let move = case before.vouched_by, after.vouched_by {
    DnssecVouched, WebOriginVouched -> [MovedToWebOrigin]
    DnssecVouched, DnssecVouched -> []
    WebOriginVouched, DnssecVouched -> []
    WebOriginVouched, WebOriginVouched -> []
  }

  // The zone's owner may move its mailbox or queue. A web origin may not do
  // so without being asked about it.
  let route = case after.vouched_by {
    DnssecVouched -> []
    WebOriginVouched -> route_causes(before.record, after.record)
  }

  list.flatten([key, move, route])
}

/// The differences in the mailbox and the queue. The mailbox's port is part
/// of the mailbox.
fn route_causes(before: Record, after: Record) -> List(Cause) {
  // The address and the port are compared together.
  let moved = case mailbox(before), mailbox(after) {
    from, to if from == to -> []
    from, to -> [MailboxChanged(from:, to:)]
  }

  // The queue is judged whatever the mailbox did, so both can be causes.
  let requeued = case queue(before), queue(after) {
    from, to if from == to -> []
    from, to -> [QueueChanged(from:, to:)]
  }

  list.append(moved, requeued)
}

/// The pin that a change differs from, with its date.
///
/// ## Examples
///
/// ```gleam
/// name_record.pin_date(name_record.change_previous(change))
/// // -> Instant(1_800_000_000)
/// ```
pub fn change_previous(change: Change) -> Pin {
  change.previous
}

/// The whole finding that would be accepted. Show it beside the pin, because
/// it can differ in ways that are not causes.
///
/// ## Examples
///
/// ```gleam
/// name_record.change_found(change).record
/// // -> Record
/// ```
pub fn change_found(change: Change) -> Finding {
  change.found
}

/// Every cause of a change, in a fixed order: the key, the move to the web
/// origin, the mailbox and the queue.
///
/// ## Examples
///
/// ```gleam
/// name_record.change_causes(change)
/// // -> Causes(KeyChanged(from, to), [MovedToWebOrigin])
/// ```
pub fn change_causes(change: Change) -> Causes {
  change.causes
}

/// The text that identifies a change, to store when the change is shown.
/// Two changes have the same text only if they have the same pin, its date
/// included, and the same finding. No field contains a newline, so the
/// fields cannot run together.
///
/// The text is for `approve`, and not for an operator to read.
///
/// ## Examples
///
/// ```gleam
/// name_record.change_text(change)
/// // -> "pin-change-v1\nagents@example.com\npondline:v=1;...\ndnssec\n..."
/// ```
pub fn change_text(change: Change) -> String {
  let before = pin_to_row(change.previous)
  let after = change.found

  string.join(
    [
      "pin-change-v1",
      before.name,
      before.record,
      before.vouched_by,
      int.to_string(before.pinned_at),
      name_to_string(after.name),
      encode(after.record),
      vouching_text(after.vouched_by),
    ],
    "\n",
  )
}

/// Records that the operator approved a change, given the text that was
/// stored when the change was shown.
///
/// Call this only after the operator has said yes, and only with stored
/// text. Text made from the change being accepted would approve whatever the
/// latest lookup found, which is what this type exists to prevent.
///
/// ## Examples
///
/// ```gleam
/// name_record.approve(stored_text)
/// // -> Approval
/// ```
pub fn approve(shown: String) -> Approval {
  Approval(text: shown)
}

/// Accepts a change if it is exactly the one that was approved. This is the
/// only way from a change to a pin, and it has no effect on whether the web
/// origin may be contacted.
///
/// ## Examples
///
/// ```gleam
/// name_record.accept_change(change, approval, now)
/// // -> Ok(PinWrite(replaces: Some(previous), pin:))
/// ```
pub fn accept_change(
  change: Change,
  approval: Approval,
  at: Instant,
) -> Result(PinWrite, ApprovalError) {
  case approval.text == change_text(change) {
    True -> Ok(PinWrite(Some(change.previous), Pin(change.found, at)))
    False -> Error(DifferentChange)
  }
}

/// The name a pin is for.
///
/// ## Examples
///
/// ```gleam
/// name_record.pin_name(pin)
/// // -> Name
/// ```
pub fn pin_name(pin: Pin) -> Name {
  pin.accepted.name
}

/// The record that was accepted for the name. This is the one to use.
///
/// ## Examples
///
/// ```gleam
/// name_record.key_hash(name_record.pin_record(pin))
/// // -> KeyHash
/// ```
pub fn pin_record(pin: Pin) -> Record {
  pin.accepted.record
}

/// Who vouched for a pin's record.
///
/// ## Examples
///
/// ```gleam
/// name_record.pin_vouched_by(pin)
/// // -> DnssecVouched
/// ```
pub fn pin_vouched_by(pin: Pin) -> VouchedBy {
  pin.accepted.vouched_by
}

/// When a pin was made. An update makes a new pin, so this is when the
/// whole pin was last accepted, and its key may be older.
///
/// ## Examples
///
/// ```gleam
/// name_record.pin_date(pin)
/// // -> Instant(1_800_000_000)
/// ```
pub fn pin_date(pin: Pin) -> Instant {
  pin.pinned_at
}

/// A pin as plain values to store.
///
/// ## Examples
///
/// ```gleam
/// name_record.pin_to_row(pin)
/// // -> PinRow("agents@example.com", "pondline:v=1;...", "dnssec", 1_800_000_000)
/// ```
pub fn pin_to_row(pin: Pin) -> PinRow {
  PinRow(
    name: name_to_string(pin.accepted.name),
    record: encode(pin.accepted.record),
    vouched_by: vouching_text(pin.accepted.vouched_by),
    pinned_at: pin.pinned_at.unix_seconds,
  )
}

/// Reads a stored pin back. It is only for what `pin_to_row` wrote. A row
/// built from a lookup would get around `check_pin`.
///
/// ## Examples
///
/// ```gleam
/// name_record.pin_from_row(name_record.pin_to_row(pin))
/// // -> Ok(pin)
/// ```
pub fn pin_from_row(row: PinRow) -> Result(Pin, PinRowError) {
  use name <- result.try(
    parse_name(row.name) |> result.replace_error(BadPinName),
  )
  use record <- result.try(
    decode(row.record) |> result.replace_error(BadPinRecord),
  )

  // `decode` ignores optional keys and `encode` writes none, so a line that
  // changes was not written by `pin_to_row`.
  use <- bool.lazy_guard(encode(record) != row.record, fn() {
    Error(BadPinRecord)
  })

  // Only the two spellings that `vouching_text` writes are read.
  use vouched_by <- result.map(case row.vouched_by {
    "dnssec" -> Ok(DnssecVouched)
    "web-origin" -> Ok(WebOriginVouched)
    _ -> Error(BadPinVouching)
  })

  Pin(
    accepted: Finding(name:, record:, vouched_by:),
    pinned_at: Instant(unix_seconds: row.pinned_at),
  )
}

/// The stored spelling of who vouched.
fn vouching_text(vouched_by: VouchedBy) -> String {
  case vouched_by {
    DnssecVouched -> "dnssec"
    WebOriginVouched -> "web-origin"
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
