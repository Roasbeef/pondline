//// The DNS wire format as the DNSSEC verifier sees it: a total decoder for
//// the records of an RFC 9102 authentication chain, and the matching
//// encoder.
////
//// An RFC 9102 chain (section 2.3) is a sequence of resource records in
//// uncompressed wire format, in no particular order, so the decoder's whole
//// job is to turn bytes someone else assembled into typed records or
//// refuse. It never trusts a length it has not checked, never follows a
//// name-compression pointer (a pointer is the one DNS feature that lets a
//// few bytes name an arbitrary earlier offset, and RFC 9102 forbids it in
//// a chain), and never meets a record type it does not model: the verifier
//// needs only TXT, DNSKEY, DS and RRSIG (ADR-017, "The verifier's
//// algorithms"), and anything else in a chain is refused rather than
//// skipped, because a chain is meant to be exactly the proof and nothing
//// that would have to be ignored. CNAME and DNAME are decoded only far
//// enough to be recognised, so that `core/dnssec/chain` can refuse them
//// by name (ADR-017 refuses aliases in v1).
////
//// The encoder exists for two callers. The daemon's resolver client
//// (ADR-017, "Resolution queries DNS over TCP") assembles a chain from
//// DNS responses that may use compression, so it decodes them and writes
//// each record back out uncompressed with `encode`. The tests use it to
//// build and tamper with chains. Decoding then encoding a chain is the
//// identity on bytes, which `wire_test` checks.
////
//// Nothing here carries a secret, and no error carries any bytes from the
//// input: a `WireError` says which structure was wrong and nothing else.

import core/limits
import gleam/bit_array
import gleam/list
import gleam/result
import gleam/string

/// The DNS class IN, the only class a chain may carry.
pub const class_in: Int = 1

/// The CNAME type, which `core/dnssec/chain` refuses.
pub const type_cname: Int = 5

/// The DNAME type, which `core/dnssec/chain` refuses.
pub const type_dname: Int = 39

/// The TXT type (RFC 1035 section 3.3.14).
pub const type_txt: Int = 16

/// The DS type (RFC 4034 section 5).
pub const type_ds: Int = 43

/// The RRSIG type (RFC 4034 section 3).
pub const type_rrsig: Int = 46

/// The DNSKEY type (RFC 4034 section 2).
pub const type_dnskey: Int = 48

/// A domain name as a list of labels, leftmost first, with the root as the
/// empty list. Each label is 1 to 63 octets and the encoded name is at most
/// 255 octets (RFC 1035 section 2.3.4), which every constructor checks, so
/// no `Name` is too long to encode. Case is preserved, because a decoded
/// chain must encode back to the bytes it came from; DNS compares names
/// case-insensitively, and `core/dnssec/canonical` is where that happens.
pub opaque type Name {
  Name(labels: List(BitArray))
}

/// The data of an RRSIG record (RFC 4034 section 3.1), every field in its
/// wire order and the signer's name as a `Name`.
pub type RrsigFields {
  RrsigFields(
    /// The RR type this signature covers.
    covered: Int,
    /// The signing algorithm number (RFC 4034 appendix A.1).
    algorithm: Int,
    /// The owner name's label count, without the root label and without a
    /// leading `*` label (RFC 4034 section 3.1.3). Fewer labels than the
    /// owner has means the answer was synthesised from a wildcard.
    labels: Int,
    /// The TTL the RRset had when it was signed. The signed data uses this
    /// and never the TTL a resolver counted down to.
    original_ttl: Int,
    /// The last second the signature is valid, a 32-bit serial number.
    expiration: Int,
    /// The first second the signature is valid, a 32-bit serial number.
    inception: Int,
    /// The key tag of the DNSKEY that made it (RFC 4034 appendix B).
    key_tag: Int,
    /// The apex of the zone whose key signed.
    signer: Name,
    /// The signature, in the algorithm's own encoding.
    signature: BitArray,
  )
}

/// The decoded data of one record. Every variant re-encodes to the bytes
/// it was decoded from.
pub type Rdata {
  /// A TXT record: one or more character-strings of at most 255 octets
  /// each. `Txt([])` cannot be decoded and cannot be encoded meaningfully.
  Txt(strings: List(BitArray))

  /// A DNSKEY record (RFC 4034 section 2.1). `public_key` is in the
  /// algorithm's DNSKEY format and is never empty after a decode.
  Dnskey(flags: Int, protocol: Int, algorithm: Int, public_key: BitArray)

  /// A DS record (RFC 4034 section 5.1). `digest` is never empty after a
  /// decode.
  Ds(key_tag: Int, algorithm: Int, digest_type: Int, digest: BitArray)

  /// An RRSIG record.
  Rrsig(fields: RrsigFields)

  /// A CNAME or DNAME record, kept as its raw data and never interpreted,
  /// so a verifier can refuse it.
  Alias(rtype: Int, rdata: BitArray)
}

/// One resource record of class IN.
pub type Record {
  Record(
    /// The owner name, case preserved.
    owner: Name,
    /// The TTL as sent. Signed data never uses it (see `original_ttl`).
    ttl: Int,
    /// The typed data.
    data: Rdata,
  )
}

/// Why bytes were not a chain of supported records. No variant carries
/// input bytes.
pub type WireError {
  /// The chain is longer than `limits.max_dnssec_chain_bytes`.
  TooLarge

  /// A record, a name or a length field ran past the end of its bytes.
  Truncated

  /// A name used a compression pointer, which RFC 9102 section 3 forbids
  /// in a chain.
  NameCompressed

  /// A label's length octet had a reserved high bit pattern other than the
  /// compression pointer (RFC 6891 section 4.2 withdrew the extended label
  /// types).
  LabelTypeReserved

  /// An encoded name was over 255 octets, or text held an empty, an
  /// over-long or an unprintable label.
  NameInvalid

  /// A record's class was not IN.
  ClassNotIn

  /// A record's type is not one the verifier models.
  TypeUnsupported

  /// TXT data did not parse as one or more character-strings.
  TxtMalformed

  /// DNSKEY data was shorter than its four fixed octets, or had no key.
  DnskeyMalformed

  /// DS data was shorter than its four fixed octets, or had no digest.
  DsMalformed

  /// RRSIG data was shorter than its fixed part, had a bad signer name, or
  /// had no signature.
  RrsigMalformed
}

/// The root name.
///
/// ## Examples
///
/// ```gleam
/// assert wire.name_wire(wire.root()) == <<0>>
/// ```
pub fn root() -> Name {
  Name([])
}

/// Reads a name written in text, such as `_pondline.agents.example.com`,
/// with or without the final dot. It accepts only printable ASCII other
/// than the backslash and the dot, because the presentation-format escapes
/// (RFC 1035 section 5.1) are a source of two spellings for one name and
/// no Pondline name needs them.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = wire.parse_name("a.example.com.")
/// assert wire.name_wire(name) == <<1, "a":utf8, 7, "example":utf8, 3, "com":utf8, 0>>
/// ```
///
/// ```gleam
/// assert wire.parse_name("a..example.com") == Error(wire.NameInvalid)
/// ```
pub fn parse_name(text: String) -> Result(Name, WireError) {
  // One final dot is the root label written out; it names nothing more.
  let trimmed = case string.ends_with(text, ".") {
    True -> string.drop_end(text, 1)
    False -> text
  }

  // The empty name is the root; anything else is a dotted list of labels.
  case trimmed {
    "" -> Ok(root())
    _ ->
      string.split(trimmed, ".")
      |> list.map(bit_array.from_string)
      |> from_labels
  }
}

/// Builds a name from labels, checking every length. This is the single
/// constructor the decoder and the text parser share, so the invariants
/// of `Name` hold wherever a `Name` came from.
///
/// ## Examples
///
/// ```gleam
/// assert wire.from_labels([<<>>]) == Error(wire.NameInvalid)
/// ```
pub fn from_labels(labels: List(BitArray)) -> Result(Name, WireError) {
  let sizes = list.map(labels, bit_array.byte_size)
  let encoded = list.fold(sizes, 1, fn(total, size) { total + 1 + size })
  let well_formed =
    list.all(labels, fn(label) { printable(label) })
    && list.all(sizes, fn(size) { size >= 1 && size <= 63 })

  // A name is refused whole if any label or the total is out of range.
  case encoded <= 255 && well_formed {
    True -> Ok(Name(labels))
    False -> Error(NameInvalid)
  }
}

/// Whether every octet of a label is printable ASCII other than the dot
/// and the backslash.
fn printable(label: BitArray) -> Bool {
  case label {
    <<>> -> True
    <<byte, rest:bytes>> ->
      byte >= 0x21
      && byte <= 0x7e
      && byte != 0x2e
      && byte != 0x5c
      && printable(rest)
    _ -> False
  }
}

/// The labels of a name, leftmost first, in the case they were written.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = wire.parse_name("a.b")
/// assert wire.name_labels(name) == [<<"a":utf8>>, <<"b":utf8>>]
/// ```
pub fn name_labels(name: Name) -> List(BitArray) {
  name.labels
}

/// A name in uncompressed wire format, in the case it was written.
///
/// ## Examples
///
/// ```gleam
/// let assert Ok(name) = wire.parse_name("A.b")
/// assert wire.name_wire(name) == <<1, "A":utf8, 1, "b":utf8, 0>>
/// ```
pub fn name_wire(name: Name) -> BitArray {
  let labels =
    list.map(name.labels, fn(label) {
      <<bit_array.byte_size(label):size(8), label:bits>>
    })

  bit_array.concat(list.append(labels, [<<0>>]))
}

/// Decodes every record of a chain. The chain's length is checked against
/// `limits.max_dnssec_chain_bytes` before any record is read, so a chain
/// built to exhaust the verifier is refused at the door.
///
/// ## Examples
///
/// ```gleam
/// assert wire.decode(<<>>) == Ok([])
/// ```
///
/// ```gleam
/// assert wire.decode(<<0, 0>>) == Error(wire.Truncated)
/// ```
pub fn decode(chain: BitArray) -> Result(List(Record), WireError) {
  // The size is checked before a single record is read.
  case bit_array.byte_size(chain) > limits.max_dnssec_chain_bytes {
    True -> Error(TooLarge)
    False -> decode_records(chain, [])
  }
}

/// Reads records until the bytes run out. An empty remainder is the only
/// way to finish, so trailing bytes that do not make a record are an error
/// and not ignored.
fn decode_records(
  bytes: BitArray,
  reversed: List(Record),
) -> Result(List(Record), WireError) {
  // The bytes running out exactly on a record boundary is the only
  // success; anything else is another record to read.
  case bytes {
    <<>> -> Ok(list.reverse(reversed))
    _ -> {
      use #(owner, after_owner) <- result.try(decode_name(bytes))
      use #(record, rest) <- result.try(decode_fixed(owner, after_owner))

      decode_records(rest, [record, ..reversed])
    }
  }
}

/// Reads the type, class, TTL and data of one record whose owner has been
/// read, and returns the rest.
fn decode_fixed(
  owner: Name,
  bytes: BitArray,
) -> Result(#(Record, BitArray), WireError) {
  // The fixed fields and the data are read in one pattern, so a length
  // that runs past the bytes fails the match instead of being trusted.
  case bytes {
    <<
      rtype:size(16),
      class:size(16),
      ttl:size(32),
      length:size(16),
      rdata:bytes-size(length),
      rest:bytes,
    >> -> {
      // Class IN is the only class a chain may carry.
      use Nil <- result.try(case class {
        1 -> Ok(Nil)
        _ -> Error(ClassNotIn)
      })

      use data <- result.try(decode_rdata(rtype, rdata))

      Ok(#(Record(owner:, ttl:, data:), rest))
    }
    _ -> Error(Truncated)
  }
}

/// Reads an uncompressed name and returns the bytes after it.
fn decode_name(bytes: BitArray) -> Result(#(Name, BitArray), WireError) {
  decode_labels(bytes, [], 1)
}

/// Reads labels until the root label. `used` is the encoded length so
/// far, counting the final root octet, so an over-long name is refused
/// before its labels are collected.
fn decode_labels(
  bytes: BitArray,
  reversed: List(BitArray),
  used: Int,
) -> Result(#(Name, BitArray), WireError) {
  // The root label ends the name; a pointer or reserved label type is
  // refused; anything else is a label to read.
  case bytes {
    <<0, rest:bytes>> -> Ok(#(Name(list.reverse(reversed)), rest))

    // The top two bits 11 are a compression pointer and 01 or 10 are the
    // withdrawn extended label types; the label itself is at most 63.
    <<length, _:bytes>> if length >= 192 -> Error(NameCompressed)
    <<length, _:bytes>> if length >= 64 -> Error(LabelTypeReserved)
    <<length, label:bytes-size(length), rest:bytes>> -> {
      let used = used + 1 + length

      // A label is kept only while the name is within 255 octets and the
      // label itself is printable.
      case used > 255 || !printable(label) {
        True -> Error(NameInvalid)
        False -> decode_labels(rest, [label, ..reversed], used)
      }
    }
    _ -> Error(Truncated)
  }
}

/// Decodes the data of one record by its type.
fn decode_rdata(rtype: Int, rdata: BitArray) -> Result(Rdata, WireError) {
  case rtype {
    // TXT.
    16 -> decode_txt(rdata, [])

    // DNSKEY.
    48 -> decode_dnskey(rdata)

    // DS.
    43 -> decode_ds(rdata)

    // RRSIG.
    46 -> decode_rrsig(rdata)

    // CNAME and DNAME.
    5 | 39 -> Ok(Alias(rtype:, rdata:))
    _ -> Error(TypeUnsupported)
  }
}

/// Reads character-strings until the data is used up; there must be at
/// least one.
fn decode_txt(
  rdata: BitArray,
  reversed: List(BitArray),
) -> Result(Rdata, WireError) {
  case rdata, reversed {
    <<>>, [] -> Error(TxtMalformed)
    <<>>, _ -> Ok(Txt(list.reverse(reversed)))
    <<length, string:bytes-size(length), rest:bytes>>, _ ->
      decode_txt(rest, [string, ..reversed])
    _, _ -> Error(TxtMalformed)
  }
}

/// Reads the four fixed octets of a DNSKEY and takes the rest as the key,
/// which must not be empty.
fn decode_dnskey(rdata: BitArray) -> Result(Rdata, WireError) {
  case rdata {
    <<flags:size(16), protocol:size(8), algorithm:size(8), public_key:bytes>>
      if public_key != <<>>
    -> Ok(Dnskey(flags:, protocol:, algorithm:, public_key:))
    _ -> Error(DnskeyMalformed)
  }
}

/// Reads the four fixed octets of a DS and takes the rest as the digest,
/// which must not be empty.
fn decode_ds(rdata: BitArray) -> Result(Rdata, WireError) {
  case rdata {
    <<key_tag:size(16), algorithm:size(8), digest_type:size(8), digest:bytes>>
      if digest != <<>>
    -> Ok(Ds(key_tag:, algorithm:, digest_type:, digest:))
    _ -> Error(DsMalformed)
  }
}

/// Reads the fixed part of an RRSIG, then the signer's name, and takes
/// what is left as the signature.
fn decode_rrsig(rdata: BitArray) -> Result(Rdata, WireError) {
  // The fixed part is matched in one pattern; a short RRSIG fails it.
  case rdata {
    <<
      covered:size(16),
      algorithm:size(8),
      labels:size(8),
      original_ttl:size(32),
      expiration:size(32),
      inception:size(32),
      key_tag:size(16),
      rest:bytes,
    >> -> {
      use #(signer, signature) <- result.try(
        decode_name(rest) |> result.replace_error(RrsigMalformed),
      )

      // What follows the signer is the signature, and there must be one.
      case signature {
        <<>> -> Error(RrsigMalformed)
        _ ->
          Ok(
            Rrsig(RrsigFields(
              covered:,
              algorithm:,
              labels:,
              original_ttl:,
              expiration:,
              inception:,
              key_tag:,
              signer:,
              signature:,
            )),
          )
      }
    }
    _ -> Error(RrsigMalformed)
  }
}

/// The record type number of some data.
///
/// ## Examples
///
/// ```gleam
/// assert wire.rdata_type(wire.Txt([<<"x":utf8>>])) == wire.type_txt
/// ```
pub fn rdata_type(data: Rdata) -> Int {
  case data {
    Txt(..) -> type_txt
    Dnskey(..) -> type_dnskey
    Ds(..) -> type_ds
    Rrsig(..) -> type_rrsig
    Alias(rtype:, ..) -> rtype
  }
}

/// The wire encoding of the data alone, without a type or a length. This
/// is the RDATA that RFC 4034 section 6.3 sorts an RRset by, and the
/// bytes a DS digest and a key tag are computed over (for a DNSKEY).
///
/// ## Examples
///
/// ```gleam
/// assert wire.rdata_bytes(wire.Txt([<<"hi":utf8>>])) == <<2, "hi":utf8>>
/// ```
pub fn rdata_bytes(data: Rdata) -> BitArray {
  case data {
    Txt(strings:) ->
      strings
      |> list.map(fn(string) {
        <<bit_array.byte_size(string):size(8), string:bits>>
      })
      |> bit_array.concat
    Dnskey(flags:, protocol:, algorithm:, public_key:) -> <<
      flags:size(16),
      protocol:size(8),
      algorithm:size(8),
      public_key:bits,
    >>
    Ds(key_tag:, algorithm:, digest_type:, digest:) -> <<
      key_tag:size(16),
      algorithm:size(8),
      digest_type:size(8),
      digest:bits,
    >>
    Rrsig(fields:) -> <<
      rrsig_prefix(fields, name_wire(fields.signer)):bits,
      fields.signature:bits,
    >>
    Alias(rdata:, ..) -> rdata
  }
}

/// The RRSIG data up to and not including the signature, with the signer's
/// name given as wire bytes. The signed-data construction (RFC 4034
/// section 3.1.8.1) needs exactly this with the signer lowercased, and the
/// plain encoding needs it with the signer as written, so both share this
/// one layout.
///
/// ## Examples
///
/// ```gleam
/// let fields =
///   wire.RrsigFields(16, 13, 2, 3600, 20, 10, 7, wire.root(), <<>>)
/// assert wire.rrsig_prefix(fields, <<0>>)
///   == <<0, 16, 13, 2, 0, 0, 14, 16, 0, 0, 0, 20, 0, 0, 0, 10, 0, 7, 0>>
/// ```
pub fn rrsig_prefix(fields: RrsigFields, signer: BitArray) -> BitArray {
  <<
    fields.covered:size(16),
    fields.algorithm:size(8),
    fields.labels:size(8),
    fields.original_ttl:size(32),
    fields.expiration:size(32),
    fields.inception:size(32),
    fields.key_tag:size(16),
    signer:bits,
  >>
}

/// One record in uncompressed wire format: owner, type, class IN, TTL,
/// data length and data.
///
/// ## Examples
///
/// ```gleam
/// let record = wire.Record(wire.root(), 60, wire.Txt([<<"x":utf8>>]))
/// assert wire.encode_record(record)
///   == <<0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 2, 1, "x":utf8>>
/// ```
pub fn encode_record(record: Record) -> BitArray {
  let rdata = rdata_bytes(record.data)

  <<
    name_wire(record.owner):bits,
    rdata_type(record.data):size(16),
    class_in:size(16),
    record.ttl:size(32),
    bit_array.byte_size(rdata):size(16),
    rdata:bits,
  >>
}

/// A chain: every record encoded in turn.
///
/// ## Examples
///
/// ```gleam
/// assert wire.encode([]) == <<>>
/// ```
pub fn encode(records: List(Record)) -> BitArray {
  records |> list.map(encode_record) |> bit_array.concat
}
