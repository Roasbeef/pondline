//// Shared fixtures and builders for the DNSSEC verifier's tests.
////
//// Three things live here. The first is the real-data fixtures: the chains
//// `fixtures/capture_chain.py` took from a live resolver, read from disk
//// with the clock each was captured at. The second is a `Verifier` over
//// OTP's `crypto` through `dnssec_test_crypto.erl`. The third is a world
//// builder: it signs chains of any shape with Ed25519 keys it generates,
//// using the verifier's own canonical forms, so the structural rules
//// (zone depth, wildcards, signer placement, revoked keys, aliases) can be
//// tested on chains no real zone would publish. A captured chain proves
//// the canonical forms agree with real signers; a built chain proves the
//// walk enforces its rules. Neither stands in for the other.

import core/dnssec/anchors.{type Anchor, Anchor}
import core/dnssec/canonical
import core/dnssec/chain.{type Verifier, Verifier}
import core/dnssec/wire.{type Name, type Record, Record}
import core/time.{type Instant, Instant}
import gleam/bit_array
import gleam/dynamic.{type Dynamic}
import gleam/int
import gleam/list
import gleam/string

@external(erlang, "file", "read_file")
fn read_file(path: String) -> Result(BitArray, Dynamic)

@external(erlang, "dnssec_test_crypto", "rsa_verify")
fn rsa_verify(
  exponent: BitArray,
  modulus: BitArray,
  data: BitArray,
  signature: BitArray,
) -> Bool

@external(erlang, "dnssec_test_crypto", "ecdsa_verify")
fn ecdsa_verify(point: BitArray, data: BitArray, signature: BitArray) -> Bool

@external(erlang, "dnssec_test_crypto", "ed25519_verify")
fn ed25519_verify(public: BitArray, data: BitArray, signature: BitArray) -> Bool

@external(erlang, "dnssec_test_crypto", "ed25519_keypair")
fn ed25519_keypair() -> #(BitArray, BitArray)

@external(erlang, "dnssec_test_crypto", "ed25519_sign")
fn ed25519_sign(secret: BitArray, data: BitArray) -> BitArray

@external(erlang, "dnssec_test_crypto", "sha256")
fn sha256(data: BitArray) -> BitArray

@external(erlang, "dnssec_test_crypto", "sha384")
fn sha384(data: BitArray) -> BitArray

/// The verifier the tests run against.
pub fn verifier() -> Verifier {
  Verifier(
    rsa_sha256_verify: rsa_verify,
    ecdsa_p256_sha256_verify: ecdsa_verify,
    ed25519_verify: ed25519_verify,
    sha256: sha256,
    sha384: sha384,
  )
}

// ------------------------------------------------------------- fixtures

/// A captured chain, its bytes and the Unix time it was captured at.
pub type Capture {
  Capture(bytes: BitArray, captured: Instant)
}

/// Reads a file's bytes. A path is relative to this package, where its
/// tests run. A file that is absent stops the test.
pub fn file(path: String) -> BitArray {
  let assert Ok(bytes) = read_file(path) as "the file is present"
  bytes
}

/// Reads `fixtures/<file>`. A fixture that is absent or malformed is a
/// broken test tree, so this stops on it rather than passing vacuously.
pub fn capture(file: String) -> Capture {
  let path = "test/core/dnssec/fixtures/" <> file
  let assert Ok(raw) = read_file(path) as "the fixture is present"
  let assert Ok(text) = bit_array.to_string(raw) as "the fixture is text"
  let lines = string.split(text, "\n")
  let body =
    lines
    |> list.filter(fn(line) { !string.starts_with(line, "#") })
    |> string.join("")
    |> string.uppercase
  let assert Ok(bytes) = bit_array.base16_decode(body)
    as "the fixture body is hex"
  let assert Ok(header) =
    list.find(lines, fn(line) { string.starts_with(line, "# captured_unix: ") })
    as "the fixture records its capture time"
  let assert Ok(captured) = string.drop_start(header, 17) |> int_parse
    as "the capture time is a number"

  Capture(bytes:, captured: Instant(captured))
}

@external(erlang, "erlang", "binary_to_integer")
fn binary_to_integer(text: String) -> Int

fn int_parse(text: String) -> Result(Int, Nil) {
  Ok(binary_to_integer(string.trim(text)))
}

/// The records of a chain.
pub fn records(bytes: BitArray) -> List(Record) {
  let assert Ok(records) = wire.decode(bytes) as "the chain decodes"
  records
}

/// A name from text.
pub fn name(text: String) -> Name {
  let assert Ok(name) = wire.parse_name(text) as "the name parses"
  name
}

// --------------------------------------------------------------- worlds

/// One zone of a built chain: where it sits, its single Ed25519 key, and
/// how its records are to be written.
pub type Zone {
  Zone(name: Name, public: BitArray, secret: BitArray)
}

/// The shape of a built chain. The defaults make a chain that verifies;
/// each test changes the one thing it is about.
pub type Shape {
  Shape(
    /// The zone names from the root downward, root first, as text.
    zones: List(String),
    /// The owner of the TXT record.
    owner: String,
    /// The TXT record's character-strings.
    strings: List(String),
    /// The signature validity window every RRSIG gets.
    inception: Int,
    expiration: Int,
    /// The DNSKEY flags every zone's key carries.
    key_flags: Int,
  )
}

/// A chain that verifies at `now`, three zones deep.
pub const now: Int = 1_800_000_000

pub fn shape() -> Shape {
  Shape(
    zones: [".", "com.", "example.com."],
    owner: "_pondline.example.com.",
    strings: ["pondline:v=1;test"],
    inception: now - 1000,
    expiration: now + 1000,
    key_flags: 257,
  )
}

/// A built world: the chain's records, in the order a signer would write
/// them, and the anchor that roots it.
pub type World {
  World(records: List(Record), anchor: Anchor, zones: List(Zone), owner: String)
}

fn dnskey_of(zone: Zone, flags: Int) -> wire.Rdata {
  wire.Dnskey(flags:, protocol: 3, algorithm: 15, public_key: zone.public)
}

/// The DS record a parent publishes for a zone's key.
pub fn ds_for(zone: Zone, flags: Int) -> wire.Rdata {
  let rdata = wire.rdata_bytes(dnskey_of(zone, flags))
  let digest = sha256(canonical.ds_digest_input(zone.name, rdata))

  wire.Ds(
    key_tag: canonical.key_tag(rdata),
    algorithm: 15,
    digest_type: 2,
    digest:,
  )
}

/// Signs an RRset with a zone's key: the RRSIG record, over `data` at
/// `owner`, with the given window and signer.
pub fn sign(
  zone: Zone,
  owner: Name,
  data: List(wire.Rdata),
  shape: Shape,
) -> Record {
  let fields =
    wire.RrsigFields(
      covered: wire.rdata_type(first(data)),
      algorithm: 15,
      labels: canonical.label_count(owner),
      original_ttl: 3600,
      expiration: shape.expiration,
      inception: shape.inception,
      key_tag: canonical.key_tag(
        wire.rdata_bytes(dnskey_of(zone, shape.key_flags)),
      ),
      signer: zone.name,
      signature: <<>>,
    )
  let signed =
    canonical.signed_data(fields, owner, list.map(data, wire.rdata_bytes))

  Record(
    owner:,
    ttl: 3600,
    data: wire.Rrsig(
      wire.RrsigFields(..fields, signature: ed25519_sign(zone.secret, signed)),
    ),
  )
}

fn first(data: List(wire.Rdata)) -> wire.Rdata {
  let assert [item, ..] = data as "a signed RRset is never empty"
  item
}

/// Builds the world a shape describes.
pub fn build(shape: Shape) -> World {
  let zones =
    list.map(shape.zones, fn(text) {
      let #(public, secret) = ed25519_keypair()

      Zone(name: name(text), public:, secret:)
    })
  let keys =
    list.flat_map(zones, fn(zone) {
      let dnskey = [dnskey_of(zone, shape.key_flags)]

      [
        Record(zone.name, 3600, first(dnskey)),
        sign(zone, zone.name, dnskey, shape),
      ]
    })
  let delegations =
    list.flat_map(list.window_by_2(zones), fn(pair) {
      let #(parent, child) = pair
      let ds = [ds_for(child, shape.key_flags)]

      [Record(child.name, 3600, first(ds)), sign(parent, child.name, ds, shape)]
    })
  let assert Ok(leaf) = list.last(zones) as "a world has a zone"
  let owner = name(shape.owner)
  let txt = [wire.Txt(list.map(shape.strings, bit_array.from_string))]
  let answer = [Record(owner, 300, first(txt)), sign(leaf, owner, txt, shape)]
  let assert [root, ..] = zones as "a world has a root"
  let assert wire.Ds(key_tag:, algorithm:, digest_type:, digest:) =
    ds_for(root, shape.key_flags)
    as "ds_for makes a DS"

  World(
    records: list.flatten([answer, keys, delegations]),
    anchor: Anchor(key_tag:, algorithm:, digest_type:, digest:),
    zones:,
    owner: shape.owner,
  )
}

/// Verifies a world's chain with its own anchor at `now`.
pub fn check(
  world: World,
  records: List(Record),
  at: Int,
) -> Result(List(BitArray), chain.ChainError) {
  chain.verify(
    verifier(),
    [world.anchor],
    wire.encode(records),
    world.owner,
    Instant(at),
  )
}

// ------------------------------------------------------------ tampering

/// Flips the low bit of the last byte: the smallest change that is still
/// a different byte string of the same length.
pub fn flip(bytes: BitArray) -> BitArray {
  let size = bit_array.byte_size(bytes)
  let assert Ok(head) = bit_array.slice(bytes, 0, size - 1)
    as "the bytes are not empty"
  let assert Ok(<<last>>) = bit_array.slice(bytes, size - 1, 1)
    as "the last byte exists"

  <<head:bits, { int.bitwise_exclusive_or(last, 1) }:size(8)>>
}

/// Whether a record is at the named owner, case-insensitively.
pub fn owner_is(record: Record, text: String) -> Bool {
  canonical.name_wire(record.owner) == canonical.name_wire(name(text))
}

/// Whether a record is RRSIG over `covered` at the named owner.
pub fn is_signature(record: Record, covered: Int, owner: String) -> Bool {
  case record.data {
    wire.Rrsig(fields) -> fields.covered == covered && owner_is(record, owner)
    wire.Alias(..) | wire.Dnskey(..) | wire.Ds(..) | wire.Txt(..) -> False
  }
}

/// Whether a record is non-RRSIG data of `rtype` at the named owner.
pub fn is_data(record: Record, rtype: Int, owner: String) -> Bool {
  case record.data {
    wire.Rrsig(..) -> False
    other -> wire.rdata_type(other) == rtype && owner_is(record, owner)
  }
}

/// Applies `change` to every record `matches` accepts.
pub fn update(
  records: List(Record),
  matches: fn(Record) -> Bool,
  change: fn(Record) -> Record,
) -> List(Record) {
  list.map(records, fn(record) {
    case matches(record) {
      True -> change(record)
      False -> record
    }
  })
}

/// Replaces an RRSIG record's fields.
pub fn with_signature(
  record: Record,
  change: fn(wire.RrsigFields) -> wire.RrsigFields,
) -> Record {
  case record.data {
    wire.Rrsig(fields) -> Record(..record, data: wire.Rrsig(change(fields)))
    wire.Alias(..) | wire.Dnskey(..) | wire.Ds(..) | wire.Txt(..) -> record
  }
}

/// Flips the last byte of an RRSIG's signature.
pub fn flip_signature(record: Record) -> Record {
  with_signature(record, fn(fields) {
    wire.RrsigFields(..fields, signature: flip(fields.signature))
  })
}

/// Flips a byte of a record's data: the last byte of a TXT string, a
/// DNSKEY's key or a DS's digest.
pub fn flip_data(record: Record) -> Record {
  let data = case record.data {
    wire.Txt(strings) -> wire.Txt(list.map(strings, flip))
    wire.Dnskey(public_key:, ..) as key ->
      wire.Dnskey(..key, public_key: flip(public_key))
    wire.Ds(digest:, ..) as ds -> wire.Ds(..ds, digest: flip(digest))
    wire.Rrsig(..) as rrsig -> rrsig
    wire.Alias(..) as alias -> alias
  }

  Record(..record, data:)
}

// -------------------------------------------------------------- counting

/// A mutable call counter.
pub type Counter

@external(erlang, "counters", "new")
fn counters_new(size: Int, options: List(Nil)) -> Counter

@external(erlang, "counters", "add")
fn counters_add(counter: Counter, index: Int, increment: Int) -> Nil

@external(erlang, "counters", "get")
fn counters_get(counter: Counter, index: Int) -> Int

/// A verifier that counts every call to a signature function (not the
/// hashes), and a way to read the count. Counting calls makes the work
/// bounds testable without a clock.
pub fn counting_verifier() -> #(Verifier, fn() -> Int) {
  let counter = counters_new(1, [])
  let real = verifier()
  let count = fn() { counters_get(counter, 1) }
  let counting =
    Verifier(
      ..real,
      rsa_sha256_verify: fn(e, n, data, signature) {
        counters_add(counter, 1, 1)
        real.rsa_sha256_verify(e, n, data, signature)
      },
      ecdsa_p256_sha256_verify: fn(key, data, signature) {
        counters_add(counter, 1, 1)
        real.ecdsa_p256_sha256_verify(key, data, signature)
      },
      ed25519_verify: fn(key, data, signature) {
        counters_add(counter, 1, 1)
        real.ed25519_verify(key, data, signature)
      },
    )

  #(counting, count)
}

/// The shape of a chain of `count` zones, the root included, with the
/// answer in the last: `.`, `a.`, `b.a.`, `c.b.a.` and so on, and the
/// answer at `_p.<last zone>`.
pub fn deep_shape(count: Int) -> Shape {
  let labels =
    list.take(["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"], count - 1)
  let zones =
    list.index_map(labels, fn(_, index) {
      list.take(labels, index + 1)
      |> list.reverse
      |> list.map(fn(label) { label <> "." })
      |> string.concat
    })
  let leaf = case list.last(zones) {
    Ok(zone) -> zone
    Error(Nil) -> "."
  }

  Shape(..shape(), zones: [".", ..zones], owner: "_p." <> leaf)
}
