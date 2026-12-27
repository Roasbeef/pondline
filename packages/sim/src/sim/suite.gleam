//// A cryptographic suite whose every output is a function of a seed and a
//// draw counter, for the simulation only.
////
//// The real suite takes its entropy from OpenSSL (`crypto:strong_rand_bytes`
//// and the key generators), so two runs of one seed would mint different
//// identities, ids and capabilities, and nothing after the first draw would
//// replay. This suite keeps every real primitive that is already a pure
//// function (SHA-256, SHA-512, HMAC, the AEAD, ECDH and Schnorr from a
//// given secret, and Schnorr signing with its auxiliary randomness fixed at
//// zero, which BIP 340 allows) and replaces only the entropy:
////
//// - `random(n)` is SHA-256 of the seed, a label and the next value of a
////   shared counter, stretched to `n` bytes;
//// - P-521, X25519 and Schnorr key pairs derive the public key from a drawn
////   secret with the real curve arithmetic;
//// - the KEM is a fake (no seeded ML-KEM exists in OTP;
////   `crypto:generate_key(mlkem1024, [], Seed)` is refused), with the real
////   key and ciphertext sizes. The secret key repeats a 32-byte seed to
////   3168 bytes. The public key is a well-formed FIPS 203 encapsulation key
////   of 1568 bytes: four polynomials whose every 12-bit coefficient is
////   below q = 3329, derived from the seed, then the seed itself as `rho`.
////   Encapsulation masks a drawn shared secret with a hash of the whole
////   public key it was given, and decapsulation rebuilds the public key from
////   the seed and unmasks with its hash.
////
////   Both halves of that shape are load-bearing for the spoken-code path
////   (ADR-016). OQUAKE's ML-BUA-sKEM Kemeleon-encodes the public key
////   (`core/crypto/kemeleon`), which refuses a coefficient of 3329 or more,
////   so a key of repeated random bytes would fail an honest run for a
////   harness reason. And OQUAKE masks only `ut`, the polynomials, with the
////   password and sends `rho` in the clear, so the encapsulation must depend
////   on the polynomials: a peer who unmasks `ut` under a wrong password
////   encapsulates to a different key, and its shared secret decapsulates to
////   an unrelated value, as ML-KEM's implicit rejection would give. A fake
////   that read only `rho` would let a misheard code agree on the OQUAKE
////   secret, and the run would fail only because CPace's key differs.
////
//// - ML-DSA-65 is faked the same way and for a second reason: OpenSSL's
////   ML-DSA signing is hedged, so even a seeded key would sign differently
////   in two runs. The secret key carries a 32-byte seed and is stretched
////   to the real 4032 bytes, the public key is a hash of the seed stretched
////   to 1952, and a signature is an HMAC under the public key stretched to
////   3309. Anyone holding the public key can forge one, which a simulation
////   of honest and byzantine daemons does not mind.
////
//// The counter is an `atomics` cell shared by every process holding the
//// suite, so a restarted engine keeps drawing new values instead of
//// replaying the first ones. Draws are deterministic because the engine is
//// the only process that draws during a run, and the runner orders its
//// jobs. Nothing here is secure, and this package is never a dependency of
//// a release (`docs/spec.md` §13.3).

import core/crypto/suite.{type Suite, Suite}
import gleam/bit_array
import gleam/int
import gleam/result
import primitives
import sim/internal/ffi_vm

/// A deterministic suite for the party named `label` in the run seeded by
/// `seed`. Two suites with the same seed and label draw the same values.
///
/// ## Examples
///
/// ```gleam
/// let a = suite.new(<<1, 2, 3>>, "a")
/// bit_array.byte_size(a.random(16))
/// // -> 16
/// ```
pub fn new(seed: BitArray, label: String) -> Suite {
  let counter = ffi_vm.cells_new(1)
  let draw = fn(count) { draw(seed, label, counter, count) }

  Suite(
    random: draw,
    sha256: primitives.sha256,
    sha512: primitives.sha512,
    hmac_sha256: primitives.hmac_sha256,
    constant_time_equal: primitives.constant_time_equal,
    x25519_keypair: fn() { curve_pair(draw(32), primitives.x25519_public) },
    x25519: primitives.x25519,
    p521_keypair: fn() { curve_pair(p521_scalar(draw), primitives.p521_public) },
    p521_agree: primitives.p521_agree,
    schnorr_keypair: fn() { curve_pair(draw(32), primitives.schnorr_public) },
    schnorr_sign: fn(secret, message) {
      primitives.schnorr_sign_with(secret, message, <<0:256>>)
    },
    schnorr_verify: primitives.schnorr_verify,
    kem_keypair: fn() {
      let kem_seed = draw(32)
      #(repeat(kem_seed, 99), encapsulation_key(kem_seed))
    },
    kem_encapsulate: fn(public) { encapsulate(public, draw(32)) },
    kem_decapsulate: decapsulate,
    mldsa_keypair: fn() { signing_pair(draw(32)) },
    mldsa_sign: sign,
    mldsa_verify: verify,
    aead_seal: primitives.aead_seal,
    aead_open: primitives.aead_open,
  )
}

/// `count` bytes from the next counter value.
fn draw(
  seed: BitArray,
  label: String,
  counter: ffi_vm.Cells,
  count: Int,
) -> BitArray {
  let n = ffi_vm.cells_add(counter, 1, 1)
  let block =
    primitives.sha256(<<
      "sim-draw":utf8,
      seed:bits,
      label:utf8,
      n:size(64),
    >>)

  stretch(block, count)
}

/// The block repeated until there are `count` bytes. Repetition rather
/// than a hash per 32 bytes: the fake ML-DSA keys and signatures are
/// thousands of bytes, and only their first block has to differ between
/// draws.
fn stretch(block: BitArray, count: Int) -> BitArray {
  let joined = repeat(block, count / 32 + 1)

  bit_array.slice(joined, 0, count) |> result.lazy_unwrap(fn() { <<>> })
}

/// A drawn P-521 secret key. The group order is just under 2^521, so 65
/// drawn bytes behind a zero byte are always below it.
fn p521_scalar(draw: fn(Int) -> BitArray) -> BitArray {
  <<0, draw(65):bits>>
}

/// A secret and the public key the real curve derives from it, as the
/// primitives return them: `#(secret, public)`.
fn curve_pair(
  secret: BitArray,
  public_of: fn(BitArray) -> Result(BitArray, Nil),
) -> #(BitArray, BitArray) {
  // A drawn secret always derives; an empty public key would only make
  // every later agreement fail, which the oracle would report.
  case public_of(secret) {
    Ok(public) -> #(secret, public)
    Error(Nil) -> #(secret, <<>>)
  }
}

/// A fake ML-DSA-65 key pair from a seed, as `#(secret, public)`.
fn signing_pair(signing_seed: BitArray) -> #(BitArray, BitArray) {
  let secret = <<
    signing_seed:bits,
    stretch(signing_seed, secret_signing_bytes - 32):bits,
  >>

  #(secret, signing_public(signing_seed))
}

/// The fake ML-DSA-65 public key of a seed.
fn signing_public(signing_seed: BitArray) -> BitArray {
  stretch(primitives.sha256(<<"mldsa-pk":utf8, signing_seed:bits>>), 1952)
}

/// The size of a fake ML-DSA-65 secret key, the real one's.
const secret_signing_bytes = 4032

/// Signs with a fake ML-DSA-65 secret key.
fn sign(secret: BitArray, message: BitArray) -> Result(BitArray, Nil) {
  use Nil <- result.try(sized(secret, secret_signing_bytes))
  use signing_seed <- result.try(bit_array.slice(secret, 0, 32))

  Ok(tag(signing_public(signing_seed), message))
}

/// Checks a fake ML-DSA-65 signature by recomputing it.
fn verify(public: BitArray, message: BitArray, signature: BitArray) -> Bool {
  bit_array.byte_size(public) == 1952 && tag(public, message) == signature
}

/// The fake signature: an HMAC under the public key, at the real size.
fn tag(public: BitArray, message: BitArray) -> BitArray {
  stretch(primitives.hmac_sha256(public, message), 3309)
}

/// `chunk` written `times` times.
fn repeat(chunk: BitArray, times: Int) -> BitArray {
  int.range(from: 0, to: times, with: <<>>, run: fn(acc, _) {
    <<acc:bits, chunk:bits>>
  })
}

/// The size of an ML-KEM-1024 encapsulation key, and of a ciphertext.
const kem_public_bytes = 1568

/// The size of an ML-KEM-1024 decapsulation key in OpenSSL's form.
const kem_secret_bytes = 3168

/// The fake ML-KEM-1024 encapsulation key of a seed, in FIPS 203's
/// `ByteEncode_12` form: 1024 coefficients, two to every three bytes, each
/// below q = 3329 so Kemeleon encodes and decodes it unchanged, then the
/// seed as `rho`. The coefficients are a function of the seed alone.
fn encapsulation_key(kem_seed: BitArray) -> BitArray {
  let block = primitives.sha256(<<"sim-mlkem-ek":utf8, kem_seed:bits>>)

  // Each pair of coefficients is two 16-bit words of the block, offset by
  // their position and reduced below the modulus, packed as FIPS 203 packs
  // them: the first in the low byte and the middle byte's low nibble.
  let polynomials =
    int.range(from: 0, to: 512, with: <<>>, run: fn(acc, pair) {
      let first = coefficient(block, 2 * pair)
      let second = coefficient(block, 2 * pair + 1)
      let low = first % 256
      let middle = first / 256 + 16 * { second % 16 }
      let high = second / 16
      <<acc:bits, low, middle, high>>
    })

  <<polynomials:bits, kem_seed:bits>>
}

/// The `index`th coefficient a block stands for: one of its sixteen 16-bit
/// words, chosen by the index, plus the index, modulo 3329.
fn coefficient(block: BitArray, index: Int) -> Int {
  // The slice is always two bytes of a 32-byte block.
  let word = case bit_array.slice(block, index % 16 * 2, 2) {
    Ok(<<value:size(16)>>) -> value
    _ -> 0
  }

  { word + index } % 3329
}

/// The mask a shared secret is hidden under for one public key: a hash of
/// every byte of the key, so a key whose polynomials differ by one bit
/// masks differently.
fn kem_mask(public: BitArray) -> BitArray {
  primitives.sha256(<<"sim-mlkem-ct":utf8, public:bits>>)
}

/// The fake KEM's encapsulation: the shared secret masked with the public
/// key's hash, repeated to the real ciphertext size. Any key of the right
/// length is accepted, as ML-KEM accepts any key that passes its modulus
/// check.
fn encapsulate(
  public: BitArray,
  shared: BitArray,
) -> Result(#(BitArray, BitArray), Nil) {
  use Nil <- result.try(sized(public, kem_public_bytes))

  Ok(#(shared, repeat(xor(shared, kem_mask(public)), 49)))
}

/// The fake KEM's decapsulation: rebuild the public key from the seed the
/// secret key carries and unmask with its hash. A ciphertext made for any
/// other public key unmasks to an unrelated value, never an error.
fn decapsulate(
  secret: BitArray,
  ciphertext: BitArray,
) -> Result(BitArray, Nil) {
  use Nil <- result.try(sized(secret, kem_secret_bytes))
  use Nil <- result.try(sized(ciphertext, kem_public_bytes))
  use kem_seed <- result.try(bit_array.slice(secret, 0, 32))
  use masked <- result.try(bit_array.slice(ciphertext, 0, 32))

  Ok(xor(masked, kem_mask(encapsulation_key(kem_seed))))
}

/// `Ok` when `bytes` is exactly `size` bytes, as the real KEM requires.
fn sized(bytes: BitArray, size: Int) -> Result(Nil, Nil) {
  // The real primitives refuse any other length.
  case bit_array.byte_size(bytes) == size {
    True -> Ok(Nil)
    False -> Error(Nil)
  }
}

/// Byte-wise exclusive or over the shorter of the two.
fn xor(left: BitArray, right: BitArray) -> BitArray {
  // Either side running out ends the result.
  case left, right {
    <<a, rest_left:bytes>>, <<b, rest_right:bytes>> -> <<
      int.bitwise_exclusive_or(a, b),
      xor(rest_left, rest_right):bits,
    >>
    _, _ -> <<>>
  }
}
