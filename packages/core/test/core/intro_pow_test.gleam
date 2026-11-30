//// The intro append's proof of work and the mailbox's stateless challenge
//// (ADR-017, crypto profile §13), over the fake suite and over stub hashes
//// whose leading bits are known. The real SHA-256 and an independent
//// computation are `packages/primitives/test/primitives/intro_seal_test.gleam`.

import core/crypto/fake_suite
import core/id
import core/intro_pow.{
  DifficultyOutOfRange, Exhausted, InsufficientWork, MalformedInput,
}
import core/limits
import core/secret
import core/time.{Instant}
import gleam/bit_array
import qcheck

/// How many values the solve property is checked over, and its fixed seed.
/// Each case searches about 2^16 nonces.
const property_count = 20

const property_seed = 16

@external(erlang, "erlang", "md5")
fn md5(data: BitArray) -> BitArray

/// A fast 32-byte hash for a search of 2^16 nonces: MD5 twice over. The
/// fake suite's hash is correct for these tests and too slow for a search;
/// `solve` takes any `fn(BitArray) -> BitArray`, and the real SHA-256 is
/// searched in the primitives package.
fn quick_hash(data: BitArray) -> BitArray {
  let digest = md5(data)

  <<digest:bits, digest:bits>>
}

fn queue() -> id.Id(id.Queue) {
  let assert Ok(queue) = id.from_bytes(<<5:128>>)
  queue
}

fn challenge() -> BitArray {
  <<6:256>>
}

fn digest() -> BitArray {
  <<7:256>>
}

/// A "hash" with a fixed output, so the bits `verify` counts are known: the
/// first two bytes are zero, then 0x0F, which has four leading zero bits,
/// so exactly 20 leading zero bits in all.
fn twenty_zero_bits(_input: BitArray) -> BitArray {
  <<0, 0, 0x0F, 0xFF, 0:224>>
}

fn verify_with(
  hash: fn(BitArray) -> BitArray,
  difficulty: Int,
) -> Result(Nil, intro_pow.PowError) {
  intro_pow.verify(hash, queue(), challenge(), digest(), <<0:64>>, difficulty)
}

// ------------------------------------------------------------------- epoch

/// The epoch is the instant divided by 600, rounded down, and does not move
/// within an epoch.
pub fn the_epoch_is_floor_of_the_instant_over_600_test() {
  assert intro_pow.epoch(Instant(0)) == 0
  assert intro_pow.epoch(Instant(599)) == 0
  assert intro_pow.epoch(Instant(600)) == 1
  assert intro_pow.epoch(Instant(1_799_999_999)) == 2_999_999
  assert intro_pow.epoch(Instant(1_800_000_000)) == 3_000_000
  assert limits.intro_challenge_seconds == 600
}

/// An instant before the clock's epoch is epoch zero, never negative.
pub fn a_negative_instant_is_epoch_zero_test() {
  assert intro_pow.epoch(Instant(-1)) == 0
  assert intro_pow.epoch(Instant(-100_000)) == 0
}

// --------------------------------------------------------------- challenge

fn challenge_of(
  mailbox_secret: BitArray,
  queue: id.Id(id.Queue),
  epoch: Int,
) -> BitArray {
  intro_pow.challenge(
    fake_suite.suite().hmac_sha256,
    secret.new(mailbox_secret),
    queue,
    epoch,
  )
}

/// The challenge is the HMAC of the label, the queue and the big-endian
/// epoch under the mailbox's secret.
pub fn the_challenge_is_the_hmac_of_label_queue_and_epoch_test() {
  let suite = fake_suite.suite()

  assert challenge_of(<<9:256>>, queue(), 3_000_000)
    == suite.hmac_sha256(<<9:256>>, <<
      "Pondline_IntroChallenge_v1":utf8,
      5:128,
      3_000_000:size(64),
    >>)
}

/// The challenge depends on the secret, the queue and the epoch each: a
/// proof cannot move to another queue or outlive its epoch.
pub fn the_challenge_depends_on_each_input_test() {
  let base = challenge_of(<<9:256>>, queue(), 3_000_000)
  let assert Ok(other_queue) = id.from_bytes(<<6:128>>)

  assert base == challenge_of(<<9:256>>, queue(), 3_000_000)
  assert base != challenge_of(<<10:256>>, queue(), 3_000_000)
  assert base != challenge_of(<<9:256>>, other_queue, 3_000_000)
  assert base != challenge_of(<<9:256>>, queue(), 3_000_001)
  assert bit_array.byte_size(base) == intro_pow.challenge_bytes
}

// ------------------------------------------------------------------ verify

/// The leading zero bits are counted from the most significant bit of the
/// first byte: a hash with exactly 20 passes 16 to 20 and fails 21 and
/// above.
pub fn leading_bits_are_counted_from_the_first_bytes_msb_test() {
  assert verify_with(twenty_zero_bits, 16) == Ok(Nil)
  assert verify_with(twenty_zero_bits, 19) == Ok(Nil)
  assert verify_with(twenty_zero_bits, 20) == Ok(Nil)
  assert verify_with(twenty_zero_bits, 21) == Error(InsufficientWork)
  assert verify_with(twenty_zero_bits, 28) == Error(InsufficientWork)
}

/// Zero bits at the end of the hash do not count: a hash whose low bits are
/// zero and whose first byte is not fails.
pub fn trailing_zero_bits_do_not_count_test() {
  assert verify_with(fn(_) { <<0x80, 0:248>> }, 16) == Error(InsufficientWork)
  assert verify_with(fn(_) { <<1, 0:248>> }, 16) == Error(InsufficientWork)
  assert verify_with(fn(_) { <<0xFF, 0:248>> }, 16) == Error(InsufficientWork)
}

/// The difficulty must lie in 16 to 28 inclusive, for `verify` even when
/// the hash would pass.
pub fn a_difficulty_out_of_range_is_refused_test() {
  let zeros = fn(_) { <<0:256>> }

  assert verify_with(zeros, 15) == Error(DifficultyOutOfRange)
  assert verify_with(zeros, 0) == Error(DifficultyOutOfRange)
  assert verify_with(zeros, -1) == Error(DifficultyOutOfRange)
  assert verify_with(zeros, 29) == Error(DifficultyOutOfRange)
  assert verify_with(zeros, 16) == Ok(Nil)
  assert verify_with(zeros, 28) == Ok(Nil)
}

/// A challenge, digest or nonce of the wrong length is refused.
pub fn inputs_of_the_wrong_length_are_refused_test() {
  let zeros = fn(_) { <<0:256>> }
  let verify = fn(challenge, digest, nonce) {
    intro_pow.verify(zeros, queue(), challenge, digest, nonce, 16)
  }

  assert verify(<<6:248>>, digest(), <<0:64>>) == Error(MalformedInput)
  assert verify(challenge(), <<7:264>>, <<0:64>>) == Error(MalformedInput)
  assert verify(challenge(), digest(), <<0:56>>) == Error(MalformedInput)
  assert verify(challenge(), digest(), <<0:72>>) == Error(MalformedInput)
}

/// The hash input is the label, the queue, the challenge, the request digest
/// and the nonce, in that order: a recording hash sees exactly those bytes.
pub fn the_hash_input_is_label_queue_challenge_digest_nonce_test() {
  let expected = <<
    "Pondline_IntroPow_v1":utf8,
    5:128,
    6:256,
    7:256,
    0x0102030405060708:size(64),
  >>
  let assert Error(InsufficientWork) =
    intro_pow.verify(
      fn(input) {
        assert input == expected
        <<255, 0:248>>
      },
      queue(),
      challenge(),
      digest(),
      <<0x0102030405060708:size(64)>>,
      16,
    )
}

// ------------------------------------------------------------------- solve

/// A found nonce verifies, and is eight bytes.
pub fn a_solved_nonce_verifies_property_test() {
  let generator =
    qcheck.tuple3(
      qcheck.fixed_size_byte_aligned_bit_array(32),
      qcheck.fixed_size_byte_aligned_bit_array(32),
      qcheck.bounded_int(0, 1_000_000),
    )

  qcheck.default_config()
  |> qcheck.with_test_count(property_count)
  |> qcheck.with_seed(qcheck.seed(property_seed))
  |> qcheck.run(generator, fn(case_) {
    let #(challenge, digest, start) = case_
    let assert Ok(nonce) =
      intro_pow.solve(
        quick_hash,
        queue(),
        challenge,
        digest,
        16,
        start,
        5_000_000,
      )

    assert bit_array.byte_size(nonce) == 8
    assert intro_pow.verify(quick_hash, queue(), challenge, digest, nonce, 16)
      == Ok(Nil)
  })
}

/// The search starts at the start nonce and returns the first that passes:
/// with a hash that passes only for nonce 5, a start of 3 finds it, and a
/// start of 6 does not within two tries.
pub fn the_search_returns_the_first_passing_nonce_test() {
  let only_five = fn(input) {
    case bit_array.slice(input, bit_array.byte_size(input) - 8, 8) {
      Ok(<<5:size(64)>>) -> <<0:256>>
      _ -> <<255, 0:248>>
    }
  }

  assert intro_pow.solve(only_five, queue(), challenge(), digest(), 16, 3, 10)
    == Ok(<<5:size(64)>>)
  assert intro_pow.solve(only_five, queue(), challenge(), digest(), 16, 6, 2)
    == Error(Exhausted)
}

/// The search is bounded by `max_tries` exactly: five tries from 0 reach
/// nonce 4 and not 5, and zero tries try nothing.
pub fn the_search_is_bounded_by_max_tries_test() {
  let only_five = fn(input) {
    case bit_array.slice(input, bit_array.byte_size(input) - 8, 8) {
      Ok(<<5:size(64)>>) -> <<0:256>>
      _ -> <<255, 0:248>>
    }
  }
  let solve = intro_pow.solve(
    only_five,
    queue(),
    challenge(),
    digest(),
    16,
    0,
    _,
  )

  assert solve(5) == Error(Exhausted)
  assert solve(6) == Ok(<<5:size(64)>>)
  assert solve(0) == Error(Exhausted)
  assert solve(-3) == Error(Exhausted)
}

/// The nonce counter wraps at 2^64 instead of growing past eight bytes, and
/// a negative start is a valid nonce.
pub fn the_nonce_wraps_at_two_to_the_64_test() {
  let only_zero = fn(input) {
    case bit_array.slice(input, bit_array.byte_size(input) - 8, 8) {
      Ok(<<0:size(64)>>) -> <<0:256>>
      _ -> <<255, 0:248>>
    }
  }
  let solve = intro_pow.solve(
    only_zero,
    queue(),
    challenge(),
    digest(),
    16,
    _,
    3,
  )

  assert solve(0xFFFFFFFFFFFFFFFF) == Ok(<<0:size(64)>>)
  assert solve(-1) == Ok(<<0:size(64)>>)
  assert solve(0x10000000000000000) == Ok(<<0:size(64)>>)
}

/// `solve` refuses a difficulty out of range and inputs of the wrong length
/// before it hashes anything.
pub fn solve_refuses_out_of_range_difficulty_test() {
  let tripwire = fn(_) { panic as "hashed" }
  let solve = fn(difficulty, challenge) {
    intro_pow.solve(tripwire, queue(), challenge, digest(), difficulty, 0, 10)
  }

  assert solve(15, challenge()) == Error(DifficultyOutOfRange)
  assert solve(29, challenge()) == Error(DifficultyOutOfRange)
  assert solve(16, <<6:248>>) == Error(MalformedInput)
}

// ------------------------------------------------------------- identifier

/// The identifier is the first 16 of the digest's 32 bytes, and the rest do
/// not change it.
pub fn the_identifier_is_the_first_half_of_the_digest_test() {
  let assert Ok(named) = intro_pow.envelope_id(<<1:128, 2:128>>)
  let assert Ok(expected) = id.from_bytes(<<1:128>>)

  assert named == expected
  assert intro_pow.envelope_id(<<1:128, 3:128>>) == Ok(expected)
  assert intro_pow.envelope_id(<<3:128, 2:128>>) != Ok(expected)
}

/// Only a whole digest names an envelope. Sixteen bytes, a digest one byte
/// short or long, a request in the digest's place and a bit array that is
/// not whole bytes do not.
pub fn only_a_whole_digest_gives_an_identifier_test() {
  let request_bits = limits.intro_request_bytes * 8

  assert intro_pow.envelope_id(<<>>) == Error(Nil)
  assert intro_pow.envelope_id(<<1:128>>) == Error(Nil)
  assert intro_pow.envelope_id(<<1:248>>) == Error(Nil)
  assert intro_pow.envelope_id(<<1:264>>) == Error(Nil)
  assert intro_pow.envelope_id(<<1:255>>) == Error(Nil)
  assert intro_pow.envelope_id(<<1:size(request_bits)>>) == Error(Nil)
}
