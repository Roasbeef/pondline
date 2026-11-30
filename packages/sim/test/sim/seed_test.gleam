//// The seed decoder and the deterministic suite, which every run and every
//// replay rests on.

import daemon/engine
import gleam/bit_array
import gleam/int
import gleam/list
import sim/rng
import sim/seed
import sim/suite

pub fn a_short_seed_enables_every_class_test() {
  let script = seed.decode(<<0>>)

  assert script.enabled == seed.classes()
  assert script.ops == []
}

pub fn the_mask_selects_classes_by_bit_test() {
  // Bits 0 and 7: daemon store faults and clock skew.
  let script = seed.decode(<<0, 0b1000_0001, 0>>)

  assert script.enabled == [seed.StoreDaemon, seed.Skew]
}

pub fn a_masked_op_is_an_honest_one_test() {
  // Op 15 is a skew, whose class is off here; argument 1 makes it an
  // advance of time.
  let script = seed.decode(<<0, 0, 0, 15, 1>>)

  assert script.ops == [seed.Advance(ms: 60)]
}

pub fn ops_stop_at_the_limit_test() {
  let ops = list.repeat(<<2, 0>>, seed.max_ops + 5) |> bit_array.concat
  let script = seed.decode(<<0, 0, 0, ops:bits>>)

  assert list.length(script.ops) == seed.max_ops
}

pub fn the_mode_byte_picks_a_configuration_test() {
  assert seed.decode(<<1>>).mode
    == seed.Mode(approval: seed.ByOperator, budget: 100)
  assert seed.decode(<<6>>).mode
    == seed.Mode(approval: seed.Automatic, budget: 2)
}

pub fn hex_round_trips_test() {
  assert seed.from_hex(seed.to_hex(<<0, 1, 171, 255>>))
    == Ok(<<0, 1, 171, 255>>)
}

pub fn two_suites_with_one_seed_draw_alike_test() {
  let first = suite.new(<<7>>, "a")
  let second = suite.new(<<7>>, "a")
  let other = suite.new(<<7>>, "b")

  assert first.random(16) == second.random(16)
  assert first.x25519_keypair() == second.x25519_keypair()
  assert first.random(16) != other.random(16)
}

pub fn the_fake_kem_and_signatures_agree_test() {
  let fake = suite.new(<<9>>, "a")
  let #(secret, public) = fake.kem_keypair()
  let assert Ok(#(shared, ciphertext)) = fake.kem_encapsulate(public)

  assert fake.kem_decapsulate(secret, ciphertext) == Ok(shared)
  assert bit_array.byte_size(public) == 1568

  let #(signing, verifying) = fake.mldsa_keypair()
  let assert Ok(signature) = fake.mldsa_sign(signing, <<"m">>)

  assert fake.mldsa_verify(verifying, <<"m">>, signature)
  assert !fake.mldsa_verify(verifying, <<"n">>, signature)
  assert bit_array.byte_size(signature) == 3309
}

pub fn the_generator_is_a_function_of_its_seed_test() {
  let #(first, _) = rng.bytes(rng.new(42), 8)
  let #(second, _) = rng.bytes(rng.new(42), 8)

  assert first == second
}

/// The spoken-code ops sit past every byte the corpus uses (ADR-016), so
/// op bytes below 21 keep their meaning.
pub fn the_spoken_code_ops_decode_past_the_old_table_test() {
  let script = seed.decode(<<0, 255, 255, 21, 0, 22, 1, 23, 17, 24, 4, 20, 0>>)

  assert script.ops
    == [
      seed.CodeInvite(party: seed.A),
      seed.CodeAccept(party: seed.B, pick: 0, heard: seed.Exact),
      seed.CodeAccept(party: seed.B, pick: 2, heard: seed.Misheard(word: 3)),
      seed.Stranger(pick: 0, intent: seed.WalksAway),
      seed.RestoreMailbox,
    ]
}

/// A code op is an operator's or a stranger's, never a fault, so masking
/// every class leaves it; only the code engine fault turns honest, here an
/// advance of 60 ms.
pub fn a_masked_seed_keeps_its_code_ops_test() {
  let script = seed.decode(<<0, 0, 0, 21, 1, 25, 1>>)

  assert script.ops == [seed.CodeInvite(party: seed.B), seed.Advance(ms: 60)]
}

/// The published-name ops sit past every byte the other corpora use
/// (ADR-017), so op bytes below 26 keep their meaning.
pub fn the_published_name_ops_decode_past_the_old_table_test() {
  let script =
    seed.decode(<<
      0, 255, 255, 25, 0, 26, 2, 27, 1, 29, 16, 31, 4, 32, 1, 33, 40, 36, 1,
    >>)

  assert script.ops
    == [
      seed.ArmEngine(
        party: seed.A,
        kind: engine.RendezvousFailures,
        fate: engine.ApplyThenFail,
      ),
      seed.Publish(party: seed.A, desk: seed.Unstaffed),
      seed.Ask(
        party: seed.B,
        desk: seed.Staffed,
        evidence: seed.Current,
        keying: seed.Keyed,
        count: 1,
      ),
      seed.Decide(party: seed.A, count: 1, decision: seed.ApproveUnnamed),
      seed.Rotate(party: seed.A, desk: seed.Staffed),
      seed.AcceptChange(party: seed.B, desk: seed.Staffed, copied: seed.Newest),
      seed.Sleep(pick: 0, offset: 0),
      seed.Interrupt(
        party: seed.B,
        point: seed.AfterJob(engine.StartIntroSend),
        what: seed.Crash,
      ),
    ]
}

/// What an operator does and the time a world sleeps are not faults, so
/// masking every class leaves them. A job fault, an exchange fault, a crash
/// and a wrong clock all become honest ops.
pub fn a_masked_seed_keeps_its_published_name_ops_test() {
  let script =
    seed.decode(<<0, 0, 0, 26, 1, 33, 40, 34, 1, 35, 1, 36, 1, 37, 1, 33, 1>>)
  let honest = seed.Advance(ms: 60)

  assert script.ops
    == [
      seed.Publish(party: seed.B, desk: seed.Staffed),
      seed.Sleep(pick: 0, offset: 0),
      honest,
      honest,
      honest,
      honest,
      honest,
    ]
}

/// Every intro job can be the one that a fault hits, whatever the engine
/// adds to the end of its own list.
pub fn every_intro_job_can_meet_a_fault_test() {
  let armed =
    int.range(from: 0, to: 256, with: [], run: fn(acc, arg) {
      case seed.decode(<<0, 255, 255, 34, arg>>).ops {
        [seed.ArmJob(kind:, ..)] -> [kind, ..acc]
        _ -> acc
      }
    })

  let unarmed =
    list.filter(seed.intro_job_kinds(), fn(kind) { !list.contains(armed, kind) })
  assert unarmed == []
}
