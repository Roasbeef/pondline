//// The simulated zone against the daemon's own chain verifier, and the
//// swarm's seeds.
////
//// If an honest chain did not verify, no simulated request could be made.
//// If a forged one did, the check that nothing is sent on one would prove
//// nothing. A swarm whose seeds were nearly all the same would prove little
//// too.

import core/name_record
import core/time.{Instant}
import daemon/config
import daemon/resolver
import gleam/bit_array
import gleam/list
import gleam/option.{None}
import gleam/set
import sim/internal/ffi_vm
import sim/seed
import sim/swarm
import sim/zone

const now = 1_800_000_000

/// A record line whose hash is of no key.
const line =
  "pondline:v=1;mb=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion:80;q=0102030405060708090a0b0c0d0e0f10;ik=0606060606060606060606060606060606060606060606060606060606060606"

/// The lookup settings a daemon would have at this time.
fn built(at: Int) -> resolver.Config {
  let settings = config.default_lookups()
  let assert Ok(built) =
    resolver.new(
      fn() { Error(Nil) },
      fn() { Instant(at) },
      settings.exit_streams,
      settings.resolvers,
      None,
    )
  built
}

/// What a daemon makes of a chain at this time, with the simulation's
/// anchor.
fn judged(
  chain: BitArray,
  at: Int,
) -> Result(resolver.Resolution, resolver.ResolveError) {
  let name = zone.name_of(seed.A, seed.Staffed)
  resolver.from_chain(zone.trusting(built(at)).trust, name, chain)
}

pub fn a_signed_record_verifies_test() {
  let chain = zone.chain(zone.name_of(seed.A, seed.Staffed), line, now)
  let assert Ok(record) = name_record.decode(line)

  assert judged(chain, now)
    == Ok(resolver.Dnssec(record, resolver.FromOperator))
}

pub fn a_record_of_another_name_or_time_does_not_verify_test() {
  let other = zone.chain(zone.name_of(seed.B, seed.Staffed), line, now)
  assert judged(other, now) |> is_refused

  let chain = zone.chain(zone.name_of(seed.A, seed.Staffed), line, now)
  assert judged(chain, now + zone.validity_seconds + 1) |> is_refused
}

pub fn a_forged_record_does_not_verify_test() {
  let forged = zone.forged_chain(zone.name_of(seed.A, seed.Staffed), line, now)
  assert judged(forged, now) |> is_refused
}

/// Without the simulation's anchor, the same chain proves nothing, so it
/// could never prove anything to a release.
pub fn the_zone_is_nobodys_but_the_simulations_test() {
  let name = zone.name_of(seed.A, seed.Staffed)
  let chain = zone.chain(name, line, now)

  assert resolver.from_chain(built(now).trust, name, chain) |> is_refused
}

/// Whether a chain was refused as unverified, which is not the same as
/// verified and unusable.
fn is_refused(
  outcome: Result(resolver.Resolution, resolver.ResolveError),
) -> Bool {
  case outcome {
    Error(resolver.SuppliedChainRefused(_)) -> True
    Ok(_) | Error(_) -> False
  }
}

/// Every seed is different, and so are the op bytes inside a focused one.
/// qcheck's `bind` drops its inner seed, which once made lists nearly the
/// same, so this is measured and not assumed.
pub fn swarm_seeds_vary_test() {
  let seeds = swarm.focused_seeds(1, 0, 200, swarm.IntroOps)
  assert set.size(set.from_list(seeds)) == 200

  let opcodes =
    list.flat_map(seeds, fn(bytes) {
      case bytes {
        <<_:bytes-size(3), ops:bits>> -> op_bytes(ops)
        _ -> []
      }
    })
  let #(intro, others) =
    list.partition(opcodes, fn(op) { op % seed.op_count >= seed.first_intro_op })

  // Two in three are drawn from the intro ops, and the rest still reach
  // them as often as any other.
  assert list.length(intro) > 2 * list.length(others)
  assert set.size(set.from_list(opcodes)) == 256
}

/// The first byte of each op.
fn op_bytes(ops: BitArray) -> List(Int) {
  case ops {
    <<op, _, rest:bits>> -> [op, ..op_bytes(rest)]
    _ -> []
  }
}

/// A focus changes only op bytes, so the headers and the arguments are the
/// unfocused seed's. This holds for the first seed, before the focus has
/// drawn any numbers of its own.
pub fn a_focus_keeps_headers_and_arguments_test() {
  let assert [plain] = swarm.seeds(9, 0, 1)
  let assert [focused] = swarm.focused_seeds(9, 0, 1, swarm.IntroOps)

  assert bit_array.slice(plain, 0, 3) == bit_array.slice(focused, 0, 3)
  assert arguments(plain) == arguments(focused)
}

/// The argument bytes of a seed.
fn arguments(bytes: BitArray) -> List(Int) {
  case bytes {
    <<_:bytes-size(3), ops:bits>> -> argument_bytes(ops)
    _ -> []
  }
}

/// The second byte of each op.
fn argument_bytes(ops: BitArray) -> List(Int) {
  case ops {
    <<_, arg, rest:bits>> -> [arg, ..argument_bytes(rest)]
    _ -> []
  }
}

/// The digest that orders two attempts' first parcels tells apart what they
/// carry. It is the same for two closures that differ only in a process or
/// a reference, as two runs of one seed do.
pub fn a_digest_is_of_what_a_closure_carries_test() {
  // The values must be in the closures' environments, as a request's
  // identifier is. A literal would be compiled into the code.
  let assert [one, again, two] =
    list.map([1, 1, 2], fn(value) {
      let fresh = ffi_vm.cells_new(1)
      let bytes = <<value:128>>
      ffi_vm.content_digest(fn() { #(bytes, fresh) })
    })

  assert one == again
  assert one != two
}
