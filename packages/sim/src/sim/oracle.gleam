//// What must be true of the durable state: safety after every step that
//// wrote anything, and liveness after the heal phase.
////
//// The oracle reads `View`s, built from the nodes' committed tables, and
//// `Facts`, what the runner itself did to the world (the lies it told, the
//// ops it ran and how they answered). It never reads a process's memory,
//// so a check that passes says the state on disk is right, which is what a
//// restart resumes from.
////
//// ## Flow
////
//// `read_node` → `safety` → `liveness` → `code_pairings`
////
//// 1. `read_node` reads one daemon's tables, decoding blobs through the
////    cache, and the runner builds a `View` of both daemons and the mailbox.
//// 2. `safety` runs after every step that wrote: the per-node books, then
////    `never_resurrected`, `code_contact` and `guess_bound` over the view.
//// 3. `liveness` runs after the heal: the outbox, deliveries, queues,
////    offers and pairings, then the spoken-code checks, `code_pairings`,
////    `failure_counted`, `honest_uncounted` and `failures_kept`.
////
//// ## Safety, one named check each
////
//// - `budget_books`: each relationship's `used` equals its ready and
////   consumed deliveries, its `held` list equals its held deliveries in
////   order, and `used` never exceeds `granted`.
//// - `rows_decode`: every relationship and offer blob decodes.
//// - `active_only`: a delivery exists only for a relationship that is
////   `Active` or has since closed.
//// - `delivered_once`: one payload tag is delivered at most once per daemon
////   (the schema keeps message ids unique; this catches a message the
////   operator sent twice). The sim sends each tag under its own idempotency
////   key, so a send retried after `Unavailable` must not deliver it twice
////   (ADR-011).
//// - `never_resurrected`: the mailbox never stores an envelope it has
////   tombstoned.
//// - `code_contact` (ADR-016): no contact is established from a spoken-code
////   run whose claimant entered other words than the inviter's: the offer
////   the run minted is never consumed, and the joiner holds no relationship
////   that redeemed it.
//// - `guess_bound` (ADR-016): a daemon never holds more than
////   `limits.max_rendezvous_failures` reserved guesses inside the window at
////   one endpoint, however many runs go at once.
////
//// Three more are checked by the runner at the moment a request is
//// written, against the store at that instant: no `Append` whose bytes are
//// not a committed outbox row, no `Ack` of an envelope without a committed
//// `Processed` row, and at most one `Append` per envelope in flight per
//// daemon. Four about spoken codes are checked by `sim/code_ledger` as
//// requests are written and answered: `one_body_per_index` (each side of a
//// run stores one body at each index, so the hand-off `m4` is released at
//// most once), `m4_gated` (no `m4` for a run whose codes differ),
//// `first_claim_stands` (a slot is bound to its first claimant and its
//// messages served to nobody else) and `code_cap` (a daemon with
//// `limits.max_rendezvous_failures` failures in the window opens and claims
//// nothing).
////
//// ## Liveness, after the heal phase
////
//// - `outbox_settled`: every outbox row is `stored`; a `failed` one is
////   allowed only on a relationship that closed on either side, or for an
////   envelope whose response the runner lied about.
//// - `delivered_and_receipted`: every application message a daemon
////   committed is delivered exactly once on the peer's paired relationship
////   and marked `received_by_peer`, unless either side closed.
//// - `queues_drained`: every `processed` row is acknowledged, and the
////   mailbox holds nothing for a queue a live relationship reads.
//// - `offers_opened`: no offer is still `provisioning`.
//// - `pairings_settled`: no relationship is `joining`; one `awaiting` has a
////   peer that is `pending` (an operator decision). A retried accept returns
////   the first relationship (ADR-011), so no second joiner waits unpaired.
//// - `ops_returned`: every operator call returned, and none accepted an
////   input past a limit.
//// - `code_paired` and `code_misheard` (ADR-016): a code run whose joiner
////   entered the code while its slot was live and unclaimed, with neither
////   side at the cap, ends `paired` on both sides when the words were
////   exact, and `confirmation failed` on both when one was misheard.
//// Three more are safety properties of the failure count, checked here,
//// after the heal, because a reservation and its release are engine jobs
//// that follow the wire by a step or more, and the rows carry no run.
//// `sim/code_ledger`'s module doc gives the counting rule they read:
////
//// - `failure_counted`: each daemon holds at least `min(cap, owed)` rows,
////   where `owed` is every run the wire or an op shows past a reservation
////   with no release, a restart between them included.
//// - `honest_uncounted`: in a seed with no fault at all, no daemon holds
////   more rows than it owes, so an honest pairing leaves none.
//// - `failures_kept`: a row deleted inside its window was a release. Rows
////   carry no run, so it is checked by count: no daemon has lost more
////   in-window rows than the wire shows it releasing for runs that paired.
////
//// ## Excuses
////
//// An excuse matches one exact state and is counted, never silent:
////
//// - `lied_append`: a failed row whose `Append` response was a lie.
//// - `corrupted_fetch`: a message, receipt or handshake lost because a
////   fetch response carrying it was a lie, so the reader dropped and
////   acknowledged what the mailbox held intact.
//// - `invitation_over`: a joiner's contact whose invitation was over at
////   the inviter before a `Hello` consumed it, and the `Hello` that failed.
////   A `Hello` that the inviter processed in time is never excused.
////   The joiner may redeem an invitation up to the last second, and its
////   `Hello` can then come too late. Nothing closes the contact it made. It
////   is over if the offer expired, or if the inviter processed the `Hello`
////   when its clock was past the offer's deadline. Both need a seed in
////   which the machines slept (ADR-017's ops).
//// - `failed_after_arrival`: a handshake row that says it failed, although
////   the peer has processed its envelope. The record of its append was
////   lost, and its deadline passed before the retry. The scheduler ends a
////   row that is past its deadline and sends nothing
////   (`daemon/scheduler`). It needs a sleep. Messages are not excused, and
////   a run never reaches their deadline.
//// - `code_run_faulted`: a code run that did not end as `code_paired` or
////   `code_misheard` expects, during which a fault was armed, fired or
////   standing (the excuse names them). A restart loses a run by design
////   (ADR-016, "The run is not durable"), and a lie or a lost answer may
////   end it, so these runs are counted rather than held to the property.

import core/crypto/suite.{type Suite}
import core/id
import core/limits
import core/relationship
import core/snapshot
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set.{type Set}
import gleam/string
import sim/ops
import sim/tables
import sim/world
import sqlight.{type Connection}

/// One daemon's durable state.
pub type Node {
  Node(
    name: String,
    outbox: List(tables.Outbox),
    processed: List(tables.Processed),
    deliveries: List(tables.Delivery),
    sent: List(tables.Sent),
    offers: List(tables.Offer),
    rows: List(tables.Relationship),
    /// Each relationship row decoded, keyed by contact bytes.
    decoded: Dict(BitArray, relationship.Relationship),
    /// Rows that did not decode, by table and key.
    undecodable: List(String),
    /// Every failed spoken-code confirmation it has recorded.
    failures: List(tables.Failure),
    /// Everything it holds about published names, which
    /// `sim/intro_ledger` checks.
    intro: tables.Intro,
    /// Its clock, in unix seconds, when the view was read.
    now: Int,
  )
}

/// Everything the oracle reads at one instant.
pub type View {
  View(
    a: Node,
    b: Node,
    envelopes: List(tables.Stored),
    tombstones: List(tables.Stored),
  )
}

/// What the runner did that the oracle needs to know.
pub type Facts {
  Facts(
    /// `#(node, envelope)` of every `Append` whose response was a lie.
    lied_appends: Set(#(String, BitArray)),
    /// Operator calls that never returned, by op index.
    unfinished: List(Int),
    /// Operator calls that returned something the op did not expect.
    unexpected: List(#(Int, String)),
    /// Every envelope the mailbox has tombstoned so far.
    tombstoned: Set(#(BitArray, BitArray)),
    /// Envelope ids handed to a reader inside a fetch response the runner
    /// lied about.
    corrupted: Set(BitArray),
    /// Every confirmation failure a daemon has been seen to record, by
    /// node: what `failures_kept` holds the store to.
    failures_seen: Set(#(String, tables.Failure)),
    /// Every spoken-code run with a claimant whose code the runner knows.
    code_runs: List(CodeRun),
    /// Every code run the liveness checks hold to an ending.
    code_pairings: List(CodePairing),
    /// Every failed confirmation a daemon owes its durable count.
    owed: List(Owed),
    /// Every reservation the wire shows a daemon releasing for a run that
    /// paired.
    released: List(Owed),
    /// Envelopes on an offer's queue that were processed after the offer
    /// had expired, or when that daemon's clock was past its deadline.
    late: Set(BitArray),
    /// Whether any fault touched the seed at all.
    conditions: Conditions,
  )
}

/// Whether a seed met any fault: an op of a fault class, or the network
/// held back.
pub type Conditions {
  Fair
  Faulted
}

/// Whether a run's claimant entered the inviter's words.
pub type Match {
  SameCode
  DifferentCode
}

/// What the safety checks need of one spoken-code run (ADR-016).
pub type CodeRun {
  CodeRun(
    /// The label of the offer the run minted at the inviter.
    label: String,
    /// The inviter's node.
    inviter: String,
    /// The claimant's node: a daemon's, or `s` for a stranger.
    joiner: String,
    /// Whether the claimant entered the inviter's words.
    codes: Match,
  )
}

/// The ending a code run is held to on both sides.
pub type Expect {
  /// The words were exact: both sides end `paired`.
  BothPaired

  /// A word was misheard: both sides end `confirmation failed`.
  BothFailed
}

/// One code run the liveness checks hold to an ending: the joiner entered
/// the code while its slot was live and unclaimed, and neither side was at
/// the cap.
pub type CodePairing {
  CodePairing(
    /// The two ops, for the detail.
    detail: String,
    /// The ending both sides owe.
    expect: Expect,
    /// How the inviter's op ended, if it did.
    inviter: Option(world.Outcome),
    /// How the joiner's op ended, if it did.
    joiner: Option(world.Outcome),
    /// The faults armed, fired or standing while the run went on.
    faults: List(String),
  )
}

/// A failed confirmation a daemon must have counted: the node and the run's
/// slot.
pub type Owed {
  Owed(node: String, run: BitArray)
}

/// A broken property: which check, and a value-free description.
pub type Violation {
  Violation(check: String, detail: String)
}

/// A known policy gap matched exactly and counted.
pub type Excuse {
  Excuse(name: String, detail: String)
}

/// Blobs already decoded, so a check after every write decodes only the
/// rows that changed. Keyed by the blob itself: a blob that decoded once
/// decodes the same way again.
pub opaque type Cache {
  Cache(
    relationships: Dict(BitArray, Result(relationship.Relationship, Nil)),
    offers: Dict(BitArray, Result(Nil, Nil)),
  )
}

/// An empty cache.
///
/// ## Examples
///
/// ```gleam
/// oracle.new_cache()
/// ```
pub fn new_cache() -> Cache {
  Cache(relationships: dict.new(), offers: dict.new())
}

/// Reads one daemon's tables through its keeper connection.
///
/// ## Examples
///
/// ```gleam
/// oracle.read_node("a", keeper, suite, cache, 1_800_000_000)
/// ```
pub fn read_node(
  name: String,
  connection: Connection,
  decoder: Suite,
  cache: Cache,
  now: Int,
) -> #(Node, Cache) {
  let rows = tables.relationships(connection)
  let offers = tables.offers(connection)
  let #(cache, pairs) =
    list.map_fold(rows, cache, fn(cache, row) {
      let #(found, cache) = decode_relationship(cache, decoder, row.blob)
      #(cache, #(row, found))
    })
  let #(cache, offer_pairs) =
    list.map_fold(offers, cache, fn(cache, row) {
      let #(good, cache) = decode_offer(cache, decoder, row.blob)
      #(cache, #(row, good))
    })

  let decoded =
    list.filter_map(pairs, fn(pair) {
      result.map({ pair.1 }, fn(found) { #({ pair.0 }.contact, found) })
    })
  let bad_rows =
    list.filter_map(pairs, fn(pair) {
      case pair.1 {
        Ok(_) -> Error(Nil)
        Error(Nil) -> Ok("relationship " <> short({ pair.0 }.contact))
      }
    })
  let bad_offers =
    list.filter_map(offer_pairs, fn(pair) {
      case pair.1 {
        Ok(Nil) -> Error(Nil)
        Error(Nil) -> Ok("offer " <> short({ pair.0 }.invitation))
      }
    })

  let node =
    Node(
      name:,
      outbox: tables.outbox(connection),
      processed: tables.processed(connection),
      deliveries: tables.deliveries(connection),
      sent: tables.sent(connection),
      offers:,
      rows:,
      decoded: dict.from_list(decoded),
      undecodable: list.append(bad_rows, bad_offers),
      failures: tables.rendezvous_failures(connection),
      intro: tables.intro(connection),
      now:,
    )
  #(node, cache)
}

/// A relationship blob decoded, through the cache.
fn decode_relationship(
  cache: Cache,
  decoder: Suite,
  blob: BitArray,
) -> #(Result(relationship.Relationship, Nil), Cache) {
  // A blob seen before is not decoded again.
  case dict.get(cache.relationships, blob) {
    Ok(found) -> #(found, cache)

    Error(Nil) -> {
      let found =
        snapshot.decode_relationship(decoder, blob) |> result.replace_error(Nil)
      #(
        found,
        Cache(
          ..cache,
          relationships: dict.insert(cache.relationships, blob, found),
        ),
      )
    }
  }
}

/// Whether an offer blob decodes, through the cache.
fn decode_offer(
  cache: Cache,
  decoder: Suite,
  blob: BitArray,
) -> #(Result(Nil, Nil), Cache) {
  // A blob seen before is not decoded again.
  case dict.get(cache.offers, blob) {
    Ok(good) -> #(good, cache)

    Error(Nil) -> {
      let good =
        snapshot.decode_offer(decoder, blob)
        |> result.replace(Nil)
        |> result.replace_error(Nil)
      #(good, Cache(..cache, offers: dict.insert(cache.offers, blob, good)))
    }
  }
}

/// The first eight hex digits of some bytes, for details.
///
/// ## Examples
///
/// ```gleam
/// oracle.short(<<1, 2, 3, 4, 5>>)
/// // -> "01020304"
/// ```
pub fn short(bytes: BitArray) -> String {
  bit_array.base16_encode(bytes) |> string.lowercase |> string.slice(0, 8)
}

// ------------------------------------------------------------------ safety

/// Every safety check over one view. The excuses are the H4 duplicates.
///
/// ## Examples
///
/// ```gleam
/// oracle.safety(view, facts)
/// // -> #([], [])
/// ```
pub fn safety(view: View, facts: Facts) -> #(List(Violation), List(Excuse)) {
  let per_node =
    list.flat_map([view.a, view.b], fn(node) {
      list.flatten([
        budget_books(node),
        rows_decode(node),
        active_only(node),
        delivered_once(node),
      ])
    })

  #(
    list.flatten([
      per_node,
      never_resurrected(view, facts),
      code_contact(view, facts),
      guess_bound(view),
    ]),
    [],
  )
}

/// Each relationship's budget agrees with its deliveries.
fn budget_books(node: Node) -> List(Violation) {
  let name = node.name
  let deliveries = node.deliveries

  dict.to_list(node.decoded)
  |> list.flat_map(fn(pair) {
    let #(contact, found) = pair
    let mine = list.filter(deliveries, fn(row) { row.contact == contact })
    let counted =
      list.count(mine, fn(row) {
        row.status == "ready" || row.status == "consumed"
      })
    let held =
      mine
      |> list.filter(fn(row) { row.status == "held" })
      |> list.map(fn(row) { row.message })
    let budget = found.budget
    let listed = list.map(budget.held, id.to_bytes)
    let label = fn() { name <> " " <> short(contact) }

    [
      #(budget.used == counted, fn() {
        label()
        <> " used "
        <> int.to_string(budget.used)
        <> " but "
        <> int.to_string(counted)
        <> " delivered"
      }),
      #(listed == held, fn() {
        label() <> " held list differs from held deliveries"
      }),
      #(budget.used <= budget.granted, fn() {
        label() <> " used more than granted"
      }),
    ]
    |> list.filter_map(fn(claim) {
      // A claim that holds says nothing; its detail is built only if not.
      case claim.0 {
        True -> Error(Nil)
        False -> Ok(Violation(check: "budget_books", detail: { claim.1 }()))
      }
    })
  })
}

/// Every stored blob decodes.
fn rows_decode(node: Node) -> List(Violation) {
  list.map(node.undecodable, fn(what) {
    Violation(check: "rows_decode", detail: node.name <> " " <> what)
  })
}

/// Deliveries exist only for active or closed relationships.
fn active_only(node: Node) -> List(Violation) {
  list.filter_map(node.deliveries, fn(row) {
    let phase =
      list.find(node.rows, fn(found) { found.contact == row.contact })
      |> result.map(fn(found) { found.phase })

    // A missing relationship is as wrong as an unauthorized one.
    case phase {
      Ok("active") | Ok("closed") -> Error(Nil)

      _ ->
        Ok(Violation(
          check: "active_only",
          detail: node.name <> " delivery before the relationship was active",
        ))
    }
  })
}

/// No payload tag is delivered twice on one daemon. The sim's sends carry
/// their tag as an idempotency key (ADR-011), so a send retried after
/// `Unavailable` is the same message, never a second one.
fn delivered_once(node: Node) -> List(Violation) {
  list.filter_map(node.deliveries, fn(row) { ops.tag_of(row.payload) })
  |> list.group(fn(tag) { tag })
  |> dict.to_list
  |> list.filter(fn(pair) { list.drop(pair.1, 1) != [] })
  |> list.map(fn(pair) {
    Violation(
      check: "delivered_once",
      detail: node.name <> " received payload " <> pair.0 <> " twice",
    )
  })
}

/// The mailbox never stores an envelope again after tombstoning it.
fn never_resurrected(view: View, facts: Facts) -> List(Violation) {
  list.filter_map(view.envelopes, fn(row) {
    // A stored envelope that was once acknowledged is a resurrection.
    case set.contains(facts.tombstoned, #(row.queue, row.envelope)) {
      True ->
        Ok(Violation(
          check: "never_resurrected",
          detail: "envelope " <> short(row.envelope) <> " stored after its ack",
        ))
      False -> Error(Nil)
    }
  })
}

/// The daemon a node name stands for, if it is one.
fn node_named(view: View, name: String) -> Result(Node, Nil) {
  case name {
    "a" -> Ok(view.a)
    "b" -> Ok(view.b)
    _ -> Error(Nil)
  }
}

/// No contact from a run whose codes differ (ADR-016). The ticket is the
/// only way to the invitation a code run minted, and only a run whose
/// confirmation matched releases it, so its offer must stay unconsumed and
/// no relationship at the claimant may name it.
fn code_contact(view: View, facts: Facts) -> List(Violation) {
  list.flat_map(facts.code_runs, fn(run) {
    let offer =
      node_named(view, run.inviter)
      |> result.try(fn(inviter) {
        list.find(inviter.offers, fn(row) { row.description == run.label })
      })

    // Only a run whose words differ is held here, and only once its offer
    // is in the store; a refused or never-minted offer contacts nobody.
    case run.codes, offer {
      DifferentCode, Ok(offer) -> {
        // A consumed offer means some joiner redeemed its invitation.
        let consumed = case offer.phase {
          "consumed" -> [
            Violation(
              "code_contact",
              run.inviter
                <> " consumed the offer of "
                <> run.label
                <> " though its codes differed",
            ),
          ]
          _ -> []
        }

        // A stranger keeps no store; a daemon claimant's rows are read.
        let joined = case node_named(view, run.joiner) {
          Ok(joiner) ->
            joiner.rows
            |> list.filter(fn(row) { row.invitation == Some(offer.invitation) })
            |> list.map(fn(_) {
              Violation(
                "code_contact",
                run.joiner
                  <> " redeemed the invitation of "
                  <> run.label
                  <> " though its codes differed",
              )
            })
          Error(Nil) -> []
        }

        list.append(consumed, joined)
      }

      DifferentCode, Error(Nil) | SameCode, _ -> []
    }
  })
}

/// The rows inside a node's window at each endpoint.
fn in_window(node: Node) -> Dict(String, Int) {
  let since = node.now - limits.rendezvous_failure_window_seconds

  list.filter(node.failures, fn(row) { row.at > since })
  |> list.fold(dict.new(), fn(acc, row) {
    dict.upsert(acc, row.endpoint, fn(found) { option.unwrap(found, 0) + 1 })
  })
}

/// No daemon holds more reserved guesses inside the window at one endpoint
/// than the cap, whatever runs went at once (ADR-016's bound).
fn guess_bound(view: View) -> List(Violation) {
  list.flat_map([view.a, view.b], fn(node) {
    dict.to_list(in_window(node))
    |> list.sort(fn(x, y) { string.compare(x.0, y.0) })
    |> list.filter_map(fn(pair) {
      // At the cap is allowed; past it a guess went unrefused.
      case pair.1 > limits.max_rendezvous_failures {
        True ->
          Ok(Violation(
            "guess_bound",
            node.name
              <> " holds "
              <> int.to_string(pair.1)
              <> " guesses inside the window",
          ))
        False -> Error(Nil)
      }
    })
  })
}

// ---------------------------------------------------------------- liveness

/// Every liveness check after the heal phase.
///
/// ## Examples
///
/// ```gleam
/// oracle.liveness(view, facts)
/// // -> #([], [])
/// ```
pub fn liveness(view: View, facts: Facts) -> #(List(Violation), List(Excuse)) {
  let pairs = [#(view.a, view.b), #(view.b, view.a)]
  let #(outbox, lied) =
    list.map(pairs, fn(pair) { outbox_settled(pair.0, pair.1, facts) })
    |> merge
  let #(pairing, accepts) =
    list.map(pairs, fn(pair) { pairings_settled(pair.0, pair.1, facts) })
    |> merge
  let #(delivered, corrupted) =
    list.map(pairs, fn(pair) { delivered_and_receipted(pair.0, pair.1, facts) })
    |> merge
  let drained = queues_drained(view)
  let #(coded, faulted) = code_pairings(facts)

  #(
    list.flatten([
      outbox,
      delivered,
      drained,
      list.flat_map([view.a, view.b], offers_opened),
      pairing,
      ops_returned(facts),
      coded,
      failure_counted(view, facts),
      honest_uncounted(view, facts),
      failures_kept(view, facts),
    ]),
    list.flatten([lied, accepts, corrupted, faulted]),
  )
}

/// Every code run held to an ending ended so on both sides, or a fault
/// excuses it. The check name says which ending was owed.
fn code_pairings(facts: Facts) -> #(List(Violation), List(Excuse)) {
  list.fold(facts.code_pairings, #([], []), fn(acc, pairing) {
    // The ending owed names the check.
    let #(check, owed) = case pairing.expect {
      BothPaired -> #("code_paired", world.CodePaired)
      BothFailed -> #("code_misheard", world.CodeFailed)
    }

    let ended = Some(world.Coded(owed))
    let detail =
      pairing.detail
      <> " ended "
      <> string.inspect(pairing.inviter)
      <> " / "
      <> string.inspect(pairing.joiner)

    // Both sides ending as owed passes; a fault excuses anything else.
    case pairing.inviter == ended && pairing.joiner == ended, pairing.faults {
      True, _ -> acc
      False, [] -> #([Violation(check, detail), ..acc.0], acc.1)
      False, faults -> #(acc.0, [
        Excuse(
          "code_run_faulted",
          detail <> " under " <> string.join(faults, ", "),
        ),
        ..acc.1
      ])
    }
  })
}

/// How many distinct runs a list names on one node.
fn runs_on(listed: List(Owed), node: Node) -> Int {
  list.filter(listed, fn(owed) { owed.node == node.name })
  |> list.unique
  |> list.length
}

/// Each daemon holds at least `min(cap, owed)` rows. A reservation is
/// refused only at the cap, so below it every run past a reservation
/// without a release is a row. The window is a day, which a seed passes
/// only if its machines slept. A row that was seen, and has left the window
/// since, still counts.
fn failure_counted(view: View, facts: Facts) -> List(Violation) {
  list.filter_map([view.a, view.b], fn(node) {
    let owed = runs_on(facts.owed, node)
    let due = int.min(owed, limits.max_rendezvous_failures)
    let since = node.now - limits.rendezvous_failure_window_seconds
    let aged =
      set.to_list(facts.failures_seen)
      |> list.count(fn(seen) {
        let #(name, row) = seen
        name == node.name
        && row.at <= since
        && !list.contains(node.failures, row)
      })
    let counted = list.length(node.failures) + aged

    // Fewer rows than that is a guess the cap never saw.
    case counted < due {
      True ->
        Ok(Violation(
          "failure_counted",
          node.name
            <> " counted "
            <> int.to_string(counted)
            <> " of "
            <> int.to_string(owed)
            <> " guesses owed",
        ))
      False -> Error(Nil)
    }
  })
}

/// In a seed no fault touched, every row is a run's unreleased guess, so a
/// daemon holds no more rows than it owes: an honest pairing releases what
/// it reserved and leaves nothing.
fn honest_uncounted(view: View, facts: Facts) -> List(Violation) {
  // Under a fault a crash may leave a paired run's row, which the rule allows.
  case facts.conditions {
    Faulted -> []

    Fair ->
      list.filter_map([view.a, view.b], fn(node) {
        let owed = runs_on(facts.owed, node)
        let counted = list.length(node.failures)

        // More rows than guesses owed is a pairing that left one behind.
        case counted > owed {
          True ->
            Ok(Violation(
              "honest_uncounted",
              node.name
                <> " holds "
                <> int.to_string(counted)
                <> " rows for "
                <> int.to_string(owed)
                <> " guesses owed",
            ))
          False -> Error(Nil)
        }
      })
  }
}

/// A row leaves the store inside its window only as the release of its own
/// run after that run paired. Rows carry no run, so the check is by count:
/// the in-window rows a daemon was once seen to hold and holds no more are
/// at most the releases the wire shows it making.
fn failures_kept(view: View, facts: Facts) -> List(Violation) {
  list.filter_map([view.a, view.b], fn(node) {
    let since = node.now - limits.rendezvous_failure_window_seconds
    let lost =
      set.to_list(facts.failures_seen)
      |> list.count(fn(seen) {
        let #(name, row) = seen
        name == node.name
        && row.at > since
        && !list.contains(node.failures, row)
      })
    let released = runs_on(facts.released, node)

    // A row lost inside its window with no pairing to release it is a
    // guess the cap forgot.
    case lost > released {
      True ->
        Ok(Violation(
          "failures_kept",
          node.name
            <> " lost "
            <> int.to_string(lost)
            <> " rows inside the window with "
            <> int.to_string(released)
            <> " releases",
        ))
      False -> Error(Nil)
    }
  })
}

/// Concatenates per-node results.
fn merge(
  results: List(#(List(Violation), List(Excuse))),
) -> #(List(Violation), List(Excuse)) {
  list.fold(results, #([], []), fn(acc, pair) {
    #(list.append(acc.0, pair.0), list.append(acc.1, pair.1))
  })
}

/// The relationship on `peer` paired with `contact` on `node`. Pairing is
/// mutual: each sends to the other's inbox. A side with no session yet
/// (joining, or closed) pairs with the one that sends to its inbox. The
/// mutual rule matters when one invitation was redeemed twice: both
/// joiners send to the inviter's queue, but the inviter answers only one.
///
/// ## Examples
///
/// ```gleam
/// oracle.peer_of(view.a, contact, view.b)
/// // -> Some(their_contact)
/// ```
pub fn peer_of(node: Node, contact: BitArray, peer: Node) -> Option(BitArray) {
  let mine = dict.get(node.decoded, contact)
  let outbound = result.try(mine, outbound_queue)
  let inbound = result.map(mine, fn(found) { id.to_bytes(found.inbox.queue) })

  dict.to_list(peer.decoded)
  |> list.find(fn(pair) {
    let theirs = pair.1
    let their_inbox = Ok(id.to_bytes(theirs.inbox.queue))
    let their_outbound = outbound_queue(theirs)

    // With a session, my outbound is their inbox and theirs is mine or
    // absent; without one, theirs must be mine.
    case outbound {
      Ok(_) ->
        their_inbox == outbound
        && { their_outbound == inbound || result.is_error(their_outbound) }
      Error(Nil) -> their_outbound == inbound && result.is_ok(inbound)
    }
  })
  |> result.map(fn(pair) { pair.0 })
  |> option.from_result
}

/// The peer's queue a relationship sends to, once it has a session.
fn outbound_queue(found: relationship.Relationship) -> Result(BitArray, Nil) {
  case found.phase {
    relationship.AwaitingAccept(link)
    | relationship.PendingApproval(link)
    | relationship.Active(link) -> Ok(id.to_bytes(link.outbound.queue))
    relationship.Joining(..) | relationship.Closed(_) -> Error(Nil)
  }
}

/// Whether a relationship row is closed.
fn closed(node: Node, contact: BitArray) -> Bool {
  list.any(node.rows, fn(row) {
    row.contact == contact && row.phase == "closed"
  })
}

/// Whether either side of a relationship closed.
///
/// ## Examples
///
/// ```gleam
/// oracle.either_closed(view.a, contact, view.b)
/// // -> False
/// ```
pub fn either_closed(node: Node, contact: BitArray, peer: Node) -> Bool {
  closed(node, contact)
  || case peer_of(node, contact, peer) {
    Some(theirs) -> closed(peer, theirs)
    None -> False
  }
}

/// Every outbox row reached the mailbox.
fn outbox_settled(
  node: Node,
  peer: Node,
  facts: Facts,
) -> #(List(Violation), List(Excuse)) {
  list.fold(node.outbox, #([], []), fn(acc, row) {
    let lied = set.contains(facts.lied_appends, #(node.name, row.envelope))
    let label = node.name <> " " <> row.kind <> " " <> short(row.envelope)

    // A stored row is done; a failed one needs a reason; a queued one is
    // stuck.
    case row.status {
      "stored" -> acc

      "failed" ->
        case either_closed(node, row.contact, peer), lied {
          True, _ -> acc
          False, True -> #(acc.0, [Excuse("lied_append", label), ..acc.1])
          False, False if row.kind == "handshake" ->
            case
              invitation_of(node, row.contact, peer, facts),
              arrived_late(node, peer, row)
            {
              Over, _ -> #(acc.0, [Excuse("invitation_over", label), ..acc.1])
              Live, True -> #(acc.0, [
                Excuse("failed_after_arrival", label),
                ..acc.1
              ])
              Live, False -> #(
                [Violation("outbox_settled", label <> " failed"), ..acc.0],
                acc.1,
              )
            }
          False, False -> #(
            [Violation("outbox_settled", label <> " failed"), ..acc.0],
            acc.1,
          )
        }

      _ -> #(
        [Violation("outbox_settled", label <> " still queued"), ..acc.0],
        acc.1,
      )
    }
  })
}

/// Whether a row is past its own deadline, and the peer has processed
/// exactly its envelope. Its append therefore arrived, whatever the row
/// says.
fn arrived_late(node: Node, peer: Node, row: tables.Outbox) -> Bool {
  row.deadline < node.now
  && list.any(peer.processed, fn(found) { found.envelope == row.envelope })
}

/// Every committed application message arrived once and was receipted.
/// A message whose envelope, or a receipt from the peer on its
/// relationship, reached its reader inside a fetch response the runner
/// lied about is the `corrupted_fetch` excuse: the reader dropped the
/// altered bytes as undecryptable and acknowledged the envelope, so the
/// mailbox deleted the intact copy.
fn delivered_and_receipted(
  node: Node,
  peer: Node,
  facts: Facts,
) -> #(List(Violation), List(Excuse)) {
  list.fold(node.sent, #([], []), fn(acc, row) {
    let label = node.name <> " message " <> short(row.message)
    let mine =
      list.filter(node.outbox, fn(out) { out.message == Some(row.message) })
    let lied =
      list.any(mine, fn(out) {
        set.contains(facts.lied_appends, #(node.name, out.envelope))
      })
    let corrupted = transit_of(list.map(mine, fn(out) { out.envelope }), facts)

    // A closed side or a lie the runner told excuses the message; anything
    // else must have arrived once and come back as a receipt.
    case either_closed(node, row.contact, peer) || lied {
      True -> acc

      False ->
        case peer_of(node, row.contact, peer) {
          None -> #(
            [
              Violation("delivered_and_receipted", label <> " has no peer"),
              ..acc.0
            ],
            acc.1,
          )

          Some(theirs) -> {
            let copies =
              list.count(peer.deliveries, fn(delivery) {
                delivery.contact == theirs && delivery.message == row.message
              })

            // Exactly one copy, receipted, is the only passing shape.
            case copies, row.state {
              1, "received_by_peer" -> acc

              1, state ->
                excusable(
                  acc,
                  corrupted_on(peer, theirs, facts),
                  "delivered_and_receipted",
                  label <> " delivered but " <> state,
                )

              0, _ ->
                excusable(
                  acc,
                  corrupted,
                  "delivered_and_receipted",
                  label <> " delivered 0 times",
                )

              n, _ -> #(
                [
                  Violation(
                    "delivered_and_receipted",
                    label <> " delivered " <> int.to_string(n) <> " times",
                  ),
                  ..acc.0
                ],
                acc.1,
              )
            }
          }
        }
    }
  })
}

/// Files a finding as the `corrupted_fetch` excuse when `corrupted`, and
/// as a violation of `check` otherwise.
fn excusable(
  acc: #(List(Violation), List(Excuse)),
  transit: Transit,
  check: String,
  detail: String,
) -> #(List(Violation), List(Excuse)) {
  case transit {
    Corrupted -> #(acc.0, [Excuse("corrupted_fetch", detail), ..acc.1])
    Intact | Expired -> #([Violation(check, detail), ..acc.0], acc.1)
  }
}

/// Whether something a relationship sent may have been lost in transit to
/// a lie the runner told about a fetch response.
type Transit {
  Intact
  Corrupted

  /// It was not lost. The invitation it depended on expired first.
  Expired
}

/// `Corrupted` when any of `envelopes` was handed to its reader inside a
/// lied-about fetch response.
fn transit_of(envelopes: List(BitArray), facts: Facts) -> Transit {
  let lost =
    list.any(envelopes, fn(envelope) { set.contains(facts.corrupted, envelope) })

  // One lost envelope is enough to explain a missing message.
  case lost {
    True -> Corrupted
    False -> Intact
  }
}

/// Whether any envelope `contact` sent from `node` was corrupted in
/// transit.
fn corrupted_on(node: Node, contact: BitArray, facts: Facts) -> Transit {
  node.outbox
  |> list.filter(fn(out) { out.contact == contact })
  |> list.map(fn(out) { out.envelope })
  |> transit_of(facts)
}

/// `Corrupted` when either is.
fn either(first: Transit, second: fn() -> Transit) -> Transit {
  case first {
    Corrupted | Expired -> first
    Intact -> second()
  }
}

/// Whether the invitation that a joiner's contact redeemed can still be
/// consumed.
type InvitationState {
  Live

  /// It was over at the inviter, and no `Hello` consumed it.
  Over
}

/// Reads that from the inviter's own offer, and from when the inviter
/// processed the joiner's `Hello`. A contact that redeemed no invitation of
/// the peer's has none that is over.
fn invitation_of(
  node: Node,
  contact: BitArray,
  peer: Node,
  facts: Facts,
) -> InvitationState {
  let hellos =
    list.filter(node.outbox, fn(row) {
      row.contact == contact && row.kind == "handshake"
    })
  let late =
    list.any(hellos, fn(row) { set.contains(facts.late, row.envelope) })

  // A `Hello` that the inviter processed in time should have consumed the
  // offer. If the offer expired later, that is not why the contact is stuck.
  let in_time =
    list.any(hellos, fn(row) {
      !set.contains(facts.late, row.envelope)
      && list.any(peer.processed, fn(found) { found.envelope == row.envelope })
    })

  let offer = {
    use row <- result.try(
      list.find(node.rows, fn(row) { row.contact == contact }),
    )
    list.find(peer.offers, fn(offer) {
      Some(offer.invitation) == row.invitation
    })
  }

  // An offer that a `Hello` consumed never becomes expired.
  case offer {
    Ok(found) if found.phase == "expired" && !in_time -> Over
    Ok(found) if found.phase == "open" && late -> Over
    Ok(_) | Error(Nil) -> Live
  }
}

/// Nothing processed is left unacknowledged, on any queue, and the mailbox
/// holds nothing for a queue a live relationship or open offer reads. A
/// queue that retired still has its committed envelopes acknowledged: the
/// fetcher acknowledges before it checks liveness, and the fetch manager
/// gives a retired queue that a restart left owing acknowledgements a
/// fetcher of its own.
fn queues_drained(view: View) -> List(Violation) {
  let live = live_queues(view)
  let unacked =
    list.flat_map([view.a, view.b], fn(node) {
      list.filter_map(node.processed, fn(row) {
        case row.acked {
          1 -> Error(Nil)
          _ ->
            Ok(Violation(
              "queues_drained",
              node.name <> " processed " <> short(row.envelope) <> " unacked",
            ))
        }
      })
    })
  let stuck =
    list.filter_map(view.envelopes, fn(row) {
      case set.contains(live, row.queue) {
        True ->
          Ok(Violation(
            "queues_drained",
            "mailbox still holds " <> short(row.envelope),
          ))
        False -> Error(Nil)
      }
    })

  list.append(unacked, stuck)
}

/// The queues some daemon still reads: live relationships' and open
/// offers' inboxes.
fn live_queues(view: View) -> Set(BitArray) {
  list.flat_map([view.a, view.b], fn(node) {
    let relationships =
      list.filter_map(node.rows, fn(row) {
        case row.phase {
          "closed" -> Error(Nil)
          _ -> Ok(row.inbox_queue)
        }
      })
    let offers =
      list.filter_map(node.offers, fn(row) {
        case row.phase {
          "open" -> Ok(row.inbox_queue)
          _ -> Error(Nil)
        }
      })

    list.append(relationships, offers)
  })
  |> set.from_list
}

/// No offer is left waiting for its queue.
fn offers_opened(node: Node) -> List(Violation) {
  list.filter_map(node.offers, fn(row) {
    case row.phase {
      "provisioning" ->
        Ok(Violation(
          "offers_opened",
          node.name <> " offer " <> short(row.invitation) <> " never opened",
        ))
      _ -> Error(Nil)
    }
  })
}

/// No pairing is stuck on a side that could have moved.
fn pairings_settled(
  node: Node,
  peer: Node,
  facts: Facts,
) -> #(List(Violation), List(Excuse)) {
  let stuck =
    list.filter_map(node.rows, fn(row) {
      let label = node.name <> " " <> short(row.contact)
      let theirs = peer_of(node, row.contact, peer)
      let corrupted =
        either(corrupted_on(node, row.contact, facts), fn() {
          case theirs {
            Some(contact) -> corrupted_on(peer, contact, facts)
            None -> Intact
          }
        })

      // Joining never waits on anyone; awaiting waits only on an operator.
      case row.phase, theirs {
        "joining", _ -> Ok(#(corrupted, label <> " still joining"))

        "awaiting", Some(contact) ->
          case list.find(peer.rows, fn(r) { r.contact == contact }) {
            Ok(found) if found.phase == "pending" -> Error(Nil)
            _ ->
              Ok(#(corrupted, label <> " awaiting an accept that never came"))
          }

        // A retried accept used to leave a second joiner here, waiting with
        // no peer; accepting an invitation twice now returns the first
        // relationship (ADR-011), so only an expired invitation excuses it.
        "awaiting", None ->
          case invitation_of(node, row.contact, peer, facts) {
            Over -> Ok(#(Expired, label <> " awaiting an expired invitation"))
            Live ->
              Ok(#(corrupted, label <> " awaiting with no peer relationship"))
          }

        _, _ -> Error(Nil)
      }
    })

  // Each entry is a finding, or an excuse under the name of its cause.
  list.fold(list.reverse(stuck), #([], []), fn(acc, entry) {
    case entry.0 {
      Intact -> #([Violation("pairings_settled", entry.1), ..acc.0], acc.1)
      Corrupted -> #(acc.0, [Excuse("corrupted_fetch", entry.1), ..acc.1])
      Expired -> #(acc.0, [Excuse("invitation_over", entry.1), ..acc.1])
    }
  })
}

/// Every operator call returned, and none took an input past a limit.
fn ops_returned(facts: Facts) -> List(Violation) {
  let hung =
    list.map(facts.unfinished, fn(index) {
      Violation(
        "ops_returned",
        "op " <> int.to_string(index) <> " never returned",
      )
    })
  let odd =
    list.map(facts.unexpected, fn(pair) {
      Violation(
        "ops_returned",
        "op " <> int.to_string(pair.0) <> ": " <> pair.1,
      )
    })

  list.append(hung, odd)
}
