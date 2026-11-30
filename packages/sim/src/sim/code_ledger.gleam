//// What the runner knows about every pairing by spoken code (ADR-016), and
//// the checks that read the network rather than the store.
////
//// A code run leaves almost nothing durable by design: the daemons keep
//// only a count of failed confirmations, and the mailbox keeps the slot
//// until it is closed or expires. So the properties a run must keep are
//// mostly about what crossed the network, and the runner is the one party
//// that sees every request a daemon writes and every answer the mailbox
//// gives. This module is that party's ledger. The runner tells it four
//// kinds of thing, and it answers with the violations each one shows:
////
//// - an op was dispatched: who it is, the code it enters (exact, misheard
////   or a stranger's guess), whether its daemon was at the cap, whether the
////   slot was live and unclaimed, and how many faults had happened;
//// - a request was written (`written`): an open or claim from an op at the
////   cap is `code_cap`; a second body at a filed index is
////   `one_body_per_index`; an inviter's `m4` for a run whose codes differ
////   is `m4_gated`;
//// - the mailbox answered (`served`), before any lie: a claim bound for a
////   second claimant is `first_claim_stands`, and so are messages served
////   to a reader that is neither the opener nor the first claimant;
//// - an answer reached a live reader intact (`delivered`): the inviter
////   handed `m3`, or the joiner handed `m4` it can open.
////
//// ## Counting guesses
////
//// A daemon counts a guess by reserving a row in its failure count before
//// the guess can be judged, and releases the row only when the run pairs
//// (ADR-016 and its counting rule): the joiner reserves before it sends
//// `m3` and releases when `m4` opens; the inviter reserves when `m3`
//// arrives, before it checks `confirm_J`, and releases on a match. A
//// refused reservation ends the run before the guess is judged. Every
//// other ending after a reservation leaves the row, a crash included. The
//// ledger marks the points of a run the wire shows, and `owed` turns them
//// into the rows each daemon must hold:
////
//// - a joiner that wrote `m3` was past its reservation, and owes a row
////   unless it was handed an `m4` it can open (the codes match and the
////   answer arrived intact), exactly, faults or not;
//// - an inviter handed `m3` for a run whose codes differ, which then
////   closed the slot without `m4`, judged a guess and owes a row. On the
////   wire a reservation that failed (the engine killed under it) looks the
////   same, so this one is owed only when no fault touched the inviter's op;
//// - any side whose op reported `confirmation failed` owes a row, faults
////   or not, since that ending is reached only past a reservation.
////
//// A refused reservation leaves no row only at the cap, so the oracle
//// holds each daemon to `min(cap, owed)` rows; and where nothing faulted at
//// all, to no more rows than it owes, so an honest pairing leaves none.
//// The releases the wire shows (an inviter that wrote `m4`, a joiner handed
//// an `m4` it opens) are what `failures_kept` allows to leave the store.
////
//// A run is keyed by its slot identifier, which the inviter draws and both
//// sides and the mailbox name in every request. Sides are told apart as
//// the mailbox tells them apart, by which capability a request carries: the
//// opener's two come from the `OpenRendezvous` the inviter wrote, the
//// claimant's from the first claim the mailbox bound. Which code a side
//// entered is known from its op: the inviter's from its `Issued` report,
//// a claimant's from what the runner handed it.
////
//// The ledger also keeps the pool of codes read out, the way the runner
//// keeps invitation files: `take` hands a joiner the `pick`th code the
//// other daemon issued that nobody entered yet, and `recent` hands a
//// stranger any code, entered or not.
////
//// ## Flow
////
//// 1. `issued` files a code; `take` and `recent` hand one to an op, and
////    `dispatched` records how that op started.
//// 2. `written`, `served` and `delivered` follow the run's requests and
////    answers and return what they break.
//// 3. `finished` files an op's outcome.
//// 4. `runs`, `pairings` and `owed` are what the oracle reads.

import core/capability
import core/id
import core/mailbox/protocol.{type Request, type Response}
import daemon/pairing
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set
import gleam/string
import sim/ops
import sim/oracle.{type Violation, Violation}
import sim/seed
import sim/world

/// Every code run and every code op the runner has seen.
pub opaque type Ledger {
  Ledger(
    runs: Dict(BitArray, Run),
    issued: List(BitArray),
    entries: Dict(Int, Entry),
  )
}

/// One run, from the inviter's open to its end.
type Run {
  Run(
    /// The inviter's node, from the open it wrote.
    inviter: String,
    /// The opener's two capabilities, which tell its requests apart.
    opener_read: BitArray,
    opener_append: BitArray,
    /// The code the inviter read out, once its op reports it.
    code: Option(Issue),
    /// The first claim the mailbox bound.
    claimant: Option(Claimant),
    /// The first body each side sent at each index, keyed by side number
    /// and index.
    bodies: Dict(#(Int, Int), BitArray),
    /// Whether a joiner has entered the code yet.
    pooled: Pooled,
    /// The points of the counting rule reached so far.
    marks: Marks,
  )
}

/// The points of a run the wire has shown, for the counting rule.
type Marks {
  Marks(
    /// The inviter was handed the claimant's `m3`.
    inviter_m3: Mark,
    /// The inviter wrote its `m4`, which follows a match and its release.
    inviter_m4: Mark,
    /// The inviter wrote a close after it was handed `m3`.
    inviter_closed: Mark,
    /// The claimant wrote its `m3`, which follows its reservation.
    joiner_m3: Mark,
    /// The claimant was handed, intact, an `m4` for its own words.
    joiner_m4: Mark,
  )
}

/// Whether a point of a run has been reached.
type Mark {
  Unmarked
  Marked
}

/// A run the inviter's open or code report just made known.
fn fresh_run(inviter: String) -> Run {
  Run(
    inviter:,
    opener_read: <<>>,
    opener_append: <<>>,
    code: None,
    claimant: None,
    bodies: dict.new(),
    pooled: Open,
    marks: Marks(
      inviter_m3: Unmarked,
      inviter_m4: Unmarked,
      inviter_closed: Unmarked,
      joiner_m3: Unmarked,
      joiner_m4: Unmarked,
    ),
  )
}

/// The code an inviter's op read out, and which op it was.
type Issue {
  Issue(op: Int, text: String)
}

/// The first claim the mailbox bound to a slot.
type Claimant {
  Claimant(node: String, op: Option(Int), read: BitArray, append: BitArray)
}

/// Whether a joiner has entered a code yet.
type Pooled {
  Open
  Entered
}

/// One code op: what it is, how it started, and how it ended.
type Entry {
  Entry(
    node: String,
    role: Role,
    start: Start,
    outcome: Option(world.Outcome),
    faults_at_end: Option(Int),
  )
}

/// Which part of a run an op plays.
type Role {
  /// `CodeInvite`; the run is known once the op reports its code.
  Inviting(run: Option(BitArray))

  /// `CodeAccept`, entering `text` as `heard` for `run`.
  Joining(run: BitArray, text: String, heard: seed.Hearing)

  /// `Stranger`, guessing `text` at `run`'s nameplate.
  Straying(run: BitArray, text: String)
}

/// How an op started, as the runner read the world at its dispatch.
pub type Start {
  Start(
    /// Whether its daemon already held the cap's failures in the window.
    cap: Cap,
    /// Whether the run's slot was live and unclaimed with time to spare,
    /// for a joiner; `Unknown` for anyone else.
    slot: SlotState,
    /// How many fault events had happened before it.
    faults: Int,
    /// The faults standing at that moment: armed and unfired, a skew, the
    /// mailbox down, the network held back.
    standing: List(String),
  )
}

/// Whether a daemon was at the cap on failed confirmations.
pub type Cap {
  BelowCap
  AtCap
}

/// What a joiner's slot looked like when it was handed the code.
pub type SlotState {
  /// Live, unclaimed, and far enough from its expiry for a whole run.
  Waiting

  /// Claimed already, gone, or about to expire.
  Unavailable

  /// Not read: the op is not a joiner.
  Unknown
}

/// The side of a run a capability belongs to: the opener (0), the first
/// claimant (1), or neither.
type Side {
  OpenerSide
  ClaimantSide
  NeitherSide
}

/// An empty ledger.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.new()
/// ```
pub fn new() -> Ledger {
  Ledger(runs: dict.new(), issued: [], entries: dict.new())
}

// ------------------------------------------------------------- the pool

/// Files the code an inviter's op read out. Its run was opened before the
/// code existed, so the run is known unless the open was never written,
/// which only a broken ledger would see.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.issued(ledger, 3, run, "482719-cradle-noble-velvet")
/// ```
pub fn issued(ledger: Ledger, op: Int, run: BitArray, text: String) -> Ledger {
  let runs =
    dict.upsert(ledger.runs, run, fn(found) {
      case found {
        Some(known) -> Run(..known, code: Some(Issue(op:, text:)))
        None -> Run(..fresh_run("?"), code: Some(Issue(op:, text:)))
      }
    })

  // The inviter's entry learns its run, so its reported ending finds it.
  let entries = case dict.get(ledger.entries, op) {
    Ok(entry) ->
      dict.insert(
        ledger.entries,
        op,
        Entry(..entry, role: Inviting(run: Some(run))),
      )
    Error(Nil) -> ledger.entries
  }

  Ledger(runs:, issued: [run, ..ledger.issued], entries:)
}

/// The `pick`th code issued by `inviter` that nobody has entered, oldest
/// first, as `#(run, text)`; it is marked entered.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.take(ledger, "a", 0)
/// // -> #(Ok(#(run, "482719-cradle-noble-velvet")), ledger)
/// ```
pub fn take(
  ledger: Ledger,
  inviter: String,
  pick: Int,
) -> #(Result(#(BitArray, String), Nil), Ledger) {
  let open =
    list.reverse(ledger.issued)
    |> list.filter_map(fn(run) {
      use found <- result.try(dict.get(ledger.runs, run))
      use issue <- result.try(option.to_result(found.code, Nil))

      // Only an unentered code of the right inviter is on offer.
      case found.inviter == inviter, found.pooled {
        True, Open -> Ok(#(run, issue.text))
        _, _ -> Error(Nil)
      }
    })

  // No open code means nothing to enter.
  case open {
    [] -> #(Error(Nil), ledger)

    _ -> {
      let assert Ok(#(run, text)) =
        list.drop(open, pick % list.length(open)) |> list.first
        as "the index is within the list"
      let runs =
        dict.upsert(ledger.runs, run, fn(found) {
          let assert Some(known) = found as "a pooled run is known"
          Run(..known, pooled: Entered)
        })

      #(Ok(#(run, text)), Ledger(..ledger, runs:))
    }
  }
}

/// The `pick`th most recently issued code, entered or not, as
/// `#(run, text)`, for a stranger who learned its nameplate.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.recent(ledger, 0)
/// // -> Ok(#(run, "482719-cradle-noble-velvet"))
/// ```
pub fn recent(ledger: Ledger, pick: Int) -> Result(#(BitArray, String), Nil) {
  // Nothing issued means no nameplate to claim.
  case ledger.issued {
    [] -> Error(Nil)

    issued -> {
      use run <- result.try(
        list.drop(issued, pick % list.length(issued)) |> list.first,
      )
      use found <- result.try(dict.get(ledger.runs, run))
      use issue <- result.map(option.to_result(found.code, Nil))
      #(run, issue.text)
    }
  }
}

/// Records how a code op started. `run` and `text` are the code it enters,
/// for a joiner or a stranger.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.dispatched(ledger, 5, "b", seed.CodeAccept(seed.B, 0, seed.Exact), Ok(#(run, text)), start)
/// ```
pub fn dispatched(
  ledger: Ledger,
  index: Int,
  node: String,
  op: seed.Op,
  given: Result(#(BitArray, String), Nil),
  start: Start,
) -> Ledger {
  // Each op plays one part; an op with no code to enter plays none.
  let role = case op, given {
    seed.CodeInvite(..), _ -> Ok(Inviting(run: None))
    seed.CodeAccept(heard:, ..), Ok(#(run, text)) ->
      Ok(Joining(run:, text:, heard:))
    seed.Stranger(..), Ok(#(run, text)) -> Ok(Straying(run:, text:))
    _, _ -> Error(Nil)
  }

  // Only an op with a part is filed.
  case role {
    Ok(role) -> {
      let entry =
        Entry(node:, role:, start:, outcome: None, faults_at_end: None)
      Ledger(..ledger, entries: dict.insert(ledger.entries, index, entry))
    }

    Error(Nil) -> ledger
  }
}

/// Files a code op's outcome and the fault count when it came.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.finished(ledger, 5, world.Coded(world.CodePaired), 0)
/// ```
pub fn finished(
  ledger: Ledger,
  index: Int,
  outcome: world.Outcome,
  faults: Int,
) -> Ledger {
  // Only a code op has an entry to finish.
  case dict.get(ledger.entries, index) {
    Ok(entry) -> {
      let entry =
        Entry(..entry, outcome: Some(outcome), faults_at_end: Some(faults))
      Ledger(..ledger, entries: dict.insert(ledger.entries, index, entry))
    }

    Error(Nil) -> ledger
  }
}

// ------------------------------------------------------------ the network

/// Follows a request as a daemon, an op or a stranger writes it. `tag` is
/// the writer's ordering role, `op<n>` for an op's own process.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.written(ledger, "a", "op3", request)
/// // -> #(ledger, [])
/// ```
pub fn written(
  ledger: Ledger,
  node: String,
  tag: String,
  request: Request,
) -> #(Ledger, List(Violation)) {
  // Opens start runs, claims and opens answer to the cap, and sends file
  // bodies; nothing else a request says is the ledger's.
  case request {
    protocol.OpenRendezvous(rendezvous:, read:, append:, ..) -> {
      let run = id.to_bytes(rendezvous)
      let runs =
        dict.upsert(ledger.runs, run, fn(found) {
          case found {
            Some(known) ->
              Run(
                ..known,
                inviter: node,
                opener_read: capability.expose(read),
                opener_append: capability.expose(append),
              )
            None ->
              Run(
                ..fresh_run(node),
                opener_read: capability.expose(read),
                opener_append: capability.expose(append),
              )
          }
        })

      #(Ledger(..ledger, runs:), capped(ledger, tag, "opened a rendezvous"))
    }

    protocol.ClaimRendezvous(..) -> #(
      ledger,
      capped(ledger, tag, "claimed a rendezvous"),
    )

    protocol.RendezvousSend(rendezvous:, append:, index:, body:) ->
      sent(
        ledger,
        id.to_bytes(rendezvous),
        capability.expose(append),
        index,
        body,
      )

    protocol.CreateQueue(..)
    | protocol.Append(..)
    | protocol.Fetch(..)
    | protocol.Ack(..)
    | protocol.DeleteQueue(..)
    | protocol.PutBlob(..)
    | protocol.GetBlob(..)
    | protocol.RendezvousFetch(..)
    | protocol.CreateIntroQueue(..)
    | protocol.PutIntroKey(..)
    | protocol.GetIntroKey(..)
    | protocol.IntroAppend(..) -> #(ledger, [])

    protocol.CloseRendezvous(rendezvous:, read:) -> #(
      closed(ledger, id.to_bytes(rendezvous), capability.expose(read)),
      [],
    )
  }
}

/// Marks an inviter's close after it was handed `m3`: the run judged the
/// guess, or ended for another reason, and wrote no `m4` first if it has
/// none marked.
fn closed(ledger: Ledger, run: BitArray, read: BitArray) -> Ledger {
  // Only the opener's close after `m3` is a point of the counting rule.
  case dict.get(ledger.runs, run) {
    Ok(found) ->
      case read_side(found, read), found.marks.inviter_m3 {
        OpenerSide, Marked ->
          mark(ledger, run, found, Marks(..found.marks, inviter_closed: Marked))
        _, _ -> ledger
      }

    Error(Nil) -> ledger
  }
}

/// Stores a run with new marks.
fn mark(ledger: Ledger, run: BitArray, found: Run, marks: Marks) -> Ledger {
  Ledger(..ledger, runs: dict.insert(ledger.runs, run, Run(..found, marks:)))
}

/// `code_cap`: an op whose daemon was at the cap when it started must not
/// reach the mailbox with an open or a claim (ADR-016: past three failures
/// in the window the daemon refuses `--code` at that endpoint).
fn capped(ledger: Ledger, tag: String, what: String) -> List(Violation) {
  let entry =
    op_of_tag(tag) |> result.try(fn(index) { dict.get(ledger.entries, index) })

  // Only an op that started at the cap is refused the mailbox.
  case entry {
    Ok(Entry(start: Start(cap: AtCap, ..), node:, ..)) -> [
      Violation(
        "code_cap",
        node <> " " <> tag <> " " <> what <> " at the failure cap",
      ),
    ]
    _ -> []
  }
}

/// Files one body a side sends at an index. A second, different body at a
/// filed index is a second answer to the peer, which is a second guess at
/// the words (ADR-016, first addendum), and for the inviter's index 1 a
/// second hand-off sealed under one key and nonce. The inviter's `m4` for a
/// run whose codes differ is a hand-off released without a matching
/// confirmation.
fn sent(
  ledger: Ledger,
  run: BitArray,
  append: BitArray,
  index: Int,
  body: BitArray,
) -> #(Ledger, List(Violation)) {
  // A send for a run never opened through the runner, or by a capability
  // of neither side, is the mailbox's to refuse.
  case dict.get(ledger.runs, run) {
    Error(Nil) -> #(ledger, [])

    Ok(found) -> {
      let side = side_of(found, append)
      let key = #(side_number(side), index)
      let label = oracle.short(run) <> " " <> side_name(side)

      // The first body at an index is filed; the same bytes again are a
      // retry; anything else is the finding.
      let #(bodies, doubled) = case side, dict.get(found.bodies, key) {
        NeitherSide, _ -> #(found.bodies, [])
        _, Error(Nil) -> #(dict.insert(found.bodies, key, body), [])
        _, Ok(first) if first == body -> #(found.bodies, [])
        _, Ok(_) -> #(found.bodies, [
          Violation(
            "one_body_per_index",
            label <> " sent a second body at index " <> int.to_string(index),
          ),
        ])
      }

      // The inviter's second message is `m4`, which only a matching
      // confirmation releases.
      let ungated = case
        side,
        index == pairing.second_index,
        codes(ledger, found)
      {
        OpenerSide, True, Ok(oracle.DifferentCode) -> [
          Violation(
            "m4_gated",
            label <> " released m4 though the codes differed",
          ),
        ]
        _, _, _ -> []
      }

      // The inviter's `m4` follows its release, the joiner's `m3` its
      // reservation.
      let marks = case side, index == pairing.second_index {
        OpenerSide, True -> Marks(..found.marks, inviter_m4: Marked)
        ClaimantSide, True -> Marks(..found.marks, joiner_m3: Marked)
        _, _ -> found.marks
      }

      let runs = dict.insert(ledger.runs, run, Run(..found, bodies:, marks:))
      #(Ledger(..ledger, runs:), list.append(doubled, ungated))
    }
  }
}

/// Follows the mailbox's own answer to a request, before any lie the runner
/// tells about it.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.served(ledger, "b", "op5", request, response)
/// // -> #(ledger, [])
/// ```
pub fn served(
  ledger: Ledger,
  node: String,
  tag: String,
  request: Request,
  response: Response,
) -> #(Ledger, List(Violation)) {
  // A bound claim and served messages are what the first claim governs.
  case request, response {
    protocol.ClaimRendezvous(read:, append:, ..),
      protocol.RendezvousClaimed(rendezvous:, ..)
    ->
      bound(
        ledger,
        id.to_bytes(rendezvous),
        Claimant(
          node:,
          op: option.from_result(op_of_tag(tag)),
          read: capability.expose(read),
          append: capability.expose(append),
        ),
      )

    protocol.RendezvousFetch(rendezvous:, read:, ..),
      protocol.RendezvousMessages([_, ..])
    -> #(
      ledger,
      served_to(ledger, id.to_bytes(rendezvous), capability.expose(read)),
    )

    _, _ -> #(ledger, [])
  }
}

/// `first_claim_stands`: a slot is bound to its first claimant. The
/// identical claim again is the same claim (a retry after a lost answer);
/// any other claimant bound to a claimed slot is the finding.
fn bound(
  ledger: Ledger,
  run: BitArray,
  claimant: Claimant,
) -> #(Ledger, List(Violation)) {
  // Only a run the runner saw opened has a first claim to keep.
  case dict.get(ledger.runs, run) {
    Error(Nil) -> #(ledger, [])

    Ok(found) ->
      case found.claimant {
        None -> {
          let runs =
            dict.insert(
              ledger.runs,
              run,
              Run(..found, claimant: Some(claimant)),
            )
          #(Ledger(..ledger, runs:), [])
        }

        Some(first)
          if first.read == claimant.read && first.append == claimant.append
        -> #(ledger, [])

        Some(first) -> #(ledger, [
          Violation(
            "first_claim_stands",
            oracle.short(run)
              <> " claimed by "
              <> claimant.node
              <> " after "
              <> first.node,
          ),
        ])
      }
  }
}

/// `first_claim_stands`, the reading half: a slot's messages go to its
/// opener and its first claimant, and to no one else.
fn served_to(ledger: Ledger, run: BitArray, read: BitArray) -> List(Violation) {
  // The reader's side is read from the run's known capabilities.
  let reader = case dict.get(ledger.runs, run) {
    Ok(found) -> Ok(#(found, read_side(found, read)))
    Error(Nil) -> Error(Nil)
  }

  // A reader that is neither side was served a slot it holds no claim to.
  case reader {
    Ok(#(_, NeitherSide)) -> [
      Violation(
        "first_claim_stands",
        oracle.short(run) <> " served to a reader that is neither side",
      ),
    ]
    _ -> []
  }
}

/// Follows an answer the runner handed intact to a reader that was alive
/// to read it, for the two points of a run only a delivery shows: the
/// inviter fetching past index 0 and handed the claimant's `m3`, and the
/// claimant fetching past index 0 and handed the inviter's `m4` for the
/// words it entered, which it opens.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.delivered(ledger, request, response)
/// ```
pub fn delivered(
  ledger: Ledger,
  request: Request,
  response: Response,
) -> Ledger {
  // Only a fetch past index 0 answered with messages can mark a point.
  let reached = case request, response {
    protocol.RendezvousFetch(rendezvous:, read:, after: 0, ..),
      protocol.RendezvousMessages(messages)
    -> {
      let run = id.to_bytes(rendezvous)
      use _ <- result.try(
        list.find(messages, fn(message) {
          message.index == pairing.second_index
        }),
      )
      use found <- result.try(dict.get(ledger.runs, run))
      use marks <- result.map(handed(ledger, found, capability.expose(read)))
      #(run, found, marks)
    }

    _, _ -> Error(Nil)
  }

  // A point reached is marked; anything else changes nothing.
  case reached {
    Ok(#(run, found, marks)) -> mark(ledger, run, found, marks)
    Error(Nil) -> ledger
  }
}

/// The marks one delivered batch holding a second message sets.
fn handed(ledger: Ledger, found: Run, read: BitArray) -> Result(Marks, Nil) {
  // The inviter's second message from the claimant is `m3`; the claimant's
  // from the inviter is `m4`, which it opens only for the inviter's words.
  case read_side(found, read), codes(ledger, found) {
    OpenerSide, _ -> Ok(Marks(..found.marks, inviter_m3: Marked))
    ClaimantSide, Ok(oracle.SameCode) ->
      Ok(Marks(..found.marks, joiner_m4: Marked))
    _, _ -> Error(Nil)
  }
}

// ------------------------------------------------------------- the oracle

/// Every run with a claimant whose code is known, for `code_contact`.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.runs(ledger)
/// // -> [oracle.CodeRun(label: "code 3", inviter: "a", joiner: "b", ..)]
/// ```
pub fn runs(ledger: Ledger) -> List(oracle.CodeRun) {
  dict.to_list(ledger.runs)
  |> list.sort(fn(x, y) { string.compare(oracle.short(x.0), oracle.short(y.0)) })
  |> list.filter_map(fn(pair) {
    let found = pair.1
    use issue <- result.try(option.to_result(found.code, Nil))
    use claimant <- result.try(option.to_result(found.claimant, Nil))
    use matched <- result.map(codes(ledger, found))

    oracle.CodeRun(
      label: ops.code_label(issue.op),
      inviter: found.inviter,
      joiner: claimant.node,
      codes: matched,
    )
  })
}

/// Every joiner op held to an ending: it entered a code while the slot was
/// live and unclaimed, and neither it nor the inviter started at the cap.
/// `faults` is the runner's fault count now, for an op still going.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.pairings(ledger, 0)
/// ```
pub fn pairings(ledger: Ledger, faults: Int) -> List(oracle.CodePairing) {
  dict.to_list(ledger.entries)
  |> list.sort(fn(x, y) { int.compare(x.0, y.0) })
  |> list.filter_map(fn(pair) {
    let #(index, joiner) = pair

    // Only a joiner that started fair is held to an ending.
    use #(run, heard) <- result.try(case joiner.role, joiner.start {
      Joining(run:, heard:, ..), Start(slot: Waiting, cap: BelowCap, ..) ->
        Ok(#(run, heard))
      _, _ -> Error(Nil)
    })

    use found <- result.try(dict.get(ledger.runs, run))
    use issue <- result.try(option.to_result(found.code, Nil))
    use inviter <- result.map(dict.get(ledger.entries, issue.op))

    // The words as heard decide the ending both sides owe.
    let expect = case heard {
      seed.Exact -> oracle.BothPaired
      seed.Misheard(..) -> oracle.BothFailed
    }

    oracle.CodePairing(
      detail: "op "
        <> int.to_string(issue.op)
        <> " / op "
        <> int.to_string(index),
      expect:,
      inviter: inviter.outcome,
      joiner: joiner.outcome,
      faults: faults_during(inviter, joiner, faults),
    )
  })
}

/// The faults standing when either op started, and how many fault events
/// happened from the inviter's start to the later of the two endings.
fn faults_during(inviter: Entry, joiner: Entry, now: Int) -> List(String) {
  // A run still going is measured to now.
  let ended = case inviter.faults_at_end, joiner.faults_at_end {
    Some(first), Some(second) -> int.max(first, second)
    _, _ -> now
  }

  let happened = ended - inviter.start.faults

  // A count of zero adds nothing; the standing faults are named.
  let counted = case happened > 0 {
    True -> [int.to_string(happened) <> " fault ops"]
    False -> []
  }

  list.flatten([inviter.start.standing, joiner.start.standing, counted])
  |> list.unique
}

/// Every failed confirmation a daemon owes its count, by the counting
/// rule in the module doc: what the wire shows past a reservation without
/// a release, and what an op reported. `faults` is the runner's fault
/// count now, for an inviter's op still going.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.owed(ledger, 0)
/// // -> [oracle.Owed(node: "a", run: <<..>>)]
/// ```
pub fn owed(ledger: Ledger, faults: Int) -> List(oracle.Owed) {
  let reported =
    dict.values(ledger.entries)
    |> list.filter_map(fn(entry) {
      use run <- result.try(reported_run(entry))
      Ok(#(entry.node, run))
    })

  let wire =
    dict.to_list(ledger.runs)
    |> list.flat_map(fn(pair) { run_owes(ledger, pair.0, pair.1, faults) })

  set.from_list(list.append(reported, wire))
  |> set.to_list
  |> list.filter(fn(owed) { owed.0 == "a" || owed.0 == "b" })
  |> list.sort(fn(x, y) {
    string.compare(x.0 <> oracle.short(x.1), y.0 <> oracle.short(y.1))
  })
  |> list.map(fn(owed) { oracle.Owed(node: owed.0, run: owed.1) })
}

/// What one run's marks owe: the joiner's reservation without its release,
/// and the inviter's judged guess on a run whose codes differ and whose
/// op met no fault.
fn run_owes(
  ledger: Ledger,
  run: BitArray,
  found: Run,
  faults: Int,
) -> List(#(String, BitArray)) {
  let marks = found.marks

  // A claimant's `m3` with no `m4` it opened is a reservation kept.
  let joiner = case found.claimant, marks.joiner_m3, marks.joiner_m4 {
    Some(claimant), Marked, Unmarked -> [#(claimant.node, run)]
    _, _, _ -> []
  }

  // The inviter's op must have met no fault, or a failed reservation could
  // look like a judged guess.
  let calm =
    found.code
    |> option.to_result(Nil)
    |> result.try(fn(issue) { dict.get(ledger.entries, issue.op) })
    |> result.map(fn(entry) { faults_during(entry, entry, faults) == [] })

  // A calm inviter handed `m3` for other words, which closed without
  // `m4`, judged the guess and kept its reservation.
  let inviter = case
    marks.inviter_m3,
    marks.inviter_closed,
    marks.inviter_m4,
    codes(ledger, found),
    calm
  {
    Marked, Marked, Unmarked, Ok(oracle.DifferentCode), Ok(True) -> [
      #(found.inviter, run),
    ]
    _, _, _, _, _ -> []
  }

  list.append(joiner, inviter)
}

/// Every release the wire shows, by node: an inviter that was handed `m3`
/// and wrote `m4`, and a joiner that wrote `m3` and was handed an `m4` it
/// opens. Each may have deleted one reserved row.
///
/// ## Examples
///
/// ```gleam
/// code_ledger.released(ledger)
/// // -> [oracle.Owed(node: "a", run: <<..>>)]
/// ```
pub fn released(ledger: Ledger) -> List(oracle.Owed) {
  dict.to_list(ledger.runs)
  |> list.sort(fn(x, y) { string.compare(oracle.short(x.0), oracle.short(y.0)) })
  |> list.flat_map(fn(pair) {
    let #(run, found) = pair
    let marks = found.marks

    // An inviter handed `m3` that wrote `m4` matched and released.
    let inviter = case marks.inviter_m3, marks.inviter_m4 {
      Marked, Marked -> [oracle.Owed(node: found.inviter, run:)]
      _, _ -> []
    }

    // A stranger keeps no count, so only a daemon's release is one.
    let joiner = case found.claimant, marks.joiner_m3, marks.joiner_m4 {
      Some(claimant), Marked, Marked -> [oracle.Owed(node: claimant.node, run:)]
      _, _, _ -> []
    }

    list.append(inviter, joiner)
  })
}

/// The run an op reported a failed confirmation for: an inviter's own run,
/// or the run a joiner's claim was bound to.
fn reported_run(entry: Entry) -> Result(BitArray, Nil) {
  // Only a reported failed confirmation is owed here.
  use Nil <- result.try(case entry.outcome {
    Some(world.Coded(world.CodeFailed)) -> Ok(Nil)
    _ -> Error(Nil)
  })

  // Only a daemon's ops count; a stranger keeps no count.
  case entry.role {
    Inviting(run: Some(run)) -> Ok(run)
    Joining(run:, ..) -> Ok(run)
    Inviting(run: None) | Straying(..) -> Error(Nil)
  }
}

// ---------------------------------------------------------------- helpers

/// Whether a run's claimant entered the inviter's words, once both are
/// known.
fn codes(ledger: Ledger, found: Run) -> Result(oracle.Match, Nil) {
  use issue <- result.try(option.to_result(found.code, Nil))
  use claimant <- result.try(option.to_result(found.claimant, Nil))
  use index <- result.try(option.to_result(claimant.op, Nil))
  use entry <- result.try(dict.get(ledger.entries, index))
  use text <- result.map(entered_text(entry))

  // The texts are compared whole, nameplate and words.
  case text == issue.text {
    True -> oracle.SameCode
    False -> oracle.DifferentCode
  }
}

/// The text a joiner or a stranger entered.
fn entered_text(entry: Entry) -> Result(String, Nil) {
  case entry.role {
    Joining(text:, ..) | Straying(text:, ..) -> Ok(text)
    Inviting(..) -> Error(Nil)
  }
}

/// The op index an ordering role names, for an op's own process.
fn op_of_tag(tag: String) -> Result(Int, Nil) {
  case string.starts_with(tag, "op") {
    True -> int.parse(string.drop_start(tag, 2))
    False -> Error(Nil)
  }
}

/// The side a send's append capability belongs to.
fn side_of(found: Run, append: BitArray) -> Side {
  let claimant = option.map(found.claimant, fn(claimant) { claimant.append })

  // The opener's capability is known from the open, the claimant's from
  // the first bound claim.
  case append == found.opener_append, claimant == Some(append) {
    True, _ -> OpenerSide
    False, True -> ClaimantSide
    False, False -> NeitherSide
  }
}

/// The side a fetch's read capability belongs to.
fn read_side(found: Run, read: BitArray) -> Side {
  let claimant = option.map(found.claimant, fn(claimant) { claimant.read })

  // The same rule as for sends, over the read capabilities.
  case read == found.opener_read, claimant == Some(read) {
    True, _ -> OpenerSide
    False, True -> ClaimantSide
    False, False -> NeitherSide
  }
}

/// The mailbox's number for a side, for a body's key.
fn side_number(side: Side) -> Int {
  case side {
    OpenerSide -> 0
    ClaimantSide -> 1
    NeitherSide -> 2
  }
}

/// A side's name, for details.
fn side_name(side: Side) -> String {
  case side {
    OpenerSide -> "inviter"
    ClaimantSide -> "joiner"
    NeitherSide -> "neither"
  }
}
