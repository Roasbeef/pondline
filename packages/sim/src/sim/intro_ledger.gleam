//// What the runner knows about every request to a published name
//// (ADR-017), and every check that such a request must pass.
////
//// The checks do not believe what the code under test says about itself.
//// They compare three kinds of evidence:
////
//// - **The wire.** Every request a daemon writes, as it is written, and
////   every answer that reaches a live reader as the mailbox gave it.
//// - **Both databases.** The rows as they were after the last step that
////   wrote and as they are after this one. The runner releases one parcel
////   at a time, so an engine runs at most one job in a step, and two
////   readings differ by what that job committed.
//// - **What the simulated people did.** The runner knows which record each
////   zone publishes, what evidence and which identifier an operator gave,
////   and which request an operator approved. An identifier comes only from
////   the text a daemon showed.
////
//// ## The story of one request
////
//// A requester's row is first seen in the step that committed it, while it
//// still holds its ticket and description. From then on the ledger knows
//// the ticket's locator, which is how `PutBlob`, `GetBlob` and the named
//// party's row name the same request. It keeps the first sealed bytes it
//// sees, so later bytes can be compared with them. It opens them with the
//// key pair whose hash the committed record names. It has that pair because
//// it collects every pair from the named daemons' rows, so this does not
//// depend on how the sender chose a key. The description holds the label of
//// the question that made the request, so each row can be traced to its
//// operator's evidence.
////
//// ## Safety, on the requester's side
////
//// - `intro_commit`: a new row is `preparing`, lasts exactly
////   `limits.intro_request_seconds`, and has used no proof.
//// - `intro_evidence`: its record is the one its operator gave a valid
////   chain for, and is also the record pinned in that step.
//// - `intro_pin`: a pin changes only in a step that also commits a request
////   by it. Its first revision is 1 and each later one is 1 higher. A pin
////   is replaced only if the operator gave the identifier of exactly that
////   change, which the ledger works out for itself from the pin that was
////   stored. An identifier that nothing needed commits nothing.
//// - `intro_step`: a row moves only as `daemon/intro_send`'s table allows.
////   It never goes back, its fixed fields never change, and it is deleted
////   only after it has ended, its deadline has come and it is a week old.
//// - `intro_ending`: `expired` needs a clock at the deadline and no
////   `IntroAppend` written. `unconfirmed` needs a clock at the deadline. It
////   does not need an append on the wire, because a dial can fail after the
////   append was committed as begun. `delivered` needs a matching receipt to
////   have reached the daemon.
//// - `intro_connected`: the contact reads the inbox that the request made,
////   the request's offer is consumed, and the named party has redeemed the
////   request. One request makes at most one contact.
//// - `intro_erased`: the ticket and the description are there only while
////   `preparing`, and the sealed bytes only while `sealed` or `sending`.
//// - `intro_sealed`: the bytes open with the pair whose hash the record
////   names, to the ticket, deadline and description that were committed.
////   They are written once.
//// - `intro_append`: an append's bytes are the first ones sealed for a
////   request whose committed state is `sending`, to the queue in its record.
////   It is written before the deadline, with a retention of D or D - 1 h
////   that has not passed.
//// - `intro_calls`: the invitation is stored only while `preparing`, always
////   as the same bytes and kept until D. A key is asked for only for a
////   request that is still running. Both happen before D.
//// - `intro_proofs`: each proof is in the request's stored count before its
////   first hash. A request never starts more than
////   `limits.max_intro_proofs`, restarts included. A proof starts at the
////   first parcel to the solver after the attempt has asked for offers.
////
//// ## Safety, on the named party's side
////
//// - `intro_received`: a stored request is one that a requester sent, with
////   the ticket, deadline and description it sealed. It came to a queue
////   this daemon serves, in time by this daemon's clock and floor, and is
////   never stored twice.
//// - `intro_approved`: a request is approved no later than its deadline,
////   and only by an operator who chose to or by an unstaffed name within
////   its limit. Its choices are the operator's, or the generated name and
////   the default budget. The requester's description is never the name.
//// - `intro_fetch`: a `GetBlob` for a request's locator is written only
////   while its committed state is `approved`.
//// - `intro_redeemed`: `redeemed` and its one contact appear in the same
////   step, from `approved`, with the approved name, no later than the
////   deadline. No contact from the invitation exists in any other way.
//// - `intro_ended`: `declined` needs an operator's refusal or a removed
////   name. `expired` needs a clock past the deadline. So does `failed`,
////   because nothing here sends a ticket that can never work. Nothing
////   leaves an end state. A row is deleted only once no copy could be
////   accepted, and the floor then covers it and never goes down.
//// - `intro_acked`: a request is acknowledged only when it is stored, or
////   when it could never have been: its bytes were corrupted on the way, it
////   came too early or too late for this clock, or no held key opens it.
//// - `intro_kept`: a received row holds its ticket and description only
////   while it is `pending` or `approved`.
////
//// **After the deadline.** The daemon allows an approval and a redemption
//// at the deadline itself, as `time.is_past` does. An approved request is
//// not ended by its deadline (ADR-017). It may still fetch its invitation,
//// and it ends by what that attempt finds. What the deadline forbids is
//// the commit that makes a contact. The requester's deadline is different.
//// Nothing is sent at or after it.
////
//// ## Liveness
////
//// `liveness` runs after the heal. A request is **due** if it has at least
//// `margin_seconds` left, the name still has its queue and its key, and the
//// queue's hour has room. No clock in a seed can be wrong by that much, so
//// no skew can have brought a due request to its deadline.
////
//// - `intro_delivered`: a due request is `delivered` or `connected`.
//// - `intro_arrived`: the named party holds it.
//// - `intro_finished`: once approved, it is `redeemed`, its requester is
////   `connected`, and the two contacts are each other's.
//// - `intro_over`: a request more than `ending_seconds` past its deadline
////   has ended on both sides.
//// - `intro_settled`: the mailbox has confirmed every name's last change.
////
//// Its excuses each match one state, and are counted:
////
//// - `intro_untimely`: the named party acknowledged a request that its
////   clock, as it was then, said was too far ahead. The ledger compared
////   the two numbers itself.
//// - `intro_too_far`: every intro mailbox answer is `BadDeadline`, and even
////   the shorter retention is still more than a day ahead of the true time.
////   The requester's clock was fast when it made the request. ADR-017 makes
////   such a request wait, because its deadline gets closer.
//// - `intro_proofs_spent`: a running request has all its proofs counted,
////   and a lie about this daemon's postage has fired.
//// - `corrupted_fetch` and `lied_append`, as `sim/oracle` uses them.
////
//// ## Flow
////
//// `published` → `asked` → `observe` → `written` → `solving` → `delivered`
//// → `liveness`
////
//// 1. `published`, `asked`, `showed` and `chose` file what people did.
//// 2. `observe` compares the databases with the last reading.
//// 3. `written`, `solving` and `delivered` follow what the daemons do.
//// 4. `deadlines` says when the running requests end, for a sleep.
//// 5. `liveness` reads the end of the run, and `marks` what was covered.

import core/crypto/suite.{type Suite}
import core/id
import core/intro_key.{type IntroKeyPair}
import core/intro_pow
import core/intro_seal
import core/limits
import core/mailbox/protocol.{type Request, type Response}
import core/name_record
import core/secret
import core/ticket
import core/time
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Pid}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set.{type Set}
import gleam/string
import sim/oracle.{type Excuse, type Node, type View, type Violation}
import sim/seed
import sim/tables.{type Intro, type IntroRequest, type IntroSend}

/// How much time a due request has left when the heal is over, in seconds.
/// It is longer than the widest skew (9,000) and the heal together.
pub const margin_seconds = 12_000

/// How long after its deadline a request may take to end. The longest wait
/// between two attempts is 5 minutes.
pub const ending_seconds = 420

/// Everything known about the requests of one run.
pub opaque type Ledger {
  Ledger(
    /// The primitives that check hashes and open what was sealed.
    suite: Suite,
    /// The budget of a contact whose operator chose none.
    budget: Int,
    /// The record lines each name's zone has published, newest first.
    zones: Dict(String, List(String)),
    /// Every question asked, by the label its description holds.
    asks: Dict(String, Question),
    /// The identifiers shown to one daemon for one name, newest first.
    shown: Dict(#(String, String), List(String)),
    /// Every decision an operator began.
    choices: List(Choice),
    /// Every request, by its requester's identifier.
    sends: Dict(BitArray, Send),
    /// Every intro key pair a daemon has held, by its hash.
    pairs: Dict(BitArray, IntroKeyPair),
    /// The stored pairs already read, so each is read once.
    read_pairs: Set(BitArray),
    /// What each sending attempt is doing.
    workers: Dict(Pid, Worker),
    /// Each daemon as it was last read.
    before: Dict(String, Before),
    /// Each unstaffed queue's approval window: its start and its count.
    windows: Dict(BitArray, #(Int, Int)),
    /// The daemons that a lie about postage has reached.
    postage_lies: Set(String),
    /// How often each thing worth covering has happened.
    marks: Dict(String, Int),
  )
}

/// One question an operator asked, with what it is allowed to commit.
pub type Question {
  Question(
    /// The daemon that was asked.
    node: String,
    /// The name it asks for pairing.
    name: String,
    /// The record line that the evidence is about.
    line: String,
    /// Whether the evidence proves it.
    proof: Proof,
    /// The identifier the operator repeated.
    given: Option(String),
  )
}

/// Whether an operator's chain is the zone's.
pub type Proof {
  Proven
  Unproven
}

/// One decision an operator began.
type Choice {
  Choice(
    node: String,
    request: BitArray,
    decision: seed.Decision,
    name: Option(String),
  )
}

/// One daemon as it was last read.
type Before {
  Before(intro: Intro, contacts: List(tables.Relationship))
}

/// Whether something has happened.
type Happened {
  NotYet
  Yes
}

/// Why a request that was acknowledged was never stored.
type Loss {
  /// Nothing like that has happened.
  NotLost

  /// Its bytes were changed in a fetch that the runner lied about.
  InTransit

  /// The named party's clock said its deadline was too far ahead.
  TooEarly

  /// The named party's clock or floor said its deadline was over.
  TooLate

  /// The named party holds no key for it any more.
  NoKey
}

/// One request, from what its requester committed to what became of it.
type Send {
  Send(
    node: String,
    request: BitArray,
    invitation: BitArray,
    name: String,
    /// The mailbox queue and the key hash in its record.
    queue: BitArray,
    key_hash: BitArray,
    deadline: Int,
    ticket: BitArray,
    locator: BitArray,
    description: BitArray,
    /// The inbox its offer made, which its contact must read.
    inbox: BitArray,
    /// The first bytes stored at the requester's own mailbox.
    blob: Option(BitArray),
    /// The first sealed bytes, and the identifier the mailbox gives them.
    sealed: Option(BitArray),
    envelope: Option(BitArray),
    /// How many appends were written.
    appends: Int,
    /// Whether a matching receipt has reached the requester.
    receipt: Happened,
    /// How many proofs were started.
    proofs: Int,
    /// Whether the named party has ever stored it.
    received: Happened,
    /// The contact it was redeemed as.
    redeemed: Option(BitArray),
    loss: Loss,
  )
}

/// One sending attempt, from its first append.
type Worker {
  Worker(request: BitArray, work: Work)
}

/// Where a sending attempt is with its proof.
type Work {
  /// It has not asked for offers since its last proof began.
  Posted

  /// It has, so the next hashing begins a proof.
  AskedForOffers

  /// A proof has begun, and more hashing goes on with it.
  Hashing
}

/// A ledger and what was found wrong.
type Found =
  #(Ledger, List(Violation))

/// An empty ledger. `budget` is what a contact gets if its operator chooses
/// none.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.new(suite, 100)
/// ```
pub fn new(suite: Suite, budget: Int) -> Ledger {
  Ledger(
    suite:,
    budget:,
    zones: dict.new(),
    asks: dict.new(),
    shown: dict.new(),
    choices: [],
    sends: dict.new(),
    pairs: dict.new(),
    read_pairs: set.new(),
    workers: dict.new(),
    before: dict.new(),
    windows: dict.new(),
    postage_lies: set.new(),
    marks: dict.new(),
  )
}

// ------------------------------------------------------------- the people

/// The zone publishes this line for a name. The line it already publishes
/// changes nothing.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.published(ledger, "staffed-a@example.com", line)
/// ```
pub fn published(ledger: Ledger, name: String, line: String) -> Ledger {
  let lines = dict.get(ledger.zones, name) |> result.unwrap([])

  // An operator who asks for the record again is given the same one.
  case lines {
    [current, ..] if current == line -> ledger
    _ ->
      Ledger(..ledger, zones: dict.insert(ledger.zones, name, [line, ..lines]))
  }
}

/// The line the zone publishes, or the one before it. A zone that has
/// published only one line has no older one, so its only line is both.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.line(ledger, "staffed-a@example.com", seed.Current)
/// // -> Ok("pondline:v=1;..")
/// ```
pub fn line(
  ledger: Ledger,
  name: String,
  evidence: seed.Evidence,
) -> Result(String, Nil) {
  let lines = dict.get(ledger.zones, name) |> result.unwrap([])

  // A zone with one line gives it as the older one too.
  case evidence, lines {
    _, [] -> Error(Nil)
    seed.Older, [_, older, ..] -> Ok(older)
    seed.Current, [current, ..]
    | seed.Older, [current, ..]
    | seed.Forged, [current, ..]
    -> Ok(current)
  }
}

/// Files a question before its daemon is asked. `label` is in the
/// description that the request will have.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.asked(ledger, "ask 4.0", question)
/// ```
pub fn asked(ledger: Ledger, label: String, question: Question) -> Ledger {
  Ledger(..ledger, asks: dict.insert(ledger.asks, label, question))
}

/// A daemon showed its operator the identifier of a change.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.showed(ledger, "b", "staffed-a@example.com", change)
/// ```
pub fn showed(
  ledger: Ledger,
  node: String,
  name: String,
  change: String,
) -> Ledger {
  let key = #(node, name)
  let before = dict.get(ledger.shown, key) |> result.unwrap([])

  // The same change shown again is still the newest.
  let after = [change, ..list.filter(before, fn(one) { one != change })]
  Ledger(..ledger, shown: dict.insert(ledger.shown, key, after))
}

/// The identifier an operator copies. With only one shown, a stale one is
/// that one again.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.copied(ledger, "b", "staffed-a@example.com", seed.Newest)
/// // -> Ok("8c1f..")
/// ```
pub fn copied(
  ledger: Ledger,
  node: String,
  name: String,
  which: seed.Copied,
) -> Result(String, Nil) {
  let shown = dict.get(ledger.shown, #(node, name)) |> result.unwrap([])

  // With one identifier shown, the stale one is the same.
  case which, shown {
    _, [] -> Error(Nil)
    seed.Stale, [_, older, ..] -> Ok(older)
    seed.Newest, [newest, ..] | seed.Stale, [newest, ..] -> Ok(newest)
  }
}

/// An operator is about to decide a request.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.chose(ledger, "a", request, seed.ApproveNamed, Some("peer 9"))
/// ```
pub fn chose(
  ledger: Ledger,
  node: String,
  request: BitArray,
  decision: seed.Decision,
  name: Option(String),
) -> Ledger {
  Ledger(..ledger, choices: [
    Choice(node:, request:, decision:, name:),
    ..ledger.choices
  ])
}

/// A lie about postage has reached a daemon.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.lied_about_postage(ledger, "b")
/// ```
pub fn lied_about_postage(ledger: Ledger, node: String) -> Ledger {
  Ledger(..ledger, postage_lies: set.insert(ledger.postage_lies, node))
}

/// Counts something worth covering.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.mark(ledger, "crash after seal_intro_send")
/// ```
pub fn mark(ledger: Ledger, what: String) -> Ledger {
  let marks =
    dict.upsert(ledger.marks, what, fn(found) { option.unwrap(found, 0) + 1 })
  Ledger(..ledger, marks:)
}

/// How often each thing worth covering happened.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.marks(ledger)
/// // -> dict.from_list([#("send sending>delivered", 1)])
/// ```
pub fn marks(ledger: Ledger) -> Dict(String, Int) {
  ledger.marks
}

/// The deadlines still to come at `now`, in the order their requests were
/// made.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.deadlines(ledger, now)
/// // -> [1_800_082_800]
/// ```
pub fn deadlines(ledger: Ledger, now: Int) -> List(Int) {
  dict.values(ledger.sends)
  |> list.map(fn(send) { send.deadline })
  |> list.filter(fn(deadline) { deadline > now })
  |> list.sort(int.compare)
}

/// Whether a queue is one that a daemon publishes or has published.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.is_intro_queue(ledger, "a", queue)
/// // -> True
/// ```
pub fn is_intro_queue(ledger: Ledger, node: String, queue: BitArray) -> Bool {
  last(ledger, node).intro.names |> list.any(fn(name) { name.queue == queue })
}

/// Whether a daemon holds a request that its operator can still decide.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.has_pending(ledger, "a")
/// // -> True
/// ```
pub fn has_pending(ledger: Ledger, node: String) -> Bool {
  last(ledger, node).intro.requests
  |> list.any(fn(row) { row.state == "pending" })
}

// ---------------------------------------------------------- the databases

/// Compares both daemons with their last reading.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.observe(ledger, view)
/// // -> #(ledger, [])
/// ```
pub fn observe(ledger: Ledger, view: View) -> Found {
  // A key pair is known before any request sealed to it is read, whichever
  // daemon each is in.
  let ledger =
    list.fold([view.a, view.b], ledger, fn(ledger, node) {
      learn_pairs(ledger, node.intro)
    })

  each(ledger, [view.a, view.b], fn(ledger, node) {
    observe_node(ledger, view, node)
  })
}

/// Compares one daemon with its last reading. One that nothing changed in
/// breaks nothing new.
fn observe_node(ledger: Ledger, view: View, node: Node) -> Found {
  let before = last(ledger, node.name)
  let now = Before(intro: node.intro, contacts: node.rows)

  // The comparison is most of what a step without requests costs.
  case now == before {
    True -> #(ledger, [])

    False -> {
      let #(ledger, sent) = observe_sends(ledger, view, node, before)
      let pinned = check_pins(ledger, node, before)
      let #(ledger, received) = observe_requests(ledger, node, before)
      let contacts = check_contacts(ledger, node)

      #(
        Ledger(..ledger, before: dict.insert(ledger.before, node.name, now)),
        list.flatten([sent, pinned, received, contacts]),
      )
    }
  }
}

/// A daemon as it was last read, or as it is before anything is written.
fn last(ledger: Ledger, node: String) -> Before {
  dict.get(ledger.before, node)
  |> result.lazy_unwrap(fn() {
    Before(
      intro: tables.Intro(
        names: [],
        requests: [],
        floor: 0,
        sends: [],
        pins: [],
      ),
      contacts: [],
    )
  })
}

/// Files every key pair in a daemon's names.
fn learn_pairs(ledger: Ledger, intro: Intro) -> Ledger {
  intro.names
  |> list.flat_map(fn(name) { [name.current, ..option.values([name.previous])] })
  |> list.filter(fn(stored) { !set.contains(ledger.read_pairs, stored) })
  |> list.fold(ledger, fn(ledger, stored) {
    let assert Ok(pair) = intro_key.from_secret(secret.new(stored))
      as "a stored intro key pair decodes"

    Ledger(
      ..ledger,
      read_pairs: set.insert(ledger.read_pairs, stored),
      pairs: dict.insert(ledger.pairs, pair_hash(ledger.suite, pair), pair),
    )
  })
}

/// A pair's hash, as a record holds it.
fn pair_hash(suite: Suite, pair: IntroKeyPair) -> BitArray {
  intro_key.key_hash(suite, intro_key.public(pair))
  |> intro_key.hash_to_bytes
}

/// The hash of a pair as a row stores it.
fn stored_hash(ledger: Ledger, stored: BitArray) -> Result(BitArray, Nil) {
  intro_key.from_secret(secret.new(stored))
  |> result.map(pair_hash(ledger.suite, _))
}

/// Whether a name holds the pair that this hash names.
fn holds_key(
  ledger: Ledger,
  name: tables.IntroName,
  key_hash: BitArray,
) -> Bool {
  [name.current, ..option.values([name.previous])]
  |> list.any(fn(stored) { stored_hash(ledger, stored) == Ok(key_hash) })
}

// ------------------------------------------------------ the requester's side

/// Compares a daemon's sent requests with the last reading.
fn observe_sends(
  ledger: Ledger,
  view: View,
  node: Node,
  before: Before,
) -> Found {
  let known = before.intro.sends
  let #(ledger, changed) =
    each(ledger, node.intro.sends, fn(ledger, row) {
      case list.find(known, fn(old) { old.request == row.request }) {
        Error(Nil) -> new_send(ledger, node, row)
        Ok(old) if old == row -> #(ledger, [])
        Ok(old) -> changed_send(ledger, view, node, old, row)
      }
    })

  // A row leaves only after everything that could need it is over.
  let gone =
    list.filter(known, fn(old) {
      !list.any(node.intro.sends, fn(row) { row.request == old.request })
    })
    |> list.flat_map(fn(old) {
      claims(
        "intro_step",
        send_label(node, old),
        list.key_filter(
          [
            #(
              !list.contains(running_states, old.state),
              "deleted while running",
            ),
            #(old.deadline <= node.now, "deleted before its deadline"),
            #(
              old.created_at + limits.send_key_seconds < node.now,
              "deleted within a week",
            ),
          ],
          False,
        ),
      )
    })

  #(ledger, list.append(changed, gone))
}

/// The states of a request that still has something to send.
const running_states = ["preparing", "sealed", "sending"]

/// A request as a detail names it.
fn send_label(node: Node, row: IntroSend) -> String {
  node.name <> " request " <> oracle.short(row.request)
}

/// Files a request in the step that committed it, and checks that commit.
fn new_send(ledger: Ledger, node: Node, row: IntroSend) -> Found {
  let label = send_label(node, row)

  // A row without these cannot be followed, and is wrong already.
  let parts = {
    use stored <- result.try(option.to_result(row.ticket, Nil))
    use description <- result.try(option.to_result(row.description, Nil))
    use locator <- result.try(locator_of(ledger.suite, stored))
    use record <- result.try(
      name_record.decode(row.record) |> result.replace_error(Nil),
    )
    use offer <- result.map(
      list.find(node.offers, fn(offer) { offer.invitation == row.invitation }),
    )

    #(stored, description, locator, record, offer)
  }

  // Only a row with all its parts can be followed from here on.
  case parts {
    Error(Nil) -> #(ledger, [
      oracle.Violation("intro_commit", label <> " committed without its parts"),
    ])

    Ok(#(stored, description, locator, record, offer)) -> {
      let send =
        Send(
          node: node.name,
          request: row.request,
          invitation: row.invitation,
          name: row.name,
          queue: id.to_bytes(name_record.queue(record)),
          key_hash: intro_key.hash_to_bytes(name_record.key_hash(record)),
          deadline: row.deadline,
          ticket: stored,
          locator:,
          description:,
          inbox: offer.inbox_queue,
          blob: None,
          sealed: None,
          envelope: None,
          appends: 0,
          receipt: NotYet,
          proofs: 0,
          received: NotYet,
          redeemed: None,
          loss: NotLost,
        )

      let ledger = mark(put(ledger, send), "send committed")
      let commit =
        claims(
          "intro_commit",
          label,
          list.key_filter(
            [
              #(row.state == "preparing", "committed as " <> row.state),
              #(row.proofs == 0, "committed with proofs"),
              #(row.created_at == node.now, "has another date"),
              #(
                row.deadline == row.created_at + limits.intro_request_seconds,
                "has another deadline",
              ),
            ],
            False,
          ),
        )

      #(
        ledger,
        list.flatten([
          commit,
          check_evidence(ledger, node, row, description, label),
          check_erased(node, row),
        ]),
      )
    }
  }
}

/// The name of a ticket's blob.
fn locator_of(suite: Suite, text: BitArray) -> Result(BitArray, Nil) {
  use text <- result.try(bit_array.to_string(text))
  use made <- result.try(ticket.decode(text) |> result.replace_error(Nil))
  use keys <- result.map(ticket.keys(suite, made))

  id.to_bytes(keys.locator)
}

/// The question that a request's description names.
fn question_of(ledger: Ledger, description: BitArray) -> Result(Question, Nil) {
  bit_array.to_string(description) |> result.try(dict.get(ledger.asks, _))
}

/// A new request's record is the one its operator proved, and the one that
/// is pinned now.
fn check_evidence(
  ledger: Ledger,
  node: Node,
  row: IntroSend,
  description: BitArray,
  label: String,
) -> List(Violation) {
  // Every part of the question must match the row. A row that no question
  // made is not proven either.
  let proven = case question_of(ledger, description) {
    Ok(question) ->
      question.node == node.name
      && question.name == row.name
      && question.line == row.record
      && question.proof == Proven
    Error(Nil) -> False
  }

  let pinned =
    list.any(node.intro.pins, fn(pin) {
      pin.name == row.name
      && pin.record == row.record
      && pin.vouched_by == row.vouched_by
    })

  claims(
    "intro_evidence",
    label,
    list.key_filter(
      [
        #(proven, "has a record its operator did not prove"),
        #(row.vouched_by == "dnssec", "was vouched for by something else"),
        #(pinned, "has a record that is not pinned"),
      ],
      False,
    ),
  )
}

/// Checks a request whose row has changed.
fn changed_send(
  ledger: Ledger,
  view: View,
  node: Node,
  old: IntroSend,
  row: IntroSend,
) -> Found {
  let label = send_label(node, row)

  // A request that was never filed was reported when it was committed.
  case dict.get(ledger.sends, row.request) {
    Error(Nil) -> #(ledger, [])

    Ok(send) -> {
      let #(ledger, sealed) = check_sealed(ledger, send, row, label)
      let fixed =
        claims(
          "intro_step",
          label,
          list.key_filter(
            [
              #(
                row.invitation == old.invitation
                  && row.name == old.name
                  && row.record == old.record
                  && row.vouched_by == old.vouched_by
                  && row.deadline == old.deadline
                  && row.created_at == old.created_at,
                "changed a field that is fixed",
              ),
              #(
                may_move_send(old.state, row.state),
                "went from " <> old.state <> " to " <> row.state,
              ),
            ],
            False,
          ),
        )

      let counted =
        claims(
          "intro_proofs",
          label,
          list.key_filter(
            [
              #(row.proofs >= old.proofs, "lost proofs from its count"),
              #(
                row.proofs <= limits.max_intro_proofs,
                "counted too many proofs",
              ),
            ],
            False,
          ),
        )

      // An ending is checked in the step that makes it.
      let ending = case row.state == old.state {
        True -> []
        False -> check_ending(view, node, send, row, label)
      }

      #(
        ledger |> mark_move("send", old.state, row.state) |> mark_trouble(row),
        list.flatten([
          sealed,
          fixed,
          counted,
          ending,
          check_erased(node, row),
        ]),
      )
    }
  }
}

/// Counts a change of state.
fn mark_move(ledger: Ledger, kind: String, from: String, to: String) -> Ledger {
  case from == to {
    True -> ledger
    False -> mark(ledger, kind <> " " <> from <> ">" <> to)
  }
}

/// Counts the reason a request gives for not being delivered yet.
fn mark_trouble(ledger: Ledger, row: IntroSend) -> Ledger {
  case row.trouble {
    Some(trouble) -> mark(ledger, "trouble " <> trouble)
    None -> ledger
  }
}

/// The moves `daemon/intro_send` allows.
fn may_move_send(from: String, to: String) -> Bool {
  case from, to {
    same, next if same == next -> True
    _, "connected" -> True
    "preparing", "sealed" | "sealed", "sending" -> True
    "preparing", "expired" | "sealed", "expired" -> True
    "sending", "unconfirmed" -> True
    "sending", "delivered" | "unconfirmed", "delivered" -> True
    _, _ -> False
  }
}

/// The evidence that each end needs.
fn check_ending(
  view: View,
  node: Node,
  send: Send,
  row: IntroSend,
  label: String,
) -> List(Violation) {
  let over = node.now >= send.deadline

  // Each end has evidence of its own.
  case row.state {
    "expired" ->
      claims(
        "intro_ending",
        label,
        list.key_filter(
          [
            #(over, "expired before its deadline"),
            #(send.appends == 0, "expired after an append was written"),
          ],
          False,
        ),
      )

    "unconfirmed" ->
      claims(
        "intro_ending",
        label,
        list.key_filter(
          [
            #(over, "was unconfirmed before its deadline"),
          ],
          False,
        ),
      )

    "delivered" ->
      claims(
        "intro_ending",
        label,
        list.key_filter(
          [
            #(send.receipt == Yes, "was delivered without a matching receipt"),
          ],
          False,
        ),
      )

    "connected" -> check_connected(view, node, send, row, label)

    // The states before an end are checked by the moves.
    _ -> []
  }
}

/// A connected request's contact reads the request's own inbox, its offer
/// is consumed, and the named party has redeemed this request.
fn check_connected(
  view: View,
  node: Node,
  send: Send,
  row: IntroSend,
  label: String,
) -> List(Violation) {
  let contact =
    list.any(node.rows, fn(found) {
      Some(found.contact) == row.contact && found.inbox_queue == send.inbox
    })
  let consumed =
    list.any(node.offers, fn(offer) {
      offer.invitation == send.invitation && offer.phase == "consumed"
    })
  let redeemed =
    list.any(other_node(view, node).rows, fn(found) {
      found.invitation == Some(send.invitation)
    })

  claims(
    "intro_connected",
    label,
    list.key_filter(
      [
        #(contact, "is connected to a contact with another inbox"),
        #(consumed, "is connected but its offer is not consumed"),
        #(redeemed, "is connected but nobody redeemed it"),
      ],
      False,
    ),
  )
}

/// The daemon that is not this one.
fn other_node(view: View, node: Node) -> Node {
  case node.name == view.a.name {
    True -> view.b
    False -> view.a
  }
}

/// A sent request holds only what its state still needs.
fn check_erased(node: Node, row: IntroSend) -> List(Violation) {
  let preparing = row.state == "preparing"
  let sendable = row.state == "sealed" || row.state == "sending"

  claims(
    "intro_erased",
    send_label(node, row) <> " in " <> row.state,
    list.key_filter(
      [
        #({ row.ticket != None } == preparing, "has the wrong ticket column"),
        #({ row.description != None } == preparing, "has the wrong description"),
        #({ row.sealed != None } == sendable, "has the wrong sealed column"),
        #(
          { row.contact != None } == { row.state == "connected" },
          "has the wrong contact column",
        ),
      ],
      False,
    ),
  )
}

/// Files a request's first sealed bytes and opens them. Later bytes must be
/// the same.
fn check_sealed(
  ledger: Ledger,
  send: Send,
  row: IntroSend,
  label: String,
) -> Found {
  // The first sealed bytes are kept and opened, and later ones are only
  // compared with them.
  case row.sealed, send.sealed {
    None, _ -> #(ledger, [])

    Some(bytes), Some(first) -> #(
      ledger,
      claims(
        "intro_sealed",
        label,
        list.key_filter(
          [
            #(bytes == first, "was sealed a second time"),
          ],
          False,
        ),
      ),
    )

    Some(bytes), None -> {
      let envelope =
        intro_pow.envelope_id(ledger.suite.sha256(bytes))
        |> result.map(id.to_bytes)
        |> option.from_result
      let send = Send(..send, sealed: Some(bytes), envelope:)

      #(
        put(ledger, send),
        claims(
          "intro_sealed",
          label,
          list.key_filter(
            [
              #(
                opened(ledger, send, bytes),
                "does not open, with the pinned key, to what was committed",
              ),
            ],
            False,
          ),
        ),
      )
    }
  }
}

/// Whether the pair that the committed record names opens these bytes to
/// what the requester committed.
fn opened(ledger: Ledger, send: Send, bytes: BitArray) -> Bool {
  let fields = {
    use pair <- result.try(dict.get(ledger.pairs, send.key_hash))
    let held = intro_seal.Held(current: pair, previous: None)
    intro_seal.open(ledger.suite, held, bytes)
  }

  // Every field must be the one that was committed.
  case fields {
    Ok(fields) ->
      secret.expose(fields.ticket) == send.ticket
      && fields.deadline.unix_seconds == send.deadline
      && fields.description == send.description
    Error(Nil) -> False
  }
}

/// Checks every pin that has changed against the request committed with it.
fn check_pins(ledger: Ledger, node: Node, before: Before) -> List(Violation) {
  let fresh =
    list.filter(node.intro.sends, fn(row) {
      !list.any(before.intro.sends, fn(old) { old.request == row.request })
    })

  let changed =
    list.flat_map(node.intro.pins, fn(pin) {
      let previous =
        list.find(before.intro.pins, fn(old) { old.name == pin.name })
      let request = list.find(fresh, fn(row) { row.name == pin.name })
      check_pin(ledger, node, pin, previous, request)
    })

  // No command deletes a pin.
  let gone =
    list.filter(before.intro.pins, fn(old) {
      !list.any(node.intro.pins, fn(pin) { pin.name == old.name })
    })
    |> list.map(fn(old) {
      oracle.Violation(
        "intro_pin",
        node.name <> " lost its pin for " <> old.name,
      )
    })

  list.append(changed, gone)
}

/// Checks one pin. `request` is the request to its name that was committed
/// in this step, if one was.
fn check_pin(
  ledger: Ledger,
  node: Node,
  pin: tables.IntroPin,
  previous: Result(tables.IntroPin, Nil),
  request: Result(IntroSend, Nil),
) -> List(Violation) {
  let label = node.name <> " pin for " <> pin.name

  // Only a new request can have used an identifier.
  let given = case request {
    Error(Nil) -> None
    Ok(row) ->
      option.to_result(row.description, Nil)
      |> result.try(question_of(ledger, _))
      |> result.map(fn(question) { question.given })
      |> result.unwrap(None)
  }

  // A pin that is the same must not have used up an identifier. A new one
  // needs a request, and a replaced one also needs its exact identifier.
  case previous, request {
    Ok(old), _ if old == pin ->
      claims(
        "intro_pin",
        label,
        list.key_filter(
          [
            #(given == None, "kept, but an identifier was accepted for it"),
          ],
          False,
        ),
      )

    Ok(_), Error(Nil) | Error(Nil), Error(Nil) -> [
      oracle.Violation("intro_pin", label <> " changed without a request"),
    ]

    Error(Nil), Ok(_) ->
      claims(
        "intro_pin",
        label,
        list.key_filter(
          [
            #(pin.revision == 1, "is new and not at revision 1"),
            #(pin.pinned_at == node.now, "has another date"),
            #(given == None, "is new, but an identifier was accepted for it"),
          ],
          False,
        ),
      )

    Ok(old), Ok(_) ->
      claims(
        "intro_pin",
        label,
        list.key_filter(
          [
            #(
              pin.revision == old.revision + 1,
              "skipped or repeated a revision",
            ),
            #(pin.pinned_at == node.now, "has another date"),
            #(pin.record != old.record, "was replaced by the same record"),
            #(
              given == Some(change_id(ledger.suite, old, pin)),
              "was replaced without this change's identifier",
            ),
          ],
          False,
        ),
      )
  }
}

/// The identifier of the change from one stored pin to another, worked out
/// from ADR-017's eight lines and not by the code that shows it. It is only
/// compared with what an operator gave, and never given to a daemon.
fn change_id(
  suite: Suite,
  old: tables.IntroPin,
  new: tables.IntroPin,
) -> String {
  let text =
    string.join(
      [
        "pin-change-v1",
        old.name,
        old.record,
        old.vouched_by,
        int.to_string(old.pinned_at),
        int.to_string(old.revision),
        new.record,
        new.vouched_by,
      ],
      "\n",
    )

  suite.sha256(<<text:utf8>>) |> bit_array.base16_encode |> string.lowercase
}

// --------------------------------------------------- the named party's side

/// Compares a daemon's received requests with the last reading.
fn observe_requests(ledger: Ledger, node: Node, before: Before) -> Found {
  let known = before.intro.requests
  let #(ledger, changed) =
    each(ledger, node.intro.requests, fn(ledger, row) {
      case list.find(known, fn(old) { old.request == row.request }) {
        Error(Nil) -> new_request(ledger, node, before, row)
        Ok(old) if old == row -> #(ledger, [])
        Ok(old) -> changed_request(ledger, node, before, old, row)
      }
    })

  // A row leaves only when no copy of it can be accepted any more, and the
  // floor then refuses one whatever the clock does. One sweep can expire a
  // pending request and delete it, so only an approved one is too early.
  let gone =
    list.filter(known, fn(old) {
      !list.any(node.intro.requests, fn(row) { row.request == old.request })
    })
    |> list.flat_map(fn(old) {
      claims(
        "intro_ended",
        request_label(node, old),
        list.key_filter(
          [
            #(old.state != "approved", "deleted while approved"),
            #(old.keep_until < node.now, "deleted while a copy could arrive"),
            #(node.intro.floor >= old.keep_until, "deleted without the floor"),
          ],
          False,
        ),
      )
    })

  // A pending request that is gone expired in the same sweep.
  let ledger =
    list.filter(known, fn(old) {
      old.state == "pending"
      && !list.any(node.intro.requests, fn(row) { row.request == old.request })
    })
    |> list.fold(ledger, fn(acc, _) {
      mark(acc, "request pending>expired and deleted")
    })

  let floor =
    claims(
      "intro_ended",
      node.name,
      list.key_filter(
        [
          #(node.intro.floor >= before.intro.floor, "lowered its floor"),
        ],
        False,
      ),
    )

  #(ledger, list.flatten([changed, gone, floor]))
}

/// A received request as a detail names it.
fn request_label(node: Node, row: IntroRequest) -> String {
  node.name <> " received " <> oracle.short(row.request)
}

/// The request whose ticket has this locator.
fn by_locator(ledger: Ledger, locator: BitArray) -> Result(Send, Nil) {
  dict.values(ledger.sends)
  |> list.find(fn(send) { send.locator == locator })
}

/// The contact name a request gets when nobody chooses one.
fn generated_name(row: IntroRequest) -> String {
  "intro-" <> oracle.short(row.request)
}

/// Checks a request in the step that stored it.
fn new_request(
  ledger: Ledger,
  node: Node,
  before: Before,
  row: IntroRequest,
) -> Found {
  let label = request_label(node, row)

  // Nothing but a request that some daemon sent can open.
  case by_locator(ledger, row.locator) {
    Error(Nil) -> #(ledger, [
      oracle.Violation("intro_received", label <> " is nobody's request"),
    ])

    Ok(send) -> {
      let name =
        list.find(node.intro.names, fn(name) {
          name.queue == row.queue && name.state == "live"
        })

      let received =
        claims(
          "intro_received",
          label,
          list.key_filter(
            [
              #(send.received == NotYet, "was stored twice"),
              #(send.node != node.name, "came from itself"),
              #(send.appends > 0, "was never appended"),
              #(row.queue == send.queue, "came to another queue"),
              #(result.is_ok(name), "came to a name not in use"),
              #(row.ticket == Some(send.ticket), "has another ticket"),
              #(row.deadline == send.deadline, "has another deadline"),
              #(
                row.description == Some(send.description),
                "has another description",
              ),
              #(
                timing(row.deadline, node.now, before.intro.floor) == InTime,
                "was stored out of time",
              ),
            ],
            False,
          ),
        )

      let ledger = put(ledger, Send(..send, received: Yes))

      // A name that is gone was reported above, and is treated as staffed.
      let staffed = case name {
        Ok(tables.IntroName(approval: "auto", ..)) -> seed.Unstaffed
        Ok(_) | Error(Nil) -> seed.Staffed
      }

      // Only an unstaffed name may store a request as approved, and only its
      // limit may keep one waiting.
      let #(ledger, approved) = case row.state, staffed {
        "approved", seed.Unstaffed -> spend_approval(ledger, node, row)
        "pending", seed.Unstaffed -> unspent_approval(ledger, node, row)
        "pending", seed.Staffed -> #(ledger, [])
        state, _ -> #(ledger, [
          oracle.Violation(
            "intro_approved",
            label <> " was stored as " <> state,
          ),
        ])
      }

      #(
        mark(ledger, "request stored " <> row.state),
        list.flatten([received, approved, check_kept(node, row)]),
      )
    }
  }
}

/// Where a deadline stands against one daemon's clock and floor.
type Timing {
  InTime

  /// It has passed, or the floor covers it.
  Late

  /// It is further ahead than a request may ask for.
  Early
}

/// Judges a deadline by the limits alone.
fn timing(deadline: Int, now: Int, floor: Int) -> Timing {
  let latest =
    now + limits.invitation_window_seconds + limits.retention_slack_seconds

  // The past and the floor come first, because a late deadline is never early
  // as well.
  case deadline < now || deadline <= floor, deadline > latest {
    True, _ -> Late
    False, True -> Early
    False, False -> InTime
  }
}

/// Where an unstaffed queue's approval window stands at `now`: its start
/// and how many approvals it has given. One that is over starts again.
fn window(ledger: Ledger, queue: BitArray, now: Int) -> #(Int, Int) {
  let #(since, used) = dict.get(ledger.windows, queue) |> result.unwrap(#(0, 0))

  // A clock that was set back does not end a window.
  case now - since >= limits.auto_approval_seconds {
    True -> #(now, 0)
    False -> #(since, used)
  }
}

/// Counts an automatic approval, and checks its choices and its limit.
fn spend_approval(ledger: Ledger, node: Node, row: IntroRequest) -> Found {
  let #(since, used) = window(ledger, row.queue, node.now)
  let windows = dict.insert(ledger.windows, row.queue, #(since, used + 1))

  #(
    Ledger(..ledger, windows:),
    claims(
      "intro_approved",
      request_label(node, row),
      list.key_filter(
        [
          #(used < limits.max_auto_approvals, "is past the automatic limit"),
          #(
            row.contact_description == Some(generated_name(row)),
            "was given another name",
          ),
          #(
            row.budget == Some(limits.auto_approval_budget),
            "was given another budget",
          ),
        ],
        False,
      ),
    ),
  )
}

/// Checks that an unstaffed name left a request pending only because its
/// limit is spent.
fn unspent_approval(ledger: Ledger, node: Node, row: IntroRequest) -> Found {
  let #(_, used) = window(ledger, row.queue, node.now)

  #(
    ledger,
    claims(
      "intro_approved",
      request_label(node, row),
      list.key_filter(
        [
          #(
            used >= limits.max_auto_approvals,
            "waits though approvals are left",
          ),
        ],
        False,
      ),
    ),
  )
}

/// Checks a received request whose row has changed.
fn changed_request(
  ledger: Ledger,
  node: Node,
  before: Before,
  old: IntroRequest,
  row: IntroRequest,
) -> Found {
  let label = request_label(node, row)

  // A request that was never filed was reported when it was stored.
  case by_locator(ledger, row.locator) {
    Error(Nil) -> #(ledger, [])

    Ok(send) -> {
      let fixed =
        claims(
          "intro_ended",
          label,
          list.key_filter(
            [
              #(
                row.locator == old.locator
                  && row.queue == old.queue
                  && row.deadline == old.deadline
                  && row.keep_until >= old.keep_until,
                "changed a field that is fixed",
              ),
            ],
            False,
          ),
        )

      // The choices are committed with the approval and never after it.
      let chosen = case old.state {
        "approved" | "redeemed" | "failed" ->
          claims(
            "intro_approved",
            label,
            list.key_filter(
              [
                #(
                  row.contact_description == old.contact_description
                    && row.budget == old.budget,
                  "changed its choices after the approval",
                ),
              ],
              False,
            ),
          )
        _ -> []
      }

      // Each move needs evidence of its own, and any other move is wrong.
      let #(ledger, moved) = case old.state, row.state {
        same, next if same == next -> #(ledger, [])
        "pending", "approved" -> #(
          ledger,
          check_approval(ledger, node, send, row),
        )
        "pending", "declined" -> #(ledger, check_decline(ledger, node, row))
        "pending", "expired" | "approved", "failed" -> #(
          ledger,
          claims(
            "intro_ended",
            label,
            list.key_filter(
              [
                #(
                  node.now > send.deadline,
                  "is " <> row.state <> " before its deadline passed",
                ),
              ],
              False,
            ),
          ),
        )

        "approved", "redeemed" -> #(
          put(ledger, Send(..send, redeemed: row.contact)),
          check_redemption(node, before, send, row),
        )

        from, to -> #(ledger, [
          oracle.Violation(
            "intro_ended",
            label <> " went from " <> from <> " to " <> to,
          ),
        ])
      }

      #(
        mark_move(ledger, "request", old.state, row.state),
        list.flatten([fixed, chosen, moved, check_kept(node, row)]),
      )
    }
  }
}

/// An approval that an operator made: the operator chose to make it, in
/// time, and its name and budget are what the operator gave or the
/// defaults.
fn check_approval(
  ledger: Ledger,
  node: Node,
  send: Send,
  row: IntroRequest,
) -> List(Violation) {
  // Only a name that came with an approval of this request is the
  // operator's.
  let names =
    list.filter_map(ledger.choices, fn(choice) {
      case
        choice.node == node.name && choice.request == row.request,
        choice.decision
      {
        True, seed.ApproveNamed | True, seed.ApproveUnnamed ->
          Ok(option.lazy_unwrap(choice.name, fn() { generated_name(row) }))
        True, seed.Refusal | False, _ -> Error(Nil)
      }
    })

  let name = option.unwrap(row.contact_description, "")
  claims(
    "intro_approved",
    request_label(node, row),
    list.key_filter(
      [
        #(names != [], "was approved by nobody"),
        #(list.contains(names, name), "was given a name nobody chose"),
        #(<<name:utf8>> != send.description, "was given its requester's name"),
        #(row.budget == Some(ledger.budget), "was given another budget"),
        #(node.now <= send.deadline, "was approved after its deadline"),
      ],
      False,
    ),
  )
}

/// A decline that its operator chose, or that came with the name's removal.
fn check_decline(
  ledger: Ledger,
  node: Node,
  row: IntroRequest,
) -> List(Violation) {
  let refused =
    list.any(ledger.choices, fn(choice) {
      choice.node == node.name
      && choice.request == row.request
      && choice.decision == seed.Refusal
    })
  let live =
    list.any(node.intro.names, fn(name) {
      name.queue == row.queue && name.state == "live"
    })

  claims(
    "intro_ended",
    request_label(node, row),
    list.key_filter(
      [
        #(refused || !live, "was declined by nobody"),
      ],
      False,
    ),
  )
}

/// A redemption and its one contact are in the same step, in time, with the
/// approved name.
fn check_redemption(
  node: Node,
  before: Before,
  send: Send,
  row: IntroRequest,
) -> List(Violation) {
  let from_it = fn(found: tables.Relationship) {
    found.invitation == Some(send.invitation)
  }
  let contacts = list.filter(node.rows, from_it)
  let named =
    list.any(contacts, fn(found) {
      Some(found.contact) == row.contact
      && Some(found.description) == row.contact_description
    })

  claims(
    "intro_redeemed",
    request_label(node, row),
    list.key_filter(
      [
        #(named, "has no contact, or one with another name"),
        #(
          !list.any(before.contacts, from_it),
          "had its contact before this step",
        ),
        #(node.now <= send.deadline, "was redeemed after its deadline"),
      ],
      False,
    ),
  )
}

/// A received row holds only what its state still needs.
fn check_kept(node: Node, row: IntroRequest) -> List(Violation) {
  let open = row.state == "pending" || row.state == "approved"

  claims(
    "intro_kept",
    request_label(node, row) <> " in " <> row.state,
    list.key_filter(
      [
        #({ row.ticket != None } == open, "has the wrong ticket column"),
        #(
          { row.description != None } == open,
          "has the wrong description column",
        ),
        #(
          { row.contact != None } == { row.state == "redeemed" },
          "has the wrong contact column",
        ),
      ],
      False,
    ),
  )
}

/// Each request makes at most one contact on each side. On the named
/// party's side, it is the one that the redemption recorded.
fn check_contacts(ledger: Ledger, node: Node) -> List(Violation) {
  dict.values(ledger.sends)
  |> list.flat_map(fn(send) {
    let label = node.name <> " for request " <> oracle.short(send.request)

    // A contact is found by the request's inbox on its own side, and by its
    // invitation on the other.
    case send.node == node.name {
      True -> {
        let mine =
          list.filter(node.rows, fn(row) { row.inbox_queue == send.inbox })
        claims(
          "intro_connected",
          label,
          list.key_filter(
            [
              #(list.drop(mine, 1) == [], "has two contacts"),
            ],
            False,
          ),
        )
      }

      False -> {
        let theirs =
          list.filter(node.rows, fn(row) {
            row.invitation == Some(send.invitation)
          })
        claims(
          "intro_redeemed",
          label,
          list.key_filter(
            [
              #(list.drop(theirs, 1) == [], "has two contacts"),
              #(
                list.all(theirs, fn(row) { Some(row.contact) == send.redeemed }),
                "has a contact that no redemption made",
              ),
            ],
            False,
          ),
        )
      }
    }
  })
}

// ---------------------------------------------------------------- the wire

/// Checks a request as a daemon writes it, against what the daemon has
/// committed and its clock. `corrupted` holds the envelopes that were in a
/// fetch the runner lied about.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.written(ledger, "b", pid, request, intro, now, corrupted)
/// // -> #(ledger, [])
/// ```
pub fn written(
  ledger: Ledger,
  node: String,
  sender: Pid,
  request: Request,
  intro: Intro,
  now: Int,
  corrupted: Set(BitArray),
) -> Found {
  // Only the calls that a request is made of have checks here.
  case request {
    protocol.PutBlob(queue:, blob:, retention_deadline:, sealed:, ..) ->
      case by_locator(ledger, id.to_bytes(blob)) {
        Ok(send) ->
          storing(
            ledger,
            node,
            send,
            intro,
            now,
            id.to_bytes(queue),
            retention_deadline.unix_seconds,
            sealed,
          )

        // Another kind of ticket has a blob of its own.
        Error(Nil) -> #(ledger, [])
      }

    protocol.GetBlob(blob:, ..) ->
      case by_locator(ledger, id.to_bytes(blob)) {
        Ok(send) -> fetching(ledger, node, send, intro)
        Error(Nil) -> #(ledger, [])
      }

    protocol.GetIntroKey(queue:) ->
      key_asked(ledger, node, sender, id.to_bytes(queue), intro, now)

    protocol.IntroAppend(queue:, request:, retention_deadline:, admission:) ->
      posting(
        ledger,
        node,
        sender,
        intro,
        now,
        id.to_bytes(queue),
        request,
        retention_deadline.unix_seconds,
        admission,
      )

    protocol.Ack(queue:, envelopes:, ..) -> {
      let queue = id.to_bytes(queue)
      let name = list.find(intro.names, fn(name) { name.queue == queue })

      // Only an intro queue's acknowledgements are about requests.
      case name {
        Error(Nil) -> #(ledger, [])
        Ok(name) ->
          each(ledger, envelopes, fn(ledger, envelope) {
            let envelope = id.to_bytes(envelope)
            acking(ledger, node, name, envelope, intro, now, corrupted)
          })
      }
    }

    protocol.CreateQueue(..)
    | protocol.Append(..)
    | protocol.Fetch(..)
    | protocol.DeleteQueue(..)
    | protocol.OpenRendezvous(..)
    | protocol.ClaimRendezvous(..)
    | protocol.RendezvousSend(..)
    | protocol.RendezvousFetch(..)
    | protocol.CloseRendezvous(..)
    | protocol.CreateIntroQueue(..)
    | protocol.PutIntroKey(..) -> #(ledger, [])
  }
}

/// The committed row of a request.
fn row_of(intro: Intro, send: Send) -> Result(IntroSend, Nil) {
  list.find(intro.sends, fn(row) { row.request == send.request })
}

/// Checks the storing of a request's invitation.
fn storing(
  ledger: Ledger,
  node: String,
  send: Send,
  intro: Intro,
  now: Int,
  queue: BitArray,
  retention: Int,
  sealed: BitArray,
) -> Found {
  let state = row_of(intro, send) |> result.map(fn(row) { row.state })
  let first = option.unwrap(send.blob, sealed)
  let label = node <> " storing for " <> oracle.short(send.request)

  #(
    put(mark(ledger, "wire storing"), Send(..send, blob: Some(first))),
    claims(
      "intro_calls",
      label,
      list.key_filter(
        [
          #(node == send.node, "is not the requester"),
          #(state == Ok("preparing"), "is not preparing"),
          #(queue == send.inbox, "names another queue"),
          #(retention == send.deadline, "asks for another retention"),
          #(sealed == first, "stores other bytes"),
          #(now < send.deadline, "is at or after the deadline"),
        ],
        False,
      ),
    ),
  )
}

/// Checks the fetch of a request's invitation: the request is approved in
/// the store when the fetch is written.
fn fetching(ledger: Ledger, node: String, send: Send, intro: Intro) -> Found {
  let state =
    list.find(intro.requests, fn(row) { row.locator == send.locator })
    |> result.map(fn(row) { row.state })
  let label = node <> " fetching for " <> oracle.short(send.request)

  #(
    mark(ledger, "wire blob_fetch"),
    claims(
      "intro_fetch",
      label,
      list.key_filter(
        [
          #(state == Ok("approved"), "is not approved"),
        ],
        False,
      ),
    ),
  )
}

/// Checks a question about a queue's keys. An attempt that has appended
/// asks in order to pay, so its next hashing begins a proof.
fn key_asked(
  ledger: Ledger,
  node: String,
  sender: Pid,
  queue: BitArray,
  intro: Intro,
  now: Int,
) -> Found {
  let wanted =
    list.any(intro.sends, fn(row) {
      list.contains(running_states, row.state)
      && now < row.deadline
      && case dict.get(ledger.sends, row.request) {
        Ok(send) -> send.queue == queue
        Error(Nil) -> False
      }
    })

  // Only an attempt that has appended asks in order to pay.
  let workers = case dict.get(ledger.workers, sender) {
    Ok(worker) ->
      dict.insert(
        ledger.workers,
        sender,
        Worker(..worker, work: AskedForOffers),
      )
    Error(Nil) -> ledger.workers
  }

  #(
    mark(Ledger(..ledger, workers:), "wire key_fetch"),
    claims(
      "intro_calls",
      node <> " asking " <> oracle.short(queue),
      list.key_filter(
        [
          #(wanted, "has no running request to it"),
        ],
        False,
      ),
    ),
  )
}

/// Checks an append, and files whose attempt is making it.
fn posting(
  ledger: Ledger,
  node: String,
  sender: Pid,
  intro: Intro,
  now: Int,
  queue: BitArray,
  bytes: BitArray,
  retention: Int,
  admission: protocol.Admission,
) -> Found {
  let label = node <> " appending to " <> oracle.short(queue)
  let sent =
    dict.values(ledger.sends)
    |> list.find(fn(send) { send.sealed == Some(bytes) })

  // Bytes that nobody sealed cannot belong to a request.
  case sent {
    Error(Nil) -> #(ledger, [
      oracle.Violation("intro_append", label <> " bytes nobody sealed"),
    ])

    Ok(send) -> {
      let row = row_of(intro, send)
      let whole = send.deadline
      let shorter = send.deadline - limits.retention_slack_seconds
      let found =
        claims(
          "intro_append",
          label,
          list.key_filter(
            [
              #(node == send.node, "is not the requester"),
              #(queue == send.queue, "is not the record's queue"),
              #(
                result.map(row, fn(row) { row.state }) == Ok("sending"),
                "has not committed that it is sending",
              ),
              #(now < send.deadline, "is at or after the deadline"),
              #(
                retention == whole || retention == shorter,
                "asks for an unsafe retention",
              ),
              #(retention > now, "asks for a retention that has passed"),
            ],
            False,
          ),
        )

      // The first append has no postage, and later ones may.
      let paid = case admission {
        protocol.ProofOfWork(nonce: <<0:64>>) -> "unpaid"
        protocol.ProofOfWork(_) | protocol.UnknownAdmission -> "paid"
      }

      // Both retentions must be seen for the coverage to count.
      let kept = case retention == whole {
        True -> "whole"
        False -> "shorter"
      }

      let worker = Worker(request: send.request, work: Posted)
      let ledger =
        Ledger(..ledger, workers: dict.insert(ledger.workers, sender, worker))
        |> put(Send(..send, appends: send.appends + 1))
        |> mark("wire posting " <> paid)
        |> mark("wire posting " <> kept)

      #(ledger, found)
    }
  }
}

/// Checks the acknowledgement of one request. An identifier that no request
/// has was changed on its way here.
fn acking(
  ledger: Ledger,
  node: String,
  name: tables.IntroName,
  envelope: BitArray,
  intro: Intro,
  now: Int,
  corrupted: Set(BitArray),
) -> Found {
  let sent =
    dict.values(ledger.sends)
    |> list.find(fn(send) { send.envelope == Some(envelope) })

  // An unknown identifier was changed in a fetch that the runner lied about.
  case sent {
    Error(Nil) -> #(mark(ledger, "ack unknown"), [])

    Ok(send) -> {
      let stored =
        list.any(intro.requests, fn(row) { row.locator == send.locator })

      // Each reason that leaves it unstored is worked out here, from the
      // same clock, floor and keys that the daemon had.
      let reason = case
        set.contains(corrupted, envelope),
        timing(send.deadline, now, intro.floor),
        holds_key(ledger, name, send.key_hash)
      {
        True, _, _ -> InTransit
        False, Early, _ -> TooEarly
        False, Late, _ -> TooLate
        False, InTime, False -> NoKey
        False, InTime, True -> NotLost
      }

      // A request that was not stored must have a reason.
      case stored, reason {
        True, _ -> #(mark(ledger, "ack stored"), [])

        False, NotLost -> #(ledger, [
          oracle.Violation(
            "intro_acked",
            node
              <> " acknowledged "
              <> oracle.short(envelope)
              <> " before storing it",
          ),
        ])

        False, InTransit | False, TooEarly | False, TooLate | False, NoKey -> #(
          ledger
            |> put(Send(..send, loss: reason))
            |> mark("ack unstored " <> string.inspect(reason)),
          [],
        )
      }
    }
  }
}

/// Follows a parcel to the solver. The first one after an attempt asked for
/// offers begins a proof. That proof must already be in the request's
/// count, which `intro` holds as committed.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.solving(ledger, "b", pid, intro)
/// // -> #(ledger, [])
/// ```
pub fn solving(
  ledger: Ledger,
  node: String,
  sender: Pid,
  intro: Intro,
) -> Found {
  let found = {
    use worker <- result.try(dict.get(ledger.workers, sender))
    use send <- result.map(dict.get(ledger.sends, worker.request))
    #(worker, send)
  }

  // A proof starts once for each time that an attempt asked for offers.
  case found {
    Error(Nil) -> #(ledger, [
      oracle.Violation("intro_proofs", node <> " hashes for no request"),
    ])

    Ok(#(Worker(work: Hashing, ..), _)) -> #(mark(ledger, "proof goes on"), [])

    // An attempt that never asked for offers has no challenge, so this is
    // a second proof.
    Ok(#(Worker(work: Posted, ..), send))
    | Ok(#(Worker(work: AskedForOffers, ..), send)) -> {
      let started = send.proofs + 1
      let counted =
        row_of(intro, send)
        |> result.map(fn(row) { row.proofs })
        |> result.unwrap(0)
      let worker = Worker(request: send.request, work: Hashing)

      let ledger =
        Ledger(..ledger, workers: dict.insert(ledger.workers, sender, worker))
        |> put(Send(..send, proofs: started))
        |> mark("proof started")

      #(
        ledger,
        claims(
          "intro_proofs",
          node <> " request " <> oracle.short(send.request),
          list.key_filter(
            [
              #(counted >= started, "started a proof it had not counted"),
              #(
                started <= limits.max_intro_proofs,
                "started more proofs than it may",
              ),
            ],
            False,
          ),
        ),
      )
    }
  }
}

/// Follows an answer that reached a live reader as the mailbox gave it. A
/// receipt that matches its append in every field lets the request be
/// delivered.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.delivered(ledger, request, response)
/// ```
pub fn delivered(
  ledger: Ledger,
  request: Request,
  response: Response,
) -> Ledger {
  // Only a receipt can settle an append.
  case request, response {
    protocol.IntroAppend(queue:, request:, ..), protocol.Appended(receipt:) -> {
      let digest = ledger.suite.sha256(request)
      let sent =
        dict.values(ledger.sends)
        |> list.find(fn(send) { send.sealed == Some(request) })

      // A receipt belongs to the request with exactly these bytes.
      case sent {
        Ok(send) -> {
          let offered = [
            time.Instant(send.deadline),
            time.Instant(send.deadline - limits.retention_slack_seconds),
          ]
          let matches =
            receipt.queue == queue
            && receipt.digest == digest
            && Ok(receipt.envelope) == intro_pow.envelope_id(digest)
            && list.contains(offered, receipt.retention_deadline)

          // A receipt that does not match says nothing about this request.
          case matches {
            True ->
              put(mark(ledger, "receipt reached"), Send(..send, receipt: Yes))
            False -> ledger
          }
        }

        Error(Nil) -> ledger
      }
    }

    _, _ -> ledger
  }
}

// ---------------------------------------------------------------- liveness

/// What the runner knows at the end that the databases do not say.
pub type Ending {
  Ending(
    /// The true time.
    now: Int,
    /// The requests the mailbox admitted in the last hour.
    admissions: List(tables.Admission),
    /// What the runner told lies about.
    facts: oracle.Facts,
  )
}

/// What the liveness checks say of one request.
type Verdict {
  /// It is where it should be, or it is not due.
  Fine

  /// It is not, and nothing explains it.
  Broken(check: String, detail: String)

  /// It is not, and this excuse is why.
  Excused(name: String, detail: String)
}

/// Every liveness check, after the heal.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.liveness(ledger, view, ending)
/// // -> #([], [])
/// ```
pub fn liveness(
  ledger: Ledger,
  view: View,
  ending: Ending,
) -> #(List(Violation), List(Excuse)) {
  let verdicts =
    dict.values(ledger.sends)
    |> list.sort(fn(x, y) { bit_array.compare(x.request, y.request) })
    |> list.map(fn(send) { judge(ledger, view, ending, send) })

  let #(violations, excuses) =
    list.fold(verdicts, #([], []), fn(acc, verdict) {
      case verdict {
        Fine -> acc
        Broken(check:, detail:) -> #(
          [oracle.Violation(check, detail), ..acc.0],
          acc.1,
        )
        Excused(name:, detail:) -> #(acc.0, [
          oracle.Excuse(name, detail),
          ..acc.1
        ])
      }
    })

  let settled = list.flat_map([view.a, view.b], check_settled)
  #(list.append(violations, settled), excuses)
}

/// The mailbox has confirmed the last change of every name.
fn check_settled(node: Node) -> List(Violation) {
  list.flat_map(node.intro.names, fn(name) {
    claims(
      "intro_settled",
      node.name <> " name " <> name.name,
      list.key_filter(
        [
          #(name.settled == name.revision, "is owed to its mailbox"),
        ],
        False,
      ),
    )
  })
}

/// The daemon that a request was sent from.
fn requester(view: View, send: Send) -> Node {
  case send.node == view.a.name {
    True -> view.a
    False -> view.b
  }
}

/// Whether a request is held to its whole course, only to its end, or, with
/// little time left, to nothing.
type Duty {
  /// Its deadline passed long enough ago for it to have ended.
  MustEnd

  /// It had time, a name, a key and room.
  MustFinish

  /// Something it needs is not there, or there is too little time.
  NoDuty
}

/// What a request is held to. `duties` counts the same thing for the
/// coverage.
fn duty(ledger: Ledger, view: View, ending: Ending, send: Send) -> Duty {
  let named = other_node(view, requester(view, send))
  let name =
    list.find(named.intro.names, fn(name) {
      name.queue == send.queue && name.state == "live"
    })

  // A name that is gone serves no key.
  let served = case name {
    Ok(name) -> holds_key(ledger, name, send.key_hash)
    Error(Nil) -> False
  }

  // A request that was admitted has its place whatever the hour holds.
  let mine = list.filter(ending.admissions, fn(one) { one.queue == send.queue })
  let room =
    list.length(mine) < limits.max_intro_appends_per_hour
    || list.any(mine, fn(one) { Some(one.envelope) == send.envelope })

  // A deadline that passed long ago decides first. Then both the time and the
  // name must be there.
  case
    send.deadline + ending_seconds < ending.now,
    send.deadline - ending.now >= margin_seconds,
    served && room
  {
    True, _, _ -> MustEnd
    False, True, True -> MustFinish
    False, True, False | False, False, _ -> NoDuty
  }
}

/// Counts what each request of a finished run was held to.
///
/// ## Examples
///
/// ```gleam
/// intro_ledger.duties(ledger, view, ending)
/// ```
pub fn duties(ledger: Ledger, view: View, ending: Ending) -> Ledger {
  list.fold(dict.values(ledger.sends), ledger, fn(acc, send) {
    mark(acc, case duty(ledger, view, ending, send) {
      MustEnd -> "duty end"
      MustFinish -> "duty finish"
      NoDuty -> "duty none"
    })
  })
}

/// Judges one request by what it is held to.
fn judge(ledger: Ledger, view: View, ending: Ending, send: Send) -> Verdict {
  let mine = requester(view, send)
  let theirs = other_node(view, mine)
  let row = row_of(mine.intro, send)
  let received =
    list.find(theirs.intro.requests, fn(found) { found.locator == send.locator })

  // A request with no duty can be in any state.
  case duty(ledger, view, ending, send) {
    NoDuty -> Fine
    MustEnd -> judge_end(send, row, received)
    MustFinish -> judge_course(ledger, view, ending, send, row, received)
  }
}

/// A request as a verdict names it.
fn course_label(send: Send) -> String {
  send.node <> " request " <> oracle.short(send.request)
}

/// Both sides of a request whose deadline has passed have ended it. A row
/// that is gone has ended too.
fn judge_end(
  send: Send,
  row: Result(IntroSend, Nil),
  received: Result(IntroRequest, Nil),
) -> Verdict {
  let sent_state = result.map(row, fn(row) { row.state }) |> result.unwrap("")
  let held_state =
    result.map(received, fn(row) { row.state }) |> result.unwrap("")

  // The requester's side is looked at first.
  case
    list.contains(running_states, sent_state),
    list.contains(["pending", "approved"], held_state)
  {
    True, _ ->
      Broken("intro_over", course_label(send) <> " is still " <> sent_state)
    False, True ->
      Broken("intro_over", course_label(send) <> " is held " <> held_state)
    False, False -> Fine
  }
}

/// Follows a due request from its requester to its contact, and stops at
/// the first thing that is missing.
fn judge_course(
  ledger: Ledger,
  view: View,
  ending: Ending,
  send: Send,
  row: Result(IntroSend, Nil),
  received: Result(IntroRequest, Nil),
) -> Verdict {
  let label = course_label(send)

  // A due request's row is never deleted, because it is never a week old.
  case row {
    Error(Nil) -> Broken("intro_delivered", label <> " has no row")

    Ok(row) ->
      case row.state {
        "delivered" | "connected" ->
          judge_arrival(view, ending, send, row, received)

        // A request with all its proofs counted can send only what it has
        // already. It is excused only if a lie about postage was told to
        // this daemon.
        "sending" if row.proofs >= limits.max_intro_proofs ->
          case set.contains(ledger.postage_lies, send.node) {
            True -> Excused("intro_proofs_spent", label)
            False ->
              Broken("intro_delivered", label <> " spent its proofs unlied")
          }

        "sending" if row.trouble == Some("deadline_refused") -> {
          let shorter = send.deadline - limits.retention_slack_seconds

          // This is the exact limit the mailbox compares the deadline with.
          case shorter > ending.now + limits.invitation_window_seconds {
            True -> Excused("intro_too_far", label)
            False -> Broken("intro_delivered", label <> " was refused in time")
          }
        }

        state ->
          Broken(
            "intro_delivered",
            label
              <> " is "
              <> state
              <> " with "
              <> option.unwrap(row.trouble, "no trouble"),
          )
      }
  }
}

/// The named party holds a delivered request, and has taken it as far as
/// its operator decided.
fn judge_arrival(
  view: View,
  ending: Ending,
  send: Send,
  row: IntroSend,
  received: Result(IntroRequest, Nil),
) -> Verdict {
  let label = course_label(send)

  // A request that never arrived needs the reason it was lost. One that did
  // is judged by both states.
  case received, send.loss {
    Error(Nil), TooEarly -> Excused("intro_untimely", label)
    Error(Nil), InTransit -> Excused("corrupted_fetch", label)
    Error(Nil), NotLost | Error(Nil), TooLate | Error(Nil), NoKey ->
      Broken("intro_arrived", label <> " is delivered and not held")

    Ok(held), _ ->
      case held.state, row.state, row.contact {
        // An operator's decision is nobody's duty, and a refusal is final.
        "pending", "delivered", _ | "declined", "delivered", _ -> Fine

        "redeemed", "connected", Some(contact) ->
          judge_pair(view, send, contact)

        "redeemed", "delivered", _ ->
          judge_hello(view, ending, send, label <> " never heard its Hello")

        state, sent, _ ->
          Broken(
            "intro_finished",
            label <> " is " <> state <> " there and " <> sent <> " here",
          )
      }
  }
}

/// The two contacts of a finished request are each other's. A closed one
/// has no session left to compare.
fn judge_pair(view: View, send: Send, contact: BitArray) -> Verdict {
  let mine = requester(view, send)
  let theirs = other_node(view, mine)
  let paired = oracle.peer_of(mine, contact, theirs)

  // A contact closed on either side has nothing left to compare.
  case
    oracle.either_closed(mine, contact, theirs)
    || list.any(theirs.rows, fn(row) {
      Some(row.contact) == send.redeemed && row.phase == "closed"
    }),
    paired == send.redeemed
  {
    True, _ | False, True -> Fine
    False, False ->
      Broken(
        "intro_finished",
        course_label(send) <> " is paired with another contact",
      )
  }
}

/// A `Hello` that never arrived was corrupted in a fetch, or its append
/// failed on a lie.
fn judge_hello(
  view: View,
  ending: Ending,
  send: Send,
  detail: String,
) -> Verdict {
  let theirs = other_node(view, requester(view, send))
  let hellos =
    list.filter(theirs.outbox, fn(row) { Some(row.contact) == send.redeemed })
  let corrupted =
    list.any(hellos, fn(row) {
      set.contains(ending.facts.corrupted, row.envelope)
    })
  let lied =
    list.any(hellos, fn(row) {
      row.status == "failed"
      && set.contains(ending.facts.lied_appends, #(theirs.name, row.envelope))
    })

  // Each excuse is about this contact's own envelopes.
  case corrupted, lied {
    True, _ -> Excused("corrupted_fetch", detail)
    False, True -> Excused("lied_append", detail)
    False, False -> Broken("intro_finished", detail)
  }
}

// ----------------------------------------------------------------- helpers

/// Replaces a request.
fn put(ledger: Ledger, send: Send) -> Ledger {
  Ledger(..ledger, sends: dict.insert(ledger.sends, send.request, send))
}

/// Runs one check after another, and keeps everything they find.
fn each(
  ledger: Ledger,
  items: List(item),
  check: fn(Ledger, item) -> Found,
) -> Found {
  list.fold(items, #(ledger, []), fn(acc, item) {
    let #(ledger, found) = check(acc.0, item)
    #(ledger, list.append(acc.1, found))
  })
}

/// A violation of `check` for each of these false claims. Each call pairs
/// its claims with whether they hold, and keeps the text of those that do
/// not (`list.key_filter` with `False`).
fn claims(
  check: String,
  label: String,
  broken: List(String),
) -> List(Violation) {
  list.map(broken, fn(claim) { oracle.Violation(check, label <> " " <> claim) })
}
