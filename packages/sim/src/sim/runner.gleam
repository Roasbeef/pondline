//// The runner: owns the event loop of a whole simulated world and plays
//// one seed through it.
////
//// Two real daemon trees and one real mailbox tree run as ordinary BEAM
//// processes. Every way they touch each other or the outside world is a
//// seam (`sim/world`), and every seam parks what happened with the runner
//// instead of letting it happen. The runner then releases one parked event
//// at a time, waits until the VM is quiescent (nothing but the runner is
//// runnable, dirty schedulers included), drains what that release caused
//// into the parked set, and chooses the next event with the run's seeded
//// generator. Time moves only when the runner says so.
////
//// ## What is parked, and what is ordered by quiescence
////
//// Parked, and released in an order the seed chooses:
////
//// - every cross-actor `tell` and `ask` in both daemons and the mailbox
////   (the interceptors); one sender's parcels are released in the order it
////   sent them, because a schedule that reorders them is one production
////   cannot have (the long poll's register-then-look depends on it);
//// - every timer arming of every weft actor, state machine and run, the
////   long poll's deadline, `api.invite`'s poll sleep, and each simulated
////   connection reader's deadline (the wheel);
//// - every request a daemon writes and every response the mailbox gives.
////
//// Not parked, and ordered only by quiescence: ask replies, a process's
//// sends to itself, weft-internal wake-ups and run outcomes once their
//// timer fired, the events registry's fan-out, the notifier's wake-ups to
//// waiting long polls, and supervisor traffic. Each of these is caused by
//// exactly one released event, so it runs to completion inside that step.
////
//// ## Choosing
////
//// The ready set is the head of each sender's parcel queue, every timer
//// already due, every parked request and every parked response. Each has a
//// key that does not depend on which process the BEAM ran first: the
//// sender's role (a daemon's actor name, `op<n>` for an operator op,
//// `req<n>` for a mailbox request), the target, the label and a per-role
//// sequence number; a timer's deadline; a request's node and content. The
//// set is sorted by key and one is picked by the generator. With the
//// network-delay class on, a quarter of the choices hold the network back,
//// so a timer can fire while a request or response is in flight.
////
//// When nothing is ready, virtual time jumps to the earliest timer, if the
//// current op allows time to move that far.
////
//// ## Flow
////
//// 1. `run` decodes the seed, calls `setup`, runs every op through `apply`,
////    then `heal`, the liveness check and `teardown`.
//// 2. `apply` arms a fault, moves the world, or spawns the op's process,
////    then `pump`s until nothing is ready at the current instant.
//// 3. `pump` repeats `settle` (quiesce, `drain`, safety), `choose` and
////    `release` until nothing is ready before its deadline.
//// 4. `heal` clears every fault and lets time run in chunks until the
////    liveness check passes or the heal budget is spent.
//// 5. `snapshot` collects the trace and every table for the double run.
////
//// ## Spoken codes
////
//// A pairing by spoken code (ADR-016) is followed by `sim/code_ledger`,
//// which the loop feeds at four points: `spawn_op` reads the world as a
//// code op starts (`code_start`: the cap, the slot, the faults standing)
//// and hands a joiner the code from the pool, `requested` gives it every
//// request as it is written, `integrate` every answer the mailbox gives
//// before any lie, and `answer` every answer handed intact to a live
//// reader. `perform` counts every fault op, so the ledger can tell a run
//// that met a fault from one that did not.
////
//// ## Published names
////
//// Requests to published names (ADR-017) are followed by
//// `sim/intro_ledger`. `safety` gives it both daemons' rows after every
//// step that wrote. `requested` gives it each request as it is written,
//// `integrate` each parcel to a solver, and `answer` each answer that a
//// live reader gets as the mailbox gave it. The runner plays the people in
//// between. `finished` publishes the record lines that commands print, and
//// keeps the identifiers that daemons show. `ask_op` hands a requester its
//// chain and, if its operator copied one, the text of an identifier.
////
//// Four things are new to the loop:
////
//// - **An attempt is named by what it carries.** A redeemer or a sender
////   can start four attempts in one step, and all of them report as their
////   actor. Their first parcels have the same key but are about different
////   requests, so their order would be the BEAM's. `task_tag` names such a
////   process by a digest of what its first parcel delivers, and the process
////   keeps that name.
//// - **The machines can sleep.** `sleep_until` moves every wall clock and
////   fires no timer. A deadline is 23 hours away, and reaching it in
////   one-second ticks would take a run over a million events.
//// - **Something can happen in the middle of an attempt.** A hook or an
////   answer marks a point as due, and `interrupt` restarts the daemon or
////   puts the world to sleep once the VM is quiescent, before anything else
////   is released.
//// - **Proofs of work are easy.** `ease_postage` installs a trigger that
////   gives each new intro queue the lowest difficulty the limits allow.
////   The mailbox stores one for each queue and has no setting for it. A
////   proof is hashed for real inside one step, so it takes no virtual time.

import core/capability
import core/crypto/suite as core_suite
import core/endpoint.{type Endpoint}
import core/envelope
import core/id
import core/intro_key
import core/limits
import core/mailbox/protocol.{type Response}
import core/name_record
import core/pairing_code
import core/secret
import daemon/api
import daemon/config
import daemon/engine
import daemon/mailbox_client
import daemon/node as daemon_node
import daemon/pairing
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/erlang/process.{type Pid, type Subject}
import gleam/int
import gleam/io
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/set.{type Set}
import gleam/string
import mailbox/node as mailbox_node
import mailbox/service
import mailbox/store as mailbox_store
import sim/code_ledger.{type Ledger}
import sim/forge
import sim/internal/ffi_vm.{type Table}
import sim/intro_ledger
import sim/net
import sim/ops
import sim/oracle
import sim/restore
import sim/rng.{type Rng}
import sim/seed.{type Op, type Party, type Script}
import sim/suite
import sim/tables
import sim/world.{type Inbound, type Wire, type World}
import sim/zone
import simplifile
import sqlight

/// The most events one run may release before it is stopped as runaway.
pub const max_steps = 400_000

/// The most events one virtual instant may hold before it is a livelock.
pub const max_steps_per_instant = 20_000

/// How long the heal phase may run, in virtual milliseconds.
pub const heal_budget_ms = 900_000

/// How far each heal round moves time, in virtual milliseconds.
pub const heal_round_ms = 5000

/// The most the machines may sleep in one run, in seconds. It is four days,
/// which is less than a message lives.
pub const max_sleep_seconds = 345_600

/// How a run reports itself.
pub type Options {
  Options(
    /// Print each released event and the daemons' log lines as they come.
    verbose: Verbosity,
  )
}

/// Whether a run prints as it goes.
pub type Verbosity {
  Quiet
  Loud
}

/// What a run found.
pub type Report {
  Report(
    /// The seed that was run.
    seed: BitArray,
    /// Every broken property, safety and liveness, in the order found.
    violations: List(oracle.Violation),
    /// Every excuse applied, in the order found.
    excuses: List(oracle.Excuse),
    /// Everything the double run compares.
    snapshot: List(String),
    /// How many events were released.
    steps: Int,
    /// How far virtual time moved, in milliseconds.
    virtual_ms: Int,
    /// How far the wall clocks moved while the machines slept, in seconds.
    slept_seconds: Int,
    /// How often each thing worth covering happened.
    coverage: Dict(String, Int),
  )
}

/// One daemon of the world.
type Daemon {
  Daemon(
    party: Party,
    name: String,
    uri: String,
    keeper: sqlight.Connection,
    config: config.Config,
    handle: api.Daemon,
    kills: Int,
  )
}

/// The mailbox of the world.
type Mailbox {
  Mailbox(
    node: mailbox_node.Node,
    supervisor: Pid,
    keeper: sqlight.Connection,
    holder: mailbox_store.Store,
    kills: Int,
  )
}

/// A parked parcel.
type Mail {
  Mail(key: String, deliver: fn() -> Bool)
}

/// A timer on the wheel.
type Timer {
  Timer(
    deadline: Int,
    key: String,
    wake: fn() -> Nil,
    wire: Option(Subject(Wire)),
  )
}

/// A request a daemon wrote and the runner has not yet released.
type Parked {
  Parked(
    key: String,
    node: String,
    sender: Pid,
    tag: String,
    wire: Subject(Wire),
    read: net.Read,
  )
}

/// A released request, by id, with its writer's ordering role.
type Request {
  Request(node: String, tag: String, wire: Subject(Wire), read: net.Read)
}

/// One event the runner may release now.
type Ready {
  FromMail(sender: Pid)
  FromTimer(key: String)
  FromSend(key: String)
  FromAnswer(id: Int)
}

/// An invitation file an `Invite` produced.
type File {
  File(from: Party, bytes: BitArray, state: FileState)
}

/// Whether the network may be held back while timers fire.
type Delay {
  /// The delay class is on: some choices exclude network events.
  Holding

  /// Network events are as ready as anything else.
  Prompt
}

/// Whether an invitation file has been handed to an honest accept.
type FileState {
  Unused
  Redeemed
}

/// What the runner decided after looking at the ready set.
type Choice {
  Release(Ready)
  Jump(Int)
  Rest
}

/// The whole run.
type State {
  State(
    seed: BitArray,
    script: Script,
    options: Options,
    world: World,
    rng: Rng,
    a: Daemon,
    b: Daemon,
    mailbox: Mailbox,
    handles: Table(String, api.Daemon),
    sink: ffi_vm.Sink,
    logger: Option(ffi_vm.LogLevel),
    decoder: core_suite.Suite,
    cache: oracle.Cache,
    mail: Dict(Pid, List(Mail)),
    timers: List(Timer),
    sends: List(Parked),
    answers: Dict(Int, Response),
    requests: Dict(Int, Request),
    wires: Dict(Subject(Wire), String),
    closed_wires: Set(Subject(Wire)),
    who: Dict(Pid, String),
    seqs: Dict(String, Int),
    spawned: List(Pid),
    next_request: Int,
    now: Int,
    step: Int,
    at_instant: Int,
    transactions: Int,
    delay: Delay,
    trace: List(String),
    logs: List(String),
    violations: List(oracle.Violation),
    excuses: List(oracle.Excuse),
    lied: Set(#(String, BitArray)),
    tombstoned: Set(#(BitArray, BitArray)),
    corrupted: Set(BitArray),
    ops: Dict(Int, #(Op, Option(world.Outcome))),
    files: List(File),
    mailbox_kills: Int,
    aborted: Option(String),
    ledger: Ledger,
    intro: intro_ledger.Ledger,
    slept: Int,
    fault_events: Int,
    failures_seen: Set(#(String, tables.Failure)),
    processed_seen: Set(#(String, BitArray)),
    late: Set(BitArray),
    endpoint: String,
  )
}

/// Runs one seed to the end and reports what it found.
///
/// ## Examples
///
/// ```gleam
/// runner.run(<<0, 255, 255, 3, 0, 4, 1>>, runner.Options(verbose: runner.Quiet))
/// // -> Report(violations: [], ..)
/// ```
pub fn run(bytes: BitArray, options: Options) -> Report {
  let script = seed.decode(bytes)
  let state = setup(bytes, script, options)
  let state = pump(state, state.now)

  let state =
    list.index_fold(script.ops, state, fn(state, op, index) {
      apply(state, index, op)
    })

  let state = heal(state)
  let state = final_checks(state)
  let snapshot = snapshot(state)

  let report =
    Report(
      seed: bytes,
      violations: list.reverse(state.violations),
      excuses: list.reverse(state.excuses),
      snapshot:,
      steps: state.step,
      virtual_ms: state.now,
      slept_seconds: state.slept,
      coverage: coverage(state),
    )

  teardown(state)
  report
}

// ------------------------------------------------------------------- setup

/// What the run covered: what the published-name ledger counted, what each
/// request was held to at the end, and the faults that the hooks fired.
fn coverage(state: State) -> Dict(String, Int) {
  let #(current, state) = view(state)
  let counted =
    intro_ledger.duties(state.intro, current, intro_ending(state))
    |> intro_ledger.marks

  ffi_vm.table_entries(state.world.fired)
  |> dict.from_list
  |> dict.merge(counted)
}

/// Builds the world: stores, the mailbox and its grant, both daemons.
fn setup(bytes: BitArray, script: Script, options: Options) -> State {
  let inbox = process.new_subject()
  let the_world = world.new(inbox)
  let run_id = int.to_string(ffi_vm.unique())
  let root = "build/sim_state/" <> ffi_vm.os_pid()
  let sink = ffi_vm.install_sink()

  // A quiet run silences the logger, and must put its level back.
  let logger = case options.verbose {
    Quiet -> Some(ffi_vm.quiet_logger())
    Loud -> None
  }

  let mailbox_uri = memory_uri(run_id, "m")
  let assert Ok(holder) = mailbox_store.open(mailbox_uri)
    as "the mailbox's in-memory store opens"
  let assert Ok(mailbox_keeper) = sqlight.open(mailbox_uri)
    as "the mailbox keeper connection opens"
  let mailbox_suite = suite.new(bytes, "m")
  let assert Ok(provision) =
    service.create_grant(holder, 1000, mailbox_suite.random)
    as "the provisioning grant is created"

  // The backup a `RestoreMailbox` op restores from fills as the mailbox
  // inserts, so it is installed before the mailbox node starts.
  restore.install(mailbox_keeper)
  ease_postage(mailbox_keeper)

  // The mailbox draws its nameplates from the seed, as the daemons draw
  // their identifiers, so a replayed seed opens every slot under the
  // nameplate it drew the first time.
  let mailbox =
    start_mailbox(
      the_world,
      mailbox_uri,
      holder,
      mailbox_keeper,
      mailbox_suite.random,
    )
  let a = new_daemon(the_world, bytes, seed.A, run_id, root, provision)
  let b = new_daemon(the_world, bytes, seed.B, run_id, root, provision)
  let handles = ffi_vm.table_new()
  ffi_vm.table_put(handles, a.name, a.handle)
  ffi_vm.table_put(handles, b.name, b.handle)

  State(
    seed: bytes,
    script:,
    options:,
    world: the_world,
    rng: rng.new(seed_number(bytes)),
    a:,
    b:,
    mailbox:,
    handles:,
    sink:,
    logger:,
    decoder: suite.new(<<>>, "decode"),
    cache: oracle.new_cache(),
    mail: dict.new(),
    timers: [],
    sends: [],
    answers: dict.new(),
    requests: dict.new(),
    wires: dict.new(),
    closed_wires: set.new(),
    who: dict.new(),
    seqs: dict.new(),
    spawned: [],
    next_request: 0,
    now: 0,
    step: 0,
    at_instant: 0,
    transactions: 0,
    delay: case list.contains(script.enabled, seed.NetDelay) {
      True -> Holding
      False -> Prompt
    },
    trace: [],
    logs: [],
    violations: [],
    excuses: [],
    lied: set.new(),
    tombstoned: set.new(),
    corrupted: set.new(),
    ops: dict.new(),
    files: [],
    mailbox_kills: 0,
    aborted: None,
    ledger: code_ledger.new(),
    intro: intro_ledger.new(suite.new(<<>>, "judge"), script.mode.budget),
    slept: 0,
    fault_events: 0,
    failures_seen: set.new(),
    processed_seen: set.new(),
    late: set.new(),
    endpoint: endpoint.to_string(mailbox_endpoint()),
  )
}

/// Gives every intro queue the lowest difficulty the limits allow, as it is
/// created. The mailbox reads each queue's stored difficulty, and has no
/// setting for what it stores there. The daemon's own tests change it the
/// same way.
fn ease_postage(keeper: sqlight.Connection) -> Nil {
  let assert Ok(Nil) =
    sqlight.exec("CREATE TRIGGER sim_easy_postage AFTER INSERT ON queues
       WHEN NEW.kind = 1 BEGIN
         UPDATE queues SET intro_difficulty = " <> int.to_string(
      limits.min_intro_pow_bits,
    ) <> " WHERE queue_id = NEW.queue_id;
       END;", keeper)
    as "the postage trigger installs"

  Nil
}

/// The one mailbox both daemons are configured with: an onion address the
/// simulated dialer never resolves. It is also each daemon's rendezvous,
/// so it is the endpoint every failed confirmation is counted against.
fn mailbox_endpoint() -> Endpoint {
  let assert Ok(address) =
    endpoint.parse_onion(string.repeat("a", 55) <> "d.onion")
    as "the mailbox's onion address parses"
  let assert Ok(port) = endpoint.port(80) as "port 80 is a port"

  endpoint.Onion(address:, port:)
}

/// A shared-cache in-memory SQLite URI, unique to this run and node.
fn memory_uri(run_id: String, node: String) -> String {
  "file:sim" <> run_id <> node <> "?mode=memory&cache=shared"
}

/// The generator seed of a run: the first eight bytes of the seed's hash.
fn seed_number(bytes: BitArray) -> Int {
  let digest = suite.new(<<>>, "order").sha256(<<"order":utf8, bytes:bits>>)

  // The digest is 32 bytes, so the first eight always exist.
  case digest {
    <<number:size(64), _:bits>> -> number
    _ -> 0
  }
}

/// Starts the mailbox tree with every seam set.
fn start_mailbox(
  the_world: World,
  uri: String,
  holder: mailbox_store.Store,
  keeper: sqlight.Connection,
  random: fn(Int) -> BitArray,
) -> Mailbox {
  let assert Ok(#(started, running)) =
    mailbox_node.start(mailbox_node.Config(
      path: uri,
      sweep_period_ms: 60_000,
      clock: world.clock(the_world, "m"),
      names: mailbox_node.new_names(),
      timer: world.timer_source(the_world, "m"),
      interceptor: Some(world.mailbox_interceptor(the_world)),
      store_faults: Some(world.mailbox_store_hook(the_world)),
      random: Some(random),
    ))
    as "the mailbox tree starts"

  // The tree must not take the runner down with it if it dies.
  process.unlink(started.pid)

  Mailbox(node: running, supervisor: started.pid, keeper:, holder:, kills: 0)
}

/// Builds a daemon's configuration and starts it.
fn new_daemon(
  the_world: World,
  bytes: BitArray,
  party: Party,
  run_id: String,
  root: String,
  provision: capability.Capability(capability.Provision),
) -> Daemon {
  let name = seed.party_name(party)
  let uri = memory_uri(run_id, name)
  let directory = root <> "/" <> name
  let provisioning = directory <> "/provision.cap"
  let assert Ok(Nil) = simplifile.create_directory_all(directory)
    as "the state directory can be made"
  let assert Ok(Nil) =
    simplifile.write_bits(provisioning, capability.expose(provision))
    as "the provisioning file can be written"
  let assert Ok(keeper) = sqlight.open(uri) as "the keeper connection opens"

  let base =
    config.new(
      directory,
      config.Mailbox(
        endpoint: mailbox_endpoint(),
        provisioning_file: provisioning,
      ),
      endpoint.TorOnly,
    )

  let settings =
    config.Config(
      ..base,
      clock: world.clock(the_world, name),
      suite: suite.new(bytes, name),
      accept_budget: seed.decode(bytes).mode.budget,
      timer: world.timer_source(the_world, name),
      poll_clock: world.poll_clock(the_world, name),
      dialer: Some(world.dialer(the_world, name)),
      database: Some(uri),
      store_faults: Some(world.daemon_store_hook(the_world, name)),
      engine_faults: Some(world.engine_hook(the_world, name)),
      interceptor: Some(world.daemon_interceptor(the_world, name)),
      adjust_resolver: Some(zone.trusting),
    )

  Daemon(
    party:,
    name:,
    uri:,
    keeper:,
    config: settings,
    handle: start_tree(settings),
    kills: 0,
  )
}

/// Starts a daemon tree and unlinks it from the runner.
fn start_tree(settings: config.Config) -> api.Daemon {
  let assert Ok(handle) = daemon_node.start(settings) as "a daemon tree starts"

  // A tree that dies must not take the runner down with it.
  process.unlink(api.supervisor(handle))
  handle
}

// -------------------------------------------------------------------- ops

/// Runs one op of the script, then lets the instant settle.
fn apply(state: State, index: Int, op: Op) -> State {
  // An aborted run skips the rest of its script.
  case state.aborted {
    Some(_) -> state
    None ->
      pump(
        perform(trace(state, "op " <> int.to_string(index)), index, op),
        state.now,
      )
  }
}

/// Carries out one op.
fn perform(state: State, index: Int, op: Op) -> State {
  let faults = state.world.faults
  let op = aimed(state, op)
  let state = mark(state, "op " <> op_name(op))

  // A fault op is counted before it acts, so a code run that overlaps it
  // is told apart from one on a fair network (`sim/code_ledger`).
  let state = case is_fault(op) {
    True -> State(..state, fault_events: state.fault_events + 1)
    False -> state
  }

  // Faults are armed in the shared table; world ops act at once; the rest
  // run in a process of their own.
  case op {
    seed.Advance(ms:) -> pump(state, state.now + ms)

    seed.ArmStore(target:, fault:, skip:) -> {
      let key = world.StoreKey(target_name(target))
      ffi_vm.table_put(faults, key, world.StoreArm(fault:, skip:))
      state
    }

    seed.ArmEngine(party:, kind:, fate:) -> {
      let key = world.EngineKey(seed.party_name(party), engine.kind_label(kind))
      ffi_vm.table_put(faults, key, world.FateArm(fate))
      state
    }

    seed.ArmLoss(party:, loss: seed.DropRequest) -> {
      ffi_vm.table_put(
        faults,
        world.DropKey(seed.party_name(party)),
        world.LossArm,
      )
      state
    }

    seed.ArmLoss(party:, loss: seed.LoseResponse) -> {
      ffi_vm.table_put(
        faults,
        world.LoseKey(seed.party_name(party)),
        world.LossArm,
      )
      state
    }

    seed.ArmLie(party:, lie:) -> {
      ffi_vm.table_put(
        faults,
        world.LieKey(seed.party_name(party)),
        world.LieArm(lie),
      )
      state
    }

    seed.ToggleMailbox -> {
      let cells = state.world.cells
      let down = ffi_vm.cells_get(cells, world.mailbox_down_cell)
      ffi_vm.cells_put(cells, world.mailbox_down_cell, 1 - down)
      state
    }

    seed.SetSkew(target:, seconds:) -> {
      let cell = world.skew_cell(target_name(target))
      ffi_vm.cells_put(state.world.cells, cell, seconds * 1000)
      state
    }

    seed.Forge(party:, forgery:) -> forge_op(state, index, party, forgery)

    seed.Restart(party:) -> restart(state, party)

    seed.Kill(victim:) -> kill(state, victim)

    seed.RestoreMailbox -> restore_mailbox(state)

    seed.Ask(..) | seed.AcceptChange(..) | seed.Race(..) ->
      ask_op(state, index, op)

    seed.Move(party:, desk:) -> move_port(state, party, desk)

    seed.Sleep(pick:, offset:) -> {
      let now = world.true_seconds(state.world)

      // Without a running request there is nothing to sleep for.
      case intro_ledger.deadlines(state.intro, now) {
        [] -> pump(state, state.now + 100)

        running -> {
          let assert Ok(deadline) =
            list.drop(running, pick % list.length(running)) |> list.first
            as "the index is within the list"
          sleep_until(state, deadline + offset)
        }
      }
    }

    seed.ArmJob(party:, kind:, fault:) -> {
      let node = seed.party_name(party)
      let kind = engine.kind_label(kind)

      // A fault of the job itself is an engine fault like any other.
      case fault {
        seed.JobFate(fate:) ->
          ffi_vm.table_put(
            faults,
            world.EngineKey(node:, kind:),
            world.FateArm(fate),
          )
        seed.JobStore(fault:) ->
          ffi_vm.table_put(
            faults,
            world.JobStoreKey(node:, kind:),
            world.StoreArm(fault:, skip: 0),
          )
      }

      state
    }

    seed.ArmExchange(party:, exchange:, fault:) -> {
      arm_exchange(
        faults,
        seed.party_name(party),
        seed.exchange_name(exchange),
        fault,
      )
      state
    }

    seed.Interrupt(party:, point:, what:) -> {
      let node = seed.party_name(party)

      // A point is armed under the job or the exchange that reaches it.
      let key = case point {
        seed.AfterJob(kind:) ->
          world.JobPointKey(node:, kind: engine.kind_label(kind))
        seed.OnAnswer(exchange:) ->
          world.AnswerPointKey(node:, exchange: seed.exchange_name(exchange))
      }

      ffi_vm.table_put(faults, key, world.PointArm(what))
      state
    }

    _ -> spawn_op(state, index, op)
  }
}

/// The op as it can act. An op on a name, a received request or a shown
/// change that is not there acts on the first one that is. An accept takes
/// what there is from the pool of files in the same way. Without this, most
/// scripts would name a desk that nobody had published.
fn aimed(state: State, op: Op) -> Op {
  let published = fn(owner, desk) {
    intro_ledger.line(state.intro, name_text(owner, desk), seed.Current)
    |> result.is_ok
  }
  let shown = fn(party, desk) {
    let name = name_text(seed.other(party), desk)
    let node = seed.party_name(party)
    intro_ledger.copied(state.intro, node, name, seed.Newest) |> result.is_ok
  }
  let asks = fn(party, desk) { published(seed.other(party), desk) }

  // Each op looks for what it needs, and keeps its other arguments.
  case op {
    seed.Ask(party:, desk:, ..) -> {
      let #(party, desk) = first_where(party, desk, asks)
      seed.Ask(..op, party:, desk:)
    }
    seed.Race(party:, desk:) -> {
      let #(party, desk) = first_where(party, desk, asks)
      seed.Race(party:, desk:)
    }
    seed.AcceptChange(party:, desk:, ..) -> {
      let #(party, desk) = first_where(party, desk, shown)
      seed.AcceptChange(..op, party:, desk:)
    }
    seed.Rotate(party:, desk:) -> {
      let #(party, desk) = first_where(party, desk, published)
      seed.Rotate(party:, desk:)
    }
    seed.Unpublish(party:, desk:) -> {
      let #(party, desk) = first_where(party, desk, published)
      seed.Unpublish(party:, desk:)
    }
    seed.Move(party:, desk:) -> {
      let #(party, desk) = first_where(party, desk, published)
      seed.Move(party:, desk:)
    }

    seed.Decide(party:, ..) -> {
      let pending = fn(party, _desk) {
        intro_ledger.has_pending(state.intro, seed.party_name(party))
      }
      let #(party, _) = first_where(party, seed.Staffed, pending)
      seed.Decide(..op, party:)
    }

    _ -> op
  }
}

/// The first daemon and desk for which `holds`, starting from the ones the
/// op names, or those two if there is none.
fn first_where(
  party: Party,
  desk: seed.Desk,
  holds: fn(Party, seed.Desk) -> Bool,
) -> #(Party, seed.Desk) {
  // The other desk is tried before the other daemon.
  let other_desk = case desk {
    seed.Staffed -> seed.Unstaffed
    seed.Unstaffed -> seed.Staffed
  }

  let other = seed.other(party)

  [
    #(party, desk),
    #(party, other_desk),
    #(other, desk),
    #(other, other_desk),
  ]
  |> list.find(fn(pair) { holds(pair.0, pair.1) })
  |> result.unwrap(#(party, desk))
}

/// Arms a fault on one kind of a daemon's exchanges.
fn arm_exchange(
  faults: Table(world.FaultKey, world.FaultArm),
  node: String,
  exchange: String,
  fault: seed.ExchangeFault,
) -> Nil {
  // Each loss and each lie has a key of its own.
  let #(key, arm) = case fault {
    seed.Lost(seed.DropRequest) -> #(
      world.ExchangeDropKey(node:, exchange:),
      world.LossArm,
    )
    seed.Lost(seed.LoseResponse) -> #(
      world.ExchangeLoseKey(node:, exchange:),
      world.LossArm,
    )
    seed.Lies(lie:, times:) -> #(
      world.ExchangeLieKey(node:, exchange:),
      world.LiesArm(lie:, times:),
    )
  }

  ffi_vm.table_put(faults, key, arm)
}

/// An op's name, for the coverage.
fn op_name(op: Op) -> String {
  let text = string.inspect(op)

  // An op without fields is printed as its name alone.
  case string.split_once(text, "(") {
    Ok(#(name, _)) -> name
    Error(Nil) -> text
  }
}

/// Counts something the run covered.
fn mark(state: State, what: String) -> State {
  State(..state, intro: intro_ledger.mark(state.intro, what))
}

/// Puts every machine to sleep until the true time is `wake`. Their wall
/// clocks all move together and no timer fires, as when machines are
/// suspended. Time never moves back, and a run sleeps for at most
/// `max_sleep_seconds`. A sleep that cannot happen is a short wait. A sleep
/// counts as a fault event, because a run of something else that it fell in
/// was not on time.
fn sleep_until(state: State, wake: Int) -> State {
  let seconds = wake - world.true_seconds(state.world)
  let slept = state.slept + seconds

  // A sleep only ever moves time forward, and within the run's limit.
  case seconds > 0 && slept <= max_sleep_seconds {
    False -> pump(state, state.now + 100)

    True -> {
      ffi_vm.cells_put(state.world.cells, world.slept_cell, slept * 1000)
      State(..state, slept:, fault_events: state.fault_events + 1)
      |> mark("slept")
      |> trace("slept " <> int.to_string(seconds))
    }
  }
}

/// Acts on every point that a daemon has reached. It runs while the VM is
/// quiescent and before anything else is released. The step that a daemon
/// is at is therefore the one its point names.
fn interrupt(state: State) -> State {
  list.fold([seed.A, seed.B], state, fn(state, party) {
    let due =
      ffi_vm.table_take(
        state.world.faults,
        world.DueKey(seed.party_name(party)),
      )

    // A daemon is at one point at a time.
    case due {
      Ok(world.PointArm(what: seed.Crash)) ->
        restart(mark(state, "crashed at a point"), party)

      Ok(world.PointArm(what: seed.SleepUntil(offset:))) -> {
        let now = world.true_seconds(state.world)

        // The request that ends soonest is the one the sleep is about.
        case intro_ledger.deadlines(state.intro, now) {
          [deadline, ..] -> sleep_at_point(state, deadline + offset)
          [] -> state
        }
      }

      Ok(_) | Error(Nil) -> state
    }
  })
}

/// `sleep_until` at a point. A sleep that cannot happen is nothing here,
/// because a wait would release what is parked.
fn sleep_at_point(state: State, wake: Int) -> State {
  let seconds = wake - world.true_seconds(state.world)

  // This is `sleep_until`'s own condition, looked at before it.
  case seconds > 0 && state.slept + seconds <= max_sleep_seconds {
    True -> sleep_until(mark(state, "slept at a point"), wake)
    False -> state
  }
}

/// Whether an op is a fault: anything that arms, fires or stands a fault,
/// or stops a process. Operator and agent calls, limits included, are not.
fn is_fault(op: Op) -> Bool {
  case op {
    seed.ArmStore(..)
    | seed.ArmEngine(..)
    | seed.ArmLoss(..)
    | seed.ToggleMailbox
    | seed.ArmLie(..)
    | seed.SetSkew(..)
    | seed.Forge(..)
    | seed.Restart(..)
    | seed.Kill(..)
    | seed.RestoreMailbox
    | seed.ArmJob(..)
    | seed.ArmExchange(..)
    | seed.Interrupt(..) -> True

    seed.Send(..)
    | seed.Burst(..)
    | seed.Consume(..)
    | seed.Invite(..)
    | seed.Accept(..)
    | seed.Approve(..)
    | seed.End(..)
    | seed.Raise(..)
    | seed.Advance(..)
    | seed.Exceed(..)
    | seed.CodeInvite(..)
    | seed.CodeAccept(..)
    | seed.Stranger(..)
    | seed.Publish(..)
    | seed.Ask(..)
    | seed.Decide(..)
    | seed.Rotate(..)
    | seed.Unpublish(..)
    | seed.Move(..)
    | seed.AcceptChange(..)
    | seed.Race(..)
    | seed.Sleep(..) -> False
  }
}

/// Restores the mailbox from its backup (`sim/restore`). The envelopes it
/// brings back lose their tombstones, so the runner stops holding the
/// mailbox to them: `never_resurrected` is about a mailbox that brings an
/// envelope back by itself, and this one is the harness's doing. The next
/// acknowledgement tombstones each again, and the check resumes.
fn restore_mailbox(state: State) -> State {
  let restored = restore.restore(state.mailbox.keeper)
  let tombstoned =
    list.fold(restored, state.tombstoned, fn(acc, row) {
      set.delete(acc, #(row.queue, row.envelope))
    })

  trace(
    State(..state, tombstoned:),
    "restore " <> int.to_string(list.length(restored)),
  )
}

/// The node name a fault target stands for.
fn target_name(target: seed.Target) -> String {
  case target {
    seed.Daemon(party:) -> seed.party_name(party)
    seed.Mailbox -> "m"
  }
}

/// Starts an op's process, or lets time pass if the op has nothing to do.
fn spawn_op(state: State, index: Int, op: Op) -> State {
  let #(file, state) = file_for(state, op)
  let #(code, state) = code_for(state, index, op)
  let env = env(state)

  // An op with no body (an accept with no file to redeem, a code entry
  // with no code) is an honest short wait instead.
  case ops.body(env, index, op, file, code) {
    Error(Nil) -> pump(state, state.now + 100)

    Ok(body) -> launch(state, index, op, body)
  }
}

/// What an op's process needs.
fn env(state: State) -> ops.Env {
  ops.Env(
    handles: state.handles,
    sleep: sleeper(state.world, "op"),
    mode: state.script.mode,
    inbox: state.world.inbox,
    stranger: stranger(state),
  )
}

/// Runs an op's body in a process of its own, named by its index.
fn launch(
  state: State,
  index: Int,
  op: Op,
  body: fn() -> world.Outcome,
) -> State {
  let inbox = state.world.inbox
  let pid =
    process.spawn_unlinked(fn() {
      process.send(inbox, world.Finished(op: index, outcome: body()))
    })

  State(
    ..state,
    who: dict.insert(state.who, pid, "op" <> int.to_string(index)),
    spawned: [pid, ..state.spawned],
    ops: dict.insert(state.ops, index, #(op, None)),
  )
}

/// What is added to an op's index to name the second process of a `Race`.
const racer_offset = 1000

/// Asks for pairing with a name, in one process or, for a race, in two. A
/// name that nobody has published is a short wait, and so is an approval of
/// a change that no daemon has shown.
fn ask_op(state: State, index: Int, op: Op) -> State {
  let at = "ask " <> int.to_string(index)

  // Each op asks its questions in its own way.
  case op {
    seed.Ask(party:, desk:, evidence:, keying:, count:) ->
      int.range(from: count, to: 0, with: [], run: fn(acc, n) {
        let label = at <> "." <> int.to_string(n)
        [inquiry(state, party, desk, label, evidence, keying, None), ..acc]
      })
      |> result.all
      |> ask_all(state, index, op, party)

    seed.AcceptChange(party:, desk:, copied:) -> {
      let name = name_text(seed.other(party), desk)
      intro_ledger.copied(state.intro, seed.party_name(party), name, copied)
      |> result.try(fn(typed) {
        let typed = Some(typed)
        inquiry(state, party, desk, at, seed.Current, seed.Keyed, typed)
      })
      |> result.map(fn(made) { [made] })
      |> ask_all(state, index, op, party)
    }

    // Both processes are waiting before either is released.
    seed.Race(party:, desk:) -> {
      let name = name_text(seed.other(party), desk)
      let typed =
        intro_ledger.copied(
          state.intro,
          seed.party_name(party),
          name,
          seed.Newest,
        )
        |> option.from_result
      let older = at <> ".older"
      let newer = at <> ".newer"

      let first =
        inquiry(state, party, desk, older, seed.Older, seed.Keyed, None)
      let second =
        inquiry(state, party, desk, newer, seed.Current, seed.Keyed, typed)

      // A race needs both questions, and starts neither without the other.
      case first, second {
        Ok(first), Ok(second) ->
          ask_all(Ok([first]), state, index, op, party)
          |> ask_all(Ok([second]), _, index + racer_offset, op, party)
        _, _ -> pump(state, state.now + 100)
      }
    }

    _ -> state
  }
}

/// Files each question and then asks them all in one process.
fn ask_all(
  made: Result(List(#(ops.Inquiry, intro_ledger.Question)), Nil),
  state: State,
  index: Int,
  op: Op,
  party: Party,
) -> State {
  // Without a question there is nothing to ask.
  case made {
    Error(Nil) | Ok([]) -> pump(state, state.now + 100)

    Ok(made) -> {
      let intro =
        list.fold(made, state.intro, fn(ledger, one) {
          intro_ledger.asked(ledger, { one.0 }.label, one.1)
        })
      let env = env(state)
      let inquiries = list.map(made, fn(one) { one.0 })

      launch(State(..state, intro:), index, op, fn() {
        ops.ask(env, party, inquiries)
      })
    }
  }
}

/// One question to the other daemon's desk, and what it may commit. A
/// forged chain is about a record whose key the attacker chose.
fn inquiry(
  state: State,
  party: Party,
  desk: seed.Desk,
  label: String,
  evidence: seed.Evidence,
  keying: seed.Keying,
  typed: Option(String),
) -> Result(#(ops.Inquiry, intro_ledger.Question), Nil) {
  let owner = seed.other(party)
  let name = zone.name_of(owner, desk)
  let text = name_text(owner, desk)
  let now = world.true_seconds(state.world)

  use line <- result.map(intro_ledger.line(state.intro, text, evidence))

  // Only a forged chain is about another record.
  let #(line, chain, proof) = case evidence {
    seed.Current | seed.Older -> #(
      line,
      zone.chain(name, line, now),
      intro_ledger.Proven,
    )
    seed.Forged -> {
      let forged = with_other_key(line)
      let chain = zone.forged_chain(name, forged, now)
      #(forged, chain, intro_ledger.Unproven)
    }
  }

  #(
    ops.Inquiry(label:, name:, chain:, typed:, keying:),
    intro_ledger.Question(
      node: seed.party_name(party),
      name: text,
      line:,
      proof:,
      given: typed,
    ),
  )
}

/// The text of a desk's name.
fn name_text(owner: Party, desk: seed.Desk) -> String {
  zone.name_of(owner, desk) |> name_record.name_to_string
}

/// A record line with a key that nobody has the secret of.
fn with_other_key(line: String) -> String {
  let assert Ok(record) = name_record.decode(line)
    as "a published line is a record"
  let assert Ok(hash) = intro_key.hash_from_bytes(<<6:256>>)
    as "32 bytes are a key hash"
  let assert Ok(changed) =
    name_record.record(
      name_record.mailbox(record),
      name_record.queue(record),
      hash,
    )
    as "a record's mailbox is an onion"

  name_record.encode(changed)
}

/// Publishes a desk's record with the mailbox's other port. The dialer
/// reaches the one mailbox on any port, so nothing moves but the record.
fn move_port(state: State, party: Party, desk: seed.Desk) -> State {
  let name = name_text(party, desk)

  // A name that nobody has published has no record to move.
  case intro_ledger.line(state.intro, name, seed.Current) {
    Error(Nil) -> pump(state, state.now + 100)

    Ok(line) -> {
      let moved = with_other_port(line)
      let intro = intro_ledger.published(state.intro, name, moved)
      trace(State(..state, intro:), "moved " <> name)
    }
  }
}

/// A record line with port 8080 in place of port 80, or the reverse.
fn with_other_port(line: String) -> String {
  let assert Ok(record) = name_record.decode(line)
    as "a published line is a record"
  let assert Ok(http) = endpoint.port(80) as "port 80 is a port"
  let assert Ok(other) = endpoint.port(8080) as "port 8080 is a port"

  // A record's mailbox is always an onion, so the last arm is never used.
  let mailbox = case name_record.mailbox(record) {
    endpoint.Onion(address:, port:) if port == http ->
      endpoint.Onion(address:, port: other)
    endpoint.Onion(address:, port: _) -> endpoint.Onion(address:, port: http)
    endpoint.Loopback(..) as loopback -> loopback
  }

  let assert Ok(changed) =
    name_record.record(
      mailbox,
      name_record.queue(record),
      name_record.key_hash(record),
    )
    as "a record's mailbox is an onion"
  name_record.encode(changed)
}

/// The code a code op enters, taken from the pool, and the ledger told how
/// the op starts. An inviter enters nothing; a joiner enters the other
/// daemon's code as it heard it; a stranger guesses words of its own at a
/// recent code's nameplate.
fn code_for(state: State, index: Int, op: Op) -> #(Result(String, Nil), State) {
  // Each code op takes its code its own way; any other op takes none.
  case op {
    seed.CodeInvite(party:) -> file_code(state, index, party, op, Error(Nil))

    seed.CodeAccept(party:, pick:, heard:) -> {
      let inviter = seed.party_name(seed.other(party))
      let #(given, ledger) = code_ledger.take(state.ledger, inviter, pick)
      let entered =
        result.map(given, fn(pair) { #(pair.0, hear(pair.1, heard)) })
      file_code(State(..state, ledger:), index, party, op, entered)
    }

    seed.Stranger(pick:, ..) -> {
      let entered =
        code_ledger.recent(state.ledger, pick)
        |> result.map(fn(found) { #(found.0, guess(state, index, found.1)) })
      let start =
        code_ledger.Start(
          cap: code_ledger.BelowCap,
          slot: code_ledger.Unknown,
          faults: state.fault_events,
          standing: [],
        )
      let ledger =
        code_ledger.dispatched(state.ledger, index, "s", op, entered, start)

      #(result.map(entered, fn(pair) { pair.1 }), State(..state, ledger:))
    }

    _ -> #(Error(Nil), state)
  }
}

/// Files a daemon's code op with the ledger, its start read from the world
/// before its process runs, and returns the text it enters.
fn file_code(
  state: State,
  index: Int,
  party: Party,
  op: Op,
  entered: Result(#(BitArray, String), Nil),
) -> #(Result(String, Nil), State) {
  let start = code_start(state, party, entered)
  let node = seed.party_name(party)
  let ledger =
    code_ledger.dispatched(state.ledger, index, node, op, entered, start)

  #(result.map(entered, fn(pair) { pair.1 }), State(..state, ledger:))
}

/// The code as a joiner's operator heard it: exact, or with one word heard
/// as another word on the list, which passes the local check.
fn hear(text: String, heard: seed.Hearing) -> String {
  // A misheard word is replaced by a different word, never by itself.
  case heard, string.split(text, "-") {
    seed.Misheard(word:), [plate, ..words] -> {
      let words =
        list.index_map(words, fn(spoken, position) {
          case position + 1 == word, spoken {
            True, "abandon" -> "ability"
            True, _ -> "abandon"
            False, _ -> spoken
          }
        })
      string.join([plate, ..words], "-")
    }

    seed.Misheard(..), [] | seed.Exact, _ -> text
  }
}

/// A stranger's guess at a code: the nameplate it learned, and three words
/// drawn from a suite of its own.
fn guess(state: State, index: Int, text: String) -> String {
  let assert Ok(known) = pairing_code.decode(text)
    as "a code the daemon issued decodes"
  let guesser = suite.new(state.seed, "guess" <> int.to_string(index))
  let guessed = pairing_code.generate(guesser, pairing_code.nameplate(known))
  let assert Ok(spelled) =
    bit_array.to_string(secret.expose(pairing_code.encode(guessed)))
    as "a pairing code is text"

  spelled
}

/// How a code op starts, read from the world before its process runs:
/// whether its daemon is at the cap, whether a joiner's slot is live and
/// unclaimed with time for a whole run, and the faults so far.
fn code_start(
  state: State,
  party: Party,
  entered: Result(#(BitArray, String), Nil),
) -> code_ledger.Start {
  let daemon = daemon_of(state, party)
  let now = world.clock(state.world, daemon.name)().unix_seconds
  let window = now - limits.rendezvous_failure_window_seconds
  let counted =
    tables.rendezvous_failures(daemon.keeper)
    |> list.count(fn(row) { row.endpoint == state.endpoint && row.at > window })

  // At the cap the daemon must refuse the op before it opens or claims.
  let cap = case counted >= limits.max_rendezvous_failures {
    True -> code_ledger.AtCap
    False -> code_ledger.BelowCap
  }

  // A joiner's slot must be live and unclaimed with room for a claimed
  // run's lifetime, read by the mailbox's own clock.
  let mailbox_now = world.clock(state.world, "m")().unix_seconds

  // Only a joiner has a slot to read.
  let slot = case entered {
    Error(Nil) -> code_ledger.Unknown
    Ok(#(run, _)) ->
      case
        list.find(tables.slots(state.mailbox.keeper), fn(row) {
          row.rendezvous == run
        })
      {
        Ok(tables.Slot(claimant_read: None, expires_at:, ..))
          if expires_at - mailbox_now >= slot_margin_seconds
        -> code_ledger.Waiting
        _ -> code_ledger.Unavailable
      }
  }

  code_ledger.Start(
    cap:,
    slot:,
    faults: state.fault_events,
    standing: standing_faults(state),
  )
}

/// How long before its expiry a slot still counts as waiting for a joiner:
/// an unfaulted run finishes in well under a virtual second, so this only
/// keeps a slot that expires mid-run out of the liveness property.
const slot_margin_seconds = 30

/// The faults standing now: armed and not yet fired, a skew, the mailbox
/// down, the network held back.
fn standing_faults(state: State) -> List(String) {
  let cells = state.world.cells
  let skewed =
    [world.skew_a_cell, world.skew_b_cell, world.skew_mailbox_cell]
    |> list.any(fn(cell) { ffi_vm.cells_get(cells, cell) != 0 })

  [
    #(ffi_vm.table_size(state.world.faults) > 0, "armed faults"),
    #(skewed, "clock skew"),
    #(ffi_vm.cells_get(cells, world.mailbox_down_cell) == 1, "mailbox down"),
    #(state.delay == Holding, "network delay"),
  ]
  |> list.filter_map(fn(pair) {
    case pair.0 {
      True -> Ok(pair.1)
      False -> Error(Nil)
    }
  })
}

/// A stranger for the op with this index: a suite of its own and one call
/// to the mailbox over a dialer of its own, node `s`, whose requests and
/// timers park with the runner like a daemon's.
fn stranger(state: State) -> fn(Int) -> ops.Stranger {
  let the_world = state.world
  let bytes = state.seed
  let at = mailbox_endpoint()
  let dialer = world.dialer(the_world, "s")

  fn(index) {
    let link =
      pairing.Link(
        call: fn(request, timeout) {
          mailbox_client.call(dialer, at, "stranger", request, timeout)
          |> result.replace_error(Nil)
        },
        clock: world.poll_clock(the_world, "s"),
      )

    ops.Stranger(
      suite: suite.new(bytes, "stranger" <> int.to_string(index)),
      link:,
    )
  }
}

/// A sleep on the wheel, for an op's retries.
fn sleeper(the_world: World, node: String) -> fn(Int) -> Nil {
  let clock = world.poll_clock(the_world, node)
  clock.sleep
}

/// The invitation file an op redeems, taking it out of the pool when the
/// op is an honest accept.
fn file_for(state: State, op: Op) -> #(Result(BitArray, Nil), State) {
  // Only accepts redeem a file; a past-limit accept leaves it in the pool.
  case op {
    seed.Accept(party:, pick:) -> take_file(state, party, pick, Redeemed)
    seed.Exceed(party:, limit: seed.AcceptDescriptionPast) ->
      take_file(state, party, 0, Unused)
    _ -> #(Error(Nil), state)
  }
}

/// The `pick`th unused file the other daemon made, left in the state
/// `after` says: `Redeemed` for an honest accept, `Unused` for one that
/// must be refused.
fn take_file(
  state: State,
  party: Party,
  pick: Int,
  after: FileState,
) -> #(Result(BitArray, Nil), State) {
  let open =
    list.filter(state.files, fn(file) {
      file.from == seed.other(party) && file.state == Unused
    })

  // No open file means nothing to accept.
  case open {
    [] -> #(Error(Nil), state)

    _ -> {
      let index = pick % list.length(open)
      let assert Ok(chosen) = list.drop(open, index) |> list.first
        as "the index is within the list"
      let files =
        list.map(state.files, fn(file) {
          case file == chosen {
            True -> File(..file, state: after)
            False -> file
          }
        })
      #(Ok(chosen.bytes), State(..state, files:))
    }
  }
}

/// Forges a message from `party` and hands it to the mailbox.
fn forge_op(
  state: State,
  index: Int,
  party: Party,
  forgery: seed.Forgery,
) -> State {
  let daemon = daemon_of(state, party)
  let forger = suite.new(state.seed, "forge" <> int.to_string(index))
  let now = world.clock(state.world, daemon.name)()

  // A forgery that found nothing to forge on is an honest short wait.
  case forge.forge(daemon.uri, daemon.keeper, forger, now, forgery) {
    Error(reason) ->
      pump(trace(state, "forge skipped: " <> reason), state.now + 100)

    Ok(request) -> {
      let mailbox = state.mailbox.node
      let pid =
        process.spawn_unlinked(fn() {
          let _ = mailbox_node.handle(mailbox, request)
          Nil
        })
      let tag = "forge" <> int.to_string(index)
      let state = trace(state, "forged " <> net.describe(request))
      State(..state, who: dict.insert(state.who, pid, tag), spawned: [
        pid,
        ..state.spawned
      ])
    }
  }
}

/// The daemon record of a party.
fn daemon_of(state: State, party: Party) -> Daemon {
  case party {
    seed.A -> state.a
    seed.B -> state.b
  }
}

/// Replaces a party's daemon record.
fn with_daemon(state: State, daemon: Daemon) -> State {
  ffi_vm.table_put(state.handles, daemon.name, daemon.handle)

  // The party decides which slot it fills.
  case daemon.party {
    seed.A -> State(..state, a: daemon)
    seed.B -> State(..state, b: daemon)
  }
}

/// Stops a daemon as a crash would and starts it again over its stores.
fn restart(state: State, party: Party) -> State {
  let daemon = daemon_of(state, party)
  process.kill(api.supervisor(daemon.handle))

  // The old tree finishes dying, its lock closing in an unregistered
  // process, before the new one takes the lock.
  let state = settle(state)
  let handle = start_tree(daemon.config)
  let state = trace(state, "restart " <> daemon.name)

  with_daemon(state, Daemon(..daemon, handle:, kills: 0))
}

/// Kills one process; its supervisor restarts it. At most two kills per
/// daemon incarnation and two on the mailbox, so the supervisors' restart
/// intensity (counted on the wall clock) is never what ends a tree.
fn kill(state: State, victim: seed.Victim) -> State {
  // Each victim is found by role among its supervisor's children.
  case victim {
    seed.KillEngine(party:) -> kill_daemon_child(state, party, "daemon_engine")
    seed.KillScheduler(party:) ->
      kill_daemon_child(state, party, "daemon_scheduler")
    seed.KillProvisioner(party:) ->
      kill_daemon_child(state, party, "daemon_provisioner")
    seed.KillFetchManager(party:) ->
      kill_daemon_child(state, party, "daemon_fetch_manager")
    seed.KillNameKeeper(party:) ->
      kill_daemon_child(state, party, "daemon_name_keeper")
    seed.KillRedeemer(party:) ->
      kill_daemon_child(state, party, "daemon_redeemer")
    seed.KillSolver(party:) -> kill_daemon_child(state, party, "daemon_solver")
    seed.KillIntroSender(party:) ->
      kill_daemon_child(state, party, "daemon_intro_sender")
    seed.KillCoordinator -> kill_mailbox_child(state, "mailbox_coordinator")
    seed.KillNotifier -> kill_mailbox_child(state, "mailbox_notifier")
  }
}

/// Kills a daemon child by role, within the kill budget.
fn kill_daemon_child(state: State, party: Party, role: String) -> State {
  let daemon = daemon_of(state, party)

  // Past the budget the op is an honest short wait.
  case daemon.kills >= 2 {
    True -> pump(state, state.now + 100)

    False -> {
      kill_role(api.supervisor(daemon.handle), role)
      let state = settle(state)
      let state = trace(state, "kill " <> daemon.name <> " " <> role)
      with_daemon(state, Daemon(..daemon, kills: daemon.kills + 1))
    }
  }
}

/// Kills a mailbox child by role, within the kill budget.
fn kill_mailbox_child(state: State, role: String) -> State {
  // Past the budget the op is an honest short wait.
  case state.mailbox_kills >= 2 {
    True -> pump(state, state.now + 100)

    False -> {
      kill_role(state.mailbox.supervisor, role)
      let state = settle(state)
      let state = trace(state, "kill m " <> role)
      State(..state, mailbox_kills: state.mailbox_kills + 1)
    }
  }
}

/// Kills the child of `supervisor` registered under `role`.
fn kill_role(supervisor: Pid, role: String) -> Nil {
  ffi_vm.supervisor_children(supervisor)
  |> list.filter(fn(pid) { ffi_vm.registered_role(pid) == role })
  |> list.each(process.kill)
}

// ------------------------------------------------------------------- loop

/// Releases events until nothing is ready before `until`, then moves time
/// to `until` if it is later.
fn pump(state: State, until: Int) -> State {
  // An aborted run releases nothing more.
  case state.aborted {
    Some(_) -> state

    None -> {
      let state = state |> settle |> interrupt

      // The ready set decides: release one event, move time, or stop here.
      case choose(state, until) {
        #(Release(ready), state) -> pump(release(state, ready), until)
        #(Jump(deadline), state) -> pump(jump(state, deadline), until)
        #(Rest, state) -> jump(state, int.max(state.now, until))
      }
    }
  }
}

/// Moves virtual time to `to`.
fn jump(state: State, to: Int) -> State {
  // Time only moves forward; a jump to now changes nothing.
  case to > state.now {
    True -> {
      ffi_vm.cells_put(state.world.cells, world.now_cell, to)
      State(..state, now: to, at_instant: 0)
    }

    False -> state
  }
}

/// Waits for quiescence, drains every report, and checks safety if
/// anything was written. Quiescence is confirmed over every process, so a
/// kill's dying processes and an op between two requests are both waited
/// for.
fn settle(state: State) -> State {
  // A VM that never quiesces is a harness fault; the run stops.
  case ffi_vm.quiesce(50_000_000) {
    Error(Nil) -> abort(state, "the VM never became quiescent")

    Ok(_) -> {
      let state = drain(state)
      let written = ffi_vm.cells_get(state.world.cells, world.transactions_cell)

      // Only a step that wrote something can have broken a safety property.
      case written == state.transactions {
        True -> state
        False -> safety(State(..state, transactions: written))
      }
    }
  }
}

/// Stops the run with a harness-level violation.
fn abort(state: State, reason: String) -> State {
  let violation = oracle.Violation(check: "runner", detail: reason)
  State(..state, aborted: Some(reason), violations: [
    violation,
    ..state.violations
  ])
}

/// Takes every report waiting in the inbox into the parked set.
fn drain(state: State) -> State {
  // An empty inbox ends the drain.
  case process.receive(state.world.inbox, 0) {
    Ok(inbound) -> drain(integrate(state, inbound))
    Error(Nil) -> state
  }
}

/// Files one report.
fn integrate(state: State, inbound: Inbound) -> State {
  // Each report is one kind of parked event, or a finished op.
  case inbound {
    world.Parked(node:, sender:, from:, to:, label:, deliver:) -> {
      let role = node <> ":" <> from
      let state = task_tag(state, sender, role, label, deliver)
      let state = solver_parcel(state, node, sender, to)

      // The sender has its name by now, so its parcels are numbered under
      // it and not under its actor's role.
      let tag = tag_of(state, sender, role)
      let stem = string.join([tag, node <> ":" <> to, label], "|")
      let #(seq, state) = next_seq(state, stem)
      let key = stem <> "|" <> pad(seq)
      let queue = dict.get(state.mail, sender) |> result.unwrap([])
      let queued = list.append(queue, [Mail(key:, deliver:)])
      State(..state, mail: dict.insert(state.mail, sender, queued))
    }

    world.Armed(node:, sender:, delay:, wake:) -> {
      let role = node <> ":" <> ffi_vm.registered_role(sender)
      let tag = tag_of(state, sender, role)
      let deadline = state.now + delay
      let stem = string.join([pad(deadline), tag], "|")
      let #(seq, state) = next_seq(state, stem)
      let key = stem <> "|" <> pad(seq)
      let timer = Timer(deadline:, key:, wake:, wire: None)
      State(..state, timers: [timer, ..state.timers])
    }

    world.Requested(node:, sender:, wire:, bytes:) ->
      requested(state, node, sender, wire, net.read_request(bytes))

    world.Waiting(node: _, sender: _, wire:, timeout:) -> {
      let owner = dict.get(state.wires, wire) |> result.unwrap("unknown")
      let deadline = state.now + timeout
      let key = string.join([pad(deadline), "wire", owner], "|")
      let wake = fn() { process.send(wire, world.Expired) }
      let timer = Timer(deadline:, key:, wake:, wire: Some(wire))
      State(..state, timers: [timer, ..state.timers])
    }

    world.Answered(id:, response:) -> {
      let state = served(state, id, response)
      answer_point(state, id)
      State(..state, answers: dict.insert(state.answers, id, response))
    }

    world.Finished(op:, outcome:) -> finished(state, op, outcome)

    world.Issued(op:, run:, code:) -> {
      let ledger = code_ledger.issued(state.ledger, op, run, code)
      trace(State(..state, ledger:), "issued op" <> int.to_string(op))
    }

    world.Choosing(op:, node:, request:, decision:, name:) -> {
      let intro = intro_ledger.chose(state.intro, node, request, decision, name)
      trace(State(..state, intro:), "choosing op" <> int.to_string(op))
    }
  }
}

/// The first parcels of the processes that work on one request, several of
/// which can start in one step.
const task_labels = ["intro_ticket", "intro_send_step"]

/// Names a process that starts work on one request by what its first
/// parcel carries. Its actor's role is shared with the other
/// processes the actor started, and those are about other requests.
fn task_tag(
  state: State,
  sender: Pid,
  role: String,
  label: String,
  deliver: fn() -> Bool,
) -> State {
  let named = dict.has_key(state.who, sender)

  // A process keeps the first name it was given.
  case list.contains(task_labels, label) && !named {
    False -> state

    True -> {
      let content = string.slice(ffi_vm.content_digest(deliver), 0, 16)
      let tag = string.join([role, label, content], "#")
      State(..state, who: dict.insert(state.who, sender, tag))
    }
  }
}

/// Shows the ledger a parcel to a solver, with what its daemon has
/// committed at that instant.
fn solver_parcel(state: State, node: String, sender: Pid, to: String) -> State {
  // Nothing but a proof is sent to a solver.
  case to {
    "solver" -> {
      let keeper = { named(state, node) }.keeper
      let #(intro, found) =
        intro_ledger.solving(state.intro, node, sender, tables.intro(keeper))
      add_violations(State(..state, intro:), found)
    }

    _ -> state
  }
}

/// The daemon with this node name.
fn named(state: State, node: String) -> Daemon {
  case node == state.a.name {
    True -> state.a
    False -> state.b
  }
}

/// Makes an interruption due if one is armed for this answered exchange.
fn answer_point(state: State, id: Int) -> Nil {
  let faults = state.world.faults

  // Only a request that decoded has a kind.
  let due = {
    use request <- result.try(dict.get(state.requests, id))
    use kind <- result.try(exchange_of(state, request.node, request.read))
    let exchange = seed.exchange_name(kind)
    let key = world.AnswerPointKey(node: request.node, exchange:)
    use arm <- result.map(ffi_vm.table_take(faults, key))

    ffi_vm.table_put(faults, world.DueKey(request.node), arm)
  }

  result.unwrap(due, Nil)
}

/// Which exchange of an intro request a read request is, if it is one. An
/// acknowledgement is one only on an intro queue.
fn exchange_of(
  state: State,
  node: String,
  read: net.Read,
) -> Result(seed.Exchange, Nil) {
  case read {
    net.Decoded(protocol.PutBlob(..)) -> Ok(seed.Storing)
    net.Decoded(protocol.GetIntroKey(..)) -> Ok(seed.KeyFetch)
    net.Decoded(protocol.IntroAppend(..)) -> Ok(seed.Posting)
    net.Decoded(protocol.GetBlob(..)) -> Ok(seed.BlobFetch)

    net.Decoded(protocol.Ack(queue:, ..)) ->
      case intro_ledger.is_intro_queue(state.intro, node, id.to_bytes(queue)) {
        True -> Ok(seed.Settling)
        False -> Error(Nil)
      }

    net.Decoded(_) | net.Undecodable(_) -> Error(Nil)
  }
}

/// Shows the code ledger the mailbox's own answer to a released request,
/// before any lie the runner may tell its reader.
fn served(state: State, id: Int, response: Response) -> State {
  // Only a request that decoded has an answer worth following.
  case dict.get(state.requests, id) {
    Ok(Request(node:, tag:, read: net.Decoded(request), ..)) -> {
      let #(ledger, found) =
        code_ledger.served(state.ledger, node, tag, request, response)
      add_violations(State(..state, ledger:), found)
    }

    _ -> state
  }
}

/// The ordering role of a process: the runner's own name for it if it
/// spawned it, else the role the seam labelled it with.
fn tag_of(state: State, sender: Pid, fallback: String) -> String {
  dict.get(state.who, sender) |> result.unwrap(fallback)
}

/// The next sequence number for a key stem. A stem is everything about an
/// event but its order: two parcels with one stem from two processes that
/// share a role (a run's tasks all report as their actor) are the same
/// message to the same target, so which one takes which number cannot
/// change what happens.
fn next_seq(state: State, tag: String) -> #(Int, State) {
  let seq = dict.get(state.seqs, tag) |> result.unwrap(0)
  #(seq, State(..state, seqs: dict.insert(state.seqs, tag, seq + 1)))
}

/// A number written with a fixed width, so keys sort numerically: offset
/// by 10^12, which every step, time and id in a run stays below.
fn pad(number: Int) -> String {
  int.to_string(number + 1_000_000_000_000)
}

/// Files a request a daemon wrote, after checking it against the
/// writer's committed state.
fn requested(
  state: State,
  node: String,
  sender: Pid,
  wire: Subject(Wire),
  read: net.Read,
) -> State {
  // The trace names a request by its kind and the ids it carries.
  let text = case read {
    net.Decoded(request) -> net.describe(request)
    net.Undecodable(_) -> "undecodable"
  }

  let content = node <> ":" <> text
  let #(seq, state) = next_seq(state, content)
  let key = content <> "|" <> pad(seq)
  let state = request_checks(state, node, read)

  // A process the runner did not spawn takes its first request's key as
  // its ordering role. Several of a run's tasks share their actor's role
  // (a scheduler's sends all report to the status cell as "scheduler"), and
  // two of them parking in one step would otherwise be ordered by which the
  // BEAM ran first.
  let who = case dict.has_key(state.who, sender) {
    True -> state.who
    False -> dict.insert(state.who, sender, "net:" <> key)
  }

  let tag = tag_of(State(..state, who:), sender, "net:" <> key)
  let parked = Parked(key:, node:, sender:, tag:, wire:, read:)
  let state = intro_written(state, node, sender, read)

  // The code ledger sees every request as it is written, against what it
  // knows of the run at that instant.
  let #(ledger, found) = case read {
    net.Decoded(request) ->
      code_ledger.written(state.ledger, node, tag, request)
    net.Undecodable(_) -> #(state.ledger, [])
  }

  add_violations(
    State(
      ..state,
      who:,
      ledger:,
      sends: [parked, ..state.sends],
      wires: dict.insert(state.wires, wire, key),
    ),
    found,
  )
}

/// Shows the published-name ledger a request as it is written, with what
/// its daemon has committed and what its clock says. Only the requests that
/// the ledger has a check for pay for the reading.
fn intro_written(
  state: State,
  node: String,
  sender: Pid,
  read: net.Read,
) -> State {
  // An acknowledgement on an ordinary queue is not one of these exchanges.
  case exchange_of(state, node, read), read {
    Ok(_), net.Decoded(request) -> {
      let daemon = named(state, node)
      let #(intro, found) =
        intro_ledger.written(
          state.intro,
          node,
          sender,
          request,
          tables.intro(daemon.keeper),
          world.clock(state.world, node)().unix_seconds,
          state.corrupted,
        )
      add_violations(State(..state, intro:), found)
    }

    _, _ -> state
  }
}

/// The three checks made when a request is written: an `Append` carries a
/// committed outbox row's bytes and is the only one in flight for its
/// envelope; an `Ack` names only committed `Processed` rows.
fn request_checks(state: State, node: String, read: net.Read) -> State {
  // The writer's keeper connection is the store the request must agree with;
  // a stranger keeps no store and writes neither kind.
  case node {
    "a" -> committed_checks(state, state.a, node, read)
    "b" -> committed_checks(state, state.b, node, read)
    _ -> state
  }
}

/// `request_checks` against one daemon's store.
fn committed_checks(
  state: State,
  daemon: Daemon,
  node: String,
  read: net.Read,
) -> State {
  // Only appends and acks carry a claim about committed state.
  case read {
    net.Decoded(protocol.Append(queue: _, envelope:, ciphertext:, ..)) -> {
      let envelope_bytes = id.to_bytes(envelope)
      let wire_bytes = envelope.to_wire(ciphertext)
      let committed =
        tables.outbox(daemon.keeper)
        |> list.any(fn(row) {
          row.envelope == envelope_bytes && row.padded == wire_bytes
        })
      let in_flight = in_flight_appends(state, node, envelope_bytes)

      // The bytes on the wire must be a committed row's, byte for byte.
      let uncommitted = case committed {
        True -> []
        False -> [
          oracle.Violation(
            "append_committed",
            node
              <> " appended "
              <> oracle.short(envelope_bytes)
              <> " without a committed row",
          ),
        ]
      }

      // No earlier append of the same envelope may still be in flight.
      let doubled = case in_flight {
        0 -> []
        _ -> [
          oracle.Violation(
            "single_inflight",
            node
              <> " has "
              <> int.to_string(in_flight + 1)
              <> " appends of "
              <> oracle.short(envelope_bytes)
              <> " in flight",
          ),
        ]
      }

      add_violations(state, list.append(uncommitted, doubled))
    }

    net.Decoded(protocol.Ack(queue:, envelopes:, ..)) -> {
      let queue_bytes = id.to_bytes(queue)
      let processed = tables.processed(daemon.keeper)

      // An intro queue's requests have no `Processed` row. The
      // published-name ledger has the check for their acknowledgements.
      let envelopes = case
        intro_ledger.is_intro_queue(state.intro, node, queue_bytes)
      {
        True -> []
        False -> envelopes
      }

      let unprocessed =
        list.filter(envelopes, fn(envelope) {
          let bytes = id.to_bytes(envelope)
          !list.any(processed, fn(row) {
            row.queue == queue_bytes && row.envelope == bytes
          })
        })

      // Every acknowledged envelope must have its outcome committed.
      case unprocessed {
        [] -> state
        [_, ..] ->
          add_violations(state, [
            oracle.Violation(
              "ack_processed",
              node <> " acknowledged an envelope with no processed row",
            ),
          ])
      }
    }

    _ -> state
  }
}

/// How many `Append`s of one envelope from one daemon are still in flight:
/// parked or released, the reader alive and not yet answered or expired.
fn in_flight_appends(state: State, node: String, envelope: BitArray) -> Int {
  let parked =
    list.count(state.sends, fn(send) {
      send.node == node
      && appends(send.read, envelope)
      && open(state, send.wire)
      && process.is_alive(send.sender)
    })
  let released =
    dict.values(state.requests)
    |> list.count(fn(request) {
      request.node == node
      && appends(request.read, envelope)
      && open(state, request.wire)
      && wire_alive(request.wire)
    })

  parked + released
}

/// Whether a read request appends this envelope.
fn appends(read: net.Read, envelope: BitArray) -> Bool {
  case read {
    net.Decoded(protocol.Append(envelope: found, ..)) ->
      id.to_bytes(found) == envelope
    _ -> False
  }
}

/// Whether a connection's reader is still waiting for an answer.
fn open(state: State, wire: Subject(Wire)) -> Bool {
  !set.contains(state.closed_wires, wire)
}

/// Whether the process that owns a connection is alive.
fn wire_alive(wire: Subject(Wire)) -> Bool {
  case process.subject_owner(wire) {
    Ok(pid) -> process.is_alive(pid)
    Error(Nil) -> False
  }
}

/// Adds violations found at one instant to the run's list.
fn add_violations(state: State, found: List(oracle.Violation)) -> State {
  State(..state, violations: list.append(list.reverse(found), state.violations))
}

/// Files a finished op, and keeps an invitation file it produced.
fn finished(state: State, index: Int, outcome: world.Outcome) -> State {
  let entry = dict.get(state.ops, index)

  // Only a known op's outcome is filed; an op the runner never spawned has none.
  let ops = case entry {
    Ok(#(op, _)) -> dict.insert(state.ops, index, #(op, Some(outcome)))
    Error(Nil) -> state.ops
  }

  let ledger =
    code_ledger.finished(state.ledger, index, outcome, state.fault_events)
  let state = State(..state, ops:, ledger:)

  // A printed line is published, and a shown identifier is kept.
  let state = case outcome, entry {
    world.Printed(line:), Ok(#(op, _)) -> printed(state, op, line)
    world.Asked(answers:), Ok(#(op, _)) ->
      list.fold(answers, state, fn(state, answer) { shown(state, op, answer) })
    _, _ -> state
  }

  // Only an invitation file feeds a later op.
  case outcome, entry {
    world.Invited(file:, ..), Ok(#(op, _)) ->
      case party_of(op) {
        Ok(from) ->
          State(
            ..state,
            files: list.append(state.files, [
              File(from:, bytes: file, state: Unused),
            ]),
          )
        Error(Nil) -> state
      }

    _, _ -> state
  }
}

/// Publishes the line that a named party's command printed.
fn printed(state: State, op: Op, line: String) -> State {
  case op {
    seed.Publish(party:, desk:) | seed.Rotate(party:, desk:) ->
      State(
        ..state,
        intro: intro_ledger.published(state.intro, name_text(party, desk), line),
      )
    _ -> state
  }
}

/// Keeps the identifier of a change that a daemon showed its operator, and
/// counts the answer.
fn shown(state: State, op: Op, answer: world.Answer) -> State {
  // Only the ops that ask have a name to keep an identifier for.
  let asked = case op {
    seed.Ask(party:, desk:, ..)
    | seed.AcceptChange(party:, desk:, ..)
    | seed.Race(party:, desk:) ->
      Ok(#(seed.party_name(party), name_text(seed.other(party), desk)))
    _ -> Error(Nil)
  }

  // The identifier is different in every seed, so it is not part of what is
  // counted.
  case asked, answer {
    Ok(#(node, name)), world.Shown(change:) ->
      State(
        ..state,
        intro: intro_ledger.showed(state.intro, node, name, change)
          |> intro_ledger.mark(op_name(op) <> " answered Shown"),
      )
    _, _ -> mark(state, op_name(op) <> " answered " <> string.inspect(answer))
  }
}

/// Looks at the ready set and decides what happens next.
fn choose(state: State, until: Int) -> #(Choice, State) {
  let #(local, network) = ready(state)

  // With the delay class on, a quarter of the choices hold the network back.
  let #(hold, rng) = case state.delay == Holding && network != [] {
    True -> {
      let #(roll, rng) = rng.below(state.rng, 4)
      #(roll == 0, rng)
    }
    False -> #(False, state.rng)
  }

  let state = State(..state, rng:)

  // A held network leaves only the local events to choose among.
  let candidates = case hold {
    True -> local
    False -> list.append(local, network)
  }

  let next = earliest(state.timers)

  // A held network with nothing local lets time pass to the next timer
  // instead, if the op allows time to move.
  case candidates, next {
    [], Some(deadline) if deadline <= until -> #(Jump(deadline), state)
    [], _ ->
      case network {
        [] -> #(Rest, state)
        _ -> pick(state, network)
      }
    _, _ -> pick(state, candidates)
  }
}

/// One of `candidates`, sorted by key and chosen by the generator.
fn pick(state: State, candidates: List(#(String, Ready))) -> #(Choice, State) {
  let sorted = list.sort(candidates, fn(x, y) { string.compare(x.0, y.0) })
  let #(index, rng) = rng.below(state.rng, list.length(sorted))
  let assert Ok(#(_, chosen)) = list.drop(sorted, index) |> list.first
    as "the index is within the ready set"

  #(Release(chosen), State(..state, rng:))
}

/// The ready set, split into local events (parcels and due timers) and the
/// network (requests and responses).
fn ready(state: State) -> #(List(#(String, Ready)), List(#(String, Ready))) {
  let mail =
    dict.to_list(state.mail)
    |> list.filter_map(fn(pair) {
      case pair.1 {
        [head, ..] -> Ok(#("1|" <> head.key, FromMail(pair.0)))
        [] -> Error(Nil)
      }
    })
  let timers =
    state.timers
    |> list.filter(fn(timer) { timer.deadline <= state.now })
    |> list.map(fn(timer) { #("2|" <> timer.key, FromTimer(timer.key)) })
  let sends =
    list.map(state.sends, fn(send) { #("3|" <> send.key, FromSend(send.key)) })
  let answers =
    dict.keys(state.answers)
    |> list.map(fn(id) { #("4|" <> pad(id), FromAnswer(id)) })

  #(list.append(mail, timers), list.append(sends, answers))
}

/// The earliest deadline on the wheel.
fn earliest(timers: List(Timer)) -> Option(Int) {
  list.fold(timers, None, fn(acc, timer) {
    case acc {
      None -> Some(timer.deadline)
      Some(best) -> Some(int.min(best, timer.deadline))
    }
  })
}

/// Releases one event.
fn release(state: State, chosen: Ready) -> State {
  let state =
    State(..state, step: state.step + 1, at_instant: state.at_instant + 1)

  // Runaway runs and livelocks stop here; otherwise the event happens.
  case state.step > max_steps, state.at_instant > max_steps_per_instant {
    True, _ -> abort(state, "the run released more than its step budget")
    _, True ->
      abort(
        state,
        "livelock: one virtual instant held more than "
          <> int.to_string(max_steps_per_instant)
          <> " events",
      )
    False, False -> release_one(state, chosen)
  }
}

/// Carries out one released event.
fn release_one(state: State, chosen: Ready) -> State {
  // Each kind of event has its own effect on the world.
  case chosen {
    FromMail(sender:) -> {
      let assert Ok([head, ..rest]) = dict.get(state.mail, sender)
        as "a ready parcel is at the head of its queue"
      let delivered = head.deliver()

      // The parcel leaves its sender's queue; an empty queue is dropped.
      let mail = case rest {
        [] -> dict.delete(state.mail, sender)
        _ -> dict.insert(state.mail, sender, rest)
      }

      // The trace marks a parcel whose target was gone when it was released.
      let mark = case delivered {
        True -> "m "
        False -> "m! "
      }

      trace(State(..state, mail:), mark <> head.key)
    }

    FromTimer(key:) -> fire(state, key)

    FromSend(key:) -> send(state, key)

    FromAnswer(id:) -> answer(state, id)
  }
}

/// Fires one timer.
fn fire(state: State, key: String) -> State {
  let #(found, rest) =
    list.partition(state.timers, fn(timer) { timer.key == key })
  let state = State(..state, timers: rest)

  // Keys are unique, so there is exactly one.
  case found {
    [timer, ..] -> {
      timer.wake()

      // A reader's deadline that fires also closes its connection.
      let closed = case timer.wire {
        Some(wire) -> set.insert(state.closed_wires, wire)
        None -> state.closed_wires
      }

      trace(State(..state, closed_wires: closed), "t " <> key)
    }

    [] -> state
  }
}

/// Releases one request to the mailbox, or drops it.
fn send(state: State, key: String) -> State {
  let #(found, rest) = list.partition(state.sends, fn(send) { send.key == key })
  let assert [parked, ..] = found as "a ready request is parked"
  let id = state.next_request
  let request =
    Request(
      node: parked.node,
      tag: parked.tag,
      wire: parked.wire,
      read: parked.read,
    )
  let state =
    State(
      ..state,
      sends: rest,
      next_request: id + 1,
      requests: dict.insert(state.requests, id, request),
    )
  let faults = state.world.faults
  let exchange = exchange_label(state, parked.node, parked.read)
  let one_kind =
    ffi_vm.table_take(faults, world.ExchangeDropKey(parked.node, exchange))

  // Only a fault aimed at this kind of exchange is counted.
  let state = case one_kind {
    Ok(_) -> mark(state, "dropped " <> exchange)
    Error(Nil) -> state
  }

  let dropped =
    result.lazy_or(one_kind, fn() {
      ffi_vm.table_take(faults, world.DropKey(parked.node))
    })

  // A dropped request never arrives; an undecodable one is refused by the
  // binding; anything else runs in a process of its own at the mailbox.
  case dropped, parked.read {
    Ok(_), _ -> trace(state, "s drop " <> key)

    Error(Nil), net.Undecodable(refusal) ->
      trace(
        State(
          ..state,
          answers: dict.insert(state.answers, id, protocol.Refused(refusal)),
        ),
        "s refuse " <> key,
      )

    Error(Nil), net.Decoded(decoded) -> {
      let inbox = state.world.inbox
      let mailbox = state.mailbox.node
      let pid =
        process.spawn_unlinked(fn() {
          let response = mailbox_node.handle(mailbox, decoded)
          process.send(inbox, world.Answered(id:, response:))
        })
      let tag = "req" <> int.to_string(id)
      trace(
        State(..state, who: dict.insert(state.who, pid, tag), spawned: [
          pid,
          ..state.spawned
        ]),
        "s " <> tag <> " " <> key,
      )
    }
  }
}

/// The name of a request's exchange, or nothing that a fault can be armed
/// under.
fn exchange_label(state: State, node: String, read: net.Read) -> String {
  exchange_of(state, node, read)
  |> result.map(seed.exchange_name)
  |> result.unwrap("")
}

/// Takes the lie armed for one kind of exchange, and leaves it armed for
/// the rest of its times.
fn take_lies(state: State, key: world.FaultKey) -> Result(seed.Lie, Nil) {
  let faults = state.world.faults

  // The last lie leaves nothing armed.
  case ffi_vm.table_take(faults, key) {
    Ok(world.LiesArm(lie:, times:)) if times > 1 -> {
      ffi_vm.table_put(faults, key, world.LiesArm(lie:, times: times - 1))
      Ok(lie)
    }
    Ok(world.LiesArm(lie:, times: _)) -> Ok(lie)
    Ok(_) | Error(Nil) -> Error(Nil)
  }
}

/// Tells one lie in an answer to a request of one kind.
fn lie_about(
  state: State,
  request: Request,
  exchange: String,
  response: Response,
  lie: seed.Lie,
  label: String,
) -> State {
  let #(at, rng) = rng.below(state.rng, 1_000_000)

  // Bytes that did not decode have no request for a lie to fit.
  let response = case request.read {
    net.Decoded(read) -> net.mislead(read, response, lie, at)
    net.Undecodable(_) -> response
  }

  list.each(net.lie(response, lie, at), fn(piece) {
    process.send(request.wire, piece)
  })

  // A request with no proofs left is excused only if its daemon was told
  // one of these.
  let intro = case lie {
    seed.Refuse(protocol.BadAdmission) | seed.Offers(_) ->
      intro_ledger.lied_about_postage(state.intro, request.node)
    _ -> state.intro
  }

  answered_wire(State(..state, rng:, intro:), request.wire)
  |> mark("lied " <> exchange <> " " <> string.inspect(lie))
  |> trace(label <> " lie " <> string.inspect(lie))
}

/// Hands the mailbox's answer to the client, lost or lied about if a fault
/// is armed. A fault armed for this kind of exchange comes first.
fn answer(state: State, id: Int) -> State {
  let assert Ok(request) = dict.get(state.requests, id)
    as "its request was released"
  let assert Ok(response) = dict.get(state.answers, id)
    as "a ready answer is parked"
  let exchange = exchange_label(state, request.node, request.read)
  let lost =
    ffi_vm.table_take(
      state.world.faults,
      world.ExchangeLoseKey(request.node, exchange),
    )

  // A lost answer cannot also be a lie, so that lie stays armed.
  let lie = case lost {
    Ok(_) -> Error(Nil)
    Error(Nil) -> take_lies(state, world.ExchangeLieKey(request.node, exchange))
  }

  let label = "a" <> int.to_string(id) <> " " <> response_name(response)
  let taken = State(..state, answers: dict.delete(state.answers, id))

  // With neither fault, an older kind may still be armed for the daemon.
  case lost, lie {
    Ok(_), _ -> taken |> mark("lost " <> exchange) |> trace(label <> " lost")
    Error(Nil), Ok(lie) ->
      lie_about(taken, request, exchange, response, lie, label)
    Error(Nil), Error(Nil) -> answer_any(state, id)
  }
}

/// Hands over an answer that no fault of its own kind took.
fn answer_any(state: State, id: Int) -> State {
  let assert Ok(response) = dict.get(state.answers, id)
    as "a ready answer is parked"
  let assert Ok(request) = dict.get(state.requests, id)
    as "its request was released"
  let state = State(..state, answers: dict.delete(state.answers, id))
  let faults = state.world.faults
  let label = "a" <> int.to_string(id) <> " " <> response_name(response)

  // A loss leaves the reader to its deadline; a lie hands it wrong bytes;
  // otherwise it gets the real answer.
  case
    ffi_vm.table_take(faults, world.LoseKey(request.node)),
    ffi_vm.table_take(faults, world.LieKey(request.node))
  {
    Ok(_), _ -> trace(state, label <> " lost")

    Error(Nil), Ok(world.LieArm(lie:)) -> {
      let #(at, rng) = rng.below(state.rng, 1_000_000)
      list.each(net.lie(response, lie, at), fn(piece) {
        process.send(request.wire, piece)
      })

      // A lie to an `Append` excuses the row it fails; nothing else is a row.
      let lied = case appended(request.read) {
        Ok(envelope) -> set.insert(state.lied, #(request.node, envelope))
        Error(Nil) -> state.lied
      }

      // Every envelope in a lied-about batch may have been dropped by its reader.
      let corrupted =
        list.fold(batch_envelopes(response), state.corrupted, set.insert)

      let state =
        answered_wire(State(..state, rng:, lied:, corrupted:), request.wire)
      trace(state, label <> " lie " <> string.inspect(lie))
    }

    Error(Nil), _ -> {
      let alive = wire_alive(request.wire)
      process.send(request.wire, world.Data(net.frame(response)))

      // An answer handed intact to a reader still alive to act on it is
      // the moment a code run's verdict is decided (`sim/code_ledger`).
      let ledger = case alive, request.read {
        True, net.Decoded(decoded) ->
          code_ledger.delivered(state.ledger, decoded, response)
        _, _ -> state.ledger
      }

      // The same moment is when a receipt lets a request be delivered.
      let intro = case alive, request.read {
        True, net.Decoded(decoded) ->
          intro_ledger.delivered(state.intro, decoded, response)
        _, _ -> state.intro
      }

      trace(answered_wire(State(..state, ledger:, intro:), request.wire), label)
    }
  }
}

/// The envelope an `Append` request carries.
fn appended(read: net.Read) -> Result(BitArray, Nil) {
  case read {
    net.Decoded(protocol.Append(envelope:, ..)) -> Ok(id.to_bytes(envelope))

    net.Decoded(protocol.CreateQueue(..))
    | net.Decoded(protocol.Fetch(..))
    | net.Decoded(protocol.Ack(..))
    | net.Decoded(protocol.DeleteQueue(..))
    | net.Decoded(protocol.PutBlob(..))
    | net.Decoded(protocol.GetBlob(..))
    | net.Decoded(protocol.OpenRendezvous(..))
    | net.Decoded(protocol.ClaimRendezvous(..))
    | net.Decoded(protocol.RendezvousSend(..))
    | net.Decoded(protocol.RendezvousFetch(..))
    | net.Decoded(protocol.CloseRendezvous(..))
    | net.Decoded(protocol.CreateIntroQueue(..))
    | net.Decoded(protocol.PutIntroKey(..))
    | net.Decoded(protocol.GetIntroKey(..))
    | net.Decoded(protocol.IntroAppend(..))
    | net.Undecodable(_) -> Error(Nil)
  }
}

/// The envelope ids a fetch response hands its reader.
fn batch_envelopes(response: Response) -> List(BitArray) {
  case response {
    protocol.Batch(envelopes:) ->
      list.map(envelopes, fn(stored) { id.to_bytes(stored.envelope) })

    protocol.QueueCreated(..)
    | protocol.Appended(..)
    | protocol.Acked
    | protocol.QueueDeleted
    | protocol.BlobStored(..)
    | protocol.SealedBlob(..)
    | protocol.RendezvousOpened(..)
    | protocol.RendezvousClaimed(..)
    | protocol.RendezvousSent
    | protocol.RendezvousMessages(..)
    | protocol.RendezvousClosed
    | protocol.IntroKeyStored
    | protocol.IntroKeyServed(..)
    | protocol.Refused(..) -> []
  }
}

/// Closes a connection that has its answer, and takes its reader's
/// deadline off the wheel: the simulated network owns that timer, and a
/// reader that was answered never sees it fire, so leaving it armed would
/// only hand a stale `Expired` to whatever the reader's process does next.
fn answered_wire(state: State, wire: Subject(Wire)) -> State {
  State(
    ..state,
    closed_wires: set.insert(state.closed_wires, wire),
    timers: list.filter(state.timers, fn(timer) { timer.wire != Some(wire) }),
  )
}

/// A value-free name for a response, for the trace.
fn response_name(response: Response) -> String {
  case response {
    protocol.QueueCreated(..) -> "created"
    protocol.Appended(..) -> "appended"
    protocol.Batch(envelopes:) ->
      "batch " <> int.to_string(list.length(envelopes))
    protocol.Acked -> "acked"
    protocol.QueueDeleted -> "deleted"
    protocol.BlobStored(..) -> "blob_stored"
    protocol.SealedBlob(..) -> "sealed_blob"
    protocol.RendezvousOpened(..) -> "rendezvous_opened"
    protocol.RendezvousClaimed(..) -> "rendezvous_claimed"
    protocol.RendezvousSent -> "rendezvous_sent"
    protocol.RendezvousMessages(messages:) ->
      "rendezvous_messages " <> int.to_string(list.length(messages))
    protocol.RendezvousClosed -> "rendezvous_closed"
    protocol.IntroKeyStored -> "intro_key_stored"
    protocol.IntroKeyServed(..) -> "intro_key_served"
    protocol.Refused(reason:) -> "refused " <> string.inspect(reason)
  }
}

/// Appends a line to the event trace. A loud run prints it, with the log
/// lines the daemons wrote since the last one; a quiet run collects the
/// log lines once, at the end, for the snapshot.
fn trace(state: State, line: String) -> State {
  let entry =
    int.to_string(state.step) <> "@" <> int.to_string(state.now) <> " " <> line

  // Only a loud run pays for reading the sink at every step.
  case state.options.verbose {
    Loud -> {
      let logs = ffi_vm.sink_lines(state.sink)
      io.println(entry)
      list.each(logs, fn(log) { io.println("    " <> string.trim_end(log)) })
      State(
        ..state,
        trace: [entry, ..state.trace],
        logs: list.append(logs, state.logs),
      )
    }

    Quiet -> State(..state, trace: [entry, ..state.trace])
  }
}

// ----------------------------------------------------------------- oracle

/// Reads every node's tables at this instant.
fn view(state: State) -> #(oracle.View, State) {
  let a_now = world.clock(state.world, "a")().unix_seconds
  let b_now = world.clock(state.world, "b")().unix_seconds
  let #(a, cache) =
    oracle.read_node("a", state.a.keeper, state.decoder, state.cache, a_now)
  let #(b, cache) =
    oracle.read_node("b", state.b.keeper, state.decoder, cache, b_now)
  let current =
    oracle.View(
      a:,
      b:,
      envelopes: tables.envelopes(state.mailbox.keeper),
      tombstones: tables.tombstones(state.mailbox.keeper),
    )

  #(current, State(..state, cache:))
}

/// What the runner did, as the oracle needs it.
fn facts(state: State) -> oracle.Facts {
  let entries = dict.to_list(state.ops)

  // An op with no outcome never returned; one with `Other` returned
  // something it should not have.
  let unfinished =
    list.filter_map(entries, fn(entry) {
      case entry.1.1 {
        None -> Ok(entry.0)
        Some(_) -> Error(Nil)
      }
    })
  let unexpected =
    list.filter_map(entries, fn(entry) {
      case entry.1.1 {
        Some(world.Other(text:)) -> Ok(#(entry.0, text))
        _ -> Error(Nil)
      }
    })

  oracle.Facts(
    lied_appends: state.lied,
    unfinished: list.sort(unfinished, int.compare),
    unexpected: list.sort(unexpected, fn(x, y) { int.compare(x.0, y.0) }),
    tombstoned: state.tombstoned,
    corrupted: state.corrupted,
    failures_seen: state.failures_seen,
    code_runs: code_ledger.runs(state.ledger),
    code_pairings: code_ledger.pairings(state.ledger, state.fault_events),
    owed: code_ledger.owed(state.ledger, state.fault_events),
    released: code_ledger.released(state.ledger),
    late: state.late,
    conditions: case
      state.fault_events == 0
      && !list.contains(state.script.enabled, seed.NetDelay)
    {
      True -> oracle.Fair
      False -> oracle.Faulted
    },
  )
}

/// The daemon an op acts on, for the ops that act on one.
fn party_of(op: Op) -> Result(Party, Nil) {
  case op {
    seed.Send(party:, ..)
    | seed.Burst(party:, ..)
    | seed.Consume(party:)
    | seed.Invite(party:)
    | seed.Accept(party:, ..)
    | seed.Approve(party:)
    | seed.End(party:, ..)
    | seed.Raise(party:, ..)
    | seed.Exceed(party:, ..)
    | seed.ArmEngine(party:, ..)
    | seed.ArmLoss(party:, ..)
    | seed.ArmLie(party:, ..)
    | seed.Forge(party:, ..)
    | seed.Restart(party:)
    | seed.CodeInvite(party:)
    | seed.CodeAccept(party:, ..)
    | seed.Publish(party:, ..)
    | seed.Ask(party:, ..)
    | seed.Decide(party:, ..)
    | seed.Rotate(party:, ..)
    | seed.Unpublish(party:, ..)
    | seed.Move(party:, ..)
    | seed.AcceptChange(party:, ..)
    | seed.Race(party:, ..)
    | seed.ArmJob(party:, ..)
    | seed.ArmExchange(party:, ..)
    | seed.Interrupt(party:, ..) -> Ok(party)

    seed.Advance(..)
    | seed.ArmStore(..)
    | seed.ToggleMailbox
    | seed.SetSkew(..)
    | seed.Kill(..)
    | seed.RestoreMailbox
    | seed.Stranger(..)
    | seed.Sleep(..) -> Error(Nil)
  }
}

/// The safety checks, after a step that wrote something.
fn safety(state: State) -> State {
  let #(current, state) = view(state)
  let tombstoned =
    list.fold(current.tombstones, state.tombstoned, fn(acc, row) {
      set.insert(acc, #(row.queue, row.envelope))
    })

  // Every failure a daemon has recorded is remembered, so a later step
  // that finds one gone inside its window is caught (`failures_kept`).
  let failures_seen =
    [current.a, current.b]
    |> list.fold(state.failures_seen, fn(acc, node) {
      list.fold(node.failures, acc, fn(acc, row) {
        set.insert(acc, #(node.name, row))
      })
    })
  let state =
    [current.a, current.b]
    |> list.fold(State(..state, tombstoned:, failures_seen:), note_processed)
  let #(violations, excuses) = oracle.safety(current, facts(state))
  let #(intro, found) = intro_ledger.observe(state.intro, current)

  record(State(..state, intro:), list.append(violations, found), excuses)
}

/// Looks at each envelope a daemon has just processed. One on an offer's
/// queue can no longer consume the offer once it has expired or the
/// daemon's clock is past its deadline. The clock may have been set back
/// since the offer expired, so both are checked.
fn note_processed(state: State, node: oracle.Node) -> State {
  let fresh =
    list.filter(node.processed, fn(row) {
      !set.contains(state.processed_seen, #(node.name, row.envelope))
    })

  list.fold(fresh, state, fn(state, row) {
    let over =
      list.any(node.offers, fn(offer) {
        offer.inbox_queue == row.queue
        && { offer.deadline < node.now || offer.phase == "expired" }
      })

    // Being late is final, because an offer's deadline never moves.
    let late = case over {
      True -> set.insert(state.late, row.envelope)
      False -> state.late
    }

    State(
      ..state,
      late:,
      processed_seen: set.insert(state.processed_seen, #(
        node.name,
        row.envelope,
      )),
    )
  })
}

/// What the published-name ledger needs at the end of a run.
fn intro_ending(state: State) -> intro_ledger.Ending {
  intro_ledger.Ending(
    now: world.true_seconds(state.world),
    admissions: tables.admissions(state.mailbox.keeper),
    facts: facts(state),
  )
}

/// Every liveness check over one view.
fn liveness(
  state: State,
  current: oracle.View,
) -> #(List(oracle.Violation), List(oracle.Excuse)) {
  let #(broken, excused) = oracle.liveness(current, facts(state))
  let #(intro_broken, intro_excused) =
    intro_ledger.liveness(state.intro, current, intro_ending(state))

  #(list.append(broken, intro_broken), list.append(excused, intro_excused))
}

/// Adds findings to the run, each once.
fn record(
  state: State,
  violations: List(oracle.Violation),
  excuses: List(oracle.Excuse),
) -> State {
  let new_violations =
    list.filter(violations, fn(found) {
      !list.contains(state.violations, found)
    })
  let new_excuses =
    list.filter(excuses, fn(found) { !list.contains(state.excuses, found) })

  State(
    ..state,
    violations: list.append(list.reverse(new_violations), state.violations),
    excuses: list.append(list.reverse(new_excuses), state.excuses),
  )
}

// ------------------------------------------------------------------- heal

/// Turns every fault off and lets time run until the liveness check
/// passes or the budget is spent. Nothing is restarted, reconnected or
/// reset: the world only stops misbehaving.
fn heal(state: State) -> State {
  let cells = state.world.cells
  ffi_vm.table_clear(state.world.faults)
  ffi_vm.cells_put(cells, world.mailbox_down_cell, 0)
  ffi_vm.cells_put(cells, world.skew_a_cell, 0)
  ffi_vm.cells_put(cells, world.skew_b_cell, 0)
  ffi_vm.cells_put(cells, world.skew_mailbox_cell, 0)

  let state = trace(State(..state, delay: Prompt), "heal")
  heal_rounds(state, state.now + heal_budget_ms)
}

/// One heal round at a time, checking liveness every thirty virtual
/// seconds.
fn heal_rounds(state: State, budget_end: Int) -> State {
  let state = pump(state, state.now + heal_round_ms)
  let check = state.now % 30_000 < heal_round_ms

  // The run stops healing once liveness holds or the budget is spent.
  case state.aborted, state.now >= budget_end {
    Some(_), _ -> state
    None, True -> state
    None, False ->
      case check {
        False -> heal_rounds(state, budget_end)
        True ->
          case live(state) {
            #(True, state) -> state
            #(False, state) -> heal_rounds(state, budget_end)
          }
      }
  }
}

/// Whether the liveness check passes now.
fn live(state: State) -> #(Bool, State) {
  let #(current, state) = view(state)
  let #(violations, _) = liveness(state, current)
  #(violations == [], state)
}

/// The liveness check, and the trees still being alive.
fn final_checks(state: State) -> State {
  let state = settle(state)
  let #(current, state) = view(state)
  let #(violations, excuses) = liveness(state, current)
  let trees =
    [
      #("a", api.supervisor(state.a.handle)),
      #("b", api.supervisor(state.b.handle)),
      #("m", state.mailbox.supervisor),
    ]
    |> list.filter_map(fn(pair) {
      case process.is_alive(pair.1) {
        True -> Error(Nil)
        False -> Ok(oracle.Violation("trees_alive", pair.0 <> " tree died"))
      }
    })

  record(state, list.append(violations, trees), excuses)
}

// --------------------------------------------------------------- snapshot

/// Everything a double run compares: the event trace, every op's outcome,
/// the daemons' log lines, and every table of every node.
fn snapshot(state: State) -> List(String) {
  let outcomes =
    dict.to_list(state.ops)
    |> list.sort(fn(x, y) { int.compare(x.0, y.0) })
    |> list.map(fn(entry) {
      "op " <> int.to_string(entry.0) <> " " <> string.inspect(entry.1.1)
    })
  let daemon_tables = [
    "relationships", "offers", "outbox", "processed", "deliveries",
    "sent_messages", "audit", "meta", "rendezvous_failures", "intro_names",
    "intro_requests", "intro_floor", "intro_sends", "intro_pins",
  ]
  let mailbox_tables = [
    "grants", "queues", "envelopes", "tombstones", "rendezvous",
    "rendezvous_messages", "intro_keys", "intro_admissions", "intro_state",
  ]
  let dumps =
    list.flatten([
      list.flat_map(daemon_tables, fn(table) {
        tables.dump(state.a.keeper, table)
        |> list.map(fn(row) { "a." <> table <> " " <> row })
      }),
      list.flat_map(daemon_tables, fn(table) {
        tables.dump(state.b.keeper, table)
        |> list.map(fn(row) { "b." <> table <> " " <> row })
      }),
      list.flat_map(mailbox_tables, fn(table) {
        tables.dump(state.mailbox.keeper, table)
        |> list.map(fn(row) { "m." <> table <> " " <> row })
      }),
    ])

  let logs = list.append(ffi_vm.sink_lines(state.sink), state.logs)

  list.flatten([
    list.reverse(state.trace),
    outcomes,
    list.sort(logs, string.compare),
    dumps,
  ])
}

/// Stops every process the run started and releases its stores.
fn teardown(state: State) -> Nil {
  process.kill(api.supervisor(state.a.handle))
  process.kill(api.supervisor(state.b.handle))
  process.kill(state.mailbox.supervisor)
  list.each(state.spawned, process.kill)

  let _ = ffi_vm.quiesce(50_000_000)
  let _ = drain(state)
  let _ = sqlight.close(state.a.keeper)
  let _ = sqlight.close(state.b.keeper)
  let _ = sqlight.close(state.mailbox.keeper)
  let _ = mailbox_store.close(state.mailbox.holder)

  ffi_vm.table_delete(state.world.faults)
  ffi_vm.table_delete(state.world.fired)
  ffi_vm.table_delete(state.handles)
  ffi_vm.uninstall_sink(state.sink)
  option.map(state.logger, ffi_vm.restore_logger)
  |> option.unwrap(Nil)
}
