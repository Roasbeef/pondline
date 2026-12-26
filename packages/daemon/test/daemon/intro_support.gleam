//// Fixtures for the published-name tests (ADR-017).
////
//// A record can name only an onion mailbox, and these tests use no Tor. So
//// every daemon here is configured with an onion mailbox, and its dialer
//// answers each of two fixed onion addresses with a loopback connection to
//// a real mailbox node. The daemon, its record and its tickets are what
//// they would be over Tor, and no production check is relaxed.
////
//// The dialer also decodes every request it carries and logs it with its
//// mailbox, so a test asserts on the calls that were made. A test can make
//// it fail a request or lose its answer. A `Control` actor holds that log
//// and those faults, and the faults of the engine's jobs.
////
//// `GetIntroKey`, its answer and `IntroAppend` are used in this module and
//// in no other test, because their wire types are changing.

import core/crypto/keys
import core/endpoint.{type Endpoint}
import core/envelope
import core/id.{type Id, type Queue}
import core/intro_key.{type IntroKey}
import core/intro_pow
import core/intro_seal.{Fields}
import core/limits
import core/mailbox/codec
import core/mailbox/protocol
import core/name_record
import core/offer
import core/secret.{type Secret}
import core/ticket
import core/time.{type Instant, Instant}
import daemon/api
import daemon/config.{type Config}
import daemon/engine
import daemon/intro
import daemon/intro_fetcher
import daemon/mailbox_client
import daemon/node
import daemon/support.{type Mailbox}
import daemon/transport
import gleam/bit_array
import gleam/dict.{type Dict}
import gleam/dynamic/decode
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import gleam/string
import primitives
import primitives/suite
import sqlight
import weft/poll
import weft/timer

/// The named daemon's mailbox.
const home_onion =
  "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"

/// The requesters' mailbox.
const their_onion =
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad.onion"

/// Two mailboxes, the control, and the names of the named daemon's wall and
/// monotonic clock shifts.
pub type World {
  World(
    home: Mailbox,
    theirs: Mailbox,
    control: Subject(ControlMessage),
    wall: String,
    running: String,
  )
}

/// Which of the two mailboxes a request went to.
pub type Place {
  Home
  Theirs
}

/// What the network does to one request.
pub type Fault {
  /// Carry it and its answer.
  Pass

  /// Fail before the mailbox sees it.
  Unsent

  /// Let the mailbox handle it, then lose its answer.
  Unanswered
}

/// One request the dialer carried, in the order it was sent.
pub type Call {
  Call(place: Place, request: protocol.Request)
}

pub opaque type ControlMessage {
  Sent(call: Call, reply: Subject(fn(Call) -> Fault))
  Log(reply: Subject(List(Call)))
  SetNetwork(decide: fn(Call) -> Fault, reply: Subject(Nil))
  SetJob(kind: engine.JobKind, fate: engine.JobFate, reply: Subject(Nil))
  ClearJobs(reply: Subject(Nil))
  Job(kind: engine.JobKind, reply: Subject(engine.JobFate))
  JobCount(kind: engine.JobKind, reply: Subject(Int))
}

type Control {
  Control(
    calls: List(Call),
    decide: fn(Call) -> Fault,
    fates: Dict(engine.JobKind, engine.JobFate),
    jobs: Dict(engine.JobKind, Int),
  )
}

fn start_control() -> Subject(ControlMessage) {
  let first =
    Control(
      calls: [],
      decide: fn(_) { Pass },
      fates: dict.new(),
      jobs: dict.new(),
    )
  let assert Ok(started) =
    actor.new(first)
    |> actor.on_message(fn(state: Control, message) {
      case message {
        Sent(call:, reply:) -> {
          process.send(reply, state.decide)
          actor.continue(Control(..state, calls: [call, ..state.calls]))
        }

        Log(reply:) -> {
          process.send(reply, list.reverse(state.calls))
          actor.continue(state)
        }

        SetNetwork(decide:, reply:) -> {
          process.send(reply, Nil)
          actor.continue(Control(..state, decide:))
        }

        SetJob(kind:, fate:, reply:) -> {
          process.send(reply, Nil)
          let fates = dict.insert(state.fates, kind, fate)
          actor.continue(Control(..state, fates:))
        }

        ClearJobs(reply:) -> {
          process.send(reply, Nil)
          actor.continue(Control(..state, fates: dict.new()))
        }

        Job(kind:, reply:) -> {
          process.send(
            reply,
            dict.get(state.fates, kind) |> result.unwrap(engine.Apply),
          )
          let jobs =
            dict.upsert(state.jobs, kind, fn(seen) {
              option.unwrap(seen, 0) + 1
            })
          actor.continue(Control(..state, jobs:))
        }

        JobCount(kind:, reply:) -> {
          process.send(reply, dict.get(state.jobs, kind) |> result.unwrap(0))
          actor.continue(state)
        }
      }
    })
    |> actor.start

  started.data
}

/// Every request sent so far, oldest first.
pub fn calls(world: World) -> List(Call) {
  process.call(world.control, 5000, Log)
}

/// Every request so far that `wanted` accepts.
pub fn calls_where(world: World, wanted: fn(Call) -> Bool) -> List(Call) {
  list.filter(calls(world), wanted)
}

/// Decides what the network does to each request from now on.
pub fn network(world: World, decide: fn(Call) -> Fault) -> Nil {
  process.call(world.control, 5000, SetNetwork(decide, _))
}

/// Gives every later job of this kind a fate.
pub fn job(world: World, kind: engine.JobKind, fate: engine.JobFate) -> Nil {
  process.call(world.control, 5000, SetJob(kind, fate, _))
}

/// Lets every job apply again.
pub fn clear_jobs(world: World) -> Nil {
  process.call(world.control, 5000, ClearJobs)
}

/// How many jobs of this kind the named daemon's engine was given.
pub fn job_count(world: World, kind: engine.JobKind) -> Int {
  process.call(world.control, 5000, JobCount(kind, _))
}

/// Two mailboxes and a control.
pub fn start_world() -> World {
  World(
    home: support.start_mailbox(),
    theirs: support.start_mailbox(),
    control: start_control(),
    wall: support.fresh("wall"),
    running: support.fresh("running"),
  )
}

fn onion(host: String) -> Endpoint {
  let assert Ok(address) = endpoint.parse_onion(host)
  let assert Ok(port) = endpoint.port(9000)
  endpoint.Onion(address, port)
}

/// The named daemon's mailbox, as its record names it.
pub fn home_endpoint() -> Endpoint {
  onion(home_onion)
}

/// The requesters' mailbox, as their tickets name it.
pub fn their_endpoint() -> Endpoint {
  onion(their_onion)
}

/// A dialer that carries the two onion addresses to their mailboxes.
pub fn dialer(world: World) -> transport.Dialer {
  transport.new_dialer(endpoint.TorOnly, fn(address, _, group, timeout) {
    let place = case endpoint.onion_host(address) == home_onion {
      True -> Home
      False -> Theirs
    }
    let mailbox = case place {
      Home -> world.home
      Theirs -> world.theirs
    }
    let assert Ok(port) = endpoint.port(mailbox.port)

    transport.dial(
      support.loopback_dialer(),
      endpoint.Loopback(port),
      group,
      timeout,
    )
    |> result.map(carried(world, place, _))
  })
}

/// A connection that logs its request and applies the fault chosen for it.
fn carried(
  world: World,
  place: Place,
  inner: transport.Connection,
) -> transport.Connection {
  transport.Connection(..inner, send: fn(bytes) {
    let assert Ok(request) = codec.decode_request(body_of(bytes))
      as "the client sends one whole request"

    // The decision runs here and not in the control, so that it may use the
    // engine, whose own fault hook asks the control.
    let call = Call(place, request)
    let decide = process.call(world.control, 5000, Sent(call, _))

    case decide(call) {
      Pass -> inner.send(bytes)
      Unsent -> Error(transport.Closed)

      // Reading the answer before closing proves that the mailbox handled
      // the request. The client then finds the connection closed.
      Unanswered -> {
        let _ = inner.send(bytes)
        let _ = inner.receive(65_536, 30_000)
        inner.close()
        Error(transport.Closed)
      }
    }
  })
}

fn body_of(bytes: BitArray) -> BitArray {
  case bytes {
    <<13, 10, 13, 10, body:bytes>> -> body
    <<_, rest:bytes>> -> body_of(rest)
    _ -> <<>>
  }
}

/// The named daemon's configuration on a fresh directory.
pub fn named_config(world: World) -> Config {
  let real = poll.monotonic()

  config.Config(
    ..config.new(
      support.fresh("named"),
      config.Mailbox(
        endpoint: home_endpoint(),
        provisioning_file: world.home.provisioning_file,
      ),
      endpoint.TorOnly,
    ),
    dialer: Some(dialer(world)),
    clock: support.shiftable_clock(world.wall),
    poll_clock: poll.Clock(..real, now: fn() {
      real.now() + running_shift(world) * 1000
    }),
    engine_faults: Some(fn(kind) {
      process.call(world.control, 5000, Job(kind, _))
    }),
  )
}

/// The shift of the named daemon's monotonic clock, in seconds, read
/// through a shiftable clock because that is where the store of shifts is.
fn running_shift(world: World) -> Int {
  let Instant(shifted) = support.shiftable_clock(world.running)()
  let Instant(wall) = support.now()
  shifted - wall
}

/// Sets the named daemon's wall clock `seconds` ahead of the true time, or
/// behind it.
pub fn shift_wall(world: World, seconds: Int) -> Nil {
  support.shift_clock(world.wall, seconds)
}

/// Sets how much more running time the named daemon has seen.
pub fn shift_running(world: World, seconds: Int) -> Nil {
  support.shift_clock(world.running, seconds)
}

/// Starts a requester: an ordinary daemon at the other mailbox.
pub fn start_requester(world: World) -> api.Daemon {
  let settings =
    config.Config(
      ..config.new(
        support.fresh("requester"),
        config.Mailbox(
          endpoint: their_endpoint(),
          provisioning_file: world.theirs.provisioning_file,
        ),
        endpoint.TorOnly,
      ),
      dialer: Some(dialer(world)),
    )
  let assert Ok(daemon) = node.start(settings)
  daemon
}

/// The published name the tests use.
pub fn agents() -> name_record.Name {
  let assert Ok(name) = name_record.parse_name("agents@example.com")
  name
}

/// Another name of the same daemon.
pub fn other_name() -> name_record.Name {
  let assert Ok(name) = name_record.parse_name("help@example.org")
  name
}

/// The one name of a daemon that holds one.
pub fn only_name(daemon: api.Daemon) -> intro.Name {
  let assert Ok([name]) = engine.names(api.engine_handle(daemon))
  name
}

/// Starts a named daemon and creates the name, with its record.
pub fn start_named(
  world: World,
  approval: offer.Approval,
) -> #(api.Daemon, Config, name_record.Record) {
  let settings = named_config(world)
  let assert Ok(daemon) = node.start(settings)
  let assert Ok(api.NameView(record: Some(record), ..)) =
    api.name_create(daemon, agents(), approval)

  #(daemon, settings, record)
}

/// Starts a named daemon with no workers, and publishes the name by hand,
/// so that a test decides when each step happens.
pub fn start_still(
  world: World,
  approval: offer.Approval,
) -> #(api.Daemon, Config, intro.Name) {
  let settings = named_config(world)
  let assert Ok(daemon) = node.start_offline(settings)
  let assert Ok(Nil) =
    engine.create_name(api.engine_handle(daemon), agents(), approval)
  publish_by_hand(world, daemon)

  #(daemon, settings, only_name(daemon))
}

/// Does what the keeper would, for a daemon that has none.
pub fn publish_by_hand(world: World, daemon: api.Daemon) -> Nil {
  let engine = api.engine_handle(daemon)
  let assert Ok(work) = engine.name_work(engine)

  list.each(work, fn(one) {
    let assert intro.Publish(name:, keys:, ..) = one
    let provision = provision(world)
    let assert Ok(protocol.QueueCreated(_)) =
      home_call(
        world,
        protocol.CreateIntroQueue(
          provision:,
          queue: name.queue,
          read: name.read,
          admin: name.admin,
        ),
      )
    let assert Ok(protocol.IntroKeyStored) =
      home_call(
        world,
        protocol.PutIntroKey(queue: name.queue, admin: name.admin, keys:),
      )
    let assert Ok(Nil) = engine.name_settled(engine, name.queue, name.revision)
  })
}

/// An intro fetcher's configuration for a daemon with no workers, so that
/// a test runs each round itself.
pub fn fetcher_config(
  world: World,
  daemon: api.Daemon,
) -> intro_fetcher.Config {
  let engine = api.engine_handle(daemon)
  let assert Ok([queue]) = engine.intro_queues(engine)

  intro_fetcher.Config(
    dialer: dialer(world),
    engine:,
    status: api.status_handle(daemon),
    queue:,
    suite: suite.suite(),
    timer: timer.WallClock,
  )
}

/// One call to the named daemon's mailbox, made by the test.
pub fn home_call(
  world: World,
  request: protocol.Request,
) -> Result(protocol.Response, mailbox_client.ClientError) {
  mailbox_client.call(dialer(world), home_endpoint(), "test", request, 10_000)
}

/// One call to whichever mailbox an endpoint names, made by the test.
pub fn call_at(
  world: World,
  mailbox: Endpoint,
  request: protocol.Request,
) -> Result(protocol.Response, mailbox_client.ClientError) {
  mailbox_client.call(dialer(world), mailbox, "test", request, 10_000)
}

/// The envelopes an intro queue holds now, oldest first.
pub fn stored(world: World, name: intro.Name) -> List(envelope.StoredEnvelope) {
  let request =
    protocol.Fetch(
      queue: name.queue,
      read: name.read,
      wait_seconds: 0,
      max_envelopes: limits.fetch_batch_envelopes,
    )
  let assert Ok(protocol.Batch(envelopes:)) = home_call(world, request)
  envelopes
}

// ------------------------------------------------------ the requester

/// The key documents the mailbox serves for a queue, current first, or
/// `Error(Nil)` when it serves none.
pub fn served_keys(
  world: World,
  queue: Id(Queue),
) -> Result(List(IntroKey), Nil) {
  case home_call(world, protocol.GetIntroKey(queue)) {
    Ok(protocol.IntroKeyServed(keys:, ..)) ->
      Ok([
        keys.current,
        ..option.map(keys.previous, fn(key) { [key] })
        |> option.unwrap([])
      ])

    Ok(_) | Error(_) -> Error(Nil)
  }
}

/// The hash of a key document.
pub fn hash_of(key: IntroKey) -> intro_key.KeyHash {
  intro_key.key_hash(suite.suite(), key)
}

/// Seals a request to whichever served key a record names, as a requester
/// does after it has checked the hash.
pub fn seal(
  world: World,
  record: name_record.Record,
  ticket: Secret,
  description: BitArray,
  deadline: Instant,
) -> BitArray {
  let assert Ok(keys) = served_keys(world, name_record.queue(record))
  let assert Ok(key) =
    list.find(keys, fn(key) { hash_of(key) == name_record.key_hash(record) })
    as "the mailbox serves the key the record names"
  let assert Ok(request) =
    intro_seal.seal(
      suite.suite(),
      key,
      Fields(ticket:, deadline:, description:),
    )

  request
}

/// Appends a request with a real proof of work. The queue's difficulty is
/// first set to the least there is, which costs thousands of hashes and
/// not millions.
pub fn append(
  world: World,
  queue: Id(Queue),
  request: BitArray,
  deadline: Instant,
) -> Nil {
  execute(
    world.home.path,
    "UPDATE queues SET intro_difficulty = "
      <> int.to_string(limits.min_intro_pow_bits)
      <> " WHERE queue_id = "
      <> blob(id.to_bytes(queue)),
  )

  let assert Ok(protocol.IntroKeyServed(
    offers: [protocol.ProofOfWorkOffer(challenge:, difficulty:)],
    ..,
  )) = home_call(world, protocol.GetIntroKey(queue))
  let assert Ok(nonce) =
    intro_pow.solve(
      primitives.sha256,
      queue,
      challenge,
      primitives.sha256(request),
      difficulty,
      1,
      10_000_000,
    )
  let assert Ok(protocol.Appended(_)) =
    home_call(
      world,
      protocol.IntroAppend(
        queue:,
        request:,
        retention_deadline: deadline,
        admission: protocol.ProofOfWork(nonce:),
      ),
    )

  Nil
}

/// Mints a real ticket at the requester and sends it to the record's name,
/// as `intro request` will. Gives the ticket.
pub fn ask(
  world: World,
  requester: api.Daemon,
  record: name_record.Record,
  description: BitArray,
) -> Secret {
  let assert Ok(issued) =
    api.invite_ticket(requester, "named", offer.AutoApprove, 10)
  let deadline = in(3600)
  let request = seal(world, record, issued.ticket, description, deadline)
  append(world, name_record.queue(record), request, deadline)

  issued.ticket
}

/// This many seconds from now, by the true clock.
pub fn in(seconds: Int) -> Instant {
  time.add(support.now(), seconds)
}

/// Puts a request straight into an intro queue behind the mailbox, after
/// everything there. It skips the postage and the hourly rate, as a
/// mailbox that invents requests would. It wakes no waiting fetch.
pub fn inject(world: World, queue: Id(Queue), request: BitArray) -> Nil {
  let assert Ok(padded) = envelope.pad(request)
  inject_stored(world, queue, envelope.to_wire(padded))
}

/// `inject` for bytes already padded, or not a padded request at all.
pub fn inject_stored(world: World, queue: Id(Queue), bytes: BitArray) -> Nil {
  let digest = primitives.sha256(<<bytes:bits, int.random(1_000_000):64>>)
  let assert <<envelope:bytes-size(16), _:bytes>> = digest
  let seq =
    count(world.home.path, "SELECT coalesce(max(seq), 0) FROM envelopes") + 1

  support.restore_backup(world.home, [
    support.BackedUp(
      seq:,
      queue: id.to_bytes(queue),
      envelope:,
      digest:,
      deadline: in(86_000).unix_seconds,
      size: bit_array.byte_size(bytes),
      ciphertext: bytes,
    ),
  ])
}

/// A ticket at the requesters' mailbox that no invitation was stored for.
pub fn empty_ticket(n: Int) -> Secret {
  let assert Ok(made) = ticket.from_parts(their_endpoint(), <<n:256>>)
  ticket.encode(made)
}

/// A well-formed ticket for a loopback mailbox, which these daemons'
/// carrier policy forbids. The port is one a mailbox listens on, so a
/// connection that should not be made would be accepted.
pub fn loopback_ticket(world: World) -> Secret {
  let assert Ok(port) = endpoint.port(world.theirs.port)
  let assert Ok(made) = ticket.from_parts(endpoint.Loopback(port), <<77:256>>)
  ticket.encode(made)
}

/// A gate that holds every process that waits at it until it is opened.
pub type Gate =
  Subject(GateMessage)

pub opaque type GateMessage {
  Wait(reply: Subject(Nil))
  Open
}

/// A closed gate.
pub fn start_gate() -> Gate {
  let assert Ok(started) =
    actor.new(Some([]))
    |> actor.on_message(fn(waiting: Option(List(Subject(Nil))), message) {
      case message, waiting {
        Wait(reply:), Some(held) -> actor.continue(Some([reply, ..held]))

        Wait(reply:), None -> {
          process.send(reply, Nil)
          actor.continue(None)
        }

        Open, held -> {
          list.each(option.unwrap(held, []), process.send(_, Nil))
          actor.continue(None)
        }
      }
    })
    |> actor.start
  started.data
}

/// Waits until the gate is open.
pub fn wait_at(gate: Gate) -> Nil {
  process.call(gate, 60_000, Wait)
}

/// Opens the gate for everyone, now and later.
pub fn open_gate(gate: Gate) -> Nil {
  process.send(gate, Open)
}

/// The opened form of a request with `empty_ticket(n)`.
pub fn arrival(n: Int, deadline: Instant) -> intro.Arrival {
  arrival_of(
    empty_ticket(n),
    <<"stranger ":utf8, int.to_string(n):utf8>>,
    deadline,
  )
}

/// The opened form of a request.
pub fn arrival_of(
  text: Secret,
  description: BitArray,
  deadline: Instant,
) -> intro.Arrival {
  intro.Arrival(
    locator: keys_of(text).locator,
    ticket: text,
    description: secret.new(description),
    deadline:,
  )
}

/// What a ticket's text derives.
pub fn keys_of(text: Secret) -> ticket.Keys {
  let assert Ok(spelled) = bit_array.to_string(secret.expose(text))
  let assert Ok(made) = ticket.decode(spelled)
  let assert Ok(keys) = ticket.keys(suite.suite(), made)
  keys
}

/// The private halves of a key pair, as bytes to search for.
pub fn private_bytes(key: intro.Key) -> List(BitArray) {
  let #(x25519, kem) = intro_key.private_halves(key.pair)

  [keys.expose_x25519_secret(x25519), keys.expose_kem_secret(kem)]
}

// ------------------------------------------------------------- the daemon

/// The requests a daemon lists.
pub fn listed(daemon: api.Daemon) -> List(api.IntroView) {
  let assert Ok(found) = api.intro_list(daemon, 0, 1000)
  found
}

/// Waits for the one request a daemon will hold.
pub fn await_request(daemon: api.Daemon) -> api.IntroView {
  support.eventually(20_000, fn() {
    case listed(daemon) {
      [only] -> Some(only)
      _ -> None
    }
  })
}

/// Waits until the one request is in this state.
pub fn await_state(
  daemon: api.Daemon,
  wanted: fn(api.IntroView) -> Bool,
) -> api.IntroView {
  support.eventually(30_000, fn() {
    case listed(daemon) {
      [only] ->
        case wanted(only) {
          True -> Some(only)
          False -> None
        }

      _ -> None
    }
  })
}

/// Waits for a daemon's one active contact.
pub fn await_active(daemon: api.Daemon) -> api.ContactView {
  support.eventually(30_000, fn() {
    case api.contacts(daemon) {
      Ok([api.ContactView(phase: api.Active, ..) as only]) -> Some(only)
      _ -> None
    }
  })
}

/// Waits until a running daemon fetches the name's queue, which is when its
/// fetcher has a long poll open that an append will wake.
pub fn await_fetching(world: World) -> Nil {
  support.eventually(15_000, fn() {
    support.when(
      calls_where(world, fn(call) {
        case call {
          Call(Home, protocol.Fetch(wait_seconds: 25, ..)) -> True
          _ -> False
        }
      })
      != [],
    )
  })
}

// ----------------------------------------------------------------- raw SQL

/// The path of a daemon's database.
pub fn database(settings: Config) -> String {
  settings.state_dir <> "/" <> node.database_file
}

/// Runs statements on a database through a connection of its own.
pub fn execute(path: String, statements: String) -> Nil {
  let assert Ok(other) = sqlight.open(path)
  let assert Ok(Nil) = sqlight.exec("PRAGMA busy_timeout=5000", on: other)
  let assert Ok(Nil) = sqlight.exec(statements, on: other)
  let assert Ok(Nil) = sqlight.close(other)
  Nil
}

/// The one integer a query returns.
pub fn count(path: String, statement: String) -> Int {
  let assert [total] =
    rows(path, statement, decode.field(0, decode.int, decode.success))
  total
}

/// Every row a query returns.
pub fn rows(
  path: String,
  statement: String,
  expecting: decode.Decoder(a),
) -> List(a) {
  let assert Ok(other) = sqlight.open(path)
  let assert Ok(Nil) = sqlight.exec("PRAGMA busy_timeout=5000", on: other)
  let assert Ok(found) =
    sqlight.query(statement, on: other, with: [], expecting:)
  let assert Ok(Nil) = sqlight.close(other)
  found
}

/// Bytes as an SQL literal.
pub fn blob(bytes: BitArray) -> String {
  "x'" <> string.lowercase(bit_array.base16_encode(bytes)) <> "'"
}

/// The provisioning capability the home mailbox issued.
fn provision(world: World) {
  let assert Ok(provision) =
    support.read_provision(world.home.provisioning_file)
  provision
}

/// The text of a description that came back as an optional secret.
pub fn words(description: Option(Secret)) -> BitArray {
  let assert Some(found) = description
  secret.expose(found)
}
