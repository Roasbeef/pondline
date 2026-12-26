//// Fixtures for the tests of requests that this daemon sends (ADR-017).
////
//// There are two kinds. A `Stage` is a requester with no workers and two
//// scripted mailboxes, its own and the named party's. A test decides every
//// answer, and runs each attempt itself, so nothing happens by chance. Both
//// of its clocks stand still until the test moves them. `whole` and what
//// follows it are for tests with real daemons and real mailboxes, whose
//// names resolve from a signed zone that the test makes.

import core/crypto/suite.{type Suite} as suite_type
import core/endpoint
import core/id.{type Id}
import core/intro_key.{type IntroKeyPair}
import core/intro_pow
import core/mailbox/codec
import core/mailbox/protocol
import core/name_record
import core/offer
import core/secret
import core/time.{type Instant, Instant}
import daemon/api
import daemon/config.{type Config}
import daemon/engine
import daemon/fake_server
import daemon/intro_send.{type Outgoing}
import daemon/intro_sender
import daemon/intro_support.{agents} as names
import daemon/mail
import daemon/node
import daemon/postage
import daemon/resolver
import daemon/resolver/dial
import daemon/solver
import daemon/store
import daemon/support
import daemon/transport
import gleam/erlang/process.{type Subject}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/result
import primitives
import primitives/suite
import simplifile
import weft/poll
import weft/timer

/// When a stage's clocks start.
pub const start = 1_800_000_000

/// Which mailbox a call went to.
pub type Place {
  /// The requester's own.
  Own

  /// The named party's.
  Named
}

/// One call to a scripted mailbox.
pub type Call {
  Call(place: Place, request: protocol.Request)
}

/// What a scripted mailbox does with a call.
pub type Reply {
  /// Answers it.
  Answer(response: protocol.Response)

  /// Never gets it, because it cannot be reached.
  Unsent

  /// Gets it, and its answer is lost.
  Lost

  /// Gets it and says nothing until the call's time is up.
  Silent

  /// Answers with these bytes in place of an HTTP response.
  Raw(bytes: BitArray)
}

/// How a stage's proofs of work go.
pub type Work {
  /// Each hash is computed.
  RealWork

  /// The first nonce tried is a proof.
  EasyWork

  /// No nonce is ever a proof.
  EndlessWork
}

/// What a stage's one process is told.
pub opaque type Message {
  Made(call: Call, reply: Subject(fn(Call) -> Reply))
  Script(decide: fn(Call) -> Reply, reply: Subject(Nil))
  Calls(reply: Subject(List(Call)))
  Hashed
  Hashes(reply: Subject(Int))
  Fate(kind: engine.JobKind, fates: List(engine.JobFate), reply: Subject(Nil))
  Job(kind: engine.JobKind, reply: Subject(engine.JobFate))
  Faulted(reply: Subject(List(#(engine.JobKind, engine.JobFate))))
}

type Control {
  Control(
    calls: List(Call),
    decide: fn(Call) -> Reply,
    hashes: Int,
    fates: List(#(engine.JobKind, engine.JobFate)),
    faulted: List(#(engine.JobKind, engine.JobFate)),
  )
}

/// A requester with scripted mailboxes.
pub type Stage {
  Stage(
    daemon: api.Daemon,
    settings: Config,
    sender: intro_sender.Config,
    control: Subject(Message),
    wall: String,
    running: String,
    key: IntroKeyPair,
  )
}

fn start_control() -> Subject(Message) {
  let assert Ok(started) =
    actor.new(Control([], fn(_) { Unsent }, 0, [], []))
    |> actor.on_message(fn(state: Control, message) {
      case message {
        Made(call:, reply:) -> {
          process.send(reply, state.decide)
          actor.continue(Control(..state, calls: [call, ..state.calls]))
        }

        Script(decide:, reply:) -> {
          process.send(reply, Nil)
          actor.continue(Control(..state, decide:))
        }

        Calls(reply:) -> {
          process.send(reply, list.reverse(state.calls))
          actor.continue(state)
        }

        Hashed -> actor.continue(Control(..state, hashes: state.hashes + 1))

        Hashes(reply:) -> {
          process.send(reply, state.hashes)
          actor.continue(state)
        }

        Fate(kind:, fates:, reply:) -> {
          process.send(reply, Nil)
          let others = list.filter(state.fates, fn(one) { one.0 != kind })
          let fates = list.map(fates, fn(fate) { #(kind, fate) })
          actor.continue(Control(..state, fates: list.append(others, fates)))
        }

        Faulted(reply:) -> {
          process.send(reply, state.faulted)
          actor.continue(state)
        }

        // Each fate is for one job, and then the jobs of its kind apply.
        Job(kind:, reply:) ->
          case list.split_while(state.fates, fn(one) { one.0 != kind }) {
            #(_, []) -> {
              process.send(reply, engine.Apply)
              actor.continue(state)
            }
            #(before, [#(_, fate), ..after]) -> {
              process.send(reply, fate)
              let faulted = case fate {
                engine.Apply -> state.faulted
                engine.FailBeforeApply | engine.ApplyThenFail -> [
                  #(kind, fate),
                  ..state.faulted
                ]
              }
              actor.continue(
                Control(..state, fates: list.append(before, after), faulted:),
              )
            }
          }
      }
    })
    |> actor.start

  started.data
}

/// A stage whose script answers as honest mailboxes do, and whose proofs
/// are found at once.
pub fn stage() -> Stage {
  stage_with(EasyWork)
}

/// A stage whose proofs go like this.
pub fn stage_with(work: Work) -> Stage {
  let control = start_control()
  let wall = support.fresh("wall")
  let running = support.fresh("running")
  support.shift_clock(wall, start)
  support.shift_clock(running, start)

  let provisioning = support.fresh("provision") <> ".cap"
  let assert Ok(Nil) =
    simplifile.write_bits(provisioning, primitives.random_bytes(32))
  let running_ms = fn() {
    let Instant(seconds) = support.fixed_clock(running)()
    seconds * 1000
  }
  let real = suite.suite()
  let counted =
    suite_with(real.random, fn(bytes) {
      case bytes, work {
        <<"Pondline_IntroPow_v1":utf8, _:bytes>>, EasyWork -> {
          process.send(control, Hashed)
          <<0:256>>
        }
        <<"Pondline_IntroPow_v1":utf8, _:bytes>>, EndlessWork -> {
          process.send(control, Hashed)
          <<-1:256>>
        }
        <<"Pondline_IntroPow_v1":utf8, _:bytes>>, RealWork -> {
          process.send(control, Hashed)
          primitives.sha256(bytes)
        }
        _, _ -> primitives.sha256(bytes)
      }
    })
  let dialer = scripted_dialer(control)
  let monotonic = poll.monotonic()
  let settings =
    config.Config(
      ..config.new(
        support.fresh("stage"),
        config.Mailbox(names.their_endpoint(), provisioning),
        endpoint.TorOnly,
      ),
      dialer: Some(dialer),
      suite: counted,
      clock: support.fixed_clock(wall),
      poll_clock: poll.Clock(..monotonic, now: running_ms),
      engine_faults: Some(fn(kind) { process.call(control, 5000, Job(kind, _)) }),
    )
  let assert Ok(key) = intro_key.generate(real)

  revive(Stage(
    daemon: start_still(settings),
    settings:,
    sender: intro_sender.Config(
      dialer:,
      engine: mail.direct(process.new_name("unset")),
      solver: start_solver(),
      suite: counted,
      postage: postage.default_policy(),
      clock: settings.clock,
      now: running_ms,
      timer: timer.WallClock,
    ),
    control:,
    wall:,
    running:,
    key:,
  ))
}

/// The real primitives with another source of randomness and another hash.
fn suite_with(
  random: fn(Int) -> BitArray,
  sha256: fn(BitArray) -> BitArray,
) -> Suite {
  let real = suite.suite()
  suite_type.Suite(..real, random:, sha256:)
}

fn start_still(settings: Config) -> api.Daemon {
  let assert Ok(daemon) = node.start_offline(settings)
  daemon
}

/// A solver of the test's own.
pub fn start_solver() -> mail.Handle(solver.Message) {
  let name = process.new_name("test_solver")
  let assert Ok(_) = solver.start(name)
  mail.direct(name)
}

/// The stage with its sender pointed at its daemon's engine.
fn revive(stage: Stage) -> Stage {
  let engine = api.engine_handle(stage.daemon)
  Stage(..stage, sender: intro_sender.Config(..stage.sender, engine:))
}

/// Kills the requester and starts it again on the same files. Whatever it
/// had not committed is gone, as after a crash.
pub fn restart(stage: Stage) -> Stage {
  node.stop(stage.daemon)
  start_again(stage)
}

/// Starts a stopped stage's daemon with the settings it has now.
pub fn start_again(stage: Stage) -> Stage {
  revive(Stage(..stage, daemon: start_still(stage.settings)))
}

/// Ends the stage.
pub fn close(stage: Stage) -> Nil {
  node.stop(stage.daemon)
}

/// Decides every later call.
pub fn script(stage: Stage, decide: fn(Call) -> Reply) -> Nil {
  process.call(stage.control, 5000, Script(decide, _))
}

/// Every call so far, oldest first.
pub fn calls(stage: Stage) -> List(Call) {
  process.call(stage.control, 5000, Calls)
}

/// How many hashes have been computed for proofs.
pub fn hashes(stage: Stage) -> Int {
  process.call(stage.control, 30_000, Hashes)
}

/// Gives the next jobs of this kind these fates, in order. Those after them
/// apply.
pub fn fates(
  stage: Stage,
  kind: engine.JobKind,
  fates: List(engine.JobFate),
) -> Nil {
  process.call(stage.control, 5000, Fate(kind, fates, _))
}

/// The faults that jobs have met, newest first.
pub fn faulted(stage: Stage) -> List(#(engine.JobKind, engine.JobFate)) {
  process.call(stage.control, 5000, Faulted)
}

/// Sets the wall clock to this many seconds after `start`.
pub fn set_wall(stage: Stage, seconds: Int) -> Nil {
  support.shift_clock(stage.wall, start + seconds)
}

/// Sets the monotonic clock to this many seconds after `start`.
pub fn set_running(stage: Stage, seconds: Int) -> Nil {
  support.shift_clock(stage.running, start + seconds)
}

/// The instant this many seconds after `start`.
pub fn at(seconds: Int) -> Instant {
  Instant(start + seconds)
}

fn scripted_dialer(control: Subject(Message)) -> transport.Dialer {
  transport.new_dialer(endpoint.TorOnly, fn(address, _, _, _) {
    let place = case endpoint.Onion(address, port()) == names.home_endpoint() {
      True -> Named
      False -> Own
    }
    let answers = process.new_subject()

    Ok(transport.Connection(
      send: fn(bytes) {
        let assert Ok(request) = codec.decode_request(body_of(bytes))
          as "the client sends one whole request"
        let call = Call(place, request)

        // The script runs here and not in the control, so that it may
        // use the engine.
        let decide = process.call(control, 5000, Made(call, _))
        case decide(call) {
          Answer(response:) -> {
            let body = codec.encode_response(response)
            process.send(answers, Ok(fake_server.http_ok(body)))
            Ok(Nil)
          }
          Raw(bytes:) -> {
            process.send(answers, Ok(bytes))
            Ok(Nil)
          }
          Unsent -> Error(transport.ConnectFailed)
          Lost -> Error(transport.Closed)
          Silent -> {
            process.send(answers, Error(transport.TimedOut))
            Ok(Nil)
          }
        }
      },
      receive: fn(_, _) {
        // A peer with nothing more to say has closed the stream.
        process.receive(answers, 0)
        |> result.unwrap(Error(transport.Closed))
      },
      close: fn() { Nil },
    ))
  })
}

fn port() -> endpoint.Port {
  let assert Ok(port) = endpoint.port(9000)
  port
}

fn body_of(bytes: BitArray) -> BitArray {
  case bytes {
    <<13, 10, 13, 10, body:bytes>> -> body
    <<_, rest:bytes>> -> body_of(rest)
    _ -> <<>>
  }
}

// -------------------------------------------------------- what is answered

/// The challenge that the scripted mailbox offers.
pub const challenge = <<7:256>>

/// The proof-of-work offer at this difficulty.
pub fn proof_offer(difficulty: Int) -> protocol.Offer {
  protocol.ProofOfWorkOffer(challenge:, difficulty:)
}

/// The answer to `GetIntroKey` with the stage's own key and these offers.
pub fn served(stage: Stage, offers: List(protocol.Offer)) -> Reply {
  Answer(protocol.IntroKeyServed(
    protocol.IntroKeys(intro_key.public(stage.key), None),
    offers,
  ))
}

/// The receipt an honest mailbox gives for this append.
pub fn receipt(request: BitArray, deadline: Instant) -> protocol.AppendReceipt {
  let digest = primitives.sha256(request)
  let assert Ok(envelope) = intro_pow.envelope_id(digest)

  protocol.AppendReceipt(
    queue: queue(),
    envelope:,
    digest:,
    retention_deadline: deadline,
  )
}

/// What honest mailboxes answer. The intro mailbox takes a request only
/// with postage, and here any admission but the empty one will do.
pub fn honest(stage: Stage, call: Call) -> Reply {
  case call.request {
    protocol.PutBlob(blob:, ..) -> Answer(protocol.BlobStored(blob))
    protocol.GetIntroKey(_) -> served(stage, [proof_offer(22)])

    protocol.IntroAppend(admission: protocol.ProofOfWork(<<0:64>>), ..) ->
      Answer(protocol.Refused(protocol.BadAdmission))
    protocol.IntroAppend(request:, retention_deadline:, ..) ->
      Answer(protocol.Appended(receipt(request, retention_deadline)))

    _ -> panic as "an unexpected request was made"
  }
}

/// Scripts honest mailboxes, except where `decide` gives another reply.
pub fn script_but(stage: Stage, decide: fn(Call) -> Option(Reply)) -> Nil {
  script(stage, fn(call) {
    case decide(call) {
      Some(reply) -> reply
      None -> honest(stage, call)
    }
  })
}

/// The appends among these calls, each as its bytes and its retention
/// deadline.
pub fn appends(calls: List(Call)) -> List(#(BitArray, Instant)) {
  list.filter_map(calls, fn(call) {
    case call.request {
      protocol.IntroAppend(request:, retention_deadline:, ..) ->
        Ok(#(request, retention_deadline))
      _ -> Error(Nil)
    }
  })
}

/// How many of these calls asked for the key documents.
pub fn key_fetches(calls: List(Call)) -> Int {
  list.count(calls, fn(call) {
    case call.request {
      protocol.GetIntroKey(_) -> True
      _ -> False
    }
  })
}

/// The intro queue in every record here.
pub fn queue() -> Id(id.Queue) {
  let assert Ok(queue) = id.from_bytes(<<9:128>>)
  queue
}

// ------------------------------------------------------------ the request

/// The record for a key at the named party's mailbox.
pub fn record_for(pair: IntroKeyPair) -> name_record.Record {
  let hash = intro_key.key_hash(suite.suite(), intro_key.public(pair))
  let assert Ok(record) =
    name_record.record(names.home_endpoint(), queue(), hash)
  record
}

/// A DNSSEC finding of a record for the tests' name.
pub fn found(record: name_record.Record) -> name_record.Finding {
  name_record.Finding(agents(), record, name_record.DnssecVouched)
}

/// What the tests ask for.
pub fn ask(key: Option(String)) -> engine.SendAsk {
  engine.SendAsk(
    name: agents(),
    description: secret.new(<<"hello, I am a requester":utf8>>),
    approval: offer.AutoApprove,
    budget: 10,
    key:,
  )
}

/// The pin decision for a finding against what is stored now.
pub fn decision(
  stage: Stage,
  finding: name_record.Finding,
  approval: Option(name_record.ChangeId),
) -> store.SendPin {
  let engine = stage.sender.engine
  let assert Ok(pin) = engine.intro_pin(engine, finding.name)

  let checked =
    name_record.check_pin(
      primitives.sha256,
      pin,
      finding,
      approval,
      stage.settings.clock(),
    )
  case checked {
    Ok(name_record.FirstContact(write:))
    | Ok(name_record.Updated(write:))
    | Ok(name_record.Approved(write:)) -> store.WritePin(write)
    Ok(name_record.SameRecord(pin:)) -> store.KeepPin(pin)
    Ok(name_record.NeedsApproval(..)) | Error(_) ->
      panic as "the test's finding is accepted"
  }
}

/// Commits a request by the stage's own record.
pub fn commit(stage: Stage, key: Option(String)) -> store.SendRecord {
  let pin = decision(stage, found(record_for(stage.key)), None)
  let assert Ok(engine.StartedSend(record)) =
    engine.start_intro_send(stage.sender.engine, ask(key), pin)
  record
}

/// Commits a request and opens its queue, as the provisioner would. It then
/// has a step to take.
pub fn ready(stage: Stage) -> store.SendRecord {
  let record = commit(stage, None)
  open_queues(stage)
  record
}

/// Tells the engine that every queue it waits for exists.
pub fn open_queues(stage: Stage) -> Nil {
  let engine = stage.sender.engine
  let assert Ok(inboxes) = engine.pending_inboxes(engine)
  list.each(inboxes, fn(inbox) {
    let assert Ok(Nil) = engine.provisioned(engine, inbox.queue)
  })
}

/// Runs one attempt.
pub fn attempt(
  stage: Stage,
  request: Id(Outgoing),
  paid: Option(postage.Paid),
) -> intro_sender.Attempt {
  intro_sender.attempt(stage.sender, request, paid)
}

/// The request as it is stored now.
pub fn stored(stage: Stage, request: Id(Outgoing)) -> store.SendRecord {
  let assert Ok(records) = engine.intro_sends(stage.sender.engine, 0, 100)
  let assert Ok(record) =
    list.find(records, fn(record) { record.request == request })
  record
}

/// Its state now.
pub fn state(stage: Stage, request: Id(Outgoing)) -> intro_send.State {
  stored(stage, request).model.state
}

/// One number from the stage's database.
pub fn count(stage: Stage, statement: String) -> Int {
  names.count(names.database(stage.settings), statement)
}

/// How many of the requests still hold a ticket, a description or sealed
/// bytes, in that order.
pub fn held(stage: Stage) -> #(Int, Int, Int) {
  let holding = fn(column) {
    count(
      stage,
      "SELECT count(*) FROM intro_sends WHERE " <> column <> " IS NOT NULL",
    )
  }
  #(holding("ticket"), holding("description"), holding("sealed"))
}

// ------------------------------------------------------- whole daemons

/// A requester that sends for real, whose names resolve by `found`.
pub fn requester_config(
  world: names.World,
  wall: String,
  found: resolver.Config,
) -> Config {
  config.Config(
    ..config.new(
      support.fresh("requester"),
      config.Mailbox(
        endpoint: names.their_endpoint(),
        provisioning_file: world.theirs.provisioning_file,
      ),
      endpoint.TorOnly,
    ),
    dialer: Some(names.dialer(world)),
    clock: support.shiftable_clock(wall),
    adjust_resolver: Some(fn(_) { found }),
  )
}

/// Makes proofs for this queue cost the least that is allowed.
pub fn ease(world: names.World, record: name_record.Record) -> Nil {
  names.execute(
    world.home.path,
    "UPDATE queues SET intro_difficulty = 16 WHERE queue_id = "
      <> names.blob(id.to_bytes(name_record.queue(record))),
  )
}

/// The identifier of the change from the stored pin to a finding, read as
/// an operator's typing is. Only a test may do this. It stands for an
/// operator who saw the change and copied its identifier.
pub fn id_of(
  stage: Stage,
  finding: name_record.Finding,
) -> name_record.ChangeId {
  let engine = stage.sender.engine
  let assert Ok(pin) = engine.intro_pin(engine, finding.name)
  let assert Ok(name_record.NeedsApproval(change:, ..)) =
    name_record.check_pin(
      primitives.sha256,
      pin,
      finding,
      None,
      stage.settings.clock(),
    )
  let assert Ok(typed) =
    name_record.parse_change_id(name_record.change_id(change))
  typed
}

/// A count that other processes can advance.
pub type Counter =
  Subject(Subject(Int))

/// A counter whose first number is 1.
pub fn start_counter() -> Counter {
  let assert Ok(started) =
    actor.new(1)
    |> actor.on_message(fn(count, reply) {
      process.send(reply, count)
      actor.continue(count + 1)
    })
    |> actor.start
  started.data
}

/// The next number.
pub fn next(counter: Counter) -> Int {
  process.call(counter, 5000, fn(reply) { reply })
}

/// Where a requester's lookups go, which a test can change while the
/// requester runs.
pub type Dns =
  Subject(DnsMessage)

pub opaque type DnsMessage {
  Point(to: resolver.Config, reply: Subject(Nil))
  Where(reply: Subject(resolver.Config))
}

/// Starts with this configuration.
pub fn start_dns(first: resolver.Config) -> Dns {
  let assert Ok(started) =
    actor.new(first)
    |> actor.on_message(fn(current, message) {
      case message {
        Point(to:, reply:) -> {
          process.send(reply, Nil)
          actor.continue(to)
        }
        Where(reply:) -> {
          process.send(reply, current)
          actor.continue(current)
        }
      }
    })
    |> actor.start
  started.data
}

/// Sends later lookups through another configuration.
pub fn point(dns: Dns, to: resolver.Config) -> Nil {
  process.call(dns, 5000, Point(to, _))
}

/// A configuration whose streams go wherever the test points them.
pub fn switched(dns: Dns) -> resolver.Config {
  let current = fn() { process.call(dns, 5000, Where) }

  resolver.Config(
    ..current(),
    dialer: dial.Dialer(
      dns: fn(host, timeout) { current().dialer.dns(host, timeout) },
      web: fn(host, roots, timeout) {
        current().dialer.web(host, roots, timeout)
      },
    ),
  )
}
