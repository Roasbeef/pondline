//// The client supervisor tree (spec §10.2): starts every process of a daemon
//// in dependency order and returns the `api.Daemon` handle.
////
//// ```text
//// supervisor (rest_for_one)
//// ├── lock          the state directory's ownership lock
//// ├── lookups       counts the name lookups that are running
//// ├── status        Tor and mailbox observations
//// ├── events        subscribers for adapter wake
//// ├── carrier       the Tor sidecar and the onion dialer (state machine)
//// ├── engine        the single writer
//// ├── scheduler     sends committed outbox rows (actor, runs of sends)
//// ├── provisioner   creates committed queues at the mailbox (state machine)
//// ├── fetch_manager one fetcher per live inbound queue (actor; each fetcher
//// │                 is a state machine linked to it), and one intro fetcher
//// │                 per published name (ADR-017)
//// ├── name_keeper   tells the mailbox what each published name should hold
//// ├── redeemer      redeems approved intro requests (actor, runs)
//// ├── solver        does all the hashing for proofs of work
//// ├── intro_sender  sends requests to published names (actor, runs)
//// └── pairing       owns each inviter's spoken-code run (actor, ADR-016)
//// ```
////
//// The pairing registry is last so that its restart touches nothing else;
//// a run it held is lost with it and its slot is left to the mailbox's
//// expiry. It runs offline too, where the code calls fail at the mailbox.
////
//// The lookup gate is near the front for a different reason. Lookups run in
//// their callers' processes, which a restarted worker does not end, so the
//// count of them must not be reset when the engine or a worker restarts.
////
//// The order is the dependency order and the supervisor is `rest_for_one`:
//// a crash of the engine restarts the three workers that call it, and a
//// crash of a worker touches nothing before it. Every child is addressed by
//// a `Name`, so a restarted process is found again without anyone passing
//// its new address around. Nothing a worker holds needs to survive a
//// restart: each starts by reading committed state from the engine (spec
//// §12.2).
////
//// ## Wiring
////
//// The engine does not know the workers. It is given one `notify` function
//// and calls it after each commit; `route_notice` is that function, and it
//// is the only place that says which effect nudges which worker. A nudge is
//// advisory, because every worker also scans on a timer, so a notice lost to
//// a restart costs latency only.
////
//// ## Starting
////
//// `start` checks what can be checked without a process (the mailbox is
//// admitted by the carrier policy, the provisioning capability file reads,
//// and `name_resolver` can use the lookup settings),
//// prepares the state directory with its modes (`0700` directory, `0600`
//// files), then starts the tree. A second daemon on the same directory is
//// refused by the lock. `start_offline` is the same tree without the three
//// workers that use the network: commands commit locally and nothing is sent
//// or fetched, which is how a daemon can be inspected or its crash recovery
//// exercised.
////
//// The database is `daemon.db` in the state directory, created `0600` by
//// `private_database`, unless the config overrides its location; the lock
//// is always a file there.
////
//// ## Simulation seams
////
//// `launch` threads the config's seams into the children: the timer source
//// into every weft actor, state machine and run, the fault hooks into the
//// engine and its store, the dialer override into the network workers
//// (`network_dialer`), and the mail interceptor into every handle, which
//// `address` labels with the holder's role and the target's. With the
//// production config each handle is a direct send and each seam is what the
//// code did before it existed.
////
//// ## Flow
////
//// 1. `start` calls `check_config`, `name_resolver`, `prepare_directory` and
////    `launch`.
//// 2. `launch` builds the children and starts the supervisor.
//// 3. `route_notice` turns the engine's notices into nudges.
//// 4. `stop` ends the tree and waits for the lock to be released.

import core/capability
import core/endpoint
import core/plan
import daemon/api
import daemon/carrier
import daemon/config.{type Config}
import daemon/engine
import daemon/events
import daemon/fetch_manager
import daemon/intro_sender
import daemon/lock
import daemon/lookups
import daemon/mail
import daemon/name_keeper
import daemon/pairing
import daemon/postage
import daemon/provisioner
import daemon/redeemer
import daemon/resolver
import daemon/scheduler
import daemon/solver
import daemon/status
import daemon/store
import daemon/transport
import gleam/erlang/process
import gleam/option.{None, Some}
import gleam/otp/static_supervisor
import gleam/result
import simplifile
import telemetry/log
import weft/poll

/// The file name of the database inside the state directory.
pub const database_file = "daemon.db"

/// The file name of the ownership lock inside the state directory.
pub const lock_file = "lock.db"

/// How long `stop` waits for the lock to be released.
pub const stop_wait_ms = 10_000

/// Which processes a tree has.
pub type Network {
  /// Everything: commands, delivery, fetching and queue creation.
  Online

  /// No scheduler, provisioner or fetchers. Local commands still commit.
  Offline
}

/// Why a daemon did not start.
pub type StartError {
  /// The state directory could not be created or its modes set.
  StateDirUnusable

  /// Another daemon holds the state directory.
  StateDirLocked

  /// The configured mailbox endpoint is not admitted by the carrier policy.
  MailboxNotPermitted

  /// The provisioning capability file is missing or not 32 bytes.
  BadProvisioning

  /// The state directory holds contacts or invitations of an older release,
  /// whose identities this one cannot verify (ADR-021).
  StateFromOlderRelease

  /// The settings for looking up names cannot be used.
  BadLookupSettings(error: resolver.ConfigError)

  /// A process of the tree failed to start: the database, the Tor sidecar or
  /// the supervisor.
  StartupFailed
}

/// The names of the tree's processes.
type Names {
  Names(
    lookups: process.Name(lookups.Message),
    solver: process.Name(solver.Message),
    status: process.Name(status.Message),
    events: process.Name(events.Message(api.Event)),
    carrier: process.Name(carrier.Message),
    engine: process.Name(engine.Message),
    scheduler: process.Name(scheduler.Message),
    provisioner: process.Name(provisioner.Message),
    fetch_manager: process.Name(fetch_manager.Message),
    name_keeper: process.Name(name_keeper.Message),
    redeemer: process.Name(redeemer.Message),
    intro_sender: process.Name(intro_sender.Message),
    pairing: process.Name(pairing.Message),
  )
}

/// Starts a daemon with the network workers.
///
/// ## Examples
///
/// ```gleam
/// node.start(config.new(dir, mailbox, endpoint.TorOrLoopback))
/// // -> Ok(daemon)
/// ```
pub fn start(config: Config) -> Result(api.Daemon, StartError) {
  start_with(config, Online)
}

/// Starts a daemon without the workers that use the network.
///
/// ## Examples
///
/// ```gleam
/// node.start_offline(config)
/// // -> Ok(daemon)
/// ```
pub fn start_offline(config: Config) -> Result(api.Daemon, StartError) {
  start_with(config, Offline)
}

/// Starts a tree with the chosen processes.
fn start_with(
  config: Config,
  network: Network,
) -> Result(api.Daemon, StartError) {
  use provision <- result.try(check_config(config))

  // The names come first, because the resolver asks the carrier for the
  // sidecar by its name. Nothing is asked until a name is looked up.
  let names = fresh_names()
  use found <- result.try(
    name_resolver(config, names)
    |> result.map_error(BadLookupSettings),
  )

  use Nil <- result.try(prepare_directory(config))
  use Nil <- result.try(probe(config))
  use daemon <- result.try(launch(config, network, provision, names, found))

  log.info("node", "started", [])
  Ok(daemon)
}

/// The resolver the operator's settings describe, or why there cannot be
/// one. A test's `adjust_resolver` may replace anything but the choice
/// about exit streams. The sidecar is given that choice from the same
/// field, so the two cannot differ.
fn name_resolver(
  config: Config,
  names: Names,
) -> Result(resolver.Config, resolver.ConfigError) {
  let carried = address(config, names.carrier, "resolver", "carrier")
  let settings = config.lookups

  // The certificate file is not read here. Only the optional web path
  // needs it, and that fails by itself when the file is missing.
  use built <- result.map(resolver.new(
    fn() { carrier.sidecar(carried) },
    config.clock,
    settings.exit_streams,
    settings.resolvers,
    settings.web_roots,
  ))

  // Production changes nothing.
  case config.adjust_resolver {
    None -> built
    Some(adjust) ->
      resolver.Config(..adjust(built), exit_streams: settings.exit_streams)
  }
}

/// Checks what needs no process: the mailbox against the carrier policy and
/// the provisioning capability file. Returns the capability.
fn check_config(
  config: Config,
) -> Result(capability.Capability(capability.Provision), StartError) {
  use _ <- result.try(
    endpoint.admit(config.mailbox.endpoint, config.carrier)
    |> result.replace_error(MailboxNotPermitted),
  )
  use _ <- result.try(check_sidecar(config))
  use bytes <- result.try(
    simplifile.read_bits(config.mailbox.provisioning_file)
    |> result.replace_error(BadProvisioning),
  )

  capability.from_bytes(bytes) |> result.replace_error(BadProvisioning)
}

/// Refuses to start a tree that is certain to fail. A supervisor that fails
/// to start takes its linked starter down with it, so the two failures an
/// operator can cause are found first, by trying them: a held lock, and a
/// database that cannot be opened, is from a newer build, or holds contacts
/// from a build whose identities this one cannot verify.
fn probe(config: Config) -> Result(Nil, StartError) {
  let directory = config.state_dir

  // A held lock is the one start failure with its own name.
  case lock.is_free(directory <> "/" <> lock_file) {
    False -> Error(StateDirLocked)

    True -> {
      use age <- result.try(
        store.file_age(database_path(config))
        |> result.replace_error(StartupFailed),
      )

      // Asked before `open`, which migrates: a refused operator must be
      // able to go back to the release that wrote the file.
      case age {
        store.OlderRelease -> Error(StateFromOlderRelease)
        store.NotOlder -> open_and_check(config)
      }
    }
  }
}

/// Opens the store, migrating it, and refuses it if it holds an older
/// release's rows after all. `file_age` has read the same rows already, from
/// their first bytes; this reads them again through the store's own
/// decoders, as every later read will, so the two can't disagree unseen.
fn open_and_check(config: Config) -> Result(Nil, StartError) {
  use opened <- result.try(
    store.open(database_path(config), config.suite)
    |> result.replace_error(StartupFailed),
  )

  // The database is closed whatever the check says.
  let checked = store.refuse_older_state(opened)
  use _ <- result.try(
    store.close(opened) |> result.replace_error(StartupFailed),
  )

  checked |> result.replace_error(StateFromOlderRelease)
}

/// A configured Tor binary must exist, because a sidecar that cannot be
/// spawned fails the whole tree and with it the starter. `tor: None` stays
/// admitted here even under `TorOnly` for simulation and test callers that
/// exercise `carrier.Unused`; the CLI front door (`local_api_backend.start_node`)
/// resolves `pondline-tor` first and fails fast when none is found.
fn check_sidecar(config: Config) -> Result(Nil, StartError) {
  case config.tor {
    None -> Ok(Nil)

    Some(path) ->
      case simplifile.is_file(path) {
        Ok(True) -> Ok(Nil)
        Ok(False) | Error(_) -> Error(StartupFailed)
      }
  }
}

/// Creates the state directory `0700` and the two database files `0600`
/// before SQLite touches them, so they never exist with a wider mode (and
/// SQLite gives the `-wal` and `-shm` files the main file's mode).
fn prepare_directory(config: Config) -> Result(Nil, StartError) {
  let directory = config.state_dir

  use _ <- result.try(
    simplifile.create_directory_all(directory)
    |> result.replace_error(StateDirUnusable),
  )
  use _ <- result.try(
    simplifile.set_permissions_octal(directory, 0o700)
    |> result.replace_error(StateDirUnusable),
  )
  use _ <- result.try(private_database(config))

  private_file(directory <> "/" <> lock_file)
}

/// Creates the default database file `0600`. An override is opened as
/// given, because a simulation's in-memory URI names no file.
fn private_database(config: Config) -> Result(Nil, StartError) {
  case config.database {
    None -> private_file(config.state_dir <> "/" <> database_file)
    Some(_) -> Ok(Nil)
  }
}

/// Makes sure a file exists with mode `0600`.
fn private_file(path: String) -> Result(Nil, StartError) {
  // An existing file is kept; a new one is created empty. Either way its mode
  // is then narrowed.
  let created = case simplifile.is_file(path) {
    Ok(True) -> Ok(Nil)
    Ok(False) | Error(_) -> simplifile.create_file(path)
  }

  use _ <- result.try(created |> result.replace_error(StateDirUnusable))

  simplifile.set_permissions_octal(path, 0o600)
  |> result.replace_error(StateDirUnusable)
}

/// A fresh name for every process of one tree.
fn fresh_names() -> Names {
  Names(
    lookups: process.new_name("daemon_lookups"),
    solver: process.new_name("daemon_solver"),
    status: process.new_name("daemon_status"),
    events: process.new_name("daemon_events"),
    carrier: process.new_name("daemon_carrier"),
    engine: process.new_name("daemon_engine"),
    scheduler: process.new_name("daemon_scheduler"),
    provisioner: process.new_name("daemon_provisioner"),
    fetch_manager: process.new_name("daemon_fetch_manager"),
    name_keeper: process.new_name("daemon_name_keeper"),
    redeemer: process.new_name("daemon_redeemer"),
    intro_sender: process.new_name("daemon_intro_sender"),
    pairing: process.new_name("daemon_pairing"),
  )
}

/// Builds the children and starts the supervisor.
fn launch(
  config: Config,
  network: Network,
  provision: capability.Capability(capability.Provision),
  names: Names,
  found: resolver.Config,
) -> Result(api.Daemon, StartError) {
  let directory = config.state_dir
  let dialer = network_dialer(config, names)
  let notices = notice_routes(config, names)

  // When Tor finishes bootstrapping, wake the network workers so any offer,
  // outbox row or inbox committed during startup dials immediately instead of
  // waiting out an earlier failure backoff.
  let on_bootstrapped = case network {
    Offline -> fn() { Nil }
    Online -> {
      let prov = address(config, names.provisioner, "carrier", "provisioner")
      let sched = address(config, names.scheduler, "carrier", "scheduler")
      let fetch =
        address(config, names.fetch_manager, "carrier", "fetch_manager")
      let keeper = address(config, names.name_keeper, "carrier", "name_keeper")
      let redeem = address(config, names.redeemer, "carrier", "redeemer")
      let send = address(config, names.intro_sender, "carrier", "intro_sender")
      fn() {
        provisioner.nudge(prov)
        scheduler.nudge(sched)
        fetch_manager.nudge(fetch)
        name_keeper.nudge(keeper)
        redeemer.reconnected(redeem)
        intro_sender.reconnected(send)
      }
    }
  }

  let base =
    static_supervisor.new(static_supervisor.RestForOne)
    |> static_supervisor.add(lock.supervised(directory <> "/" <> lock_file))
    |> static_supervisor.add(lookups.supervised(names.lookups))
    |> static_supervisor.add(status.supervised(names.status, tor_status(config)))
    |> static_supervisor.add(events.supervised(names.events))
    |> static_supervisor.add(carrier.supervised(
      names.carrier,
      address(config, names.status, "carrier", "status"),
      on_bootstrapped,
      config.tor,
      directory,
      config.lookups.exit_streams,
      config.timer,
    ))
    |> static_supervisor.add(engine.supervised(
      names.engine,
      engine.Config(
        path: database_path(config),
        suite: config.suite,
        clock: config.clock,
        policy: config.carrier,
        mailbox: config.mailbox.endpoint,
        accept_budget: config.accept_budget,
        notify: fn(notice) { route_notice(notices, notice) },
        store_faults: config.store_faults,
        faults: config.engine_faults,
      ),
    ))

  // The network workers join an online tree only.
  let workers = case network {
    Offline -> base

    Online ->
      base
      |> static_supervisor.add(scheduler.supervised(
        names.scheduler,
        scheduler.Config(
          dialer:,
          engine: address(config, names.engine, "scheduler", "engine"),
          status: address(config, names.status, "scheduler", "status"),
          clock: config.clock,
          sha256: config.suite.sha256,
          send_deadline_ms: scheduler.send_deadline_ms,
          timer: config.timer,
        ),
      ))
      |> static_supervisor.add(provisioner.supervised(
        names.provisioner,
        provisioner.Config(
          dialer:,
          engine: address(config, names.engine, "provisioner", "engine"),
          status: address(config, names.status, "provisioner", "status"),
          provision:,
          timer: config.timer,
        ),
      ))
      |> static_supervisor.add(fetch_manager.supervised(
        names.fetch_manager,
        fetch_manager.Config(
          dialer:,
          engine: address(config, names.engine, "fetch_manager", "engine"),
          status: address(config, names.status, "fetch_manager", "status"),
          suite: config.suite,
          timer: config.timer,
        ),
      ))
      |> static_supervisor.add(name_keeper.supervised(
        names.name_keeper,
        name_keeper.Config(
          dialer:,
          engine: address(config, names.engine, "name_keeper", "engine"),
          status: address(config, names.status, "name_keeper", "status"),
          provision:,
          now: config.poll_clock.now,
          timer: config.timer,
        ),
      ))
      |> static_supervisor.add(redeemer.supervised(
        names.redeemer,
        redeemer.Config(
          dialer:,
          engine: address(config, names.engine, "redeemer", "engine"),
          suite: config.suite,
          now: config.poll_clock.now,
          timer: config.timer,
        ),
      ))
      |> static_supervisor.add(solver.supervised(names.solver))
      |> static_supervisor.add(intro_sender.supervised(
        names.intro_sender,
        intro_sender.Config(
          dialer:,
          engine: address(config, names.engine, "intro_sender", "engine"),
          solver: address(config, names.solver, "intro_sender", "solver"),
          suite: config.suite,
          postage: postage.default_policy(),
          clock: config.clock,
          now: config.poll_clock.now,
          timer: config.timer,
        ),
      ))
  }

  let tree =
    workers
    |> static_supervisor.add(pairing.supervised(
      names.pairing,
      config.timer,
      config.poll_clock.now,
    ))
  let rendezvous =
    api.Rendezvous(
      mailbox: config.mailbox.endpoint,
      provision:,
      clock: config.clock,
    )

  // The supervisor's start result decides whether the tree is up or why it is not.
  case static_supervisor.start(tree) {
    Ok(started) ->
      Ok(api.assemble(
        address(config, names.engine, "api", "engine"),
        address(config, names.events, "api", "events"),
        address(config, names.status, "api", "status"),
        config.suite,
        config.carrier,
        started.pid,
        directory,
        config.poll_clock,
        dialer,
        address(config, names.pairing, "api", "pairing"),
        rendezvous,
        api.Lookups(
          resolver: found,
          gate: address(config, names.lookups, "api", "lookups"),
        ),
      ))

    Error(_) -> Error(classify_failure(directory))
  }
}

/// What a failed start was: a held lock if the lock is still held after the
/// failed tree let go of everything it had, otherwise a failed process.
fn classify_failure(directory: String) -> StartError {
  case lock.is_free(directory <> "/" <> lock_file) {
    True -> StartupFailed
    False -> StateDirLocked
  }
}

/// Where Tor stands before the carrier has said anything.
fn tor_status(config: Config) -> status.TorStatus {
  case config.tor {
    Some(_) -> status.TorStarting
    None -> status.TorNotUsed
  }
}

/// The handles the engine's notices go out on, held by the engine.
type Routes {
  Routes(
    scheduler: mail.Handle(scheduler.Message),
    provisioner: mail.Handle(provisioner.Message),
    events: mail.Handle(events.Message(api.Event)),
    fetch_manager: mail.Handle(fetch_manager.Message),
    name_keeper: mail.Handle(name_keeper.Message),
    redeemer: mail.Handle(redeemer.Message),
    intro_sender: mail.Handle(intro_sender.Message),
  )
}

/// Builds the engine's notice handles once, at launch.
fn notice_routes(config: Config, names: Names) -> Routes {
  Routes(
    scheduler: address(config, names.scheduler, "engine", "scheduler"),
    provisioner: address(config, names.provisioner, "engine", "provisioner"),
    events: address(config, names.events, "engine", "events"),
    fetch_manager: address(
      config,
      names.fetch_manager,
      "engine",
      "fetch_manager",
    ),
    name_keeper: address(config, names.name_keeper, "engine", "name_keeper"),
    redeemer: address(config, names.redeemer, "engine", "redeemer"),
    intro_sender: address(config, names.intro_sender, "engine", "intro_sender"),
  )
}

/// A handle for the holder `from` to reach `to`: direct in production, and
/// through the configured interceptor in a simulation.
fn address(
  config: Config,
  name: process.Name(message),
  from: String,
  to: String,
) -> mail.Handle(message) {
  mail.address(name, config.interceptor, from:, to:)
}

/// The dialer the network workers share: the configured one, or the
/// carrier's onion-and-loopback dialer under the carrier policy.
fn network_dialer(config: Config, names: Names) -> transport.Dialer {
  case config.dialer {
    Some(dialer) -> dialer

    None ->
      carrier.dialer(
        address(config, names.carrier, "dialer", "carrier"),
        config.carrier,
      )
  }
}

/// Where the database is opened: the override, or `daemon.db` in the state
/// directory.
fn database_path(config: Config) -> String {
  case config.database {
    Some(path) -> path
    None -> config.state_dir <> "/" <> database_file
  }
}

/// Turns one of the engine's notices into the nudge or event it means. This
/// is the whole of the engine-to-worker wiring.
fn route_notice(routes: Routes, notice: engine.Notice) -> Nil {
  case notice {
    engine.Nudge(plan.Transmit) -> scheduler.nudge(routes.scheduler)

    engine.Nudge(plan.CreateQueue(_)) -> provisioner.nudge(routes.provisioner)

    engine.Nudge(plan.WakeAdapter(contact:)) ->
      events.publish(routes.events, api.MessagesReady(contact))

    engine.Changed(contact:) ->
      events.publish(routes.events, api.ContactChanged(contact))

    engine.Topology -> fetch_manager.nudge(routes.fetch_manager)
    engine.NamesChanged -> name_keeper.nudge(routes.name_keeper)
    engine.IntroApproved -> redeemer.nudge(routes.redeemer)
    engine.IntroSending -> intro_sender.nudge(routes.intro_sender)
  }
}

/// Ends a daemon abruptly, as a crash would, and waits until the state
/// directory's lock is free so a daemon can start on it again at once. Every
/// process of the tree dies where it stands: committed state survives and
/// nothing else does. Call it from the process that started the daemon.
///
/// ## Examples
///
/// ```gleam
/// node.stop(daemon)
/// // -> Nil
/// ```
pub fn stop(daemon: api.Daemon) -> Nil {
  let supervisor = api.supervisor(daemon)

  // The supervisor is linked to its starter, and killing it would otherwise
  // take the starter down with it.
  process.unlink(supervisor)
  process.kill(supervisor)

  wait_for_lock(
    api.state_dir(daemon) <> "/" <> lock_file,
    stop_wait_ms,
    api.poll_clock(daemon),
  )
}

/// Polls until the lock can be taken or the wait is over, on the daemon's
/// poll clock. The `Retry` arm is a backstop that no test exercises: the
/// lock's `on_shutdown` frees it before a following `start` probes it, so no
/// test sees the first attempt fail.
fn wait_for_lock(path: String, within_ms: Int, clock: poll.Clock) -> Nil {
  // A free lock ends the stop; a spent wait ends it too, and the caller
  // finds out when it starts on the directory again.
  let _ =
    poll.until_on(
      clock:,
      within: within_ms,
      every: poll.Fixed(20),
      attempt: fn() {
        case lock.is_free(path) {
          True -> poll.Done(Nil)
          False -> poll.Retry
        }
      },
    )

  Nil
}
