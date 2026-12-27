//// The one place the local API meets the daemon runtime.
////
//// `local_api` serves a `Backend`; this module builds one from a running
//// daemon. The local API keeps its own mirror of the runtime's types
//// (`daemon/local_api_types`) so that its wire format is pinned in one
//// module and does not move when the runtime's internals do; this module is
//// the translation between the two, and the only file that changes when the
//// runtime's API changes shape.
////
//// `start_node` also turns the CLI's parsed options into a runtime
//// `Config`: the mailbox address becomes an `Endpoint`, and the carrier
//// choice becomes a `CarrierPolicy`. A loopback mailbox is admitted only
//// when the operator asked for the loopback carrier, which is the one place
//// that choice is made.

import core/endpoint.{type Endpoint, TorOnly, TorOrLoopback}
import core/secret
import daemon/api
import daemon/build
import daemon/cli.{type DaemonOptions}
import daemon/config
import daemon/internal/ffi_local_system
import daemon/local_api_types.{
  type ApiError, type Backend, type Event, Backend, Health, Unavailable,
}
import daemon/node
import daemon/resolver
import daemon/resolver/explain
import daemon/status
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import simplifile
import tor

/// A backend that refuses every call as `Unavailable`. It answers `health`
/// with a state saying why. Tests of the local API use it as a stand-in.
///
/// ## Examples
///
/// ```gleam
/// let backend = local_api_backend.unavailable()
/// backend.contacts()
/// // -> Error(Unavailable)
/// ```
pub fn unavailable() -> Backend {
  Backend(
    invite: fn(_, _, _) { Error(Unavailable) },
    invite_ticket: fn(_, _, _) { Error(Unavailable) },
    accept: fn(_, _, _) { Error(Unavailable) },
    accept_ticket: fn(_, _, _) { Error(Unavailable) },
    invite_code: fn(_, _, _) { Error(Unavailable) },
    await_code: fn(_) { Error(Unavailable) },
    accept_code: fn(_, _, _, _) { Error(Unavailable) },
    contacts: fn() { Error(Unavailable) },
    approve: fn(_) { Error(Unavailable) },
    decline: fn(_) { Error(Unavailable) },
    close: fn(_) { Error(Unavailable) },
    raise_budget: fn(_, _) { Error(Unavailable) },
    rename: fn(_, _) { Error(Unavailable) },
    send: fn(_, _, _, _, _) { Error(Unavailable) },
    receive: fn(_, _) { Error(Unavailable) },
    acknowledge: fn(_) { Error(Unavailable) },
    status: fn(_) { Error(Unavailable) },
    audit: fn(_, _) { Error(Unavailable) },
    incidents: fn(_) { Error(Unavailable) },
    name_create: fn(_, _) { Error(Unavailable) },
    name_show: fn(_) { Error(Unavailable) },
    name_rotate: fn(_) { Error(Unavailable) },
    name_remove: fn(_) { Error(Unavailable) },
    intro_list: fn(_, _) { Error(Unavailable) },
    intro_approve: fn(_, _, _) { Error(Unavailable) },
    intro_decline: fn(_) { Error(Unavailable) },
    name_live: list.map(_, fn(_) { api.NothingToCompare }),
    intro_request: fn(_, _, _) { Error(Unavailable) },
    intro_sent: fn(_, _) { Error(Unavailable) },
    subscribe: fn(_) { Nil },
    health: fn() { Health([#("runtime", "not linked")]) },
  )
}

/// Starts the daemon runtime for `options` and returns the backend that
/// serves it, or a one-line reason it could not start.
///
/// ## Examples
///
/// ```gleam
/// local_api_backend.start_node(options)
/// // -> Ok(Backend(..))
/// ```
pub fn start_node(options: DaemonOptions) -> Result(Backend, String) {
  use mailbox <- result.try(parse_mailbox(options.mailbox))

  // The carrier option decides both the policy and whether a sidecar runs:
  // Tor admits only onion mailboxes and requires a resolved `pondline-tor`
  // binary, while loopback is the explicit choice for tests and local demos.
  use #(policy, tor) <- result.try(case options.carrier {
    cli.Tor -> {
      use path <- result.map(resolve_default_tor_bin(options.tor_bin))
      #(TorOnly, Some(path))
    }

    cli.Loopback -> Ok(#(TorOrLoopback, None))
  })

  let base =
    config.new(
      options.state_dir,
      config.Mailbox(
        endpoint: mailbox,
        provisioning_file: options.provision_file,
      ),
      policy,
    )

  let lookups = lookup_settings(options.lookups)

  node.start(config.Config(..base, tor:, lookups:))
  |> result.map(from_daemon)
  |> result.map_error(describe_start_error)
}

/// The runtime's lookup settings for what the operator set. An absent one
/// has the runtime's default.
fn lookup_settings(options: cli.LookupOptions) -> config.LookupSettings {
  let defaults = config.default_lookups()

  config.LookupSettings(
    exit_streams: case options.exit_streams {
      None -> defaults.exit_streams
      Some(cli.ExitStreamsOn) -> tor.ExitStreamsAllowed
      Some(cli.ExitStreamsOff) -> tor.ExitStreamsRefused
    },
    resolvers: option.unwrap(options.dns_resolvers, defaults.resolvers),
    web_roots: option.or(options.web_roots, defaults.web_roots),
  )
}

/// Checks the lookup settings as `start_node` will, or says what is wrong
/// with them. `cli_run` asks before it saves them, so a setting that cannot
/// be used is never saved.
///
/// `given` is what this command set. Only a certificate file named there
/// is read. A saved one may have been deleted since, and that must not
/// stop the daemon, because only the optional web path needs the file.
///
/// ## Examples
///
/// ```gleam
/// local_api_backend.check_lookups(
///   cli.LookupOptions(None, Some([]), None),
///   given: cli.no_lookup_options,
/// )
/// // -> Error("No DNS resolver is configured. ...")
/// ```
pub fn check_lookups(
  options: cli.LookupOptions,
  given given: cli.LookupOptions,
) -> Result(Nil, String) {
  let settings = lookup_settings(options)

  resolver.new(
    fn() { Error(Nil) },
    config.system_clock(),
    settings.exit_streams,
    settings.resolvers,
    settings.web_roots,
  )
  |> result.try(fn(built) {
    resolver.check_web_roots(
      resolver.Config(..built, web_roots: given.web_roots),
    )
  })
  |> result.map_error(fn(error) { explain.to_text(explain.config_error(error)) })
}

/// The backend over a running daemon: every field calls the runtime and
/// translates its answer into the local API's types.
///
/// ## Examples
///
/// ```gleam
/// let backend = local_api_backend.from_daemon(daemon)
/// backend.contacts()
/// // -> Ok([])
/// ```
pub fn from_daemon(daemon: api.Daemon) -> Backend {
  Backend(
    invite: fn(description, approval, budget) {
      api.invite(daemon, description, approval, budget) |> map_error
    },
    invite_ticket: fn(description, approval, budget) {
      api.invite_ticket(daemon, description, approval, budget)
      |> result.map(fn(issued) { #(secret.expose(issued.file), issued.ticket) })
      |> map_error
    },
    accept: fn(file, description, budget) {
      api.accept_with_budget(daemon, file, description, budget) |> map_error
    },
    accept_ticket: fn(text, description, budget) {
      api.accept_ticket_with_budget(daemon, text, description, budget)
      |> map_error
    },
    invite_code: fn(description, approval, budget) {
      api.invite_code(daemon, description, approval, budget)
      |> result.map(fn(invited) {
        local_api_types.CodeInvite(
          run: invited.run,
          code: invited.code,
          expires_at: invited.expires_at,
        )
      })
      |> map_error
    },
    await_code: fn(run) {
      api.await_code(daemon, run)
      |> result.map(pairing_outcome)
      |> map_error
    },
    accept_code: fn(code, rendezvous, description, budget) {
      api.accept_code(daemon, code, rendezvous, description, budget)
      |> result.map(pairing_outcome)
      |> map_error
    },
    contacts: fn() {
      api.contacts(daemon)
      |> result.map(list.map(_, contact_view))
      |> map_error
    },
    approve: fn(contact) { api.approve(daemon, contact) |> map_error },
    decline: fn(contact) { api.decline(daemon, contact) |> map_error },
    close: fn(contact) { api.close(daemon, contact) |> map_error },
    raise_budget: fn(contact, by) {
      api.raise_budget(daemon, contact, by) |> map_error
    },
    rename: fn(contact, description) {
      api.rename(daemon, contact, description) |> map_error
    },
    send: fn(contact, key, content_type, payload, in_reply_to) {
      // A key makes the send safe to retry (ADR-011).
      case key {
        None -> api.send(daemon, contact, content_type, payload, in_reply_to)
        Some(key) ->
          api.send_with_key(
            daemon,
            contact,
            key,
            content_type,
            payload,
            in_reply_to,
          )
      }
      |> map_error
    },
    receive: fn(contact, max) {
      api.receive(daemon, contact, max)
      |> result.map(list.map(_, delivery))
      |> map_error
    },
    acknowledge: fn(message) { api.acknowledge(daemon, message) |> map_error },
    status: fn(message) {
      api.status(daemon, message)
      |> result.map(message_state)
      |> map_error
    },
    audit: fn(contact, limit) {
      api.audit(daemon, contact, limit)
      |> result.map(list.map(_, audit_entry))
      |> map_error
    },
    incidents: fn(limit) {
      api.incidents(daemon, limit)
      |> result.map(list.map(_, incident))
      |> map_error
    },
    name_create: fn(name, approval) {
      api.name_create(daemon, name, approval)
      |> result.map(name_view)
      |> map_error
    },
    name_show: fn(name) {
      api.name_show(daemon, name)
      |> result.map(list.map(_, name_view))
      |> map_error
    },
    name_rotate: fn(name) {
      api.name_rotate(daemon, name) |> result.map(name_view) |> map_error
    },
    name_remove: fn(name) { api.name_remove(daemon, name) |> map_error },
    intro_list: fn(skip, max) {
      api.intro_list(daemon, skip, max)
      |> result.map(list.map(_, intro_view))
      |> map_error
    },
    intro_approve: fn(request, description, budget) {
      api.intro_approve(daemon, request, description, budget)
      |> result.map(intro_approval)
      |> map_error
    },
    intro_decline: fn(request) {
      api.intro_decline(daemon, request) |> map_error
    },
    name_live: fn(names) { api.name_live(daemon, names) },
    intro_request: fn(ask, evidence, accept_change) {
      api.intro_request(daemon, ask, evidence, accept_change) |> map_error
    },
    intro_sent: fn(skip, max) { api.intro_sent(daemon, skip, max) |> map_error },
    subscribe: fn(subscriber) { subscribe(daemon, subscriber) },
    health: fn() { health(api.health(daemon)) },
  )
}

/// Resolves the `pondline-tor` binary path from an explicit `--tor-bin`,
/// `PONDLINE_TOR_BIN`, `PATH`, or a local repository checkout build.
///
/// ## Examples
///
/// ```gleam
/// local_api_backend.resolve_tor_bin(Some("/bin/tor"), fn(_) { Error(Nil) }, fn(_) { Error(Nil) }, fn(_) { True })
/// // -> Ok("/bin/tor")
/// ```
pub fn resolve_tor_bin(
  explicit: Option(String),
  lookup_env: fn(String) -> Result(String, Nil),
  find_exec: fn(String) -> Result(String, Nil),
  exists: fn(String) -> Bool,
) -> Result(String, String) {
  // An explicit `--tor-bin` or `PONDLINE_TOR_BIN` must exist where named, so a
  // typo fails at start instead of falling through to another binary.
  case explicit {
    Some(path) ->
      check_binary(path, "pondline-tor binary not found at ", exists)
    None -> resolve_implicit_tor_bin(lookup_env, find_exec, exists)
  }
}

/// Resolves `pondline-tor` against the live environment and filesystem.
/// Public so `cli_run` can fail fast before touching state files.
///
/// ## Examples
///
/// ```gleam
/// local_api_backend.resolve_default_tor_bin(Some("/missing"))
/// // -> Error("pondline-tor binary not found at /missing")
/// ```
pub fn resolve_default_tor_bin(
  explicit: Option(String),
) -> Result(String, String) {
  resolve_tor_bin(
    explicit,
    ffi_local_system.getenv,
    ffi_local_system.find_executable,
    fn(path) { simplifile.is_file(path) == Ok(True) },
  )
}

/// Searches `PONDLINE_TOR_BIN`, `PATH`, and checkout-relative release paths.
fn resolve_implicit_tor_bin(
  lookup_env: fn(String) -> Result(String, Nil),
  find_exec: fn(String) -> Result(String, Nil),
  exists: fn(String) -> Bool,
) -> Result(String, String) {
  case lookup_env("PONDLINE_TOR_BIN") {
    Ok(path) if path != "" ->
      check_binary(path, "PONDLINE_TOR_BIN points to missing binary ", exists)

    Ok(_) | Error(Nil) ->
      case find_exec("pondline-tor") {
        Ok(path) -> Ok(path)
        Error(Nil) -> find_checkout_tor_bin(exists)
      }
  }
}

/// Checks checkout-relative build locations so `gleam run` works after `make sidecar`.
fn find_checkout_tor_bin(exists: fn(String) -> Bool) -> Result(String, String) {
  let candidates = [
    "native/pondline-tor/target/release/pondline-tor",
    "../../native/pondline-tor/target/release/pondline-tor",
  ]

  // Pick the first checkout build artifact present on disk, or report how to supply one.
  case list.find(candidates, exists) {
    Ok(path) -> Ok(path)
    Error(Nil) ->
      Error(
        "could not find pondline-tor; pass --tor-bin or set PONDLINE_TOR_BIN",
      )
  }
}

/// Verifies that a named sidecar path exists as a regular file.
fn check_binary(
  path: String,
  prefix: String,
  exists: fn(String) -> Bool,
) -> Result(String, String) {
  case exists(path) {
    True -> Ok(path)
    False -> Error(prefix <> path)
  }
}

/// Parses the `--mailbox` option via `core/endpoint.parse`.
fn parse_mailbox(text: String) -> Result(Endpoint, String) {
  endpoint.parse(text)
  |> result.replace_error("--mailbox must be ONION:PORT or 127.0.0.1:PORT")
}

/// A runtime start failure as one line for the operator.
fn describe_start_error(error: node.StartError) -> String {
  case error {
    node.StateDirUnusable -> "the state directory cannot be used"
    node.StateDirLocked -> "another daemon holds this state directory"
    node.MailboxNotPermitted ->
      "the mailbox endpoint is not permitted by the carrier policy"
    node.BadProvisioning -> "the provisioning file is missing or malformed"
    node.StateFromOlderRelease ->
      "this state directory was written by an older release, whose contacts"
      <> " cannot be carried over: start with a new directory and pair again"
    node.BadLookupSettings(error:) ->
      "the name lookup settings cannot be used: "
      <> explain.to_text(explain.config_error(error))
    node.StartupFailed -> "the daemon failed to start"
  }
}

fn map_error(outcome: Result(a, api.ApiError)) -> Result(a, ApiError) {
  result.map_error(outcome, api_error)
}

/// A runtime error as the local API's error, constructor for constructor.
fn api_error(error: api.ApiError) -> ApiError {
  case error {
    api.NotFound -> local_api_types.NotFound
    api.InvalidInvitation(reason) -> local_api_types.InvalidInvitation(reason)
    api.Refused(reason) -> local_api_types.Refused(reason)
    api.Unavailable -> local_api_types.Unavailable
  }
}

/// A spoken-code pairing's outcome as the local API reports it.
fn pairing_outcome(
  outcome: api.PairingOutcome,
) -> local_api_types.PairingOutcome {
  case outcome {
    api.Paired(contact:) -> local_api_types.Paired(contact:)
    api.NeverClaimed -> local_api_types.NeverClaimed
    api.Stalled -> local_api_types.Stalled
    api.ConfirmationFailed -> local_api_types.ConfirmationFailed
  }
}

/// A contact as the local API reports it.
fn contact_view(view: api.ContactView) -> local_api_types.ContactView {
  local_api_types.ContactView(
    contact: view.contact,
    phase: phase_name(view.phase),
    description: view.description,
    peer_fingerprint: view.peer_fingerprint,
    budget_granted: view.budget_granted,
    budget_used: view.budget_used,
    held: view.held,
    trouble: option.map(view.trouble, contact_trouble),
  )
}

/// A runtime contact's trouble as the local API's.
fn contact_trouble(
  trouble: api.ContactTrouble,
) -> local_api_types.ContactTrouble {
  case trouble {
    api.HelloFailed -> local_api_types.HelloFailed
  }
}

/// A runtime phase name as the local API's, which the wire format pins.
fn phase_name(phase: api.PhaseName) -> local_api_types.PhaseName {
  case phase {
    api.Joining -> local_api_types.Joining
    api.AwaitingAccept -> local_api_types.AwaitingAccept
    api.PendingApproval -> local_api_types.PendingApproval
    api.Active -> local_api_types.Active
    api.Closed -> local_api_types.Closed
  }
}

/// A ready delivery as the local API reports it.
fn delivery(item: api.Delivery) -> local_api_types.Delivery {
  local_api_types.Delivery(
    message: item.message,
    contact: item.contact,
    content_type: item.content_type,
    payload: item.payload,
    in_reply_to: item.in_reply_to,
    received_at: item.received_at,
  )
}

/// A sent message's spec §7.2 state as the local API reports it.
fn message_state(state: api.MessageState) -> local_api_types.MessageState {
  case state {
    api.LocallyQueued -> local_api_types.LocallyQueued
    api.StoredByMailbox -> local_api_types.StoredByMailbox
    api.ReceivedByPeer -> local_api_types.ReceivedByPeer
    api.Failed -> local_api_types.Failed
  }
}

/// An audit row as the local API reports it.
fn audit_entry(entry: api.AuditEntry) -> local_api_types.AuditEntry {
  local_api_types.AuditEntry(
    contact: entry.contact,
    direction: case entry.direction {
      api.Inbound -> local_api_types.Inbound
      api.Outbound -> local_api_types.Outbound
    },
    message: entry.message,
    content_type: entry.content_type,
    payload: entry.payload,
    at: entry.at,
  )
}

/// An incident as the local API reports it.
fn incident(found: api.Incident) -> local_api_types.Incident {
  local_api_types.Incident(
    kind: case found.kind {
      api.RepeatedMessageId -> local_api_types.RepeatedMessageId
      api.QuarantinedEnvelope -> local_api_types.QuarantinedEnvelope
    },
    contact: found.contact,
    message: found.message,
    attempts: found.attempts,
    at: found.at,
  )
}

/// A published name as the local API reports it.
fn name_view(view: api.NameView) -> local_api_types.NameView {
  local_api_types.NameView(
    name: view.name,
    status: case view.status {
      api.Publishing -> local_api_types.Publishing
      api.Published -> local_api_types.Published
      api.Rotating -> local_api_types.Rotating
      api.Removing -> local_api_types.Removing
    },
    approval: view.approval,
    mailbox: view.mailbox,
    queue: view.queue,
    current: key_view(view.current),
    previous: option.map(view.previous, key_view),
    overlap_left: view.overlap_left,
    record: view.record,
    trouble: view.trouble,
  )
}

/// A name's key as the local API reports it.
fn key_view(view: api.KeyView) -> local_api_types.KeyView {
  local_api_types.KeyView(
    hash: view.hash,
    created_at: view.created_at,
    age_seconds: view.age_seconds,
  )
}

/// An intro request as the local API reports it.
fn intro_view(view: api.IntroView) -> local_api_types.IntroView {
  local_api_types.IntroView(
    request: view.request,
    name: view.name,
    state: view.state,
    deadline: view.deadline,
    received_at: view.received_at,
    unverified_description: view.unverified_description,
    contact_description: view.contact_description,
    budget: view.budget,
    contact: view.contact,
  )
}

/// What an approval did, as the local API reports it.
fn intro_approval(
  approval: api.IntroApproval,
) -> local_api_types.IntroApproval {
  case approval {
    api.IntroApproved(request:) ->
      local_api_types.IntroApproved(intro_view(request))

    api.IntroAlreadyApproved(request:) ->
      local_api_types.IntroAlreadyApproved(intro_view(request))
  }
}

/// Subscribes `subscriber` to the runtime's events through a forwarding
/// process that translates each one. The forwarder is linked to the caller,
/// so it lives exactly as long as the subscription's owner.
fn subscribe(daemon: api.Daemon, subscriber: Subject(Event)) -> Nil {
  let ready = process.new_subject()

  let _forwarder =
    process.spawn(fn() {
      let inbox = process.new_subject()
      api.subscribe(daemon, inbox)
      process.send(ready, Nil)
      forward(inbox, subscriber)
    })

  // Wait for the forwarder to register, so an event that fires right after
  // subscribe returns is not lost.
  let _ = process.receive(ready, 5000)
  Nil
}

/// Forwards runtime events to a local API subscriber, forever.
fn forward(inbox: Subject(api.Event), subscriber: Subject(Event)) -> Nil {
  let event = process.receive_forever(inbox)

  // Each runtime event has exactly one local counterpart.
  let translated = case event {
    api.MessagesReady(contact) -> local_api_types.MessagesReady(contact)
    api.ContactChanged(contact) -> local_api_types.ContactChanged(contact)
  }

  process.send(subscriber, translated)
  forward(inbox, subscriber)
}

/// The runtime's health as the local API's flat string map, with the
/// build's identity first, so an operator can tell which build answered.
fn health(report: api.Health) -> local_api_types.Health {
  let identity = build.current()

  Health([
    #("version", identity.version),
    #("commit", identity.commit),
    #("carrier", case report.carrier {
      TorOnly -> "tor"
      TorOrLoopback -> "tor-or-loopback"
    }),
    #("tor", case report.tor {
      status.TorNotUsed -> "not-used"
      status.TorStarting -> "starting"
      status.TorBootstrapped -> "bootstrapped"
      status.TorUnavailable -> "unavailable"
    }),
    #("mailbox", case report.mailbox {
      status.MailboxUnknown -> "unknown"
      status.MailboxReachable -> "reachable"
      status.MailboxUnreachable -> "unreachable"
    }),
    #("outbox_pending", int.to_string(report.outbox_pending)),
    #("incidents", int.to_string(report.incidents)),
    #(
      "intros_waiting",
      option.map(report.intros_waiting, int.to_string)
        |> option.unwrap("unknown"),
    ),
  ])
}
