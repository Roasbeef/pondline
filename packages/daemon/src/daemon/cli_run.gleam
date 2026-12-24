//// Runs a parsed `pondline` command (spec §9.2).
////
//// `daemon/cli` decides what the user asked for; this module does the
//// effects: reading the credential and the payload, talking to the daemon
//// over its socket, writing an invitation file, or starting the daemon
//// itself. It returns an `Outcome`, the bytes and exit status, instead of
//// printing, so the entry point owns all output and the exit.
////
//// ## Flow
////
//// 1. `attempt` is a client command's path. It first calls
////    `check_output_file`: an invitation output file must not exist,
////    because the daemon would otherwise mint an invitation that could not
////    be saved.
//// 2. It reads the credential from its file and the command's one input
////    through `read_input`, from a file or standard input. The credential
////    never passes through argv and is never printed.
//// 3. It sends one request and maps the answer to output and an exit
////    status: a failed response to its category's code, an unreachable
////    daemon to 6.
//// 4. `hand_out_invitation` writes the invitation `invite create` got back
////    to its file with mode 0600 and prints only the path, so the
////    invitation never reaches a terminal or a log. With `--ticket` it
////    prints the ticket instead (ADR-009): the short string is meant to be
////    copied, and standard output is the operator's own, not argv or a log.
//// 5. `invite create --code` is the one command with two answers (ADR-016).
////    `hand_out_code` prints the code through the `announce` function the
////    moment the daemon opens the rendezvous, then waits for the run with a
////    second request and reports how it ended. `invite accept --code` reads
////    its code from a file, standard input or a prompt; `prepare_input`
////    trims it and refuses one that is not a code before the daemon is
////    asked, naming a word's position and never a word.
////
//// The daemon command goes through `run_daemon`, which starts the runtime
//// by way of the backend module, serves the local API and then waits
//// forever.

import core/capability
import core/endpoint.{TorOnly, TorOrLoopback}
import core/grant
import core/id
import core/limits
import core/pairing_code
import core/secret
import daemon/build
import daemon/cli.{
  type Action, type Carrier, type Command, type Input, type Output, type Target,
  Client, CreateInvite, DaemonOptions, ExplicitMailbox, GrantMailbox, Help,
  HumanOutput, InitDaemon, InputFile, InputStdin, InstallService, JsonOutput,
  Loopback, ManageService, NoInput, RunDaemon, SavedMailbox, ServiceStatus,
  ShowMessages, Tor, UninstallService, Version,
}
import daemon/cli_render
import daemon/credential
import daemon/internal/ffi_local_system
import daemon/local_api
import daemon/local_api_backend
import daemon/local_api_client.{CannotConnect, ConnectionFailed, MalformedReply}
import daemon/local_api_protocol as protocol
import daemon/lock
import daemon/node
import daemon/pairing
import daemon/service
import gleam/bit_array
import gleam/bool
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/io
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import simplifile

/// The largest input file `pondline` reads, in bytes. A payload is at most
/// `limits.max_body_bytes` and an invitation file is far smaller, so this
/// bound only stops a mistaken path from filling memory.
const max_input_bytes = 1_048_576

/// What a command produced.
pub type Outcome {
  Outcome(status: Int, stdout: BitArray, stderr: String)
}

/// Runs a command to completion. The `daemon` command does not return.
///
/// ## Examples
///
/// ```gleam
/// cli_run.run(Help)
/// // -> Outcome(0, <<usage text>>, "")
/// ```
pub fn run(command: Command) -> Outcome {
  run_with(command, announce)
}

/// Runs a command as `run` does, writing what must appear before the command
/// ends through `announce`: a spoken code before `invite create --code`
/// waits, and a code prompt before `invite accept --code` reads. A test
/// passes its own to capture both.
///
/// ## Examples
///
/// ```gleam
/// cli_run.run_with(command, fn(stdout, stderr) { Nil })
/// // -> Outcome(0, <<>>, "paired: ...")
/// ```
pub fn run_with(
  command: Command,
  announce: fn(BitArray, String) -> Nil,
) -> Outcome {
  case command {
    Help -> Outcome(cli.exit_ok, <<cli.usage:utf8, "\n">>, "")

    // The identity is the launcher's, so `--version` needs no daemon.
    Version ->
      Outcome(cli.exit_ok, <<build.describe(build.current()):utf8, "\n">>, "")

    InitDaemon(init_cmd) -> run_init(init_cmd)
    RunDaemon(options) -> run_daemon(options)
    ManageService(cmd) -> run_service(cmd)
    Client(target:, output:, action:) ->
      run_client(target, output, action, announce)
  }
}

/// Writes to standard output and standard error at once, ahead of the
/// command's own answer. Standard output takes raw bytes, as `emit` writes
/// them; a write that fails is the operator's terminal gone, and the
/// command's final answer reports what it can.
fn announce(stdout: BitArray, stderr: String) -> Nil {
  let _ = ffi_local_system.write_stdout(stdout)
  io.print_error(stderr)
}

/// Starts the runtime and the local API, announces the socket and waits.
fn run_daemon(command: cli.DaemonCommand) -> Outcome {
  case resolve_daemon_options(command) {
    Error(outcome) -> outcome
    Ok(options) -> start_resolved_daemon(options)
  }
}

/// Boots a daemon whose mailbox endpoint and provisioning file are resolved.
fn start_resolved_daemon(options: cli.DaemonOptions) -> Outcome {
  let started = {
    use Nil <- result.try(check_daemon_sidecar(options))
    use Nil <- result.try(check_state_dir_unlocked_msg(options.state_dir))
    use credentials <- result.try(credential.ensure(options.state_dir))
    use backend <- result.try(local_api_backend.start_node(options))

    let socket = options.state_dir <> "/api.sock"
    use _server <- result.try(local_api.start(backend, credentials, socket))

    Ok(socket)
  }

  // Success announces the socket and waits; failure is a startup error.
  case started {
    Ok(socket) -> {
      io.println("ready " <> socket)
      process.sleep_forever()

      Outcome(cli.exit_ok, <<>>, "")
    }

    Error(message) -> failure(cli.exit_unavailable, message)
  }
}

/// Runs `pondline service install|uninstall|status`.
fn run_service(command: cli.ServiceCommand) -> Outcome {
  run_service_with(service.default_effects(), command)
}

/// Runs `pondline service` against injected operating-system effects.
///
/// ## Examples
///
/// ```gleam
/// // Refuses `install` when `<state_dir>/config.json` has not been initialized.
/// ```
pub fn run_service_with(
  fx: service.Effects,
  command: cli.ServiceCommand,
) -> Outcome {
  // Dispatch the requested service operation, requiring a saved config on install.
  let executed = case command.operation {
    InstallService -> {
      use _saved <- result.try(load_daemon_config(command.state_dir))
      service.install(fx, command.state_dir)
      |> result.map_error(failure(cli.exit_local, _))
    }

    UninstallService ->
      service.uninstall(fx, command.state_dir)
      |> result.map_error(failure(cli.exit_local, _))

    ServiceStatus ->
      service.status(fx, command.state_dir)
      |> result.map_error(failure(cli.exit_local, _))
  }

  // Render human key=value lines or a JSON envelope.
  case executed, command.output {
    Error(outcome), _ -> outcome
    Ok(report), HumanOutput ->
      Outcome(cli.exit_ok, <<service.format_human(report):utf8>>, "")
    Ok(report), JsonOutput ->
      Outcome(cli.exit_ok, <<service.format_json(report):utf8>>, "")
  }
}

/// Runs `pondline init`: materializes `provision.cap`, `config.json`, and credentials.
fn run_init(command: cli.InitCommand) -> Outcome {
  let initialized = {
    use Nil <- result.try(check_explicit_tor_bin(command.tor_bin))
    use options <- result.try(materialize_and_save_config(
      command.state_dir,
      command.setup,
      command.carrier,
      command.tor_bin,
      command.lookups,
    ))
    use _credentials <- result.map(
      credential.ensure(command.state_dir)
      |> result.map_error(failure(cli.exit_local, _)),
    )
    options
  }

  // Render human confirmation or a structured JSON envelope.
  case initialized, command.output {
    Error(outcome), _ -> outcome
    Ok(options), HumanOutput -> {
      let line =
        "initialized "
        <> options.state_dir
        <> " for "
        <> options.mailbox
        <> " ("
        <> carrier_name(options.carrier)
        <> ")\n"
      Outcome(cli.exit_ok, <<line:utf8>>, "")
    }
    Ok(options), JsonOutput -> {
      let body =
        json.object([
          #("ok", json.bool(True)),
          #(
            "result",
            json.object([
              #("state_dir", json.string(options.state_dir)),
              #("mailbox", json.string(options.mailbox)),
              #("carrier", json.string(carrier_name(options.carrier))),
            ]),
          ),
        ])
        |> json.to_string
      Outcome(cli.exit_ok, <<body:utf8, "\n">>, "")
    }
  }
}

/// Resolves `DaemonCommand` into `DaemonOptions`, saving `<state_dir>/config.json`
/// when explicit or grant options were supplied and loading it on `SavedMailbox`.
fn resolve_daemon_options(
  command: cli.DaemonCommand,
) -> Result(cli.DaemonOptions, Outcome) {
  // SavedMailbox loads persisted config and applies optional CLI overrides;
  // ExplicitMailbox and GrantMailbox validate and persist fresh config first.
  case command.setup {
    SavedMailbox -> {
      use saved <- result.try(load_daemon_config(command.state_dir))
      use given <- result.try(absolute_roots(command.lookups))
      let chosen_carrier = option.unwrap(command.carrier, saved.carrier)
      let chosen_tor = option.or(command.tor_bin, saved.tor_bin)
      let lookups = prefer_given(given, saved.lookups)
      use Nil <- result.map(check_lookups(lookups, given:))

      DaemonOptions(
        ..saved,
        carrier: chosen_carrier,
        tor_bin: chosen_tor,
        lookups:,
      )
    }

    ExplicitMailbox(..) | GrantMailbox(..) -> {
      let chosen_carrier = option.unwrap(command.carrier, Tor)
      use Nil <- result.try(check_carrier_sidecar(
        chosen_carrier,
        command.tor_bin,
      ))
      materialize_and_save_config(
        command.state_dir,
        command.setup,
        chosen_carrier,
        command.tor_bin,
        command.lookups,
      )
    }
  }
}

/// Materializes `<state_dir>/provision.cap` and writes `<state_dir>/config.json` (0600).
/// Validates both capability bytes and carrier policy admission in memory first so a
/// refused re-initialization never overwrites an existing `provision.cap`.
fn materialize_and_save_config(
  state_dir: String,
  setup: cli.MailboxSetup,
  chosen_carrier: Carrier,
  tor_bin: Option(String),
  given: cli.LookupOptions,
) -> Result(cli.DaemonOptions, Outcome) {
  // Decode and validate capability bytes in memory before touching disk.
  use #(mailbox_text, cap_bytes) <- result.try(case setup {
    ExplicitMailbox(mailbox:, provision_file:) ->
      read_explicit_provision(mailbox, provision_file)
    GrantMailbox(source:) -> {
      use raw <- result.try(read_input(source, announce))
      decode_grant_token(raw)
    }
    SavedMailbox -> Error(failure(cli.exit_usage, "missing setup input"))
  })

  use canonical_mailbox <- result.try(admit_mailbox_for_carrier(
    mailbox_text,
    chosen_carrier,
  ))
  use Nil <- result.try(check_state_dir_unlocked(state_dir))

  // A service that names its mailbox on every start writes this file every
  // time. A lookup setting that is not given again must survive that, or
  // turning exit streams off would last until the next restart.
  use given <- result.try(absolute_roots(given))
  use saved <- result.try(saved_lookups(state_dir))
  let lookups = prefer_given(given, saved)
  use Nil <- result.try(check_lookups(lookups, given:))

  use Nil <- result.try(prepare_private_state_dir(state_dir))
  let provision_file = state_dir <> "/provision.cap"
  use Nil <- result.try(write_private_state_file(provision_file, cap_bytes))
  let options =
    DaemonOptions(
      state_dir:,
      mailbox: canonical_mailbox,
      provision_file:,
      carrier: chosen_carrier,
      tor_bin:,
      lookups:,
    )
  use Nil <- result.map(write_config_file(options))

  options
}

/// Verifies `state_dir` is not currently held by a running daemon before mutating files.
fn check_state_dir_unlocked(state_dir: String) -> Result(Nil, Outcome) {
  check_state_dir_unlocked_msg(state_dir)
  |> result.map_error(failure(cli.exit_unavailable, _))
}

/// Returns an error string when `<state_dir>/lock.db` exists and is held by a live daemon.
fn check_state_dir_unlocked_msg(state_dir: String) -> Result(Nil, String) {
  let lock_path = state_dir <> "/" <> node.lock_file

  // Only an existing lock file can be held; probing a missing directory would create nothing.
  case simplifile.is_file(lock_path) {
    Ok(True) ->
      case lock.is_free(lock_path) {
        True -> Ok(Nil)
        False -> Error("another daemon holds this state directory")
      }
    _ -> Ok(Nil)
  }
}

/// Resolves `pondline-tor` upfront when `daemon` runs under `--carrier tor`.
fn check_carrier_sidecar(
  chosen_carrier: Carrier,
  tor_bin: Option(String),
) -> Result(Nil, Outcome) {
  case chosen_carrier {
    Loopback -> check_explicit_tor_bin(tor_bin)
    Tor ->
      local_api_backend.resolve_default_tor_bin(tor_bin)
      |> result.replace(Nil)
      |> result.map_error(failure(cli.exit_unavailable, _))
  }
}

/// Checks `pondline-tor` for `start_resolved_daemon` before creating credentials.
fn check_daemon_sidecar(options: cli.DaemonOptions) -> Result(Nil, String) {
  case options.carrier {
    Loopback -> Ok(Nil)
    Tor ->
      local_api_backend.resolve_default_tor_bin(options.tor_bin)
      |> result.replace(Nil)
  }
}

/// Verifies an explicit `--tor-bin` file exists before saving it in `config.json`.
fn check_explicit_tor_bin(tor_bin: Option(String)) -> Result(Nil, Outcome) {
  case tor_bin {
    None -> Ok(Nil)
    Some(path) ->
      case simplifile.is_file(path) {
        Ok(True) -> Ok(Nil)
        _ ->
          Error(failure(
            cli.exit_local,
            "pondline-tor binary not found at " <> path,
          ))
      }
  }
}

/// Reads and validates a 32-byte provisioning capability file in memory.
fn read_explicit_provision(
  mailbox: String,
  source_file: String,
) -> Result(#(String, BitArray), Outcome) {
  use bytes <- result.try(
    simplifile.read_bits(source_file)
    |> result.map_error(fn(_) {
      failure(
        cli.exit_unavailable,
        "the provisioning file is missing or malformed",
      )
    }),
  )
  use _cap <- result.map(
    capability.from_bytes(bytes)
    |> result.map_error(fn(_) {
      failure(
        cli.exit_unavailable,
        "the provisioning file is missing or malformed",
      )
    }),
  )
  #(mailbox, bytes)
}

/// Verifies that `mailbox_text` parses and is permitted by `chosen_carrier`.
fn admit_mailbox_for_carrier(
  mailbox_text: String,
  chosen_carrier: Carrier,
) -> Result(String, Outcome) {
  use parsed <- result.try(
    endpoint.parse(mailbox_text)
    |> result.map_error(fn(_) {
      failure(
        cli.exit_refused,
        "--mailbox must be ONION:PORT or 127.0.0.1:PORT",
      )
    }),
  )

  // Map the CLI carrier flag onto the runtime carrier policy.
  let policy = case chosen_carrier {
    Tor -> TorOnly
    Loopback -> TorOrLoopback
  }

  use admitted <- result.map(
    endpoint.admit(parsed, policy)
    |> result.map_error(fn(_) {
      failure(cli.exit_refused, "loopback mailbox requires --carrier loopback")
    }),
  )
  endpoint.to_string(admitted)
}

/// Writes `<state_dir>/config.json` atomically with mode 0600. A setting
/// that has not been set is written as null, so its default can change.
fn write_config_file(options: cli.DaemonOptions) -> Result(Nil, Outcome) {
  let lookups = options.lookups
  let payload =
    json.object([
      #("v", json.int(1)),
      #("mailbox", json.string(options.mailbox)),
      #("carrier", json.string(carrier_name(options.carrier))),
      #("tor_bin", json.nullable(options.tor_bin, json.string)),
      #(
        "exit_streams",
        json.nullable(lookups.exit_streams, fn(choice) {
          json.string(case choice {
            cli.ExitStreamsOn -> "on"
            cli.ExitStreamsOff -> "off"
          })
        }),
      ),
      #(
        "dns_resolvers",
        json.nullable(lookups.dns_resolvers, json.array(_, json.string)),
      ),
      #("web_roots", json.nullable(lookups.web_roots, json.string)),
    ])
    |> json.to_string
  write_private_state_file(options.state_dir <> "/config.json", <<
    payload:utf8,
    "\n",
  >>)
}

/// The lookup settings in `config.json`. A file from before they existed
/// has none of them, and each then has its default. One that is there must
/// be valid, so a mistyped value is never read as the default.
fn lookups_decoder() -> decode.Decoder(cli.LookupOptions) {
  let exit_streams = {
    use text <- decode.then(decode.string)

    // The same two words as on the command line, and no others.
    case cli.parse_exit_streams(text) {
      Ok(choice) -> decode.success(choice)
      Error(Nil) -> decode.failure(cli.ExitStreamsOff, "on or off")
    }
  }

  // The daemon may be started in any directory, so a relative path would
  // mean a different file each time.
  let absolute = {
    use text <- decode.then(decode.string)

    // An absolute path starts with a slash.
    case string.starts_with(text, "/") {
      True -> decode.success(text)
      False -> decode.failure("", "an absolute path")
    }
  }

  use exit_streams <- decode.optional_field(
    "exit_streams",
    None,
    decode.optional(exit_streams),
  )
  use dns_resolvers <- decode.optional_field(
    "dns_resolvers",
    None,
    decode.optional(decode.list(decode.string)),
  )
  use web_roots <- decode.optional_field(
    "web_roots",
    None,
    decode.optional(absolute),
  )
  decode.success(cli.LookupOptions(exit_streams:, dns_resolvers:, web_roots:))
}

/// The lookup settings already saved in a state directory, if any. A file
/// that is not there, or is not JSON, has none. One that has a setting that
/// cannot be read is refused, because writing over it would lose a choice
/// that the operator made.
fn saved_lookups(state_dir: String) -> Result(cli.LookupOptions, Outcome) {
  let path = state_dir <> "/config.json"
  let parsed =
    simplifile.read(path)
    |> result.replace_error(Nil)
    |> result.try(fn(text) {
      json.parse(text, decode.dynamic) |> result.replace_error(Nil)
    })

  // Only a file that is JSON can hold a setting to keep.
  case parsed {
    Error(Nil) -> Ok(cli.no_lookup_options)
    Ok(saved) ->
      decode.run(saved, lookups_decoder())
      |> result.map_error(fn(errors) { bad_lookups(path, errors) })
  }
}

/// The refusal of a saved lookup setting. It names the first one that is
/// wrong and what it should be, and does not repeat its value.
fn bad_lookups(path: String, errors: List(decode.DecodeError)) -> Outcome {
  // The first element of an error's path is the setting's name.
  let reason = case errors {
    [decode.DecodeError(expected:, path: [name, ..], ..), ..] ->
      name <> " must be " <> expected
    [decode.DecodeError(expected:, ..), ..] -> "it must hold " <> expected
    [] -> "a setting is malformed"
  }

  failure(
    cli.exit_unavailable,
    "a name lookup setting in " <> path <> " is not valid: " <> reason,
  )
}

/// Each setting that was given, and the saved one otherwise.
fn prefer_given(
  given: cli.LookupOptions,
  saved: cli.LookupOptions,
) -> cli.LookupOptions {
  cli.LookupOptions(
    exit_streams: option.or(given.exit_streams, saved.exit_streams),
    dns_resolvers: option.or(given.dns_resolvers, saved.dns_resolvers),
    web_roots: option.or(given.web_roots, saved.web_roots),
  )
}

/// Makes a certificate file given on the command line absolute, because a
/// later start may be in another directory.
fn absolute_roots(
  given: cli.LookupOptions,
) -> Result(cli.LookupOptions, Outcome) {
  case given.web_roots {
    None -> Ok(given)

    // An empty path would become the current directory.
    Some("") -> Error(failure(cli.exit_usage, "--web-roots must name a file"))

    Some(path) ->
      Ok(
        cli.LookupOptions(
          ..given,
          web_roots: Some(ffi_local_system.absolute_path(path)),
        ),
      )
  }
}

/// Refuses lookup settings that the daemon could not start with, and a
/// certificate file that this command names and that cannot be used.
fn check_lookups(
  lookups: cli.LookupOptions,
  given given: cli.LookupOptions,
) -> Result(Nil, Outcome) {
  local_api_backend.check_lookups(lookups, given:)
  |> result.map_error(fn(reason) {
    failure(
      cli.exit_unavailable,
      "the name lookup settings cannot be used: " <> reason,
    )
  })
}

/// Loads `<state_dir>/config.json` and verifies `<state_dir>/provision.cap` exists.
///
/// ## Examples
///
/// ```gleam
/// cli_run.load_daemon_config("/nonexistent")
/// // -> Error(Outcome(6, <<>>, ...))
/// ```
pub fn load_daemon_config(
  state_dir: String,
) -> Result(cli.DaemonOptions, Outcome) {
  let config_path = state_dir <> "/config.json"
  let cap_path = state_dir <> "/provision.cap"
  use text <- result.try(
    simplifile.read(config_path)
    |> result.map_error(fn(_) {
      failure(
        cli.exit_unavailable,
        "no saved config in "
          <> state_dir
          <> "; run pondline init first or pass --mailbox/--provision-file or --grant-stdin",
      )
    }),
  )

  // Decode versioned fields with a total JSON decoder before checking admission.
  let decoder = {
    use version <- decode.field("v", decode.int)
    use mailbox <- decode.field("mailbox", decode.string)
    use carrier_str <- decode.field("carrier", decode.string)
    use tor_bin <- decode.optional_field(
      "tor_bin",
      None,
      decode.optional(decode.string),
    )
    decode.success(#(version, mailbox, carrier_str, tor_bin))
  }
  use #(version, mailbox, carrier_str, tor_bin) <- result.try(
    json.parse(text, decoder)
    |> result.map_error(fn(_) {
      failure(cli.exit_unavailable, "malformed config in " <> config_path)
    }),
  )
  use chosen_carrier <- result.try(parse_saved_carrier(
    version,
    carrier_str,
    config_path,
  ))
  use canonical_mailbox <- result.try(admit_mailbox_for_carrier(
    mailbox,
    chosen_carrier,
  ))
  use lookups <- result.try(saved_lookups(state_dir))
  use _cap <- result.map(
    simplifile.read_bits(cap_path)
    |> result.map_error(fn(_) { Nil })
    |> result.try(capability.from_bytes)
    |> result.map_error(fn(_) {
      failure(cli.exit_unavailable, "missing or malformed " <> cap_path)
    }),
  )
  DaemonOptions(
    state_dir:,
    mailbox: canonical_mailbox,
    provision_file: cap_path,
    carrier: chosen_carrier,
    tor_bin:,
    lookups:,
  )
}

/// Validates the schema version and carrier field from `config.json`.
fn parse_saved_carrier(
  version: Int,
  carrier_str: String,
  config_path: String,
) -> Result(Carrier, Outcome) {
  case version, carrier_str {
    1, "tor" -> Ok(Tor)
    1, "loopback" -> Ok(Loopback)
    _, _ ->
      Error(failure(
        cli.exit_unavailable,
        "unsupported version or carrier in " <> config_path,
      ))
  }
}

/// Canonical string name of a `Carrier`.
fn carrier_name(chosen_carrier: Carrier) -> String {
  case chosen_carrier {
    Tor -> "tor"
    Loopback -> "loopback"
  }
}

/// Creates `state_dir` with mode 0700.
fn prepare_private_state_dir(state_dir: String) -> Result(Nil, Outcome) {
  ffi_local_system.make_private_dir(state_dir)
  |> result.map_error(fn(reason) {
    failure(cli.exit_local, "could not prepare " <> state_dir <> ": " <> reason)
  })
}

/// Atomically writes `bytes` to `path` with mode 0600.
fn write_private_state_file(
  path: String,
  bytes: BitArray,
) -> Result(Nil, Outcome) {
  ffi_local_system.write_private_file(path, bytes)
  |> result.map_error(fn(reason) {
    failure(cli.exit_local, "could not write " <> path <> ": " <> reason)
  })
}

/// Decodes a `plg1...` grant token and persists its 32-byte provisioning
/// capability in `<state_dir>/provision.cap` with mode 0600.
///
/// ## Examples
///
/// ```gleam
/// cli_run.apply_grant_token("/tmp/pl", <<"not-a-grant":utf8>>)
/// // -> Error(Outcome(5, <<>>, ...))
/// ```
pub fn apply_grant_token(
  state_dir: String,
  raw: BitArray,
) -> Result(#(String, String), Outcome) {
  use #(mailbox, cap_bytes) <- result.try(decode_grant_token(raw))
  use Nil <- result.try(prepare_private_state_dir(state_dir))
  let provision_file = state_dir <> "/provision.cap"
  use Nil <- result.map(write_private_state_file(provision_file, cap_bytes))
  #(mailbox, provision_file)
}

/// Decodes a `plg1...` grant token into `(mailbox_host_port, capability_bytes)` without writing to disk.
fn decode_grant_token(raw: BitArray) -> Result(#(String, BitArray), Outcome) {
  use text <- result.try(
    bit_array.to_string(raw)
    |> result.map_error(fn(_) {
      failure(cli.exit_refused, "the grant token is not text")
    }),
  )
  use token <- result.map(
    grant.decode(string.trim(text)) |> result.map_error(grant_decode_outcome),
  )
  #(
    endpoint.to_string(grant.endpoint(token)),
    capability.expose(grant.provision(token)),
  )
}

/// Maps a `GrantError` to a clean refusal outcome without echoing input text.
fn grant_decode_outcome(error: grant.GrantError) -> Outcome {
  // Translate each decode failure into operator guidance without echoing input.
  let reason = case error {
    grant.NotAGrant -> "the input is not a plg1 grant token"
    grant.BadChecksum -> "the grant token checksum failed; check for typos"
    grant.UnknownFormat -> "the grant token uses an unsupported format"
    grant.BadPayload -> "the grant token payload is malformed"
  }

  failure(cli.exit_refused, reason)
}

/// Runs one client command.
fn run_client(
  target: Target,
  output: Output,
  action: Action,
  announce: fn(BitArray, String) -> Nil,
) -> Outcome {
  case attempt(target, output, action, announce) {
    Ok(outcome) -> outcome
    Error(outcome) -> outcome
  }
}

/// The steps of a client command, ending early with a failure outcome.
fn attempt(
  target: Target,
  output: Output,
  action: Action,
  announce: fn(BitArray, String) -> Nil,
) -> Result(Outcome, Outcome) {
  use Nil <- result.try(check_output_file(action))
  use credential <- result.try(
    credential.read(target.credential_file)
    |> result.map_error(failure(cli.exit_unauthorized, _)),
  )
  use raw <- result.try(read_input(cli.input_of(action), announce))
  use input <- result.try(prepare_input(action, raw))
  use resolved_action <- result.try(resolve_contacts_if_needed(
    target,
    output,
    secret.expose(credential),
    action,
  ))

  let #(op, args) = cli.request(resolved_action, input)

  // This is the one place the credential's bytes leave this module: onto
  // the socket the daemon owns, base64-encoded by the client.
  use #(line, response) <- result.try(
    local_api_client.exchange(
      target.socket,
      secret.expose(credential),
      op,
      args,
      cli.timeout_ms(resolved_action),
    )
    |> result.map_error(unreachable(_, target.socket)),
  )

  // A refusal maps to its category's exit status; a code invite goes on to
  // wait for its run; any other success is rendered.
  case response, resolved_action {
    protocol.Failed(category:, message:), _ ->
      Ok(failed(output, line, category, message))

    protocol.Succeeded(result:), CreateInvite(output: cli.SpokenCode, ..) ->
      hand_out_code(target, secret.expose(credential), output, result, announce)

    protocol.Succeeded(result:), _ -> {
      let names =
        names_for(target, output, secret.expose(credential), resolved_action)

      succeeded(output, resolved_action, line, result, names)
    }
  }
}

/// Prints the code the daemon answered with, at once, then waits for the
/// run with a second request and reports how it ended (ADR-016). The code
/// is the one secret this command prints, alone on standard output in
/// human mode so a person can read it out and a script can capture it.
fn hand_out_code(
  target: Target,
  credential_bytes: BitArray,
  output: Output,
  result: Dynamic,
  announce: fn(BitArray, String) -> Nil,
) -> Result(Outcome, Outcome) {
  use invited <- result.try(
    cli_render.code_invite(result)
    |> result.map_error(failure(cli.exit_unavailable, _)),
  )

  // The code goes out before the wait, as a line of its own; in JSON mode
  // the first answer is a response line, and the run's is the second.
  case output {
    JsonOutput ->
      announce(
        <<
          protocol.success_json(
            json.object([
              #("run", json.string(invited.run)),
              #("code", json.string(invited.code)),
              #("expires_at", json.int(invited.expires_at)),
            ]),
          ):utf8,
          "\n",
        >>,
        "",
      )

    HumanOutput ->
      announce(
        <<invited.code:utf8, "\n">>,
        "waiting for the joiner to enter the code\n",
      )
  }

  let #(op, args) = cli.await_code_request(invited.run)
  use #(line, response) <- result.try(
    local_api_client.exchange(
      target.socket,
      credential_bytes,
      op,
      args,
      cli.code_wait_timeout_ms,
    )
    |> result.map_error(unreachable(_, target.socket)),
  )

  // A refusal maps to its category's exit status; an answer is an outcome.
  case response {
    protocol.Failed(category:, message:) ->
      Ok(failed(output, line, category, message))

    protocol.Succeeded(result:) -> code_outcome(output, Inviting, line, result)
  }
}

/// Which side of a spoken-code pairing a command is, for its messages.
type Side {
  Inviting
  Joining
}

/// What a spoken-code run's outcome means for the command: paired exits 0,
/// every other ending exits as a refusal with the operator's next step. In
/// JSON mode the response line is printed as it came.
fn code_outcome(
  output: Output,
  side: Side,
  line: String,
  result: Dynamic,
) -> Result(Outcome, Outcome) {
  use outcome <- result.try(
    cli_render.code_outcome(result)
    |> result.map_error(failure(cli.exit_unavailable, _)),
  )

  // Only a paired run succeeded; every ending is a refusal to report.
  let status = case outcome {
    cli_render.CodePaired(..) -> cli.exit_ok
    cli_render.CodeNeverClaimed
    | cli_render.CodeStalled
    | cli_render.CodeConfirmationFailed -> cli.exit_refused
  }

  // JSON carries the outcome itself; human output says it and what to do.
  case output {
    JsonOutput -> Ok(Outcome(status, <<line:utf8, "\n">>, ""))
    HumanOutput -> Ok(describe_outcome(side, outcome, status))
  }
}

/// The human account of a spoken-code run's outcome. A joiner that paired
/// prints its contact as `invite accept` always has.
fn describe_outcome(
  side: Side,
  outcome: cli_render.CodeOutcome,
  status: Int,
) -> Outcome {
  case side, outcome {
    Joining, cli_render.CodePaired(contact: Some(contact)) ->
      Outcome(status, <<contact:utf8, "\n">>, "")

    Inviting, cli_render.CodePaired(..)
    | Joining, cli_render.CodePaired(None)
    ->
      Outcome(
        status,
        <<>>,
        "paired: the joiner has the invitation; it appears in contacts once it connects",
      )

    _, cli_render.CodeNeverClaimed ->
      failure(status, "the code expired before anyone used it; make a new code")

    Inviting, cli_render.CodeStalled ->
      failure(
        status,
        "the other side stopped before the exchange finished, or this rendezvous has had too many failed codes; make a new code, or pair with a ticket if it happens again",
      )

    Joining, cli_render.CodeStalled ->
      failure(
        status,
        "the other side stopped before the exchange finished, or this rendezvous has had too many failed codes; ask for a new code, or pair with a ticket if it happens again",
      )

    Inviting, cli_render.CodeConfirmationFailed ->
      failure(
        status,
        "the code did not match; make a new code and read it out again",
      )

    Joining, cli_render.CodeConfirmationFailed ->
      failure(
        status,
        "the code did not match, or the exchange was interrupted; ask for a new code",
      )
  }
}

/// Queries `contacts` over the local socket only when `action` carries a `LookupContact`.
fn resolve_contacts_if_needed(
  target: Target,
  output: Output,
  credential_bytes: BitArray,
  action: Action,
) -> Result(Action, Outcome) {
  // Exact 32-digit hex ids bypass the lookup RPC completely.
  case cli.needs_contact_lookup(action) {
    False -> Ok(action)
    True -> {
      use entries <- result.try(fetch_contact_entries(
        target,
        output,
        credential_bytes,
      ))
      cli.resolve_action_contacts(action, entries)
      |> result.map_error(fn(message) { not_found_outcome(output, message) })
    }
  }
}

/// Asks the daemon for its contacts over the local socket.
fn fetch_contact_entries(
  target: Target,
  output: Output,
  credential_bytes: BitArray,
) -> Result(List(cli.ContactEntry), Outcome) {
  use #(line, response) <- result.try(
    local_api_client.exchange(
      target.socket,
      credential_bytes,
      "contacts",
      json.object([]),
      10_000,
    )
    |> result.map_error(unreachable(_, target.socket)),
  )

  decode_contact_entries(output, line, response)
}

/// The contacts `messages` titles its sections with. A section is only a
/// heading, so a daemon that cannot list its contacts leaves each one
/// titled by its identifier instead of failing a command that already has
/// its answer.
fn names_for(
  target: Target,
  output: Output,
  credential_bytes: BitArray,
  action: Action,
) -> List(cli.ContactEntry) {
  case action {
    ShowMessages(..) ->
      fetch_contact_entries(target, output, credential_bytes)
      |> result.unwrap([])

    _ -> []
  }
}

/// Decodes the daemon's `contacts` reply into `List(cli.ContactEntry)`.
fn decode_contact_entries(
  output: Output,
  line: String,
  response: protocol.Response,
) -> Result(List(cli.ContactEntry), Outcome) {
  // Propagate auth/availability refusals from `contacts` directly.
  case response {
    protocol.Failed(category:, message:) ->
      Error(failed(output, line, category, message))
    protocol.Succeeded(result:) -> {
      let entry_decoder = {
        use contact_hex <- decode.field("contact", decode.string)
        use phase <- decode.field("phase", decode.string)
        use description <- decode.field("description", decode.string)
        decode.success(#(contact_hex, phase, description))
      }
      use raw_rows <- result.try(
        decode.run(
          result,
          decode.field("contacts", decode.list(entry_decoder), decode.success),
        )
        |> result.map_error(fn(_) {
          failure(
            cli.exit_unavailable,
            "the daemon sent a malformed contacts reply",
          )
        }),
      )
      Ok(parse_contact_entries(raw_rows))
    }
  }
}

/// Keeps rows whose `contact` parses as a valid `Id(Contact)`.
fn parse_contact_entries(
  rows: List(#(String, String, String)),
) -> List(cli.ContactEntry) {
  rows
  |> list.filter_map(fn(row) {
    let #(hex, phase, description) = row
    use parsed <- result.map(id.from_hex(hex))
    cli.ContactEntry(contact: parsed, phase:, description:)
  })
}

/// Renders a `not_found` error outcome in human or `--json` mode.
fn not_found_outcome(output: Output, message: String) -> Outcome {
  let encoded_line =
    json.object([
      #("ok", json.bool(False)),
      #(
        "error",
        json.object([
          #("category", json.string("not_found")),
          #("message", json.string(message)),
        ]),
      ),
    ])
    |> json.to_string
  failed(output, encoded_line, protocol.NotFound, message)
}

/// Checks a command's input before the daemon is asked, and returns what
/// to send. A ticket that is not text is refused: a ticket is ASCII, so
/// such input is usually an invitation file given without dropping
/// `--ticket`. A spoken code is trimmed of the whitespace a terminal or a
/// file leaves around it and must then decode, strictly (ADR-016): a typo
/// refused here never reaches the rendezvous and spends nothing. Neither
/// refusal repeats the input.
fn prepare_input(action: Action, input: BitArray) -> Result(BitArray, Outcome) {
  // Only a ticket or a code accept reads its input as text.
  case action, bit_array.to_string(input) {
    cli.AcceptInvite(form: cli.FromTicket, ..), Error(Nil) ->
      Error(failure(
        cli.exit_refused,
        "the ticket is not text; an invitation file is accepted without --ticket",
      ))

    cli.AcceptInvite(form: cli.FromCode(..), ..), Error(Nil) ->
      Error(failure(cli.exit_refused, "the code is not text"))

    cli.AcceptInvite(form: cli.FromCode(..), ..), Ok(text) -> {
      let trimmed = string.trim(text)

      pairing_code.decode(trimmed)
      |> result.map(fn(_) { <<trimmed:utf8>> })
      |> result.map_error(fn(error) {
        failure(
          cli.exit_refused,
          "the code is not valid: " <> pairing.describe_code_error(error),
        )
      })
    }

    _, _ -> Ok(input)
  }
}

/// Refuses an invitation output file that already exists.
fn check_output_file(action: Action) -> Result(Nil, Outcome) {
  // Only `invite create` writes a file, and only when it was given one.
  case action {
    CreateInvite(output:, ..) ->
      case cli.invitation_path(output) {
        Some(out) ->
          case simplifile.file_info(out) {
            Error(simplifile.Enoent) -> Ok(Nil)
            _ ->
              Error(failure(cli.exit_refused, "refusing to overwrite " <> out))
          }

        None -> Ok(Nil)
      }

    _ -> Ok(Nil)
  }
}

/// Reads a command's one input, bounded. A prompt is written through
/// `announce` and answered by one line of standard input.
fn read_input(
  input: Input,
  announce: fn(BitArray, String) -> Nil,
) -> Result(BitArray, Outcome) {
  // Each input source reads differently, and none is read without a bound.
  case input {
    NoInput -> Ok(<<>>)

    cli.InputPrompt -> {
      let policy = echo_policy(input, stdin_kind())

      // A hidden read needs standard output on the terminal too, so that
      // case is refused before the prompt: an operator who saw the prompt
      // would start typing into a terminal that still echoes.
      use Nil <- result.try(
        hidden_read_possible(policy)
        |> result.map_error(fn(_) {
          failure(
            cli.exit_refused,
            "cannot hide the typed code here; use --stdin or --file",
          )
        }),
      )
      announce(<<>>, "pairing code: ")

      read_code_line(policy, announce)
      |> result.map_error(fn(reason) {
        case reason {
          "too_large" -> failure(cli.exit_refused, "the code is too long")
          "no_hidden_input" ->
            failure(
              cli.exit_refused,
              "cannot hide the typed code here; use --stdin or --file",
            )
          _ -> failure(cli.exit_local, "could not read standard input")
        }
      })
    }

    InputStdin ->
      ffi_local_system.read_stdin(limits.max_body_bytes)
      |> result.map_error(fn(reason) {
        case reason {
          "too_large" -> failure(cli.exit_refused, "the input is too large")
          _ -> failure(cli.exit_local, "could not read standard input")
        }
      })

    cli.InputChainFile(path) -> read_chain_file(path)

    InputFile(path) -> {
      use info <- result.try(
        simplifile.file_info(path)
        |> result.map_error(unreadable(path, _)),
      )

      // A file over the bound is refused before it is read into memory.
      case info.size > max_input_bytes {
        True -> Error(failure(cli.exit_refused, path <> " is too large"))

        False ->
          simplifile.read_bits(path)
          |> result.map_error(unreadable(path, _))
      }
    }
  }
}

/// Reads a DNSSEC chain from a file. It must be an ordinary file, because a
/// pipe or a device has no size to check and may never end. It is also
/// checked after it is read, in case it grew in between. What the bytes
/// mean is for the daemon's verifier to say.
fn read_chain_file(path: String) -> Result(BitArray, Outcome) {
  let refused = fn(reason) {
    Error(failure(cli.exit_refused, "the chain file " <> reason))
  }

  use info <- result.try(
    simplifile.file_info(path) |> result.map_error(unreadable(path, _)),
  )
  use <- bool.lazy_guard(
    simplifile.file_info_type(info) != simplifile.File,
    fn() { refused("is not an ordinary file") },
  )
  use <- bool.lazy_guard(info.size > limits.max_dnssec_chain_bytes, fn() {
    refused("is longer than a chain may be")
  })
  use bytes <- result.try(
    simplifile.read_bits(path) |> result.map_error(unreadable(path, _)),
  )

  // What was read is what will be sent, so its own length decides.
  case bit_array.byte_size(bytes) {
    0 -> refused("is empty")
    size if size > limits.max_dnssec_chain_bytes ->
      refused("is longer than a chain may be")
    _ -> Ok(bytes)
  }
}

/// Whether standard input is a terminal, which is what decides if a typed
/// secret would appear on a screen.
pub type StdinKind {
  /// A person types at it, and the terminal echoes what they type.
  StdinTerminal

  /// A file, a pipe or a closed descriptor: nothing is echoed.
  StdinStream
}

/// Whether a command's input is read with the terminal's echo off.
pub type EchoPolicy {
  /// The typed characters are not shown.
  HideEcho

  /// The input is read as it arrives, which is how every non-terminal source
  /// must be read.
  KeepEcho
}

/// Decides whether to hide the terminal's echo while an input is read. Only
/// the code prompt on a terminal hides it: a code typed there stays on the
/// screen and in scrollback otherwise. `--stdin` and `--file` are the
/// scripted paths, and turning a terminal's echo off for them would change
/// what a pipeline does for nothing, so they never touch it.
///
/// ## Examples
///
/// ```gleam
/// echo_policy(cli.InputPrompt, StdinTerminal)
/// // -> HideEcho
/// echo_policy(cli.InputStdin, StdinTerminal)
/// // -> KeepEcho
/// ```
pub fn echo_policy(input: Input, stdin: StdinKind) -> EchoPolicy {
  case input, stdin {
    cli.InputPrompt, StdinTerminal -> HideEcho
    cli.InputPrompt, StdinStream -> KeepEcho
    NoInput, _
    | cli.InputFile(..), _
    | cli.InputChainFile(..), _
    | cli.InputStdin, _
    -> KeepEcho
  }
}

/// Whether a read under `policy` can go ahead: a hidden read needs standard
/// output to be a terminal as well, because OTP's raw terminal mode refuses
/// otherwise and the only fallback would be a read with echo on.
fn hidden_read_possible(policy: EchoPolicy) -> Result(Nil, Nil) {
  case policy, ffi_local_system.stdout_is_terminal() {
    KeepEcho, _ -> Ok(Nil)
    HideEcho, True -> Ok(Nil)
    HideEcho, False -> Error(Nil)
  }
}

fn stdin_kind() -> StdinKind {
  case ffi_local_system.stdin_is_terminal() {
    True -> StdinTerminal
    False -> StdinStream
  }
}

/// Reads the prompt's one line. A hidden read leaves the cursor at the end
/// of the prompt, since the terminal does not echo the Enter either, so a
/// newline goes to standard error whether the read succeeded or not and
/// whatever follows starts on a fresh line.
fn read_code_line(
  policy: EchoPolicy,
  announce: fn(BitArray, String) -> Nil,
) -> Result(BitArray, String) {
  let max = limits.max_pairing_code_bytes * 4

  // Only the hidden read changes terminal state, so only it owes a newline.
  case policy {
    KeepEcho -> ffi_local_system.read_stdin_line(max)

    HideEcho -> {
      let line = ffi_local_system.read_hidden_line(max)
      announce(<<>>, "\n")
      line
    }
  }
}

/// A failure to read an input file.
fn unreadable(path: String, error: simplifile.FileError) -> Outcome {
  let looks_secret =
    string.starts_with(path, "pl1") || string.starts_with(path, "plg1")

  // Never echo a misplaced ticket or grant token typed after `--file`.
  case looks_secret {
    True ->
      failure(
        cli.exit_refused,
        "expected a file path, not a ticket or grant token; use --stdin",
      )
    False ->
      failure(
        cli.exit_local,
        "could not read " <> path <> ": " <> simplifile.describe_error(error),
      )
  }
}

/// The outcome for a daemon that could not be reached.
fn unreachable(error: local_api_client.ClientError, socket: String) -> Outcome {
  // Each way of getting no answer has its own message, and all of them exit with the same status.
  let reason = case error {
    CannotConnect(reason:) ->
      "cannot reach the daemon at " <> socket <> ": " <> reason
    ConnectionFailed(reason:) ->
      "the connection to the daemon failed: " <> reason
    MalformedReply -> "the daemon sent a malformed reply"
  }

  failure(cli.exit_unavailable, reason)
}

/// The outcome for a response that said no.
fn failed(
  output: Output,
  line: String,
  category: protocol.Category,
  message: String,
) -> Outcome {
  let status = cli.exit_code(category)

  let summary = protocol.category_name(category) <> ": " <> message

  // JSON mode repeats the response line for a program. Human mode prints a
  // message on standard error. For a change that needs approval, everything
  // the operator has to compare follows it, and one that cannot be read
  // leaves nothing to approve.
  case output, category {
    JsonOutput, _ -> Outcome(status, <<line:utf8, "\n">>, "")

    HumanOutput, protocol.ApprovalNeeded ->
      case cli_render.change(line) {
        Ok(text) -> failure(status, summary <> "\n" <> text)
        Error(reason) -> failure(status, summary <> "\n" <> reason)
      }

    HumanOutput, protocol.Unauthorized
    | HumanOutput, protocol.Forbidden
    | HumanOutput, protocol.NotFound
    | HumanOutput, protocol.Invalid
    | HumanOutput, protocol.Refused
    | HumanOutput, protocol.Unavailable
    | HumanOutput, protocol.TooLarge
    -> failure(status, summary)
  }
}

/// The outcome for a response that said yes.
fn succeeded(
  output: Output,
  action: Action,
  line: String,
  result: Dynamic,
  names: List(cli.ContactEntry),
) -> Result(Outcome, Outcome) {
  case action, output {
    CreateInvite(output: handed, ..), _ ->
      hand_out_invitation(output, handed, result)

    // `messages` is the one answer the CLI reshapes: the daemon's flat audit
    // entries become an inbox grouped by contact, with payloads decoded.
    ShowMessages(decoding:, ..), JsonOutput ->
      cli_render.messages_json(result, names, decoding)
      |> result.map(fn(text) { Outcome(cli.exit_ok, <<text:utf8, "\n">>, "") })
      |> result.map_error(failure(cli.exit_unavailable, _))

    // A code accept answers with how the run ended, which only the joiner's
    // side of the outcome names.
    cli.AcceptInvite(form: cli.FromCode(..), ..), _ ->
      code_outcome(output, Joining, line, result)

    _, JsonOutput -> Ok(Outcome(cli.exit_ok, <<line:utf8, "\n">>, ""))

    _, _ ->
      cli_render.render(action, result, names)
      |> result.map(fn(rendered) {
        Outcome(cli.exit_ok, rendered.stdout, rendered.stderr)
      })
      |> result.map_error(failure(cli.exit_unavailable, _))
  }
}

/// Hands out what `invite create` asked for: the file, the ticket, or
/// both. The ticket is printed on standard output, alone on its line in
/// human mode, and when a file is also written its path goes to standard
/// error so the ticket can be captured by itself.
fn hand_out_invitation(
  output: Output,
  handed: cli.InviteOutput,
  result: Dynamic,
) -> Result(Outcome, Outcome) {
  // A file that was asked for is written before the ticket is printed, so
  // a failed write prints nothing.
  case handed {
    cli.InvitationFile(path:) -> save_invitation(output, path, result)

    cli.TicketOnly -> {
      use ticket <- result.try(read_ticket(result))
      Ok(ticket_outcome(output, ticket, None))
    }

    cli.TicketAndFile(path:) -> {
      use ticket <- result.try(read_ticket(result))
      use _ <- result.try(save_invitation(output, path, result))
      Ok(ticket_outcome(output, ticket, Some(path)))
    }

    // `attempt` hands a code invite to `hand_out_code` before it gets here.
    cli.SpokenCode ->
      Error(failure(cli.exit_unavailable, "the daemon sent a malformed result"))
  }
}

/// The ticket of a result, or the outcome of a malformed one.
fn read_ticket(result: Dynamic) -> Result(String, Outcome) {
  cli_render.ticket(result)
  |> result.map_error(failure(cli.exit_unavailable, _))
}

/// What a command that printed a ticket answers: in JSON the ticket and
/// any written path; in human mode the ticket alone on standard output and
/// the path, if any, on standard error.
fn ticket_outcome(
  output: Output,
  ticket: String,
  path: option.Option(String),
) -> Outcome {
  // JSON carries both facts in one answer; human output separates them so
  // `$(pondline invite create ... --ticket)` captures the ticket alone.
  case output {
    JsonOutput -> {
      let fields = [
        #("ticket", json.string(ticket)),
        #("out", json.nullable(path, json.string)),
      ]

      Outcome(
        cli.exit_ok,
        <<protocol.success_json(json.object(fields)):utf8, "\n">>,
        "",
      )
    }

    _ ->
      Outcome(cli.exit_ok, <<ticket:utf8, "\n">>, case path {
        Some(written) -> "wrote " <> written
        None -> ""
      })
  }
}

/// Writes the invitation to its file, readable only by its owner, and
/// prints the path alone. The invitation is a bearer offer to pair, so it
/// goes to the file and never to the terminal, in either output mode.
fn save_invitation(
  output: Output,
  out: String,
  result: Dynamic,
) -> Result(Outcome, Outcome) {
  use bytes <- result.try(
    cli_render.invitation(result)
    |> result.map_error(failure(cli.exit_unavailable, _)),
  )
  use Nil <- result.try(
    ffi_local_system.create_private_file(out, bytes)
    |> result.map_error(fn(reason) {
      case reason {
        "eexist" -> failure(cli.exit_refused, "refusing to overwrite " <> out)
        _ ->
          failure(cli.exit_local, "could not write " <> out <> ": " <> reason)
      }
    }),
  )

  // JSON mode answers with the written path as a response, and human mode prints it as text.
  case output {
    JsonOutput ->
      Ok(Outcome(
        cli.exit_ok,
        <<
          protocol.success_json(json.object([#("out", json.string(out))])):utf8,
          "\n",
        >>,
        "",
      ))

    _ -> Ok(Outcome(cli.exit_ok, <<"wrote ", out:utf8, "\n">>, ""))
  }
}

/// An outcome with a message for standard error and nothing on standard
/// output.
fn failure(status: Int, message: String) -> Outcome {
  Outcome(status, <<>>, "pondline: " <> message)
}
