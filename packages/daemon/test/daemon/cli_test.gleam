import core/id
import core/limits
import core/offer.{AutoApprove, OperatorApproves}
import daemon/api
import daemon/carrier as daemon_carrier
import daemon/cli.{
  AcceptInvite, Acknowledge, ApproveContact, Client, CloseContact, ContactEntry,
  CreateInvite, DeclineContact, DecodeText, Encoded, ExactContact, FromCode,
  FromInvitation, FromTicket, HumanOutput, InputFile, InputPrompt, InputStdin,
  InvitationFile, JsonOutput, KeepEncoded, ListContacts, LookupContact,
  MessageStatus, NoInput, RaiseBudget, Raw, ReceiveMessages, RenameContact,
  RunDaemon, SendMessage, ShowAudit, ShowHealth, ShowIncidents, ShowMessages,
  SpokenCode, Target, TicketAndFile, TicketOnly,
}
import daemon/fetcher
import daemon/local_api_fixture as fixture
import daemon/local_api_protocol as protocol
import daemon/mailbox_client
import daemon/pairing
import daemon/provisioner
import daemon/resolver
import gleam/json
import gleam/list
import gleam/option.{None, Some}
import gleam/string

const hex = "000000000000000000000000000000aa"

const hex2 = "000000000000000000000000000000bb"

const common = ["--state-dir", "/s"]

fn parse(arguments: List(String)) {
  cli.parse(arguments, None)
}

fn identifier(text: String) {
  let assert Ok(value) = id.from_hex(text)
  value
}

pub fn invite_create_test() {
  let assert Ok(Client(target:, output:, action:)) =
    parse(list.append(
      [
        "invite", "create", "--description", "for bob", "--budget", "5", "--out",
        "bob.invite",
      ],
      common,
    ))

  assert target == Target("/s/api.sock", "/s/operator.cred")
  assert output == HumanOutput
  assert action
    == CreateInvite(
      "for bob",
      OperatorApproves,
      5,
      InvitationFile("bob.invite"),
    )

  let assert Ok(Client(action:, ..)) =
    parse(list.append(
      [
        "invite", "create", "--description", "d", "--budget", "1", "--out", "o",
        "--auto-approve",
      ],
      common,
    ))
  assert action == CreateInvite("d", AutoApprove, 1, InvitationFile("o"))
}

pub fn invite_create_with_a_ticket_test() {
  let base = ["invite", "create", "--description", "d", "--budget", "1"]

  let assert Ok(Client(action:, ..)) =
    parse(list.flatten([base, ["--ticket"], common]))
  assert action == CreateInvite("d", OperatorApproves, 1, TicketOnly)

  let assert Ok(Client(action:, ..)) =
    parse(list.flatten([base, ["--ticket", "--out", "o"], common]))
  assert action == CreateInvite("d", OperatorApproves, 1, TicketAndFile("o"))

  // With neither there is nothing to hand out.
  assert parse(list.append(base, common))
    == Error("give --out FILE, --ticket, or both, or --code")
}

/// `--code` asks for a spoken code alone (ADR-016): it hands out neither a
/// file nor a ticket, so either beside it is a usage error, and its request
/// is the invite's with `"code": true`.
pub fn invite_create_with_a_code_test() {
  let base = ["invite", "create", "--description", "d", "--budget", "1"]

  let assert Ok(Client(action:, ..)) =
    parse(list.flatten([base, ["--code"], common]))
  assert action == CreateInvite("d", OperatorApproves, 1, SpokenCode)

  let #(op, args) = cli.request(action, <<>>)
  assert op == "invite"
  assert json.to_string(args)
    == "{\"description\":\"d\",\"approval\":\"operator\",\"budget\":1,\"ticket\":false,\"code\":true}"
  assert cli.invitation_path(SpokenCode) == None

  let alone = Error("--code is given alone, without --out or --ticket")
  assert parse(list.flatten([base, ["--code", "--ticket"], common])) == alone
  assert parse(list.flatten([base, ["--code", "--out", "o"], common])) == alone

  // The plain invite's request is what it always was.
  let #(_, plain) =
    cli.request(CreateInvite("d", OperatorApproves, 1, TicketOnly), <<>>)
  assert !string.contains(json.to_string(plain), "code")
}

/// `invite accept --code` reads the code from a file, standard input, or,
/// with neither, a prompt; `--rendezvous` names where the slot is and goes
/// only with `--code`; and its request carries the code as text.
pub fn invite_accept_with_a_code_test() {
  let assert Ok(Client(action:, ..)) =
    parse(["invite", "accept", "--code", ..common])
  assert action == AcceptInvite(InputPrompt, FromCode(None), "", None)

  let assert Ok(Client(action:, ..)) =
    parse(["invite", "accept", "--code", "--stdin", ..common])
  assert action == AcceptInvite(InputStdin, FromCode(None), "", None)

  let assert Ok(Client(action:, ..)) =
    parse([
      "invite",
      "accept",
      "--code",
      "--file",
      "c.txt",
      "--rendezvous",
      "127.0.0.1:4000",
      "--description",
      "al",
      "--budget",
      "7",
      ..common
    ])
  assert action
    == AcceptInvite(
      InputFile("c.txt"),
      FromCode(Some("127.0.0.1:4000")),
      "al",
      Some(7),
    )

  let #(op, args) = cli.request(action, <<"482719-cradle-noble-velvet":utf8>>)
  assert op == "accept"
  assert json.to_string(args)
    == "{\"code\":\"482719-cradle-noble-velvet\",\"description\":\"al\",\"rendezvous\":\"127.0.0.1:4000\",\"budget\":7}"

  assert parse(["invite", "accept", "--code", "--ticket", "--stdin", ..common])
    == Error("give at most one of --ticket and --code")
  assert parse([
      "invite",
      "accept",
      "--ticket",
      "--stdin",
      "--rendezvous",
      "127.0.0.1:4000",
      ..common
    ])
    == Error("--rendezvous is given only with --code")
  assert parse([
      "invite",
      "accept",
      "--code",
      "--rendezvous",
      "nowhere",
      ..common
    ])
    == Error("--rendezvous must be HOST:PORT")
  assert parse([
      "invite",
      "accept",
      "--code",
      "--stdin",
      "--file",
      "c",
      ..common
    ])
    == Error("give exactly one of --file and --stdin")
}

pub fn invite_accept_with_a_ticket_test() {
  let assert Ok(Client(action:, ..)) =
    parse(["invite", "accept", "--ticket", "--stdin", ..common])
  assert action == AcceptInvite(InputStdin, FromTicket, "", None)

  let assert Ok(Client(action:, ..)) =
    parse([
      "invite",
      "accept",
      "--ticket",
      "--file",
      "t.txt",
      "--budget",
      "40",
      ..common
    ])
  assert action == AcceptInvite(InputFile("t.txt"), FromTicket, "", Some(40))

  assert parse(["invite", "accept", "--ticket", ..common])
    == Error("give exactly one of --file and --stdin")
}

pub fn invite_accept_test() {
  let assert Ok(Client(action:, ..)) =
    parse(["invite", "accept", "--file", "a.invite", ..common])
  assert action == AcceptInvite(InputFile("a.invite"), FromInvitation, "", None)

  let assert Ok(Client(action:, ..)) =
    parse([
      "invite",
      "accept",
      "--file",
      "a",
      "--description",
      "alice",
      ..common
    ])
  assert action == AcceptInvite(InputFile("a"), FromInvitation, "alice", None)
}

pub fn contacts_and_contact_commands_test() {
  let assert Ok(Client(action: ListContacts, ..)) =
    parse(["contacts", "list", ..common])

  let assert Ok(Client(action:, ..)) =
    parse(["contact", "approve", "--contact", hex, ..common])
  assert action == ApproveContact(ExactContact(identifier(hex)))

  let assert Ok(Client(action:, ..)) =
    parse(["contact", "decline", "--contact", hex, ..common])
  assert action == DeclineContact(ExactContact(identifier(hex)))

  let assert Ok(Client(action:, ..)) =
    parse(["contact", "close", "--contact", hex, ..common])
  assert action == CloseContact(ExactContact(identifier(hex)))

  let assert Ok(Client(action:, ..)) =
    parse(["contact", "budget", "--contact", hex, "--add", "9", ..common])
  assert action == RaiseBudget(ExactContact(identifier(hex)), 9)

  let assert Ok(Client(action: named_approve, ..)) =
    parse(["contact", "approve", "--contact", "alice", ..common])
  assert named_approve == ApproveContact(LookupContact("alice"))
}

pub fn send_takes_its_payload_from_exactly_one_source_test() {
  let assert Ok(Client(action:, ..)) =
    parse(["send", "--contact", hex, "--file", "p.bin", ..common])
  assert action
    == SendMessage(
      ExactContact(identifier(hex)),
      "application/octet-stream",
      InputFile("p.bin"),
      None,
      None,
    )

  let assert Ok(Client(action:, ..)) =
    parse([
      "send",
      "--contact",
      hex,
      "--stdin",
      "--content-type",
      "text/plain",
      "--reply-to",
      hex2,
      ..common
    ])
  assert action
    == SendMessage(
      ExactContact(identifier(hex)),
      "text/plain",
      InputStdin,
      Some(identifier(hex2)),
      None,
    )

  let assert Ok(Client(action:, ..)) =
    parse([
      "send",
      "--contact",
      hex,
      "--stdin",
      "--idempotency-key",
      "order-17",
      ..common
    ])
  let assert SendMessage(idempotency_key: Some("order-17"), ..) = action

  assert parse(["send", "--contact", hex, ..common])
    == Error("give exactly one of --file and --stdin")
  assert parse(["send", "--contact", hex, "--file", "p", "--stdin", ..common])
    == Error("give exactly one of --file and --stdin")
}

pub fn receive_test() {
  let assert Ok(Client(action:, ..)) = parse(["receive", ..common])
  assert action == ReceiveMessages(None, 16, 0, Encoded)

  let assert Ok(Client(action:, ..)) =
    parse(["receive", "--contact", hex, "--max", "4", "--wait", "25", ..common])
  assert action
    == ReceiveMessages(Some(ExactContact(identifier(hex))), 4, 25, Encoded)

  // `--raw` prints one message, so the count is one.
  let assert Ok(Client(action:, ..)) = parse(["receive", "--raw", ..common])
  assert action == ReceiveMessages(None, 1, 0, Raw)

  assert result_is_error(parse(["receive", "--raw", "--json", ..common]))
  assert result_is_error(parse(["receive", "--raw", "--max", "5", ..common]))
  assert result_is_error(parse(["receive", "--raw", "--max", "16", ..common]))
  assert result_is_error(parse(["receive", "--wait", "31", ..common]))
  assert result_is_error(parse(["receive", "--max", "0", ..common]))
  assert result_is_error(parse(["receive", "--max", "x", ..common]))
}

pub fn ack_status_audit_health_test() {
  let assert Ok(Client(action:, ..)) =
    parse(["ack", "--message", hex, ..common])
  assert action == Acknowledge(identifier(hex))

  let assert Ok(Client(action:, ..)) =
    parse(["status", "--message", hex, ..common])
  assert action == MessageStatus(identifier(hex))

  let assert Ok(Client(action:, ..)) = parse(["audit", ..common])
  assert action == ShowAudit(None, 50)

  let assert Ok(Client(action:, ..)) =
    parse(["audit", "--contact", hex, "--limit", "7", ..common])
  assert action == ShowAudit(Some(ExactContact(identifier(hex))), 7)

  let assert Ok(Client(action:, ..)) = parse(["incidents", ..common])
  assert action == ShowIncidents(50)

  let assert Ok(Client(action:, ..)) =
    parse(["incidents", "--limit", "9", ..common])
  assert action == ShowIncidents(9)

  let assert Ok(Client(action:, ..)) = parse(["health", ..common])
  assert action == ShowHealth
}

pub fn messages_parse_with_a_smaller_default_window_than_audit_test() {
  let assert Ok(Client(action:, ..)) = parse(["messages", ..common])
  assert action == ShowMessages(None, 20, DecodeText)

  let assert Ok(Client(action:, ..)) =
    parse(["messages", "--contact", hex, "--limit", "7", ..common])
  assert action
    == ShowMessages(Some(ExactContact(identifier(hex))), 7, DecodeText)

  assert result_is_error(parse(["messages", "--limit", "0", ..common]))
  assert result_is_error(parse(["messages", "--limit", "257", ..common]))
  assert result_is_error(parse(["messages", "--message", hex, ..common]))
}

pub fn messages_no_decode_is_a_switch_test() {
  let assert Ok(Client(action:, ..)) =
    parse(["messages", "--no-decode", ..common])
  assert action == ShowMessages(None, 20, KeepEncoded)

  // A switch takes no value, and a stray word after it is refused.
  assert result_is_error(parse(["messages", "--no-decode", "x", ..common]))
}

pub fn messages_resolve_a_petname_like_audit_test() {
  let action = ShowMessages(Some(LookupContact("bob")), 20, DecodeText)

  assert cli.needs_contact_lookup(action)
  assert cli.input_of(action) == NoInput
}

pub fn output_of_names_the_mode_each_command_prints_in_test() {
  let assert Ok(json) = parse(["health", "--json", ..common])
  let assert Ok(human) = parse(["health", ..common])
  let assert Ok(init) =
    parse(["init", "--stdin", "--json", "--state-dir", "/s"])
  let assert Ok(service) = parse(["service", "status", "--json", ..common])

  assert cli.output_of(json) == JsonOutput
  assert cli.output_of(human) == HumanOutput
  assert cli.output_of(init) == JsonOutput
  assert cli.output_of(service) == JsonOutput
  assert cli.output_of(cli.Help) == HumanOutput
  assert cli.output_of(cli.Version) == HumanOutput
}

pub fn contact_alias_parses_and_resolves_a_petname_test() {
  let assert Ok(Client(action:, ..)) =
    parse(["contact", "alias", "--contact", hex, "--name", "kevin", ..common])
  assert action == RenameContact(ExactContact(identifier(hex)), "kevin")

  let assert Ok(Client(action:, ..)) =
    parse(["contact", "alias", "--contact", "bob", "--name", "kevin", ..common])
  assert cli.needs_contact_lookup(action)
  assert cli.input_of(action) == NoInput

  let #(op, _) = cli.request(action, <<>>)
  assert op == "rename"

  assert result_is_error(
    parse(["contact", "alias", "--contact", hex, ..common]),
  )
  assert result_is_error(
    parse(["contact", "alias", "--name", "kevin", ..common]),
  )
}

/// The published-name and intro commands, what each sends, and how long
/// each waits (ADR-017).
pub fn name_and_intro_commands_test() {
  let name = fixture.published_name()
  let action = fn(arguments) {
    let assert Ok(Client(action:, ..)) = parse(list.append(arguments, common))
    action
  }
  let named = ["--name", "agents@example.com"]

  let create = action(["name", "create", ..named])
  assert create == cli.CreateName(name, OperatorApproves)
  assert action(["name", "create", "--auto-approve", ..named])
    == cli.CreateName(name, AutoApprove)
  assert action(["name", "show"]) == cli.ShowNames(None)
  assert action(["name", "show", ..named]) == cli.ShowNames(Some(name))
  let rotate = action(["name", "rotate", ..named])
  assert rotate == cli.RotateName(name)
  assert action(["name", "remove", ..named]) == cli.RemoveName(name)

  // The bare name means the same as the option, before any other option.
  let bare = "agents@example.com"
  assert action(["name", "create", bare, "--auto-approve"])
    == cli.CreateName(name, AutoApprove)
  assert action(["name", "show", bare]) == cli.ShowNames(Some(name))
  assert action(["name", "rotate", bare]) == cli.RotateName(name)
  assert action(["name", "remove", bare]) == cli.RemoveName(name)

  assert action(["intro", "list"]) == cli.ListIntros(limit: 50, skip: 0)
  assert action(["intro", "list", "--limit", "100", "--skip", "200"])
    == cli.ListIntros(limit: 100, skip: 200)
  let approve = ["intro", "approve", "--request", hex]
  assert action(approve) == cli.ApproveIntro(identifier(hex), None, None)
  assert action(list.append(approve, ["--description", "bob", "--budget", "5"]))
    == cli.ApproveIntro(identifier(hex), Some("bob"), Some(5))
  assert action(["intro", "decline", "--request", hex])
    == cli.DeclineIntro(identifier(hex))

  // Only those that wait for the mailbox or look names up wait long, and
  // for at least as long as the daemon may.
  assert cli.timeout_ms(create) == cli.invitation_timeout_ms
  assert cli.timeout_ms(rotate) == cli.invitation_timeout_ms
  assert cli.invitation_timeout_ms > api.bootstrap_wait_ms + api.invite_wait_ms
  assert cli.timeout_ms(cli.ShowNames(None)) == cli.lookup_timeout_ms
  assert cli.lookup_timeout_ms
    > api.bootstrap_wait_ms + resolver.lookup_ms + 6 * 30_000
  assert cli.input_of(create) == NoInput
}

/// Each reason a name can be refused has its own message, and none of
/// them repeats the name.
pub fn a_refused_name_says_why_test() {
  let marker = "s3cret"

  list.each(fixture.refused_names(marker), fn(refused) {
    let #(name, reason) = refused
    let assert Error(message) =
      parse(["name", "create", "--name", name, ..common])

    assert string.starts_with(message, "--name ")
    assert string.contains(message, reason)
    assert !string.contains(message, marker)
  })
}

/// Bad name and intro command lines are usage errors that repeat nothing
/// but the name of an option.
pub fn bad_name_and_intro_command_lines_are_usage_errors_test() {
  let marker = "S3cret"
  let bad = [
    ["name"],
    ["name", "create"],
    ["name", "create", "--name", marker <> "@example.com"],
    ["name", "create", "--name", "agents@example.com", marker],
    ["name", "create", "--name", "agents@example.com", "--" <> marker],
    ["name", "show", "--name", marker],
    ["name", "show", marker],
    ["name", "remove", "agents@example.com", marker],
    ["name", "remove", "agents@example.com", "--name", "agents@example.com"],
    ["name", "rotate"],
    ["name", "remove", "--name", "agents@example.com", "--name", marker],
    ["intro"],
    ["intro", "request", "agents@example.com"],
    ["intro", "list", "--limit", "101"],
    ["intro", "list", "--skip", "-1"],
    ["intro", "approve"],
    ["intro", "approve", "--request", marker],
    ["intro", "approve", "--request", "ab000000"],
    ["intro", "approve", "--request", hex, "--budget", "0"],
    ["intro", "decline", "--request", hex, "--description", marker],
  ]

  list.each(bad, fn(arguments) {
    let assert Error(message) = parse(list.append(arguments, common))
    assert !string.contains(message, marker)
      || message == "unknown option --" <> marker
  })
  // The help says what automatic approval does.
  assert string.contains(
    cli.usage,
    "--auto-approve pairs with anyone who pays the postage",
  )
}

pub fn daemon_test() {
  let assert Ok(RunDaemon(options)) =
    parse([
      "daemon", "--state-dir", "/s", "--mailbox", "abc.onion:80",
      "--provision-file", "/p",
    ])
  assert options
    == cli.DaemonCommand(
      "/s",
      cli.ExplicitMailbox("abc.onion:80", "/p"),
      None,
      None,
      cli.no_lookup_options,
    )

  let assert Ok(RunDaemon(options)) =
    parse([
      "daemon", "--state-dir", "/s", "--mailbox", "127.0.0.1:8080",
      "--provision-file", "/p", "--carrier", "loopback", "--tor-bin", "/bin/tor",
    ])
  assert options.carrier == Some(cli.Loopback)
  assert options.tor_bin == Some("/bin/tor")

  let assert Ok(RunDaemon(grant_opts)) =
    parse(["daemon", "--state-dir", "/s", "--grant-stdin"])
  assert grant_opts.setup == cli.GrantMailbox(InputStdin)

  let assert Ok(RunDaemon(grant_file_opts)) =
    parse(["daemon", "--state-dir", "/s", "--grant-file", "/g"])
  assert grant_file_opts.setup == cli.GrantMailbox(InputFile("/g"))
  assert result_is_error(
    parse(["daemon", "--state-dir", "/s", "--grant-file", "/g", "--grant-stdin"]),
  )
  assert result_is_error(
    parse([
      "daemon",
      "--state-dir",
      "/s",
      "--mailbox",
      "h:80",
      "--provision-file",
      "/p",
      "--grant-stdin",
    ]),
  )

  let base = ["daemon", "--state-dir", "/s", "--provision-file", "/p"]
  assert result_is_error(parse(list.append(base, ["--mailbox", "nohost"])))
  assert result_is_error(parse(list.append(base, ["--mailbox", "h:0"])))
  assert result_is_error(parse(list.append(base, ["--mailbox", "h:99999"])))
  assert result_is_error(parse(list.append(base, ["--mailbox", ":80"])))
  let assert Ok(RunDaemon(saved_opts)) = parse(["daemon", "--state-dir", "/s"])
  assert saved_opts
    == cli.DaemonCommand(
      "/s",
      cli.SavedMailbox,
      None,
      None,
      cli.no_lookup_options,
    )
  assert result_is_error(
    parse(list.append(base, ["--mailbox", "h:80", "--carrier", "pigeon"])),
  )
}

pub fn the_target_is_resolved_from_options_and_environment_test() {
  let assert Ok(Client(target:, ..)) =
    parse(["health", "--state-dir", "/s", "--credential-file", "/agent.cred"])
  assert target == Target("/s/api.sock", "/agent.cred")

  let assert Ok(Client(target:, ..)) =
    cli.parse(["health", "--state-dir", "/s"], Some("/env.cred"))
  assert target == Target("/s/api.sock", "/env.cred")

  // The option beats the environment, and `--socket` beats the state dir.
  let assert Ok(Client(target:, ..)) =
    cli.parse(
      [
        "health", "--socket", "/x.sock", "--state-dir", "/s",
        "--credential-file", "/opt.cred",
      ],
      Some("/env.cred"),
    )
  assert target == Target("/x.sock", "/opt.cred")

  assert result_is_error(parse(["health"]))
  assert result_is_error(parse(["health", "--socket", "/x.sock"]))

  let assert Ok(Client(target:, ..)) =
    parse(["health", "--socket", "/x.sock", "--credential-file", "/c"])
  assert target == Target("/x.sock", "/c")
}

pub fn init_and_default_state_dir_test() {
  let env =
    cli.Environment(
      credential_file: None,
      default_state_dir: Some("/home/u/.pondline"),
    )
  let assert Ok(Client(target:, ..)) = cli.parse_with_env(["health"], env)
  assert target
    == Target("/home/u/.pondline/api.sock", "/home/u/.pondline/operator.cred")

  // Explicit `--socket` without `--state-dir` never borrows `~/.pondline/operator.cred`.
  assert result_is_error(cli.parse_with_env(
    ["health", "--socket", "/other.sock"],
    env,
  ))

  let assert Ok(cli.InitDaemon(init_cmd)) =
    cli.parse_with_env(["init", "--stdin"], env)
  assert init_cmd
    == cli.InitCommand(
      "/home/u/.pondline",
      cli.GrantMailbox(InputStdin),
      cli.Tor,
      None,
      cli.no_lookup_options,
      HumanOutput,
    )

  let assert Ok(RunDaemon(bare_daemon)) = cli.parse_with_env(["daemon"], env)
  assert bare_daemon
    == cli.DaemonCommand(
      "/home/u/.pondline",
      cli.SavedMailbox,
      None,
      None,
      cli.no_lookup_options,
    )
}

pub fn json_output_is_a_flag_test() {
  let assert Ok(Client(output:, ..)) = parse(["health", "--json", ..common])
  assert output == JsonOutput
}

pub fn bad_command_lines_are_usage_errors_test() {
  assert parse([]) == Error("unknown command")
  assert parse(["frobnicate"]) == Error("unknown command")
  assert parse(["contact"]) == Error("unknown command")
  assert parse(["health", "stray", ..common])
    == Error(
      "unexpected argument; secrets are read from a file or standard input",
    )
  assert parse(["health", "--state-dir"])
    == Error("missing value for --state-dir")
  assert parse(["health", "--json", "--json", ..common])
    == Error("repeated option --json")
  assert parse(["health", "--state-dir", "/a", "--state-dir", "/b"])
    == Error("repeated option --state-dir")
  assert result_is_error(parse(["ack", "--message", "nothex", ..common]))
  assert result_is_error(parse(["ack", ..common]))
  assert result_is_error(
    parse(["contact", "budget", "--contact", hex, "--add", "0", ..common]),
  )
  assert parse(["help"]) == Ok(cli.Help)
}

/// Every command, written out once with its required options.
fn every_command() -> List(List(String)) {
  [
    ["invite", "create", "--description", "d", "--budget", "1", "--out", "o"],
    ["invite", "accept", "--file", "f"],
    ["contacts", "list"],
    ["contact", "approve", "--contact", hex],
    ["contact", "decline", "--contact", hex],
    ["contact", "close", "--contact", hex],
    ["contact", "budget", "--contact", hex, "--add", "1"],
    ["contact", "alias", "--contact", hex, "--name", "n"],
    ["send", "--contact", hex, "--file", "f"],
    ["receive"],
    ["ack", "--message", hex],
    ["status", "--message", hex],
    ["audit"],
    ["messages"],
    ["incidents"],
    ["name", "create", "--name", "agents@example.com"],
    ["name", "show"],
    ["name", "rotate", "--name", "agents@example.com"],
    ["name", "remove", "--name", "agents@example.com"],
    ["intro", "list"],
    ["intro", "approve", "--request", hex],
    ["intro", "decline", "--request", hex],
    ["health"],
    ["init", "--stdin"],
    ["daemon", "--mailbox", "h:80", "--provision-file", "p"],
    ["service", "install"],
    ["service", "uninstall"],
    ["service", "status"],
  ]
}

pub fn the_baseline_commands_parse_test() {
  list.each(every_command(), fn(command) {
    assert !result_is_error(parse(list.append(command, common)))
  })
}

pub fn no_command_accepts_a_payload_or_a_credential_in_argv_test() {
  // The names a secret could arrive under. `--credential-file` and
  // `--provision-file` name files, so they are not here.
  let secret_options = [
    "--payload", "--data", "--body", "--text", "--message-body", "--content",
    "--credential", "--cred", "--token", "--secret", "--password", "--key",
    "--capability", "--invitation",
  ]

  list.each(every_command(), fn(command) {
    list.each(secret_options, fn(name) {
      let line = list.append(command, [name, "s3cret", ..common])
      let assert Error(message) = parse(line)

      // The refusal names the option and never repeats its value.
      assert message == "unknown option " <> name
      assert !string.contains(message, "s3cret")
    })
  })
}

/// A ticket is a secret, so no command takes one in argv: `--ticket` is a
/// flag, and a ticket typed after it, or anywhere else, is refused without
/// the refusal repeating it (ADR-009).
pub fn no_command_accepts_a_ticket_in_argv_test() {
  let ticket = "pl1qy352euf40x77qfrg4ncn27daufrg4ncn27daufrg4ncn27daufrg"
  let commands = [
    ["invite", "create", "--description", "d", "--budget", "1", "--ticket"],
    ["invite", "accept", "--ticket", "--stdin"],
    ..every_command()
  ]

  list.each(commands, fn(command) {
    list.each(
      [
        [ticket],
        ["--ticket", ticket],
        ["--ticket-text", ticket],
        ["--ticket=" <> ticket],
      ],
      fn(extra) {
        let line = list.flatten([command, extra, common])
        let assert Error(message) = parse(line)

        assert !string.contains(message, ticket)
        assert !string.contains(message, "pl1")
      },
    )
  })
}

/// A spoken code is a secret, so no command takes one in argv: `--code` is a
/// flag, and a code typed after it, or anywhere else, is refused without
/// the refusal repeating it or any of its words (ADR-016).
pub fn no_command_accepts_a_code_in_argv_test() {
  let code = "482719-cradle-noble-velvet"
  let commands = [
    ["invite", "create", "--description", "d", "--budget", "1", "--code"],
    ["invite", "accept", "--code"],
    ["invite", "accept", "--code", "--rendezvous", "127.0.0.1:4000"],
    ..every_command()
  ]

  list.each(commands, fn(command) {
    list.each([[code], ["--code", code], ["--code=" <> code]], fn(extra) {
      let line = list.flatten([command, extra, common])
      let assert Error(message) = parse(line)

      assert !string.contains(message, "482719")
      list.each(["cradle", "noble", "velvet"], fn(word) {
        assert !string.contains(message, word)
      })
    })
  })
}

pub fn no_command_accepts_a_grant_token_in_argv_test() {
  let grant_token = "plg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
  let commands = [["daemon", "--grant-stdin"], ..every_command()]

  list.each(commands, fn(command) {
    list.each(
      [
        [grant_token],
        ["--grant", grant_token],
        ["--grant-token", grant_token],
        ["--grant-stdin=" <> grant_token],
      ],
      fn(extra) {
        let line = list.flatten([command, extra, common])
        let assert Error(message) = parse(line)

        assert !string.contains(message, grant_token)
        assert !string.contains(message, "plg1")
      },
    )
  })
}

/// The CLI waits for an invitation or a ticket's redemption at least as
/// long as the daemon may work on it, so it never reports a failure for an
/// invitation that is then created or a contact that is then accepted.
pub fn the_cli_outwaits_the_daemon_on_invitations_test() {
  let daemon_bound =
    api.bootstrap_wait_ms
    + api.invite_wait_ms
    + api.ticket_wait_ms
    + api.ticket_call_ms

  assert api.bootstrap_wait_ms >= daemon_carrier.bootstrap_timeout_ms
  assert api.invite_wait_ms >= provisioner.create_timeout_ms
  assert api.ticket_call_ms >= provisioner.create_timeout_ms
  assert api.ticket_wait_ms >= api.ticket_call_ms
  assert cli.invitation_timeout_ms >= daemon_bound

  // A code's run: the daemon waits out the slot and the registry's slack,
  // and the CLI waits out the daemon.
  assert api.code_wait_ms
    >= limits.rendezvous_seconds * 1000 + pairing.run_slack_ms
  assert cli.code_wait_timeout_ms > api.code_wait_ms
  assert pairing.keep_ms >= limits.rendezvous_seconds * 1000

  // A code's accept: a bootstrap, the claim retried as a ticket's call is,
  // the run on a claimed slot with one call and the close past it, and the
  // ticket's own redemption.
  let joiner_bound =
    api.bootstrap_wait_ms
    + api.ticket_wait_ms
    + api.ticket_call_ms
    + limits.rendezvous_claimed_seconds
    * 1000
    + pairing.call_ms
    + pairing.close_ms
    + api.ticket_wait_ms
    + api.ticket_call_ms
  assert cli.code_accept_timeout_ms >= joiner_bound
  assert cli.timeout_ms(AcceptInvite(InputPrompt, FromCode(None), "", None))
    == cli.code_accept_timeout_ms
  assert cli.timeout_ms(CreateInvite("d", AutoApprove, 1, TicketOnly))
    == cli.invitation_timeout_ms
  assert cli.timeout_ms(AcceptInvite(InputStdin, FromTicket, "", None))
    == cli.invitation_timeout_ms

  assert fetcher.call_timeout_ms >= provisioner.create_timeout_ms
  assert fetcher.fetch_timeout_ms
    >= fetcher.call_timeout_ms
    + limits.long_poll_seconds
    * 1000
    + mailbox_client.long_poll_margin_ms
  assert fetcher.ack_deadline_ms >= fetcher.call_timeout_ms
  assert fetcher.poll_deadline_ms > fetcher.fetch_timeout_ms
}

pub fn contact_ref_resolution_and_disambiguation_test() {
  let c1 = identifier("ab12cd340000000000000000000000aa")
  let c2 = identifier(hex2)
  let entries = [
    ContactEntry(c1, "closed", "Alice"),
    ContactEntry(c2, "active", "Alice"),
  ]
  // Live contact wins over a closed contact sharing the same petname.
  assert cli.resolve_contact_ref(entries, "alice") == Ok(c2)
  // >=4-char hex prefix resolves uniquely.
  assert cli.resolve_contact_ref(entries, "ab12cd") == Ok(c1)
  // Two active contacts sharing a name fail closed as ambiguous.
  let dup = [
    ContactEntry(c1, "active", "bob"),
    ContactEntry(c2, "active", "bob"),
  ]
  assert result_is_error(cli.resolve_contact_ref(dup, "bob"))
  assert cli.resolve_contact_ref(entries, "nobody")
    == Error("no contact matching \"nobody\"")
}

pub fn requests_carry_the_wire_shape_test() {
  let assert Ok(Client(action:, ..)) =
    parse([
      "send",
      "--contact",
      hex,
      "--file",
      "p",
      "--reply-to",
      hex2,
      ..common
    ])
  let #(op, args) = cli.request(action, <<"hi":utf8>>)

  assert op == "send"
  assert json.to_string(args)
    == "{\"contact\":\""
    <> hex
    <> "\",\"content_type\":\"application/octet-stream\",\"payload\":\"aGk=\",\"in_reply_to\":\""
    <> hex2
    <> "\"}"

  // A key, when given, rides along as `idempotency_key`.
  let assert Ok(Client(action:, ..)) =
    parse([
      "send",
      "--contact",
      hex,
      "--file",
      "p",
      "--idempotency-key",
      "k-9",
      ..common
    ])
  let #(_, args) = cli.request(action, <<"hi":utf8>>)
  assert json.to_string(args)
    == "{\"contact\":\""
    <> hex
    <> "\",\"content_type\":\"application/octet-stream\",\"payload\":\"aGk=\",\"in_reply_to\":null,\"idempotency_key\":\"k-9\"}"

  let #(op, _) = cli.request(ShowHealth, <<>>)
  assert op == "health"
  let #(op, _) = cli.request(Acknowledge(identifier(hex)), <<>>)
  assert op == "acknowledge"
}

pub fn exit_codes_follow_the_documented_table_test() {
  assert cli.exit_code(protocol.Unauthorized) == 3
  assert cli.exit_code(protocol.Forbidden) == 3
  assert cli.exit_code(protocol.NotFound) == 4
  assert cli.exit_code(protocol.Invalid) == 5
  assert cli.exit_code(protocol.Refused) == 5
  assert cli.exit_code(protocol.TooLarge) == 5
  assert cli.exit_code(protocol.Unavailable) == 6
}

fn result_is_error(result: Result(a, b)) -> Bool {
  case result {
    Ok(_) -> False
    Error(_) -> True
  }
}
