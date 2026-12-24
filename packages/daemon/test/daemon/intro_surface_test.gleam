//// The local API, the command line and the settings of requests to
//// published names (ADR-017): who may ask, what is read and when, what is
//// printed, how it exits, and what happens when a client goes away.

import core/id
import core/intro_key
import core/limits
import core/name_record
import core/offer
import core/secret
import core/time.{Instant}
import daemon/api
import daemon/carrier
import daemon/cli
import daemon/cli_render
import daemon/cli_run
import daemon/config
import daemon/engine
import daemon/internal/ffi_local_socket
import daemon/internal/ffi_local_system
import daemon/intro_send
import daemon/intro_support as names
import daemon/local_api_backend
import daemon/local_api_client
import daemon/local_api_fixture as fixture
import daemon/local_api_protocol as protocol
import daemon/local_api_types.{Backend}
import daemon/mail
import daemon/node
import daemon/resolver
import daemon/resolver/explain.{Explanation}
import daemon/resolver_support as scripted
import daemon/send_support as sends
import daemon/status
import daemon/support
import gleam/bit_array
import gleam/dynamic/decode
import gleam/erlang/process.{type Subject}
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import primitives
import primitives/suite
import simplifile
import tor
import weft/timer

const name_text = "agents@example.com"

/// Everything that a request's backend is given.
type Asked {
  Asked(
    ask: engine.SendAsk,
    evidence: api.Evidence,
    accept: Option(name_record.ChangeId),
  )
}

/// Serves a backend whose requests answer with `outcome`, and gives what
/// they were asked.
fn serving(
  outcome: Result(api.IntroRequested, local_api_types.ApiError),
  act: fn(fixture.Fixture, Subject(Asked)) -> Nil,
) -> Nil {
  let asked = process.new_subject()
  fixture.with_backend(
    fn(fake) {
      Backend(
        ..fixture.backend(fake),
        intro_request: fn(ask, evidence, accept) {
          process.send(asked, Asked(ask, evidence, accept))
          outcome
        },
        intro_sent: fn(skip, max) {
          process.send(
            asked,
            Asked(
              sends.ask(Some(string.inspect(#(skip, max)))),
              api.SuppliedChain(<<>>),
              None,
            ),
          )
          Ok([sent_view()])
        },
      )
    },
    fn(f) { act(f, asked) },
  )
}

fn record(byte: Int) -> name_record.Record {
  scripted.record(byte)
}

/// A request whose contact has a name with a terminal escape and a
/// direction override in it.
fn sent_view() -> api.SendView {
  let assert Ok(request) = id.from_bytes(<<0xcd, 1:120>>)
  api.SendView(
    request:,
    name: scripted.name(),
    state: intro_send.Sending,
    deadline: Instant(1_800_082_800),
    created_at: Instant(1_800_000_000),
    record: record(1),
    vouched_by: name_record.WebOriginVouched,
    trouble: Some(intro_send.QueueFull),
    contact_name: hostile_name,
    contact: None,
  )
}

const hostile_name = "bank\u{1b}[2J\u{202e}\" contact=ff"

fn caution() -> explain.Explanation {
  Explanation("Only the web origin vouches.", ["Resolver 1: no"], ["Compare."])
}

fn saved() -> Result(api.IntroRequested, local_api_types.ApiError) {
  Ok(api.IntroSaved(sent_view(), Some(caution())))
}

/// A change of every kind at once, with its own pin.
fn a_change() -> name_record.Change {
  let found = fn(record, vouched_by) {
    name_record.Finding(scripted.name(), record, vouched_by)
  }
  let assert Ok(name_record.FirstContact(write)) =
    name_record.check_pin(
      primitives.sha256,
      None,
      found(record(1), name_record.DnssecVouched),
      None,
      Instant(1_800_000_000),
    )
  let assert Ok(pair) = intro_key.generate(suite.suite())
  let assert Ok(name_record.NeedsApproval(change:, ..)) =
    name_record.check_pin(
      primitives.sha256,
      Some(write.pin),
      found(sends.record_for(pair), name_record.WebOriginVouched),
      None,
      Instant(1_800_000_100),
    )
  change
}

fn args(more: List(#(String, json.Json))) -> List(#(String, json.Json)) {
  [
    #("name", json.string(name_text)),
    #("description", json.string("hello")),
    #("budget", json.int(7)),
    ..more
  ]
}

fn call(
  f: fixture.Fixture,
  credential: BitArray,
  op: String,
  args: List(#(String, json.Json)),
) -> protocol.Response {
  let assert Ok(response) =
    local_api_client.call(f.socket, credential, op, json.object(args), 5000)
  response
}

fn run(f: fixture.Fixture, arguments: List(String)) -> cli_run.Outcome {
  let assert Ok(command) =
    cli.parse(list.append(arguments, ["--state-dir", f.dir]), None)
  cli_run.run(command)
}

fn stdout(outcome: cli_run.Outcome) -> String {
  let assert Ok(text) = bit_array.to_string(outcome.stdout)
  text
}

const request_words = [
  "intro", "request", "agents@example.com", "--description", "hello", "--budget",
  "7",
]

// ---------------------------------------------------------------- scopes

/// An agent can neither start a request, list them, nor make the daemon
/// look anything up. It is refused before its arguments are read, whether
/// they are right, wrong or missing, and the backend hears nothing.
pub fn an_agent_can_start_and_see_no_request_test() {
  use f, asked <- serving(saved())
  let wrong = [#("name", json.int(3)), #("chain", json.bool(True))]

  use op <- list.each(["intro_request", "intro_sent", "name_show"])
  use arguments <- list.each([args([]), wrong, []])
  let assert protocol.Failed(protocol.Forbidden, _) =
    call(f, f.agent, op, arguments)
  assert process.receive(asked, 0) == Error(Nil)
  assert fixture.calls(f.fake) == []
}

// ------------------------------------------------------------- arguments

/// What the backend is given is what the operator wrote. The contact is
/// approved at once, and only DNSSEC may vouch, unless the operator says
/// otherwise.
pub fn arguments_reach_the_backend_as_written_test() {
  use f, asked <- serving(saved())
  let given = fn(more) {
    let assert protocol.Succeeded(_) =
      call(f, f.operator, "intro_request", args(more))
    let assert Ok(one) = process.receive(asked, 1000)
    one
  }

  let plain = given([])
  assert plain.ask.name == scripted.name()
  assert secret.expose(plain.ask.description) == <<"hello":utf8>>
  assert plain.ask.budget == 7
  assert plain.ask.approval == offer.AutoApprove
  assert plain.ask.key == None
  assert plain.evidence == api.LookUp(resolver.DnssecOnly)
  assert plain.accept == None

  let id = string.repeat("0a", 32)
  let full =
    given([
      #("approval", json.string("operator")),
      #("allow_web_origin", json.bool(True)),
      #("accept_change", json.string(id)),
      #("idempotency_key", json.string("key")),
    ])
  assert full.ask.approval == offer.OperatorApproves
  assert full.ask.key == Some("key")
  assert full.evidence == api.LookUp(resolver.WebOriginAllowed)
  assert option.map(full.accept, name_record.change_id_to_text) == Some(id)

  let chain = <<1, 2, 3>>
  let encoded = json.string(bit_array.base64_encode(chain, True))
  assert given([#("chain", encoded)]).evidence == api.SuppliedChain(chain)
}

/// Bad arguments are refused before the backend hears of them, at each side
/// of each limit, and nothing in them is repeated.
pub fn bad_arguments_reach_no_backend_test() {
  use f, asked <- serving(saved())
  let marker = "S3CRET"
  let text = fn(size) { json.string(string.repeat("w", size)) }
  let chain = fn(size) {
    json.string(bit_array.base64_encode(primitives.random_bytes(size), True))
  }
  let bad = [
    [#("name", json.string(marker <> "@example.com"))],
    [#("description", text(0))],
    [#("description", text(limits.max_description_bytes + 1))],
    [#("budget", json.int(0))],
    [#("budget", json.int(limits.max_budget_messages + 1))],
    [#("approval", json.string(marker))],
    [#("chain", json.string("!" <> marker))],
    [#("chain", chain(limits.max_dnssec_chain_bytes + 1))],
    [#("chain", chain(10)), #("allow_web_origin", json.bool(True))],
    [#("allow_web_origin", json.string(marker))],
    [#("accept_change", json.string(marker))],
    [#("accept_change", json.string(""))],
    [#("accept_change", json.string(string.repeat("0A", 32)))],
    [#("accept_change", json.string(string.repeat("0a", 31)))],
    [#("accept_change", json.string(" " <> string.repeat("0a", 32)))],
    [#("idempotency_key", json.int(1))],
  ]

  list.each(bad, fn(more) {
    // The first of two fields with one name would be read, so each
    // replaces the good one.
    let replaced =
      list.filter(args([]), fn(good) {
        !list.any(more, fn(one) { one.0 == good.0 })
      })
    let assert protocol.Failed(protocol.Invalid, message) =
      call(f, f.operator, "intro_request", list.append(replaced, more))
    assert !string.contains(message, marker)
  })
  assert process.receive(asked, 0) == Error(Nil)

  // The limits themselves are accepted.
  let good = [
    [#("description", text(limits.max_description_bytes))],
    [#("budget", json.int(limits.max_budget_messages))],
    [#("chain", chain(limits.max_dnssec_chain_bytes))],
  ]
  list.each(good, fn(more) {
    let replaced =
      list.filter(args([]), fn(one) {
        !list.any(more, fn(other) { other.0 == one.0 })
      })
    let assert protocol.Succeeded(_) =
      call(f, f.operator, "intro_request", list.append(replaced, more))
  })
}

/// The command line reads the same things just as strictly, before the
/// daemon is asked. A usage error repeats nothing that was typed.
pub fn the_command_line_is_strict_test() {
  let common = ["--state-dir", "/nonexistent"]
  let parse = fn(arguments) { cli.parse(list.append(arguments, common), None) }
  let marker = "S3CRET"
  let with = list.append(request_words, _)
  let id = string.repeat("0a", 32)

  let bad = [
    ["intro", "request"],
    ["intro", "request", name_text],
    [
      "intro",
      "request",
      marker <> "@example.com",
      ..list.drop(request_words, 3)
    ],
    ["intro", "request", "--description", marker, "--budget", "7"],
    ["intro", "request", name_text, "--description", "", "--budget", "7"],
    [
      "intro",
      "request",
      name_text,
      "--description",
      string.repeat("w", limits.max_description_bytes + 1),
      "--budget",
      "7",
    ],
    ["intro", "request", name_text, "--description", "x", "--budget", "0"],
    with([marker]),
    with(["--chain-file", marker, "--allow-web-origin"]),
    with(["--accept-change", marker]),
    with(["--accept-change", string.uppercase(id)]),
    with(["--accept-change", id <> "0"]),
    with(["--accept-change", id, "--accept-change", id]),
    with(["--ticket", marker]),
    ["intro", "sent", "--limit", "101"],
    ["intro", "sent", "--skip", "-1"],
  ]
  list.each(bad, fn(arguments) {
    let assert Error(message) = parse(arguments)
    assert !string.contains(message, marker)
    assert !string.contains(message, "ww")
  })

  let assert Ok(cli.Client(action:, ..)) =
    parse(
      with([
        "--accept-change", id, "--idempotency-key", "k", "--allow-web-origin",
        "--operator-approves",
      ]),
    )
  let assert Ok(typed) = name_record.parse_change_id(id)
  assert action
    == cli.RequestIntro(
      name: scripted.name(),
      description: "hello",
      approval: offer.OperatorApproves,
      budget: 7,
      source: cli.ByDnssecOrWebOrigin,
      accept_change: Some(typed),
      idempotency_key: Some("k"),
    )
  assert cli.timeout_ms(action) == cli.lookup_timeout_ms

  // The help says what a repeat does, and what the new status means.
  assert string.contains(cli.usage, "Without a")
  assert string.contains(cli.usage, "key it is refused")
  assert string.contains(cli.usage, "7 a changed record needs approval")
}

/// A chain file must be an ordinary file of 1 to
/// `limits.max_dnssec_chain_bytes` bytes. Anything else is refused before
/// the daemon is asked. Its bytes arrive unchanged, as the only evidence.
pub fn a_chain_file_is_read_strictly_test() {
  use f, asked <- serving(saved())
  let path = f.dir <> "/chain"
  let given = fn() {
    run(f, list.append(request_words, ["--chain-file", path]))
  }
  let most = limits.max_dnssec_chain_bytes

  list.each([1, most], fn(size) {
    let bytes = primitives.random_bytes(size)
    let assert Ok(Nil) = simplifile.write_bits(path, bytes)
    assert given().status == cli.exit_ok
    let assert Ok(one) = process.receive(asked, 1000)
    assert one.evidence == api.SuppliedChain(bytes)
  })

  list.each([0, most + 1], fn(size) {
    let assert Ok(Nil) =
      simplifile.write_bits(path, primitives.random_bytes(size))
    let refused = given()
    assert refused.status == cli.exit_refused

    // The command itself refuses it. The daemon would too, in other words.
    assert string.contains(refused.stderr, "pondline: the chain file")
  })
  let assert Ok(Nil) = simplifile.delete(path)
  assert given().status == cli.exit_local
  let assert Ok(Nil) = simplifile.create_directory(path)
  let refused = given()
  assert refused.status == cli.exit_refused
  assert string.contains(refused.stderr, "not an ordinary file")
  assert process.receive(asked, 0) == Error(Nil)
}

// --------------------------------------------------------------- output

/// A saved request prints its one line on standard output. The web origin's
/// caution is on standard error in human output, and in the JSON. The
/// contact's name is quoted and escaped, so it cannot forge a field.
pub fn a_saved_request_is_printed_escaped_with_its_caution_test() {
  use f, _ <- serving(saved())
  let human = run(f, request_words)
  assert human.status == cli.exit_ok
  let line = stdout(human)
  let quoted = cli_render.untrusted(<<hostile_name:utf8>>)
  assert string.starts_with(line, "cd00")
  assert string.contains(line, " sending agents@example.com ")
  assert string.contains(
    line,
    " vouched=web_origin contact=- called=" <> quoted,
  )
  assert string.contains(line, "postage")
  assert !string.contains(line, "\u{1b}") && !string.contains(line, "\u{202e}")
  assert string.contains(human.stderr, "Only the web origin vouches.")
  assert string.contains(human.stderr, "pondline intro sent")

  let sent = run(f, ["intro", "sent"])
  assert sent.status == cli.exit_ok
  assert stdout(sent) == line

  let program = run(f, list.append(request_words, ["--json"]))
  assert program.status == cli.exit_ok
  let decoder = {
    use outcome <- decode.subfield(["result", "outcome"], decode.string)
    use caution <- decode.subfield(["result", "caution"], decode.string)
    use trouble <- decode.subfield(
      ["result", "request", "trouble"],
      decode.string,
    )
    decode.success(#(outcome, caution, trouble))
  }
  let assert Ok(#("saved", caution, "queue_full")) =
    json.parse(stdout(program), decoder)
  assert string.contains(caution, "Compare.")
}

/// A repeat under a key says that nothing new was sent.
pub fn a_repeat_says_nothing_new_was_sent_test() {
  use f, _ <- serving(Ok(api.IntroSavedBefore(sent_view())))
  let human = run(f, request_words)
  assert human.status == cli.exit_ok
  assert string.contains(human.stderr, "nothing new was sent")
}

/// A name that does not resolve is a refusal with the resolver's own words
/// and its next steps.
pub fn a_name_that_does_not_resolve_is_explained_test() {
  let reason = explain.resolve_error(resolver.FallbackNotAllowed([]))
  use f, _ <- serving(Ok(api.IntroNotResolved(reason)))
  let human = run(f, request_words)
  assert human.status == cli.exit_refused
  assert human.stdout == <<>>
  assert string.contains(human.stderr, "nothing was sent")
  assert string.contains(human.stderr, reason.problem)
  assert list.all(reason.next_steps, string.contains(human.stderr, _))
}

/// A change that needs approval is an error on the wire and has an exit
/// status of its own, in both outputs, so no script can take it for
/// success. It shows both records whole, who vouched for each, when the old
/// one was accepted, every cause, the identifier, what to do first, and the
/// web origin's caution.
pub fn a_change_is_shown_whole_and_is_never_a_success_test() {
  let change = a_change()
  let needs = fn(given) {
    Ok(api.IntroNeedsApproval(change, given, Some(caution())))
  }
  let pinned = name_record.change_previous(change)
  let found = name_record.change_found(change)
  let hash = fn(record) { intro_key.hash_to_hex(name_record.key_hash(record)) }
  let pinned_record = name_record.pin_record(pinned)
  let shown = [
    name_record.encode(pinned_record),
    name_record.encode(found.record),
    hash(pinned_record),
    hash(found.record),
    name_record.change_id(change),
    "key_changed",
    "mailbox_changed",
    "queue_changed",
    "moved_to_web_origin",
    "some other way",
    "Only the web origin vouches.",
  ]

  use f, _ <- serving(needs(name_record.NoIdGiven))
  let human = run(f, request_words)
  assert human.status == cli.exit_approval_needed
  assert cli.exit_approval_needed == 7
  assert human.stdout == <<>>
  list.each(
    [
      "nothing was sent",
      "vouched by dnssec",
      "vouched by web_origin",
      "accepted 2027-01-15 08:00:00Z",
      "--accept-change " <> name_record.change_id(change),
      ..shown
    ],
    fn(part) {
      assert string.contains(human.stderr, part)
    },
  )

  let program = run(f, list.append(request_words, ["--json"]))
  assert program.status == cli.exit_approval_needed
  let text = stdout(program)
  assert string.starts_with(text, "{\"ok\":false,")
  let category = decode.at(["error", "category"], decode.string)
  assert json.parse(text, category) == Ok("approval_needed")
  let at = decode.at(["error", "change", "accepted", "at"], decode.int)
  assert json.parse(text, at) == Ok(1_800_000_000)
  list.each(shown, fn(part) {
    assert string.contains(text, part)
  })

  // The identifier that was given was for another change, and the answer
  // says that.
  use f, _ <- serving(needs(name_record.AnotherChangeGiven))
  assert string.contains(run(f, request_words).stderr, "another change")
}

/// Whatever a daemon's answer holds, its control characters are escaped
/// before they reach a terminal. An answer that cannot be read approves
/// nothing.
pub fn a_changes_text_is_escaped_test() {
  let hostile = "x\u{1b}[2J\nname: forged"
  let side =
    json.object([
      #("record", json.string(hostile)),
      #("vouched_by", json.string(hostile)),
      #("at", json.int(0)),
    ])
  let line =
    protocol.approval_json(
      hostile,
      json.object([
        #("id", json.string(hostile)),
        #("name", json.string(hostile)),
        #("accepted", side),
        #("found", side),
        #(
          "causes",
          json.array([hostile], fn(text) {
            json.object([
              #("cause", json.string(text)),
              #("from", json.string(text)),
              #("to", json.string(text)),
            ])
          }),
        ),
        #("advice", json.string("wait")),
        #("caution", json.null()),
      ]),
    )
  let assert Ok(text) = cli_render.change(line)
  assert !string.contains(text, "\u{1b}")
  assert !string.contains(text, "\nname: forged")

  let assert Error(_) = cli_render.change("{\"ok\":false}")
}

/// A record that is handed out comes with the advice to publish it at once,
/// in the JSON and on standard error, whichever command hands it out. One
/// that is not handed out has no advice.
pub fn a_record_is_handed_out_with_advice_to_publish_it_test() {
  let shown = fn(f: fixture.Fixture, arguments) {
    let human = run(f, arguments)
    let program = stdout(run(f, list.append(arguments, ["--json"])))
    #(
      string.contains(human.stderr, "as soon as you have it")
        && !string.contains(stdout(human), "as soon as you have it"),
      string.contains(program, "as soon as you have it"),
    )
  }
  let name = ["--name", name_text]

  fixture.with_backend(
    fn(fake) {
      Backend(..fixture.backend(fake), name_show: fn(_) {
        Ok([fixture.name_view(scripted.name())])
      })
    },
    fn(f) {
      assert shown(f, ["name", "create", ..name]) == #(True, True)
      assert shown(f, ["name", "rotate", ..name]) == #(True, True)
      assert shown(f, ["name", "show"]) == #(True, True)
    },
  )

  // The fixture's own `name_show` is of a name with no record.
  use f <- fixture.with_server
  assert shown(f, ["name", "show"]) == #(False, False)
}

/// Only a match is called one. Every other result says what it is in both
/// outputs, and one this build does not know is an error.
pub fn a_live_check_is_never_called_a_match_by_mistake_test() {
  let reason = explain.resolve_error(resolver.ExitStreamsOff)
  let rows = [
    #(api.LiveMatches, "matches", "live matches"),
    #(api.LiveDiffers(record(4)), "differs", "live DIFFERS"),
    #(api.LiveMissing(reason), "missing", "live MISSING"),
    #(api.LiveUnknown(reason), "unknown", "live UNKNOWN"),
    #(api.NothingToCompare, "not_compared", "live not checked"),
  ]

  use #(live, word, line) <- list.each(rows)
  fixture.with_backend(
    fn(fake) {
      Backend(..fixture.backend(fake), name_live: list.map(_, fn(_) { live }))
    },
    fn(f) {
      let human = run(f, ["name", "show"])
      assert human.status == cli.exit_ok
      assert string.contains(stdout(human), line)
      assert string.contains(stdout(human), "live matches")
        == { live == api.LiveMatches }

      // What this daemon holds is printed whatever the lookup said.
      assert string.contains(stdout(human), "status rotating")
      let program = stdout(run(f, ["name", "show", "--json"]))
      assert string.contains(program, "\"result\":\"" <> word <> "\"")
      case live {
        api.LiveDiffers(found:) -> {
          assert string.contains(stdout(human), name_record.encode(found))
        }
        api.LiveMissing(_) | api.LiveUnknown(_) -> {
          assert string.contains(stdout(human), "exit streams")
        }
        api.LiveMatches | api.NothingToCompare -> Nil
      }
    },
  )
}

// --------------------------------------------------- a client that leaves

/// Serves a backend whose lookups hold on until they are killed, and
/// announce the process they run in.
fn holding(act: fn(fixture.Fixture, Subject(process.Pid)) -> Nil) -> Nil {
  let running = process.new_subject()
  let hold = fn() {
    process.send(running, process.self())
    process.sleep_forever()
  }
  fixture.with_backend(
    fn(fake) {
      Backend(
        ..fixture.backend(fake),
        intro_request: fn(_, _, _) {
          hold()
          saved()
        },
        name_live: fn(_) {
          hold()
          []
        },
      )
    },
    fn(f) { act(f, running) },
  )
}

fn line(f: fixture.Fixture, op: String) -> BitArray {
  let credential = bit_array.base64_encode(f.operator, True)
  <<protocol.request_json(credential, op, json.object(args([]))):utf8, "\n">>
}

/// A client that closes its connection ends the lookup it asked for, for
/// each of the two operations that make one.
pub fn a_client_that_leaves_ends_its_lookup_test() {
  use f, running <- holding
  use op <- list.each(["intro_request", "name_show"])
  let assert Ok(socket) = ffi_local_socket.connect(f.socket, 5000)
  let assert Ok(Nil) = ffi_local_socket.send(socket, line(f, op))
  let assert Ok(worker) = process.receive(running, 10_000)
  assert process.is_alive(worker)

  ffi_local_socket.close(socket)
  support.eventually(10_000, fn() { support.when(!process.is_alive(worker)) })
}

/// A client that stays can send its next request early. It is kept, and is
/// answered after the first.
pub fn an_early_request_waits_its_turn_test() {
  let gate = names.start_gate()
  let running = process.new_subject()
  fixture.with_backend(
    fn(fake) {
      Backend(..fixture.backend(fake), intro_request: fn(_, _, _) {
        process.send(running, Nil)
        names.wait_at(gate)
        saved()
      })
    },
    fn(f) {
      let assert Ok(socket) = ffi_local_socket.connect(f.socket, 5000)
      let assert Ok(Nil) =
        ffi_local_socket.send(socket, line(f, "intro_request"))
      let assert Ok(Nil) = process.receive(running, 10_000)
      let health = line(f, "health")
      let assert Ok(half) = bit_array.slice(health, 0, 20)
      let assert Ok(rest) =
        bit_array.slice(health, 20, bit_array.byte_size(health) - 20)
      let assert Ok(Nil) = ffi_local_socket.send(socket, half)
      let assert Ok(Nil) = ffi_local_socket.send(socket, rest)
      names.open_gate(gate)

      let most = protocol.max_line_bytes
      let assert Ok(#(first, left)) =
        ffi_local_socket.recv_line(socket, <<>>, most, 10_000)
      let assert Ok(#(second, _)) =
        ffi_local_socket.recv_line(socket, left, most, 10_000)
      let assert Ok(first) = bit_array.to_string(first)
      let assert Ok(second) = bit_array.to_string(second)
      assert string.contains(first, "\"outcome\":\"saved\"")
      assert string.contains(second, "reachable")
      ffi_local_socket.close(socket)
    },
  )
}

/// The whole way down. A real daemon's lookup stalls in its resolver, the
/// client leaves, and the worker that owns the stream is gone. Nothing was
/// committed. The place is free.
pub fn a_client_that_leaves_closes_the_lookups_stream_test() {
  let world = names.start_world()
  let stalls = scripted.Stalls
  let #(found, log) = scripted.config(stalls, stalls, scripted.empty_origin())
  let settings = sends.requester_config(world, support.fresh("wall"), found)
  let assert Ok(daemon) = node.start_offline(settings)

  fixture.with_backend(fn(_) { local_api_backend.from_daemon(daemon) }, fn(f) {
    list.each(list.repeat(Nil, 6), fn(_) {
      let assert Ok(socket) = ffi_local_socket.connect(f.socket, 5000)
      let assert Ok(Nil) =
        ffi_local_socket.send(socket, line(f, "intro_request"))
      let worker = await_stalled(log)
      ffi_local_socket.close(socket)
      support.eventually(10_000, fn() {
        support.when(!process.is_alive(worker))
      })
    })
  })
  assert api.intro_sent(daemon, 0, 10) == Ok([])
  node.stop(daemon)
}

fn await_stalled(log: Subject(scripted.Call)) -> process.Pid {
  case process.receive(log, 20_000) {
    Ok(scripted.Stalled(worker:)) -> worker
    Ok(_) -> await_stalled(log)
    Error(Nil) -> panic as "a lookup stalls"
  }
}

// -------------------------------------------------------------- settings

/// A directory under `build/` that no other test uses, by its absolute
/// path, because the sidecar is started by its path.
fn new_dir() -> String {
  let dir = ffi_local_system.absolute_path(support.fresh("settings"))
  let assert Ok(Nil) = simplifile.create_directory_all(dir)
  dir
}

/// A directory with a capability, and the `init` command for it with these
/// lookup settings.
fn init(dir: String, more: List(String)) -> cli_run.Outcome {
  let cap = dir <> "/source.cap"
  let assert Ok(Nil) = simplifile.write_bits(cap, primitives.random_bytes(32))
  let assert Ok(command) =
    cli.parse(
      list.append(
        [
          "init", "--state-dir", dir, "--mailbox", "127.0.0.1:4299",
          "--provision-file", cap, "--carrier", "loopback",
        ],
        more,
      ),
      None,
    )
  cli_run.run(command)
}

fn saved_in(dir: String) -> cli.LookupOptions {
  let assert Ok(options) = cli_run.load_daemon_config(dir)
  options.lookups
}

/// The settings are saved in `config.json` and read back. A certificate
/// file is saved by its absolute path. Writing the file again keeps every
/// setting that is not given again, so turning exit streams off lasts.
pub fn lookup_settings_are_saved_and_kept_test() {
  let dir = new_dir()
  assert init(dir, []).status == cli.exit_ok
  assert saved_in(dir) == cli.no_lookup_options

  let set =
    init(dir, [
      "--exit-streams", "off", "--dns-resolvers", "8.8.8.8,dns.example.net",
      "--web-roots", scripted.roots_file,
    ])
  assert set.status == cli.exit_ok
  let first = saved_in(dir)
  assert first.exit_streams == Some(cli.ExitStreamsOff)
  assert first.dns_resolvers == Some(["8.8.8.8", "dns.example.net"])
  let assert Some("/" <> absolute) = first.web_roots
  assert string.ends_with(absolute, scripted.roots_file)

  assert init(dir, []).status == cli.exit_ok
  assert saved_in(dir) == first
  assert init(dir, ["--exit-streams", "on"]).status == cli.exit_ok
  assert saved_in(dir)
    == cli.LookupOptions(..first, exit_streams: Some(cli.ExitStreamsOn))
}

/// A file from before these settings loads, and each has its default.
pub fn an_old_config_file_still_loads_test() {
  let dir = new_dir()
  assert init(dir, []).status == cli.exit_ok
  let old =
    "{\"v\":1,\"mailbox\":\"127.0.0.1:4299\",\"carrier\":\"loopback\",\"tor_bin\":null}\n"
  let assert Ok(Nil) = simplifile.write(dir <> "/config.json", old)
  assert saved_in(dir) == cli.no_lookup_options

  let defaults = config.default_lookups()
  assert defaults.exit_streams == tor.ExitStreamsAllowed
  assert defaults.resolvers == resolver.default_resolvers
  assert defaults.web_roots == None
}

/// Every setting that cannot be used stops the daemon, and stops `init`
/// from saving it, with a message that says which one it is.
pub fn every_bad_setting_is_refused_test() {
  let dir = new_dir()
  assert init(dir, []).status == cli.exit_ok
  let unreadable = dir <> "/missing.pem"
  let empty = dir <> "/empty.pem"
  let assert Ok(Nil) = simplifile.write(empty, "not a certificate\n")

  let given = [
    #(["--dns-resolvers", ""], "resolver 1"),
    #(["--dns-resolvers", "1.1.1.1,"], "resolver 2"),
    #(["--dns-resolvers", "1.1.1.1,UPPER.example"], "resolver 2"),
    #(["--dns-resolvers", "x.onion"], "resolver 1"),
    #(["--dns-resolvers", "1.1.1.1:53"], "resolver 1"),
    #(["--web-roots", unreadable], "certificate file"),
    #(["--web-roots", empty], "certificate file"),
    #(["--web-roots", dir], "certificate file"),
    #(["--web-roots", ""], "--web-roots"),
  ]
  let assert Ok(before) = simplifile.read(dir <> "/config.json")
  list.each(given, fn(row) {
    let outcome = init(dir, row.0)
    assert outcome.status != cli.exit_ok
    assert string.contains(string.lowercase(outcome.stderr), row.1)
    assert simplifile.read(dir <> "/config.json") == Ok(before)
  })
  let assert Error("--exit-streams must be on or off") =
    cli.parse(["daemon", "--state-dir", dir, "--exit-streams", "maybe"], None)

  // The same in a file that was edited by hand.
  let saved = fn(setting) {
    let text =
      "{\"v\":1,\"mailbox\":\"127.0.0.1:4299\",\"carrier\":\"loopback\","
      <> setting
      <> "}"
    let assert Ok(Nil) = simplifile.write(dir <> "/config.json", text)
    let assert Ok(daemon) = cli.parse(["daemon", "--state-dir", dir], None)
    let outcome = cli_run.run(daemon)
    assert outcome.status == cli.exit_unavailable
    outcome.stderr
  }
  let rows = [
    #("\"exit_streams\":\"no\"", "exit_streams must be on or off"),
    #("\"exit_streams\":false", "exit_streams must be"),
    #("\"dns_resolvers\":\"1.1.1.1\"", "dns_resolvers must be"),
    #("\"dns_resolvers\":[1]", "dns_resolvers must be"),
    #("\"dns_resolvers\":[]", "No DNS resolver"),
    #("\"dns_resolvers\":[\"bad host\"]", "resolver 1"),
    #("\"web_roots\":\"roots.pem\"", "web_roots must be an absolute path"),
    #("\"web_roots\":3", "web_roots must be"),
  ]
  list.each(rows, fn(row) {
    assert string.contains(saved(row.0), row.1)
  })

  // A command that would write over a setting that cannot be read is
  // refused, so the choice it stood for is not lost.
  let _ = saved("\"exit_streams\":\"no\"")
  assert init(dir, []).status == cli.exit_unavailable
}

/// The runtime refuses the same settings itself, before it starts anything
/// or makes its directory.
pub fn a_daemon_with_bad_lookup_settings_does_not_start_test() {
  let world = names.start_world()
  let #(found, _) =
    scripted.config(scripted.Stalls, scripted.Stalls, scripted.empty_origin())
  let base = sends.requester_config(world, support.fresh("wall"), found)
  let defaults = config.default_lookups()
  let bad = [
    #(config.LookupSettings(..defaults, resolvers: []), resolver.NoResolvers),
    #(
      config.LookupSettings(..defaults, resolvers: ["1.1.1.1", "no port:53"]),
      resolver.BadResolver(1),
    ),
  ]
  list.each(bad, fn(row) {
    let outcome = node.start(config.Config(..base, lookups: row.0))
    assert outcome == Error(node.BadLookupSettings(row.1))
    assert simplifile.is_directory(base.state_dir) == Ok(False)
  })
}

/// Only the optional web path needs the certificate file. If it is deleted
/// after it was saved, the daemon still starts, and a command that does
/// not name it still works. A command that names it is refused.
pub fn a_saved_certificate_file_that_is_gone_stops_nothing_test() {
  let dir = new_dir()
  let roots = dir <> "/roots.pem"
  let assert Ok(pem) = simplifile.read(scripted.roots_file)
  let assert Ok(Nil) = simplifile.create_directory_all(dir)
  let assert Ok(Nil) = simplifile.write(roots, pem)
  let name_it = ["--web-roots", roots]
  assert init(dir, name_it).status == cli.exit_ok
  let saved = saved_in(dir)
  assert saved.web_roots == Some(roots)

  let assert Ok(Nil) = simplifile.delete(roots)
  let check = fn(given) { local_api_backend.check_lookups(saved, given:) }
  assert check(cli.no_lookup_options) == Ok(Nil)
  let assert Error(_) = check(saved)
  assert init(dir, []).status == cli.exit_ok
  assert saved_in(dir) == saved
  assert init(dir, name_it).status != cli.exit_ok

  let world = names.start_world()
  let #(found, _) =
    scripted.config(scripted.Stalls, scripted.Stalls, scripted.empty_origin())
  let base = sends.requester_config(world, support.fresh("wall"), found)
  let lookups =
    config.LookupSettings(..config.default_lookups(), web_roots: Some(roots))
  let assert Ok(daemon) = node.start_offline(config.Config(..base, lookups:))
  node.stop(daemon)
}

/// One choice reaches both. The sidecar is started with the switch exactly
/// when exit streams are off. The program in its place here writes its
/// arguments down and exits. What the resolver does with the same choice is
/// in `intro_request_test`.
pub fn the_sidecar_is_given_the_choice_about_exit_streams_test() {
  let arguments = fn(choice) {
    let dir = new_dir()
    let written = dir <> "/arguments"
    let program = dir <> "/sidecar"
    let assert Ok(Nil) =
      simplifile.write(program, "#!/bin/sh\necho \"$@\" > " <> written <> "\n")
    let assert Ok(Nil) = simplifile.set_permissions_octal(program, 0o700)

    let status_name = process.new_name("status")
    let assert Ok(_) = status.start(status_name, status.TorStarting)
    process.spawn_unlinked(fn() {
      carrier.start(
        process.new_name("carrier"),
        mail.direct(status_name),
        Some(program),
        dir,
        choice,
        timer.WallClock,
      )
    })
    support.eventually(10_000, fn() {
      case simplifile.read(written) {
        Ok("") | Error(_) -> None
        Ok(text) -> Some(text)
      }
    })
  }

  assert string.contains(arguments(tor.ExitStreamsRefused), "--no-exit-streams")
  assert !string.contains(
    arguments(tor.ExitStreamsAllowed),
    "--no-exit-streams",
  )
}

/// A daemon's own tree passes its one setting to its sidecar.
pub fn a_daemon_gives_its_sidecar_its_own_setting_test() {
  let world = names.start_world()
  let dir = new_dir()
  let written = dir <> "/arguments"
  let program = dir <> "/sidecar"
  let assert Ok(Nil) =
    simplifile.write(program, "#!/bin/sh\necho \"$@\" > " <> written <> "\n")
  let assert Ok(Nil) = simplifile.set_permissions_octal(program, 0o700)
  let #(found, _) =
    scripted.config(scripted.Stalls, scripted.Stalls, scripted.empty_origin())
  let base = sends.requester_config(world, support.fresh("wall"), found)
  let settings =
    config.Config(
      ..base,
      state_dir: dir <> "/state",
      tor: Some(program),
      lookups: config.LookupSettings(
        ..base.lookups,
        exit_streams: tor.ExitStreamsRefused,
      ),
    )

  // The program exits, so the tree does not start, and takes the process
  // that started it with it.
  process.spawn_unlinked(fn() { node.start(settings) })
  support.eventually(10_000, fn() {
    case simplifile.read(written) {
      Ok(text) -> support.when(string.contains(text, "--no-exit-streams"))
      Error(_) -> None
    }
  })
}
