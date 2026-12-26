//// The daemon's local API server (spec §9).
////
//// An agent adapter and the operator's CLI reach the daemon through a Unix
//// domain socket, `api.sock` in the state directory. The state directory is
//// mode 0700 and the socket 0600, so the filesystem keeps other users out,
//// and a scoped credential (`daemon/credential`) separates the agent from
//// the operator inside that boundary. The server speaks the line protocol of
//// `daemon/local_api_protocol`: one JSON request line, one JSON response
//// line.
////
//// The server serves a `Backend` (`daemon/local_api_types`), never the
//// runtime itself, so the same code runs over a fake in a test and over the
//// real daemon in production.
////
//// ## Flow
////
//// 1. `start` binds the socket, starts the wake hub and spawns the acceptor.
//// 2. `accept_loop` spawns one process per connection, so a slow or
////    crashing client cannot stall the others or the acceptor.
//// 3. `serve_connection` reads a line (refusing one over the line bound),
////    calls `respond`, writes the answer and reads again.
//// 4. `handle` checks, in order: the line parses, the version matches, the
////    credential authenticates, the operation exists, the scope permits it,
////    the arguments decode. Only then does `respond` call the backend
////    through `execute`. That order means an agent probing an operator operation
////    learns "forbidden" and nothing about the arguments.
//// 5. A receive with a wait goes through `receive_deliveries`, which
////    registers with the hub before its first read, so a delivery announced
////    between the read and the wait is not lost, and then waits in
////    `poll_for_wake` for the hub's wake or the deadline.
////
//// ## What is a weft primitive here, and what is not
////
//// The wake hub is a `weft/actor`: a list of waiters flushed on a state
//// change, which is the shape the hand-written fan-outs were. It has one
//// state and no timers, so it is not a `weft/state_machine`, and its waiters
//// are all alike, so it is not a `weft/event_manager`. A `receive` that
//// waits is a `weft/poll` whose rest is a wait on the hub's wake instead of
//// a sleep, so the immediate first read, the read at the deadline and the
//// early exit on a failed read are the loop's rules and not copies of them
//// here.
////
//// Two processes stay plain `process.spawn_unlinked`, on purpose. The
//// acceptor blocks in `accept` on a socket, a call no message can
//// interrupt: an actor would stop answering system messages for as long as
//// it sat there, so wrapping it adds nothing, and `stop` ends it the only
//// way that works, by closing the listener. A connection process is long
//// lived and its deadline is an idle read timeout armed on the socket by
//// `recv_line` and reset by each request. A bounded `weft` run is a
//// deadline on one task's total time, and a deadline over the connection
//// would cut a client that is still using it. Per `docs/weft.md` ("When
//// not to"), a deadline that is really an idle timeout on a blocking
//// read is kept where the blocking happens.
////
//// Malformed input is answered with a category and never crashes the
//// server, never becomes an atom and never reaches the backend.
////
//// A spoken code (ADR-016) is two operator calls: `invite` with `"code":
//// true` answers the run, the code and the slot's expiry, and `await_code`
//// holds its connection until that run ends, up to `api.code_wait_ms`. The
//// run belongs to the daemon's pairing registry, so a client that goes away
//// between the two strands nothing. `accept` takes a `"code"` and an
//// optional `"rendezvous"` in place of a file or a ticket. Both answer an
//// `"outcome"` (`paired`, `never_claimed`, `stalled`,
//// `confirmation_failed`) and a `"contact"`, null unless a joiner paired.
////
//// The `name_` and `intro_` operations (ADR-017) are the operator's alone.
//// An intro request holds a stranger's description, which is bytes of no
//// known encoding. It is sent as base64 in `unverified_description_base64`
//// and in no other form, so nothing is lost, two descriptions never look
//// the same, and a program that decodes it has been told that nobody
//// vouches for it. Its text is data, never an instruction.
////
//// ## A client that goes away
////
//// `intro_request` and `name_show` look names up, which can take three
//// minutes. `run_for_client` runs those two in a process of their own and
//// keeps reading the socket. If the client has gone, it cancels that
//// process. The lookup is linked to it, so its streams close and its place
//// among the running lookups is free. A request that was committed just
//// before is kept, because a repeat of it is safe. A client that closes
//// only its sending side looks the same as one that has gone, so a client
//// must keep its side open until it has its answer. No other operation is
//// cancelled.

import core/endpoint
import core/id.{type Contact, type Id, type Message, type Rendezvous}
import core/intro_key
import core/intro_request
import core/limits
import core/name_record
import core/offer.{type Approval, AutoApprove, OperatorApproves}
import core/secret.{type Secret}
import daemon/api.{type Evidence, type IntroRequested, type Live, type SendView}
import daemon/credential.{type Credentials, type Scope, Agent, Operator}
import daemon/engine.{type SendAsk, SendAsk}
import daemon/internal/ffi_local_socket.{type Socket}
import daemon/internal/ffi_local_system
import daemon/intro
import daemon/intro_send
import daemon/local_api_protocol as protocol
import daemon/local_api_types.{
  type ApiError, type AuditEntry, type Backend, type ContactView, type Delivery,
  type Event, type Health, type Incident, type IntroView, type KeyView,
  type MessageState, type NameView, type PairingOutcome,
}
import daemon/name_trouble
import daemon/resolver
import daemon/resolver/explain.{type Explanation}
import gleam/bit_array
import gleam/bool
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/erlang/process.{type Subject}
import gleam/int
import gleam/json.{type Json}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import weft
import weft/actor
import weft/poll

/// How long a connection may sit silent between requests, in milliseconds.
const idle_timeout_ms = 60_000

/// The most audit entries one call returns.
const max_audit = 256

/// The most incidents one call returns.
const max_incidents = 256

/// The most intro requests one call returns. Each is under 1.5 KiB of JSON
/// at its longest, so a full page stays inside `max_line_bytes`.
const max_intros = 100

/// The furthest `intro_list` skips, well past every request a daemon can
/// hold.
const max_intro_skip = 1_000_000

/// The most payload bytes one `receive` or `audit` response carries, so the
/// response line stays under `max_line_bytes` once base64 and the envelope
/// are added. At least one entry is always returned, and the rest wait for
/// the next call.
const max_response_payload_bytes = 131_072

/// How often a call that looks names up checks that its client is still
/// there, in milliseconds.
const client_check_ms = 200

const unavailable_text = "the daemon cannot serve that call now"

/// A running server. The hub is opaque to callers; `stop` ends it.
pub type Server {
  Server(path: String, listener: Socket, hub: Subject(HubMessage))
}

/// What the connection processes share.
type Context {
  Context(backend: Backend, credentials: Credentials, hub: Subject(HubMessage))
}

/// Why a request failed, as the category and text the client sees.
type Failure {
  Failure(category: protocol.Category, message: String)

  /// The operator has to approve this change first, and nothing was sent.
  Unapproved(message: String, change: Json)
}

/// The operations, before their arguments are read.
type Operation {
  InviteOp
  AwaitCodeOp
  AcceptOp
  ContactsOp
  ApproveOp
  DeclineOp
  CloseOp
  RaiseBudgetOp
  RenameOp
  SendOp
  ReceiveOp
  AcknowledgeOp
  StatusOp
  AuditOp
  IncidentsOp
  NameCreateOp
  NameShowOp
  NameRotateOp
  NameRemoveOp
  IntroListOp
  IntroApproveOp
  IntroDeclineOp
  IntroRequestOp
  IntroSentOp
  HealthOp
}

/// Whether `invite` also stores the invitation for a ticket (ADR-009).
type InviteForm {
  /// The invitation file alone.
  FileOnly

  /// The file and a ticket for it.
  WithTicket

  /// A spoken code, whose run delivers a ticket (ADR-016). The file stays
  /// in the daemon.
  WithCode
}

/// An operation with its arguments.
type Call {
  Invite(description: String, approval: Approval, budget: Int, form: InviteForm)
  Accept(invitation: BitArray, description: String, budget: Option(Int))
  AcceptTicket(ticket: Secret, description: String, budget: Option(Int))
  AwaitCode(run: Id(Rendezvous))
  AcceptCode(
    code: Secret,
    rendezvous: Option(String),
    description: String,
    budget: Option(Int),
  )
  ListContacts
  Approve(contact: Id(Contact))
  Decline(contact: Id(Contact))
  Close(contact: Id(Contact))
  RaiseBudget(contact: Id(Contact), by: Int)
  Rename(contact: Id(Contact), description: String)
  Send(
    contact: Id(Contact),
    key: Option(String),
    content_type: String,
    payload: Secret,
    in_reply_to: Option(Id(Message)),
  )
  Receive(contact: Option(Id(Contact)), max: Int, wait_ms: Int)
  Acknowledge(message: Id(Message))
  Status(message: Id(Message))
  Audit(contact: Option(Id(Contact)), limit: Int)
  Incidents(limit: Int)
  NameCreate(name: name_record.Name, approval: Approval)
  NameShow(name: Option(name_record.Name))
  NameRotate(name: name_record.Name)
  NameRemove(name: name_record.Name)
  IntroList(skip: Int, limit: Int)
  IntroApprove(
    request: Id(intro.Request),
    description: Option(String),
    budget: Option(Int),
  )
  IntroDecline(request: Id(intro.Request))
  IntroRequest(
    ask: SendAsk,
    evidence: Evidence,
    accept_change: Option(name_record.ChangeId),
  )
  IntroSent(skip: Int, limit: Int)
  Health
}

/// The request envelope, with the arguments still undecoded.
type Request {
  Request(version: Int, credential: String, op: String, args: Dynamic)
}

/// What the wake hub receives.
pub opaque type HubMessage {
  /// A waiting `receive` asks to be told when messages are ready.
  Register(waiter: Subject(Nil))

  /// A waiting `receive` is done.
  Unregister(waiter: Subject(Nil))

  /// The runtime announced an event.
  Announced(event: Event)

  /// The server stopped, so the hub ends.
  Shutdown
}

/// Binds the socket at `socket_path` and starts serving `backend`. A stale
/// socket file at that path is replaced. The caller stays the owner of the
/// socket, so the server lives as long as the caller does, or until `stop`.
///
/// ## Examples
///
/// ```gleam
/// local_api.start(backend, credentials, "/var/lib/pondline/api.sock")
/// // -> Ok(Server(path: "/var/lib/pondline/api.sock", ..))
/// ```
pub fn start(
  backend: Backend,
  credentials: Credentials,
  socket_path: String,
) -> Result(Server, String) {
  use hub <- result.try(
    start_hub(backend)
    |> result.replace_error("the wake hub could not start"),
  )
  use listener <- result.try(
    ffi_local_socket.listen(socket_path)
    |> result.map_error(fn(reason) {
      "could not listen on " <> socket_path <> ": " <> reason
    }),
  )

  let context = Context(backend:, credentials:, hub: hub.data)
  let _ = process.spawn_unlinked(fn() { accept_loop(context, listener) })

  Ok(Server(path: socket_path, listener:, hub: hub.data))
}

/// Stops accepting connections and closes the socket. Connections already
/// being served finish their current request.
///
/// ## Examples
///
/// ```gleam
/// local_api.stop(server)
/// // -> Nil
/// ```
pub fn stop(server: Server) -> Nil {
  ffi_local_socket.close(server.listener)
  process.send(server.hub, Shutdown)
}

/// Starts the actor that fans the runtime's events out to waiting
/// receives. The runtime keeps one subscription for the whole server, so a
/// receive never has to unsubscribe.
///
/// The subscription is made in the initialiser and not in a `continuing`
/// message: the event subject has to exist, and the runtime has to know it,
/// before `start` returns, or an event announced between the two would be
/// lost to a receive that had already registered.
fn start_hub(backend: Backend) -> actor.StartResult(Subject(HubMessage)) {
  actor.new_with_initialiser(1000, fn(self) {
    // The event subject must be created in the hub process, because only
    // its owner can receive from it.
    let events = process.new_subject()
    backend.subscribe(events)

    let selector =
      process.new_selector()
      |> process.select(self)
      |> process.select_map(events, Announced)

    actor.initialised([])
    |> actor.selecting(selector)
    |> actor.returning(self)
    |> Ok
  })
  |> actor.on_message(hub_message)
  |> actor.start
}

/// Updates the waiter list, and wakes every waiter when messages are ready.
fn hub_message(
  waiters: List(Subject(Nil)),
  message: HubMessage,
) -> actor.Next(List(Subject(Nil)), HubMessage) {
  case message {
    Register(waiter:) -> actor.continue([waiter, ..waiters])

    Unregister(waiter:) ->
      actor.continue(list.filter(waiters, fn(other) { other != waiter }))

    // A woken waiter re-reads and decides for itself whether the event was
    // for its contact, so the hub does not filter.
    Announced(local_api_types.MessagesReady(..)) -> {
      list.each(waiters, fn(waiter) { process.send(waiter, Nil) })
      actor.continue(waiters)
    }

    Announced(local_api_types.ContactChanged(..)) -> actor.continue(waiters)

    Shutdown -> actor.stop()
  }
}

/// Accepts connections until the listener closes, one process each.
fn accept_loop(context: Context, listener: Socket) -> Nil {
  case ffi_local_socket.accept(listener) {
    Ok(connection) -> {
      let _ =
        process.spawn_unlinked(fn() {
          serve_connection(context, connection, <<>>)
        })

      accept_loop(context, listener)
    }

    // A closed listener is `stop`; anything else, such as running out of
    // descriptors, is transient, so back off and keep serving.
    Error("closed") -> Nil

    Error(_) -> {
      process.sleep(100)
      accept_loop(context, listener)
    }
  }
}

/// Answers requests on one connection until the client goes away.
fn serve_connection(
  context: Context,
  connection: Socket,
  buffer: BitArray,
) -> Nil {
  let line =
    ffi_local_socket.recv_line(
      connection,
      buffer,
      protocol.max_line_bytes,
      idle_timeout_ms,
    )

  // A line is answered, an over-long one ends the connection with a reason, and anything else is a client that left.
  case line {
    Ok(#(request, rest)) -> {
      use #(answer, rest) <- or_abandon(
        respond(context, connection, request, rest),
        connection,
      )

      // A client that has gone away makes the write fail, and then there is
      // nobody to answer.
      case ffi_local_socket.send(connection, <<answer:utf8, "\n">>) {
        Ok(Nil) -> serve_connection(context, connection, rest)
        Error(_) -> ffi_local_socket.close(connection)
      }
    }

    // After an over-long line the stream cannot be resynchronized, so the
    // connection ends once the client has been told why.
    Error("too_large") -> {
      let answer =
        protocol.failure_json(
          protocol.TooLarge,
          "the request line exceeds " <> int.to_string(protocol.max_line_bytes),
        )
      let _ = ffi_local_socket.send(connection, <<answer:utf8, "\n">>)
      ffi_local_socket.close(connection)
    }

    Error(_) -> ffi_local_socket.close(connection)
  }
}

/// Continues with an answer, or closes the connection of a client that went
/// away before there was one.
fn or_abandon(
  answered: Result(#(String, BitArray), Nil),
  connection: Socket,
  then: fn(#(String, BitArray)) -> Nil,
) -> Nil {
  case answered {
    Ok(answer) -> then(answer)
    Error(Nil) -> ffi_local_socket.close(connection)
  }
}

/// The response line for one request line, and what has been read after
/// that line. `Error(Nil)` means that the client went away first and the
/// work was cancelled.
fn respond(
  context: Context,
  connection: Socket,
  line: BitArray,
  rest: BitArray,
) -> Result(#(String, BitArray), Nil) {
  // Only a call that has passed every check can look anything up.
  case handle(context, line) {
    Error(failure) -> Ok(#(answer_line(Error(failure)), rest))

    Ok(call) -> {
      let work = fn() { answer_line(execute(context, call)) }

      // Only a call that looks names up ends with its client.
      case looks_names_up(call) {
        ForClient -> run_for_client(connection, rest, work)
        ToTheEnd -> Ok(#(work(), rest))
      }
    }
  }
}

/// A result or a failure as its response line.
fn answer_line(outcome: Result(Json, Failure)) -> String {
  case outcome {
    Ok(result) -> protocol.success_json(result)
    Error(Failure(category:, message:)) ->
      protocol.failure_json(category, message)
    Error(Unapproved(message:, change:)) ->
      protocol.approval_json(message, change)
  }
}

/// Whether an operation is worth running only while its client waits.
type Lifetime {
  /// It is cancelled if the client goes away.
  ForClient

  /// It runs to its end, whatever the client does.
  ToTheEnd
}

/// The two calls that look names up are worth running only while somebody
/// waits. A chain the operator supplied is quick and looks nothing up, but
/// treating it the same costs nothing.
fn looks_names_up(call: Call) -> Lifetime {
  case call {
    IntroRequest(..) | NameShow(_) -> ForClient

    Invite(..)
    | Accept(..)
    | AcceptTicket(..)
    | AwaitCode(..)
    | AcceptCode(..)
    | ListContacts
    | Approve(..)
    | Decline(..)
    | Close(..)
    | RaiseBudget(..)
    | Rename(..)
    | Send(..)
    | Receive(..)
    | Acknowledge(..)
    | Status(..)
    | Audit(..)
    | Incidents(..)
    | NameCreate(..)
    | NameRotate(..)
    | NameRemove(..)
    | IntroList(..)
    | IntroApprove(..)
    | IntroDecline(..)
    | IntroSent(..)
    | Health -> ToTheEnd
  }
}

/// Runs work in a process of its own, and cancels it if the client goes
/// away before it is done. The run is linked to this process, so it also
/// ends if this process does.
///
/// Between looks at the socket it waits for the answer, so an answer is
/// never late because of them.
fn run_for_client(
  connection: Socket,
  rest: BitArray,
  work: fn() -> String,
) -> Result(#(String, BitArray), Nil) {
  let run = weft.new([fn() { Ok(work()) }]) |> weft.start_detached

  watch_client(connection, rest, run)
}

/// One turn of `run_for_client`. Bytes that arrive while it waits belong to
/// the next request and are kept, up to the length of one line. A client
/// that sends more than that is still there, so its socket is not read
/// again until there is an answer. The lookup's own limit still ends it.
fn watch_client(
  connection: Socket,
  rest: BitArray,
  run: weft.Detached(String, Nil),
) -> Result(#(String, BitArray), Nil) {
  case weft.pull(run, client_check_ms) {
    weft.PulledOutcome(weft.Completed(value:, ..)) -> Ok(#(value, rest))

    // The work crashed, so it has no answer of its own.
    weft.PulledOutcome(weft.Failed(..))
    | weft.PulledOutcome(weft.Crashed(..))
    | weft.PulledOutcome(weft.Abandoned(..))
    | weft.PulledOutcome(weft.NeverStarted(..))
    | weft.PulledOutcome(weft.DrainProofLost(..))
    | weft.PulledOutcome(weft.CancellationUnconfirmed(..))
    | weft.AllDelivered
    | weft.RunLost(..) -> {
      let unavailable = Failure(protocol.Unavailable, unavailable_text)
      Ok(#(answer_line(Error(unavailable)), rest))
    }

    weft.NotYet -> {
      use <- bool.lazy_guard(
        bit_array.byte_size(rest) > protocol.max_line_bytes,
        fn() { watch_client(connection, rest, run) },
      )

      // One millisecond is enough, because only what has already happened
      // is asked about.
      case ffi_local_socket.recv_some(connection, 1) {
        Ok(more) -> watch_client(connection, <<rest:bits, more:bits>>, run)
        Error("timeout") -> watch_client(connection, rest, run)

        // Any other error means that nothing can be written back.
        Error(_) -> {
          weft.cancel_detached(run)
          Error(Nil)
        }
      }
    }
  }
}

/// Runs the checks in the order the module doc gives, and gives the call
/// that passed them.
fn handle(context: Context, line: BitArray) -> Result(Call, Failure) {
  use text <- result.try(
    bit_array.to_string(line)
    |> result.map_error(fn(_) { invalid("the request is not UTF-8 text") }),
  )
  use request <- result.try(
    json.parse(text, request_decoder())
    |> result.map_error(fn(_) { invalid("the request is malformed") }),
  )
  use Nil <- result.try(check_version(request.version))
  use scope <- result.try(authenticate(context, request.credential))
  use operation <- result.try(
    parse_operation(request.op)
    |> result.map_error(fn(_) { invalid("unknown operation") }),
  )
  use Nil <- result.try(check_scope(scope, operation))

  parse_call(operation, request.args)
}

/// A failure in the `invalid` category.
fn invalid(message: String) -> Failure {
  Failure(protocol.Invalid, message)
}

/// The request envelope. `args` may be missing, which reads as no
/// arguments.
fn request_decoder() -> decode.Decoder(Request) {
  use version <- decode.field("v", decode.int)
  use credential <- decode.field("credential", decode.string)
  use op <- decode.field("op", decode.string)
  use args <- decode.optional_field(
    "args",
    dynamic.properties([]),
    decode.dynamic,
  )

  decode.success(Request(version:, credential:, op:, args:))
}

/// Only version 1 exists.
fn check_version(version: Int) -> Result(Nil, Failure) {
  case version == protocol.version {
    True -> Ok(Nil)
    False -> Error(invalid("unsupported protocol version"))
  }
}

/// The scope a presented credential grants. A credential that is not base64
/// is simply a wrong one, and the answer does not say which way.
fn authenticate(context: Context, presented: String) -> Result(Scope, Failure) {
  let unauthorized =
    Failure(protocol.Unauthorized, "the credential is not valid")

  use bytes <- result.try(
    bit_array.base64_decode(presented) |> result.replace_error(unauthorized),
  )

  credential.authenticate(context.credentials, bytes)
  |> result.replace_error(unauthorized)
}

/// The operation a wire name stands for.
fn parse_operation(name: String) -> Result(Operation, Nil) {
  case name {
    "invite" -> Ok(InviteOp)
    "await_code" -> Ok(AwaitCodeOp)
    "accept" -> Ok(AcceptOp)
    "contacts" -> Ok(ContactsOp)
    "approve" -> Ok(ApproveOp)
    "decline" -> Ok(DeclineOp)
    "close" -> Ok(CloseOp)
    "raise_budget" -> Ok(RaiseBudgetOp)
    "rename" -> Ok(RenameOp)
    "send" -> Ok(SendOp)
    "receive" -> Ok(ReceiveOp)
    "acknowledge" -> Ok(AcknowledgeOp)
    "status" -> Ok(StatusOp)
    "audit" -> Ok(AuditOp)
    "incidents" -> Ok(IncidentsOp)
    "name_create" -> Ok(NameCreateOp)
    "name_show" -> Ok(NameShowOp)
    "name_rotate" -> Ok(NameRotateOp)
    "name_remove" -> Ok(NameRemoveOp)
    "intro_list" -> Ok(IntroListOp)
    "intro_approve" -> Ok(IntroApproveOp)
    "intro_decline" -> Ok(IntroDeclineOp)
    "intro_request" -> Ok(IntroRequestOp)
    "intro_sent" -> Ok(IntroSentOp)
    "health" -> Ok(HealthOp)
    _ -> Error(Nil)
  }
}

/// The scope an operation needs. An agent adapter may only move messages
/// and look; everything that changes who may talk to the agent, or reads the
/// plaintext trail, is the operator's (spec §9).
fn required_scope(operation: Operation) -> Scope {
  case operation {
    ContactsOp | SendOp | ReceiveOp | AcknowledgeOp | StatusOp | HealthOp ->
      Agent

    InviteOp
    | AwaitCodeOp
    | AcceptOp
    | ApproveOp
    | DeclineOp
    | CloseOp
    | RaiseBudgetOp
    | RenameOp
    | AuditOp
    | IncidentsOp
    | NameCreateOp
    | NameShowOp
    | NameRotateOp
    | NameRemoveOp
    | IntroListOp
    | IntroApproveOp
    | IntroDeclineOp
    | IntroRequestOp
    | IntroSentOp -> Operator
  }
}

/// Refuses an operation outside the credential's scope.
fn check_scope(scope: Scope, operation: Operation) -> Result(Nil, Failure) {
  case credential.permits(scope, required: required_scope(operation)) {
    True -> Ok(Nil)

    False ->
      Error(Failure(
        protocol.Forbidden,
        "this credential's scope does not allow that operation",
      ))
  }
}

/// Reads an operation's arguments.
fn parse_call(operation: Operation, args: Dynamic) -> Result(Call, Failure) {
  // Each operation reads the arguments it needs and nothing else.
  case operation {
    InviteOp -> {
      use description <- result.try(required(args, "description", decode.string))
      use approval <- result.try(approval(args))
      use budget <- result.try(positive(args, "budget"))
      use ticket <- result.try(optional(args, "ticket", decode.bool, False))
      use code <- result.try(optional(args, "code", decode.bool, False))

      // The wire's booleans become the form here, at the boundary; a ticket
      // and a code at once ask for two hand-outs of one invitation.
      use form <- result.try(case ticket, code {
        False, False -> Ok(FileOnly)
        True, False -> Ok(WithTicket)
        False, True -> Ok(WithCode)
        True, True -> Error(invalid("give at most one of ticket and code"))
      })

      Ok(Invite(description:, approval:, budget:, form:))
    }

    AwaitCodeOp -> {
      use text <- result.try(required(args, "run", decode.string))
      result.map(hex_id(text, "run"), AwaitCode)
    }

    AcceptOp -> parse_accept(args)

    ContactsOp -> Ok(ListContacts)
    ApproveOp -> result.map(contact_id(args), Approve)
    DeclineOp -> result.map(contact_id(args), Decline)
    CloseOp -> result.map(contact_id(args), Close)

    RaiseBudgetOp -> {
      use contact <- result.try(contact_id(args))
      use by <- result.try(positive(args, "by"))

      Ok(RaiseBudget(contact:, by:))
    }

    RenameOp -> {
      use contact <- result.try(contact_id(args))
      use description <- result.try(required(args, "description", decode.string))

      Ok(Rename(contact:, description:))
    }

    SendOp -> parse_send(args)

    ReceiveOp -> {
      use contact <- result.try(optional_id(args, "contact"))
      use max <- result.try(optional(args, "max", decode.int, 16))
      use wait_ms <- result.try(optional(args, "wait_ms", decode.int, 0))

      Ok(Receive(
        contact:,
        max: int.clamp(max, 1, protocol.max_receive),
        wait_ms: int.clamp(wait_ms, 0, protocol.max_wait_ms),
      ))
    }

    AcknowledgeOp -> result.map(message_id(args), Acknowledge)
    StatusOp -> result.map(message_id(args), Status)

    AuditOp -> {
      use contact <- result.try(optional_id(args, "contact"))
      use limit <- result.try(optional(args, "limit", decode.int, 50))

      Ok(Audit(contact:, limit: int.clamp(limit, 1, max_audit)))
    }

    IncidentsOp -> {
      use limit <- result.try(optional(args, "limit", decode.int, 50))

      Ok(Incidents(limit: int.clamp(limit, 1, max_incidents)))
    }

    NameCreateOp -> {
      use name <- result.try(published_name(args))
      use approval <- result.map(approval(args))

      NameCreate(name:, approval:)
    }

    // No name at all asks for every one.
    NameShowOp -> {
      use text <- result.try(optional(args, "name", decode.string, ""))

      // The empty default stands for absent, and no name is empty.
      case text {
        "" -> Ok(NameShow(None))
        _ -> result.map(parse_name(text), fn(name) { NameShow(Some(name)) })
      }
    }

    NameRotateOp -> result.map(published_name(args), NameRotate)
    NameRemoveOp -> result.map(published_name(args), NameRemove)

    IntroListOp -> {
      use skip <- result.try(optional(args, "skip", decode.int, 0))
      use limit <- result.try(optional(args, "limit", decode.int, 50))

      Ok(IntroList(
        skip: int.clamp(skip, 0, max_intro_skip),
        limit: int.clamp(limit, 1, max_intros),
      ))
    }

    IntroApproveOp -> {
      use request <- result.try(request_id(args))
      use description <- result.try(optional(
        args,
        "description",
        decode.map(decode.string, Some),
        None,
      ))
      use budget <- result.map(optional_accept_budget(args))

      IntroApprove(request:, description:, budget:)
    }

    IntroDeclineOp -> result.map(request_id(args), IntroDecline)
    IntroRequestOp -> parse_intro_request(args)

    IntroSentOp -> {
      use skip <- result.try(optional(args, "skip", decode.int, 0))
      use limit <- result.try(optional(args, "limit", decode.int, 50))

      Ok(IntroSent(
        skip: int.clamp(skip, 0, max_intro_skip),
        limit: int.clamp(limit, 1, max_intros),
      ))
    }

    HealthOp -> Ok(Health)
  }
}

/// The required `name` argument, a published name.
fn published_name(args: Dynamic) -> Result(name_record.Name, Failure) {
  use text <- result.try(required(args, "name", decode.string))
  parse_name(text)
}

/// Reads a published name strictly. A failure does not repeat the text.
fn parse_name(text: String) -> Result(name_record.Name, Failure) {
  name_record.parse_name(text)
  |> result.map_error(fn(error) {
    invalid("name " <> intro.describe_name_error(error))
  })
}

/// The required `request` argument. It is the whole identifier: a prefix
/// could come to mean another request once one arrives, so none is taken.
fn request_id(args: Dynamic) -> Result(Id(intro.Request), Failure) {
  use text <- result.try(required(args, "request", decode.string))
  hex_id(text, "request")
}

/// Reads a request to a published name. Everything in it is bounded here,
/// before anything is looked up, and no failure repeats any of it.
///
/// `approval` is who accepts the named party's `Hello`. It is `"auto"`
/// unless the operator says otherwise, because the operator has already
/// chosen the other party by its name.
fn parse_intro_request(args: Dynamic) -> Result(Call, Failure) {
  use name <- result.try(published_name(args))
  use description <- result.try(required(args, "description", decode.string))
  use budget <- result.try(positive(args, "budget"))
  use approver <- result.try(optional(args, "approval", decode.string, "auto"))
  use approval <- result.try(read_approval(approver))
  use key <- result.try(optional(
    args,
    "idempotency_key",
    decode.map(decode.string, Some),
    None,
  ))
  use evidence <- result.try(parse_evidence(args))
  use accept_change <- result.try(parse_accept_change(args))

  // The description goes to a stranger and nowhere else, so from here on it
  // is a `Secret`.
  let size = string.byte_size(description)
  use <- bool.lazy_guard(size < 1 || size > limits.max_description_bytes, fn() {
    Error(invalid("description is empty or too long"))
  })
  use <- bool.lazy_guard(budget > limits.max_budget_messages, fn() {
    Error(invalid("budget is too large"))
  })

  Ok(IntroRequest(
    ask: SendAsk(
      name:,
      description: secret.new(<<description:utf8>>),
      approval:,
      budget:,
      key:,
    ),
    evidence:,
    accept_change:,
  ))
}

/// How the record is to be found: by this chain alone, or by a lookup with
/// this permission. A chain makes no lookup, so allowing the web origin
/// beside one would mean nothing.
fn parse_evidence(args: Dynamic) -> Result(Evidence, Failure) {
  use allowed <- result.try(optional(
    args,
    "allow_web_origin",
    decode.bool,
    False,
  ))
  use chain <- result.try(optional(
    args,
    "chain",
    decode.map(decode.string, Some),
    None,
  ))

  // A chain is the whole of the evidence when there is one.
  case chain, allowed {
    Some(_), True ->
      Error(invalid("give at most one of chain and allow_web_origin"))
    None, True -> Ok(api.LookUp(resolver.WebOriginAllowed))
    None, False -> Ok(api.LookUp(resolver.DnssecOnly))

    Some(encoded), False -> {
      use bytes <- result.try(base64(encoded, "chain"))

      // The verifier has the same limit. Checking it here refuses a chain
      // that is too long as a bad argument.
      case bit_array.byte_size(bytes) > limits.max_dnssec_chain_bytes {
        True -> Error(invalid("chain is too long"))
        False -> Ok(api.SuppliedChain(bytes))
      }
    }
  }
}

/// The identifier of the change that the operator approves, read strictly
/// from the operator's own argument. This is the daemon's only call of
/// `parse_change_id` on what a client sent, and nothing that a lookup found
/// can reach it.
fn parse_accept_change(
  args: Dynamic,
) -> Result(Option(name_record.ChangeId), Failure) {
  use typed <- result.try(optional(
    args,
    "accept_change",
    decode.map(decode.string, Some),
    None,
  ))

  // Without an argument there is no identifier, and nothing stands in for
  // one.
  case typed {
    None -> Ok(None)
    Some(text) ->
      name_record.parse_change_id(text)
      |> result.map(Some)
      |> result.map_error(fn(_) {
        invalid(
          "accept_change must be the whole identifier, 64 lowercase hex digits",
        )
      })
  }
}

/// Reads `accept`'s arguments: exactly one of an invitation file (base64),
/// a ticket's text and a spoken code, an optional description and budget,
/// and, with a code only, an optional `rendezvous` `HOST:PORT`. A ticket or
/// a code goes straight into a `Secret`, and no failure names its value.
fn parse_accept(args: Dynamic) -> Result(Call, Failure) {
  use file <- result.try(optional(args, "invitation", decode.string, ""))
  use ticket <- result.try(optional(args, "ticket", decode.string, ""))
  use code <- result.try(optional(args, "code", decode.string, ""))
  use rendezvous <- result.try(optional(args, "rendezvous", decode.string, ""))
  use description <- result.try(optional(args, "description", decode.string, ""))
  use budget <- result.try(optional_accept_budget(args))

  let one = invalid("give exactly one of invitation, ticket and code")

  // Exactly one source: two would be ambiguous and none is nothing. A
  // rendezvous means something only beside a code.
  case file, ticket, code, rendezvous {
    "", "", "", _ -> Error(one)

    "", "", _, "" ->
      Ok(AcceptCode(
        code: secret.new(<<code:utf8>>),
        rendezvous: None,
        description:,
        budget:,
      ))

    "", "", _, _ ->
      Ok(AcceptCode(
        code: secret.new(<<code:utf8>>),
        rendezvous: Some(rendezvous),
        description:,
        budget:,
      ))

    _, _, "", "" ->
      parse_accept_file_or_ticket(file, ticket, description, budget)

    _, _, "", _ -> Error(invalid("a rendezvous is given only with a code"))

    _, _, _, _ -> Error(one)
  }
}

/// The two older sources of `accept`, once no code was given: exactly one of
/// an invitation file and a ticket.
fn parse_accept_file_or_ticket(
  file: String,
  ticket: String,
  description: String,
  budget: Option(Int),
) -> Result(Call, Failure) {
  // Exactly one source: both would be ambiguous.
  case file, ticket {
    "", _ ->
      Ok(AcceptTicket(
        ticket: secret.new(<<ticket:utf8>>),
        description:,
        budget:,
      ))

    _, "" -> {
      use invitation <- result.try(base64(file, "invitation"))
      Ok(Accept(invitation:, description:, budget:))
    }

    _, _ -> Error(invalid("give exactly one of invitation, ticket and code"))
  }
}

/// Decodes the optional `budget` argument of `accept`, bounded by `1..limits.max_budget_messages`.
fn optional_accept_budget(args: Dynamic) -> Result(Option(Int), Failure) {
  use parsed <- result.try(
    decode.run(
      args,
      decode.optional_field(
        "budget",
        None,
        decode.optional(decode.int),
        decode.success,
      ),
    )
    |> result.map_error(fn(_) { invalid("malformed argument budget") }),
  )

  // Reject out-of-range integers rather than silently clamping a budget.
  case parsed {
    None -> Ok(None)
    Some(value) if value >= 1 && value <= limits.max_budget_messages ->
      Ok(Some(value))
    Some(_) ->
      Error(invalid(
        "budget must be between 1 and "
        <> int.to_string(limits.max_budget_messages),
      ))
  }
}

/// Reads a `send`: the payload is base64 and is bounded by the protocol's
/// body limit once decoded. An optional `idempotency_key` makes a retry of
/// the same send answer with the first message (ADR-011); the daemon checks
/// its bounds.
fn parse_send(args: Dynamic) -> Result(Call, Failure) {
  use contact <- result.try(contact_id(args))
  use content_type <- result.try(optional(
    args,
    "content_type",
    decode.string,
    "application/octet-stream",
  ))
  use text <- result.try(required(args, "payload", decode.string))
  use payload <- result.try(base64(text, "payload"))
  use in_reply_to <- result.try(optional_id(args, "in_reply_to"))
  use key <- result.try(optional(
    args,
    "idempotency_key",
    decode.optional(decode.string),
    None,
  ))

  // The bound is checked after decoding so that padding does not count.
  case bit_array.byte_size(payload) > limits.max_body_bytes {
    True ->
      Error(Failure(
        protocol.TooLarge,
        "the payload exceeds "
          <> int.to_string(limits.max_body_bytes)
          <> " bytes",
      ))

    // From here to the engine's seal the plaintext is a `Secret`, so no
    // report or rendering of this call can print it (ADR-012).
    False ->
      Ok(Send(
        contact:,
        key:,
        content_type:,
        payload: secret.new(payload),
        in_reply_to:,
      ))
  }
}

/// The `approval` argument: `"operator"` (the default) or `"auto"`.
fn approval(args: Dynamic) -> Result(Approval, Failure) {
  use name <- result.try(optional(args, "approval", decode.string, "operator"))

  read_approval(name)
}

/// Reads an approval mode's wire name.
fn read_approval(name: String) -> Result(Approval, Failure) {
  // Approval is a closed set of two words, so anything else is invalid.
  case name {
    "operator" -> Ok(OperatorApproves)
    "auto" -> Ok(AutoApprove)
    _ -> Error(invalid("approval must be \"operator\" or \"auto\""))
  }
}

/// Decodes one named field, or fails with a message naming the field.
fn required(
  args: Dynamic,
  name: String,
  decoder: decode.Decoder(a),
) -> Result(a, Failure) {
  decode.run(args, decode.field(name, decoder, decode.success))
  |> result.map_error(fn(_) {
    invalid("missing or malformed argument " <> name)
  })
}

/// Decodes one named field that may be absent or null, giving `default`.
fn optional(
  args: Dynamic,
  name: String,
  decoder: decode.Decoder(a),
  default: a,
) -> Result(a, Failure) {
  decode.run(
    args,
    decode.optional_field(name, None, decode.optional(decoder), decode.success),
  )
  |> result.map(option.unwrap(_, default))
  |> result.map_error(fn(_) { invalid("malformed argument " <> name) })
}

/// An integer argument that must be at least one.
fn positive(args: Dynamic, name: String) -> Result(Int, Failure) {
  use value <- result.try(required(args, name, decode.int))

  // A count below one has nothing to do.
  case value >= 1 {
    True -> Ok(value)
    False -> Error(invalid(name <> " must be at least 1"))
  }
}

/// Decodes base64, naming the field on failure.
fn base64(text: String, name: String) -> Result(BitArray, Failure) {
  bit_array.base64_decode(text)
  |> result.map_error(fn(_) { invalid(name <> " is not valid base64") })
}

/// The required `contact` argument.
fn contact_id(args: Dynamic) -> Result(Id(Contact), Failure) {
  use text <- result.try(required(args, "contact", decode.string))
  hex_id(text, "contact")
}

/// The required `message` argument.
fn message_id(args: Dynamic) -> Result(Id(Message), Failure) {
  use text <- result.try(required(args, "message", decode.string))
  hex_id(text, "message")
}

/// An identifier argument that may be absent or null.
fn optional_id(
  args: Dynamic,
  name: String,
) -> Result(Option(Id(kind)), Failure) {
  use text <- result.try(optional(args, name, decode.string, ""))

  // The empty default stands for absent, and no identifier is empty.
  case text {
    "" -> Ok(None)
    _ -> result.map(hex_id(text, name), Some)
  }
}

/// Parses a hex identifier, naming the field on failure.
fn hex_id(text: String, name: String) -> Result(Id(kind), Failure) {
  id.from_hex(text)
  |> result.map_error(fn(_) { invalid(name <> " is not a valid identifier") })
}

/// Calls the backend and encodes what it returns.
fn execute(context: Context, call: Call) -> Result(Json, Failure) {
  let backend = context.backend

  // Each call goes to its backend function, and the result is encoded for the wire.
  case call {
    Invite(description:, approval:, budget:, form: FileOnly) ->
      backend.invite(description, approval, budget)
      |> lift
      |> result.map(fn(invitation) {
        json.object([#("invitation", json.string(encode64(invitation)))])
      })

    Invite(description:, approval:, budget:, form: WithTicket) ->
      backend.invite_ticket(description, approval, budget)
      |> lift
      |> result.map(fn(issued) {
        let #(invitation, ticket) = issued

        // The ticket leaves the daemon here, in the answer to the operator
        // who asked for it, and nowhere else.
        json.object([
          #("invitation", json.string(encode64(invitation))),
          #("ticket", json.string(secret_text(ticket))),
        ])
      })

    Invite(description:, approval:, budget:, form: WithCode) ->
      backend.invite_code(description, approval, budget)
      |> lift
      |> result.map(fn(invited) {
        // The code leaves the daemon here, in the answer to the operator
        // who asked for it, and nowhere else.
        json.object([
          #("run", json.string(id.to_hex(invited.run))),
          #("code", json.string(secret_text(invited.code))),
          #("expires_at", json.int(invited.expires_at.unix_seconds)),
        ])
      })

    AwaitCode(run:) ->
      backend.await_code(run)
      |> lift
      |> result.map(outcome_json)

    AcceptCode(code:, rendezvous:, description:, budget:) ->
      backend.accept_code(code, rendezvous, description, budget)
      |> lift
      |> result.map(outcome_json)

    Accept(invitation:, description:, budget:) ->
      backend.accept(invitation, description, budget)
      |> lift
      |> result.map(contact_json_of)

    AcceptTicket(ticket:, description:, budget:) ->
      backend.accept_ticket(ticket, description, budget)
      |> lift
      |> result.map(contact_json_of)

    ListContacts ->
      backend.contacts()
      |> lift
      |> result.map(fn(views) {
        json.object([#("contacts", json.array(views, contact_json))])
      })

    Approve(contact:) -> unit(backend.approve(contact))
    Decline(contact:) -> unit(backend.decline(contact))
    Close(contact:) -> unit(backend.close(contact))
    RaiseBudget(contact:, by:) -> unit(backend.raise_budget(contact, by))
    Rename(contact:, description:) -> unit(backend.rename(contact, description))

    Send(contact:, key:, content_type:, payload:, in_reply_to:) ->
      backend.send(contact, key, content_type, payload, in_reply_to)
      |> lift
      |> result.map(fn(message) {
        json.object([#("message", json.string(id.to_hex(message)))])
      })

    Receive(contact:, max:, wait_ms:) ->
      receive_deliveries(context, contact, max, wait_ms)
      |> result.map(fn(deliveries) {
        json.object([#("deliveries", json.array(deliveries, delivery_json))])
      })

    Acknowledge(message:) -> unit(backend.acknowledge(message))

    Status(message:) ->
      backend.status(message)
      |> lift
      |> result.map(fn(state) {
        json.object([#("state", json.string(state_name(state)))])
      })

    Audit(contact:, limit:) ->
      backend.audit(contact, limit)
      |> lift
      |> result.map(fn(entries) {
        let kept =
          within_budget(entries, fn(entry) { secret.byte_size(entry.payload) })
        json.object([#("entries", json.array(kept, audit_json))])
      })

    Incidents(limit:) ->
      backend.incidents(limit)
      |> lift
      |> result.map(fn(found) {
        json.object([#("incidents", json.array(found, incident_json))])
      })

    NameCreate(name:, approval:) ->
      backend.name_create(name, approval)
      |> lift
      |> result.map(fn(made) { json.object(name_fields(made)) })

    // What this daemon holds comes first, and an error there is the answer.
    // Nothing that a lookup finds can take any of it away.
    NameShow(name:) -> {
      use found <- result.map(backend.name_show(name) |> lift)
      let live =
        backend.name_live(
          list.map(found, fn(view) { #(view.name, view.record) }),
        )
      let shown =
        list.zip(found, live)
        |> list.map(fn(pair) {
          json.object(
            list.append(name_fields(pair.0), [#("live", live_json(pair.1))]),
          )
        })

      json.object([#("names", json.preprocessed_array(shown))])
    }

    NameRotate(name:) ->
      backend.name_rotate(name)
      |> lift
      |> result.map(fn(made) { json.object(name_fields(made)) })

    NameRemove(name:) -> unit(backend.name_remove(name))

    IntroList(skip:, limit:) ->
      backend.intro_list(skip, limit)
      |> lift
      |> result.map(fn(found) {
        json.object([#("requests", json.array(found, intro_json))])
      })

    IntroApprove(request:, description:, budget:) ->
      backend.intro_approve(request, description, budget)
      |> lift
      |> result.map(fn(approval) {
        // The choices in the answer are the ones that stand, whichever
        // approval made them.
        let #(outcome, view) = case approval {
          local_api_types.IntroApproved(request:) -> #("approved", request)

          local_api_types.IntroAlreadyApproved(request:) -> #(
            "already_approved",
            request,
          )
        }

        json.object([
          #("outcome", json.string(outcome)),
          #("request", intro_json(view)),
        ])
      })

    IntroDecline(request:) -> unit(backend.intro_decline(request))

    IntroRequest(ask:, evidence:, accept_change:) -> {
      use outcome <- result.try(
        backend.intro_request(ask, evidence, accept_change) |> lift,
      )

      requested(outcome)
    }

    IntroSent(skip:, limit:) ->
      backend.intro_sent(skip, limit)
      |> lift
      |> result.map(fn(found) {
        json.object([#("requests", json.array(found, send_json))])
      })

    Health -> Ok(health_json(backend.health()))
  }
}

/// Maps a backend error to the failure the client sees.
fn lift(outcome: Result(a, ApiError)) -> Result(a, Failure) {
  result.map_error(outcome, fn(error) {
    case error {
      local_api_types.NotFound ->
        Failure(protocol.NotFound, "no such contact, message, name or request")

      local_api_types.InvalidInvitation(reason:) ->
        Failure(protocol.Invalid, "invalid invitation: " <> reason)

      local_api_types.Refused(reason:) -> Failure(protocol.Refused, reason)

      local_api_types.Unavailable ->
        Failure(protocol.Unavailable, unavailable_text)
    }
  })
}

/// An operation with no result of its own answers with an empty object.
fn unit(outcome: Result(Nil, ApiError)) -> Result(Json, Failure) {
  outcome |> lift |> result.replace(json.object([]))
}

/// Reads deliveries, waiting up to `wait_ms` for one when none is ready.
fn receive_deliveries(
  context: Context,
  contact: Option(Id(Contact)),
  max: Int,
  wait_ms: Int,
) -> Result(List(Delivery), Failure) {
  let backend = context.backend
  let read = fn() { lift(backend.receive(contact, max)) }

  // Without a wait the receive is one read, and with one it waits for a wake.
  case wait_ms {
    0 -> read() |> result.map(bounded)

    // The waiter registers before the first read. A delivery announced
    // after the read but before the wait then still leaves a wake waiting
    // in the waiter's mailbox.
    _ -> {
      let waiter = process.new_subject()
      process.send(context.hub, Register(waiter))

      let outcome = poll_for_wake(read, waiter, wait_ms)

      process.send(context.hub, Unregister(waiter))
      result.map(outcome, bounded)
    }
  }
}

/// Reads, and while nothing is ready waits for a wake or the deadline.
///
/// This is `poll.until_on` with a clock whose rest is a receive on the
/// waiter instead of a sleep. A wake ends the rest early, the loop reads
/// again, and a read that finds nothing rests again for what remains of the
/// budget. `every` equals the whole wait, so the rest is clipped by the
/// deadline and not by the interval: an idle wait costs one receive, not a
/// probe per tick. The last read at the deadline is the loop's rule, and it
/// closes the window between the final wake and the timeout.
fn poll_for_wake(
  read: fn() -> Result(List(Delivery), Failure),
  waiter: Subject(Nil),
  wait_ms: Int,
) -> Result(List(Delivery), Failure) {
  let wake_clock =
    poll.Clock(now: ffi_local_system.monotonic_ms, sleep: fn(rest_ms) {
      // A wake and a timeout both end the rest; the next read tells them apart.
      let _ = process.receive(waiter, rest_ms)
      Nil
    })

  let waited =
    poll.until_on(
      clock: wake_clock,
      within: wait_ms,
      every: poll.Fixed(wait_ms),
      attempt: fn() {
        case read() {
          // Nothing ready means waiting, and anything else, an error included, is returned as read.
          Ok([]) -> poll.Retry
          Ok(ready) -> poll.Done(ready)
          Error(failure) -> poll.Fail(failure)
        }
      },
    )

  // A deadline that passes with nothing ready is an empty answer, not a failure.
  case waited {
    poll.Answered(ready) -> Ok(ready)
    poll.Failed(failure) -> Error(failure)
    poll.Expired -> Ok([])
  }
}

/// Keeps the response line within its bound.
fn bounded(deliveries: List(Delivery)) -> List(Delivery) {
  within_budget(deliveries, fn(delivery) { secret.byte_size(delivery.payload) })
}

/// Takes items while their payload bytes total at most the response budget,
/// always keeping the first so a single large item still gets through.
fn within_budget(items: List(a), size: fn(a) -> Int) -> List(a) {
  take_within(items, size, 0, [])
}

/// The accumulating half of `within_budget`.
fn take_within(
  items: List(a),
  size: fn(a) -> Int,
  used: Int,
  kept: List(a),
) -> List(a) {
  // An empty list ends the walk, and otherwise each item is kept until the budget is spent.
  case items {
    [] -> list.reverse(kept)

    [item, ..rest] -> {
      let total = used + size(item)

      // Past the budget with something kept, the rest waits for the next call.
      case kept != [] && total > max_response_payload_bytes {
        True -> list.reverse(kept)
        False -> take_within(rest, size, total, [item, ..kept])
      }
    }
  }
}

/// The JSON of an accepted contact.
fn contact_json_of(contact: Id(Contact)) -> Json {
  json.object([#("contact", json.string(id.to_hex(contact)))])
}

/// The JSON of a spoken-code pairing's outcome: its name, and the contact
/// when the joiner's ticket was redeemed.
fn outcome_json(outcome: PairingOutcome) -> Json {
  // Each outcome has its wire name; only a joiner's pairing has a contact.
  let #(name, contact) = case outcome {
    local_api_types.Paired(contact:) -> #("paired", contact)
    local_api_types.NeverClaimed -> #("never_claimed", None)
    local_api_types.Stalled -> #("stalled", None)
    local_api_types.ConfirmationFailed -> #("confirmation_failed", None)
  }

  json.object([
    #("outcome", json.string(name)),
    #(
      "contact",
      json.nullable(contact, fn(found) { json.string(id.to_hex(found)) }),
    ),
  ])
}

/// A ticket's or a code's text for the answer to `invite`. Both are ASCII
/// by construction, so the fallback is unreachable and prints nothing.
fn secret_text(ticket: Secret) -> String {
  case bit_array.to_string(secret.expose(ticket)) {
    Ok(text) -> text
    Error(Nil) -> ""
  }
}

/// Base64 with padding.
fn encode64(bytes: BitArray) -> String {
  bit_array.base64_encode(bytes, True)
}

/// The JSON of a contact.
fn contact_json(view: ContactView) -> Json {
  json.object([
    #("contact", json.string(id.to_hex(view.contact))),
    #("phase", json.string(phase_name(view.phase))),
    #("description", json.string(view.description)),
    #("peer_fingerprint", json.nullable(view.peer_fingerprint, json.string)),
    #("budget_granted", json.int(view.budget_granted)),
    #("budget_used", json.int(view.budget_used)),
    #("held", json.int(view.held)),
    #(
      "trouble",
      json.nullable(view.trouble, fn(trouble) {
        json.string(contact_trouble_name(trouble))
      }),
    ),
  ])
}

/// The wire name of a contact's trouble.
fn contact_trouble_name(trouble: local_api_types.ContactTrouble) -> String {
  case trouble {
    local_api_types.HelloFailed -> "hello_failed"
  }
}

/// The wire name of a phase.
fn phase_name(phase: local_api_types.PhaseName) -> String {
  case phase {
    local_api_types.Joining -> "joining"
    local_api_types.AwaitingAccept -> "awaiting_accept"
    local_api_types.PendingApproval -> "pending_approval"
    local_api_types.Active -> "active"
    local_api_types.Closed -> "closed"
  }
}

/// The JSON of a delivery. The payload is plaintext the agent asked for.
fn delivery_json(delivery: Delivery) -> Json {
  json.object([
    #("message", json.string(id.to_hex(delivery.message))),
    #("contact", json.string(id.to_hex(delivery.contact))),
    #("content_type", json.string(delivery.content_type)),
    #("payload", json.string(encode64(secret.expose(delivery.payload)))),
    #(
      "in_reply_to",
      json.nullable(delivery.in_reply_to, fn(reply) {
        json.string(id.to_hex(reply))
      }),
    ),
    #("received_at", json.int(delivery.received_at.unix_seconds)),
  ])
}

/// The wire name of a message state.
fn state_name(state: MessageState) -> String {
  case state {
    local_api_types.LocallyQueued -> "locally_queued"
    local_api_types.StoredByMailbox -> "stored_by_mailbox"
    local_api_types.ReceivedByPeer -> "received_by_peer"
    local_api_types.Failed -> "failed"
  }
}

/// The JSON of an audit entry. The audit log is plaintext by the owner's
/// ruling, and only the operator scope reaches it.
fn audit_json(entry: AuditEntry) -> Json {
  // The direction is a word on the wire.
  let direction = case entry.direction {
    local_api_types.Inbound -> "inbound"
    local_api_types.Outbound -> "outbound"
  }

  json.object([
    #("contact", json.string(id.to_hex(entry.contact))),
    #("direction", json.string(direction)),
    #("message", json.string(id.to_hex(entry.message))),
    #("content_type", json.string(entry.content_type)),
    #("payload", json.string(encode64(secret.expose(entry.payload)))),
    #("at", json.int(entry.at.unix_seconds)),
  ])
}

/// The JSON of an incident: identifiers in hex, a count, a time, and no
/// payload, since the envelope's content was never delivered.
fn incident_json(found: Incident) -> Json {
  // The kind is a word on the wire.
  let kind = case found.kind {
    local_api_types.RepeatedMessageId -> "repeated_message"
    local_api_types.QuarantinedEnvelope -> "quarantined"
  }

  json.object([
    #("kind", json.string(kind)),
    #(
      "contact",
      json.nullable(found.contact, fn(c) { json.string(id.to_hex(c)) }),
    ),
    #(
      "message",
      json.nullable(found.message, fn(m) { json.string(id.to_hex(m)) }),
    ),
    #("attempts", json.nullable(found.attempts, json.int)),
    #("at", json.int(found.at.unix_seconds)),
  ])
}

/// The fields of a published name. `record` is null unless the mailbox
/// serves the key it names. It then holds both forms an operator can
/// publish: the TXT record's owner name, TTL and string, and the well-known
/// document's URL and body. `publish_now` is there whenever it is, and says
/// why it must be published at once. `trouble` is a word for why the mailbox
/// has not confirmed the name yet, and `trouble_text` says it in full.
fn name_fields(view: NameView) -> List(#(String, Json)) {
  [
    #("name", json.string(name_record.name_to_string(view.name))),
    #("status", json.string(name_status(view.status))),
    #(
      "approval",
      json.string(case view.approval {
        OperatorApproves -> "operator"
        AutoApprove -> "auto"
      }),
    ),
    #("mailbox", json.string(endpoint.to_string(view.mailbox))),
    #("queue", json.string(id.to_hex(view.queue))),
    #("key", key_json(view.current)),
    #("previous_key", json.nullable(view.previous, key_json)),
    #("overlap_seconds_left", json.nullable(view.overlap_left, json.int)),
    #("record", json.nullable(view.record, record_json(view.name, _))),
    #(
      "publish_now",
      json.nullable(view.record, fn(_) { json.string(publish_now) }),
    ),
    #(
      "trouble",
      json.nullable(view.trouble, fn(trouble) {
        json.string(name_trouble.to_text(trouble))
      }),
    ),
    #(
      "trouble_text",
      json.nullable(view.trouble, fn(trouble) {
        json.string(name_trouble.describe(trouble))
      }),
    ),
  ]
}

/// What every answer that hands out a record says about it. After a
/// rotation, the time for which the old key is kept is already passing.
const publish_now =
  "Publish this record as soon as you have it. After a rotation, the old key is kept for a fixed time that is already passing, and requests that use an old record may be lost if the new one is published late."

/// The JSON of how a name's published record compares.
fn live_json(live: Live) -> Json {
  // Each result has a word of its own, and only one of them is a match.
  let #(result, found, explanation) = case live {
    api.LiveMatches -> #("matches", None, None)
    api.LiveDiffers(found:) -> #("differs", Some(found), None)
    api.LiveMissing(explanation:) -> #("missing", None, Some(explanation))
    api.LiveUnknown(explanation:) -> #("unknown", None, Some(explanation))
    api.NothingToCompare -> #("not_compared", None, None)
  }

  json.object([
    #("result", json.string(result)),
    #(
      "found",
      json.nullable(found, fn(record) {
        json.string(name_record.encode(record))
      }),
    ),
    #(
      "explanation",
      json.nullable(explanation, fn(one) { json.string(explain.to_text(one)) }),
    ),
  ])
}

/// What a request to a name did. Only a request that is saved is a result.
/// Everything else sent nothing and is an error, so that no program can
/// take it for success.
fn requested(outcome: IntroRequested) -> Result(Json, Failure) {
  case outcome {
    api.IntroSaved(request:, caution:) ->
      Ok(saved_json("saved", request, caution))
    api.IntroSavedBefore(request:) ->
      Ok(saved_json("already_saved", request, None))

    api.IntroNotResolved(explanation:) ->
      Error(Failure(
        protocol.Refused,
        "nothing was sent. " <> explain.to_text(explanation),
      ))

    api.IntroNeedsApproval(change:, given:, caution:) ->
      Error(Unapproved(
        case given {
          name_record.NoIdGiven ->
            "the record for this name is not the one accepted before, so nothing was sent"
          name_record.AnotherChangeGiven ->
            "the identifier given is for another change, so nothing was sent; look at this one again"
        },
        change_json(change, caution),
      ))
  }
}

/// A saved request, and the web origin's caution when only it vouched.
fn saved_json(
  outcome: String,
  request: SendView,
  caution: Option(Explanation),
) -> Json {
  json.object([
    #("outcome", json.string(outcome)),
    #("request", send_json(request)),
    #("caution", caution_json(caution)),
  ])
}

fn caution_json(caution: Option(Explanation)) -> Json {
  json.nullable(caution, fn(one) { json.string(explain.to_text(one)) })
}

/// A change that the operator has to approve: both records in full, who
/// vouched for each, when the old one was accepted, every cause, and the
/// identifier. Records, hashes, endpoints and identifiers are written by
/// the code that reads them, so nothing in them is as a stranger wrote it.
fn change_json(
  change: name_record.Change,
  caution: Option(Explanation),
) -> Json {
  let pinned = name_record.change_previous(change)
  let found = name_record.change_found(change)
  let causes = name_record.change_causes(change)

  json.object([
    #("id", json.string(name_record.change_id(change))),
    #("name", json.string(name_record.name_to_string(found.name))),
    #(
      "accepted",
      json.object([
        #(
          "record",
          json.string(name_record.encode(name_record.pin_record(pinned))),
        ),
        #(
          "vouched_by",
          json.string(vouched_name(name_record.pin_vouched_by(pinned))),
        ),
        #("at", json.int(name_record.pin_date(pinned).unix_seconds)),
      ]),
    ),
    #(
      "found",
      json.object([
        #("record", json.string(name_record.encode(found.record))),
        #("vouched_by", json.string(vouched_name(found.vouched_by))),
      ]),
    ),
    #("causes", json.array([causes.first, ..causes.rest], cause_json)),
    #("advice", json.string(change_advice)),
    #("caution", caution_json(caution)),
  ])
}

/// What an operator should do before it approves a change.
const change_advice =
  "Confirm this change with the name's owner some other way, such as in person or over a channel you already trust. Only then ask again with the identifier of exactly this change. Whoever controls the name's domain can make such a change, and an old record can be replayed."

/// One reason a change needs approval, with both values.
fn cause_json(cause: name_record.Cause) -> Json {
  // Each cause has its own word, and every one but the move has two values.
  let #(name, values) = case cause {
    name_record.KeyChanged(from:, to:) -> #("key_changed", [
      #("from", intro_key.hash_to_hex(from)),
      #("to", intro_key.hash_to_hex(to)),
    ])

    name_record.MovedToWebOrigin -> #("moved_to_web_origin", [])

    name_record.MailboxChanged(from:, to:) -> #("mailbox_changed", [
      #("from", endpoint.to_string(from)),
      #("to", endpoint.to_string(to)),
    ])

    name_record.QueueChanged(from:, to:) -> #("queue_changed", [
      #("from", id.to_hex(from)),
      #("to", id.to_hex(to)),
    ])
  }

  json.object([
    #("cause", json.string(name)),
    ..list.map(values, fn(value) { #(value.0, json.string(value.1)) })
  ])
}

/// The wire name of who vouched for a record.
fn vouched_name(vouched_by: name_record.VouchedBy) -> String {
  case vouched_by {
    name_record.DnssecVouched -> "dnssec"
    name_record.WebOriginVouched -> "web_origin"
  }
}

/// The JSON of a request this daemon sends. The ticket, the sealed bytes
/// and the description are not in a `SendView`, so they cannot be here.
fn send_json(view: SendView) -> Json {
  json.object([
    #("request", json.string(id.to_hex(view.request))),
    #("name", json.string(name_record.name_to_string(view.name))),
    #("state", json.string(send_state(view.state))),
    #("deadline", json.int(view.deadline.unix_seconds)),
    #("created_at", json.int(view.created_at.unix_seconds)),
    #("record", json.string(name_record.encode(view.record))),
    #("vouched_by", json.string(vouched_name(view.vouched_by))),
    #(
      "trouble",
      json.nullable(view.trouble, fn(trouble) {
        json.string(intro_send.trouble_to_text(trouble))
      }),
    ),
    #(
      "trouble_text",
      json.nullable(view.trouble, fn(trouble) {
        json.string(intro_send.describe_trouble(trouble))
      }),
    ),
    #("contact_name", json.string(view.contact_name)),
    #(
      "contact",
      json.nullable(view.contact, fn(found) { json.string(id.to_hex(found)) }),
    ),
  ])
}

/// The wire name of an outgoing request's state.
fn send_state(state: intro_send.State) -> String {
  case state {
    intro_send.Preparing -> "preparing"
    intro_send.Sealed -> "sealed"
    intro_send.Sending -> "sending"
    intro_send.Delivered -> "delivered"
    intro_send.Connected -> "connected"
    intro_send.Expired -> "expired"
    intro_send.Unconfirmed -> "unconfirmed"
  }
}

/// The wire name of where a name stands.
fn name_status(status: local_api_types.NameStatus) -> String {
  case status {
    local_api_types.Publishing -> "publishing"
    local_api_types.Published -> "published"
    local_api_types.Rotating -> "rotating"
    local_api_types.Removing -> "removing"
  }
}

/// The JSON of a key: its hash and age, and nothing of the key itself.
fn key_json(view: KeyView) -> Json {
  json.object([
    #("hash", json.string(intro_key.hash_to_hex(view.hash))),
    #("created_at", json.int(view.created_at.unix_seconds)),
    #("age_seconds", json.int(view.age_seconds)),
  ])
}

/// The JSON of what the operator publishes for a name.
fn record_json(name: name_record.Name, record: name_record.Record) -> Json {
  json.object([
    #("owner", json.string(name_record.owner_name(name))),
    #("ttl", json.int(limits.name_record_ttl_seconds)),
    #("text", json.string(name_record.encode(record))),
    #("well_known_url", json.string(name_record.well_known_url(name))),
    #("well_known_body", json.string(name_record.encode_well_known(record))),
  ])
}

/// The JSON of an intro request. The stranger's description leaves the
/// daemon here, in the answer to the operator who asked for it, and nowhere
/// else.
fn intro_json(view: IntroView) -> Json {
  let description = fn(bytes) { json.string(encode64(secret.expose(bytes))) }

  json.object([
    #("request", json.string(id.to_hex(view.request))),
    #("name", json.string(name_record.name_to_string(view.name))),
    #("state", json.string(intro_state(view.state))),
    #("deadline", json.int(view.deadline.unix_seconds)),
    #("received_at", json.int(view.received_at.unix_seconds)),
    #(
      "unverified_description_base64",
      json.nullable(view.unverified_description, description),
    ),
    #(
      "contact_description",
      json.nullable(view.contact_description, json.string),
    ),
    #("budget", json.nullable(view.budget, json.int)),
    #(
      "contact",
      json.nullable(view.contact, fn(found) { json.string(id.to_hex(found)) }),
    ),
  ])
}

/// The wire name of a request's state.
fn intro_state(state: intro_request.State) -> String {
  case state {
    intro_request.Pending -> "pending"
    intro_request.Approved -> "approved"
    intro_request.Redeemed -> "redeemed"
    intro_request.Declined -> "declined"
    intro_request.Failed -> "failed"
    intro_request.Expired -> "expired"
  }
}

/// The JSON of the health summary: its fields as strings.
fn health_json(health: Health) -> Json {
  json.object(
    list.map(health.fields, fn(field) { #(field.0, json.string(field.1)) }),
  )
}
