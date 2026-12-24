//// Shared fixtures for the runtime tests: an in-process mailbox node with
//// its HTTP server on an ephemeral port, daemons on throwaway state
//// directories, and a bounded wait built on `weft/poll`.

import core/capability
import core/crypto/suite.{type Suite, Suite}
import core/endpoint
import core/envelope
import core/id
import core/mailbox/protocol
import core/route
import core/time.{Instant}
import daemon/api
import daemon/config.{type Config}
import daemon/mailbox_client
import daemon/node
import daemon/transport
import gleam/bit_array
import gleam/dynamic/decode
import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/string
import mailbox/http as mailbox_http
import mailbox/mail as mailbox_mail
import mailbox/node as mailbox_node
import mailbox/service
import mailbox/store as mailbox_store
import primitives
import primitives/suite as primitive_suite
import simplifile
import sqlight
import weft/poll
import weft/timer

/// A running mailbox and what a daemon needs to use it.
pub type Mailbox {
  Mailbox(
    /// The port its HTTP server is bound to.
    port: Int,
    /// A file holding its provisioning capability.
    provisioning_file: String,
    /// The node, for tests that talk to it directly.
    node: mailbox_node.Node,
    /// The HTTP listener, for tests that take the mailbox off the network
    /// and bring it back on the same port.
    server: mailbox_http.Server,
    /// The mailbox's database file, for tests that play a mailbox damaging
    /// what it already stored.
    path: String,
  )
}

/// A path under `build/` that no other test uses.
pub fn fresh(prefix: String) -> String {
  "build/daemon_test_"
  <> prefix
  <> "_"
  <> int.to_string(int.random(1_000_000_000))
}

/// Starts a mailbox with a large provisioning allowance.
pub fn start_mailbox() -> Mailbox {
  start_mailbox_on(config.system_clock())
}

/// Starts a mailbox with a large provisioning allowance that reads `clock`,
/// for tests that set the mailbox's clock apart from a daemon's.
pub fn start_mailbox_on(clock: fn() -> time.Instant) -> Mailbox {
  start_mailbox_with(clock, None)
}

/// Starts a mailbox whose node routes its calls through `interceptor`.
pub fn start_mailbox_with(
  clock: fn() -> time.Instant,
  interceptor: Option(mailbox_mail.Interceptor),
) -> Mailbox {
  let path = fresh("mailbox") <> ".db"
  let assert Ok(db) = mailbox_store.open(path)
  let assert Ok(provision) =
    service.create_grant(db, 1000, primitives.random_bytes)
  let assert Ok(Nil) = mailbox_store.close(db)

  let file = fresh("provision") <> ".cap"
  let assert Ok(Nil) = simplifile.write_bits(file, capability.expose(provision))

  let assert Ok(#(_, running)) =
    mailbox_node.start(mailbox_node.Config(
      path:,
      sweep_period_ms: 60_000,
      clock:,
      names: mailbox_node.new_names(),
      timer: timer.WallClock,
      interceptor:,
      store_faults: None,
      random: None,
    ))
  let assert Ok(server) =
    mailbox_http.start(
      running,
      mailbox_http.Config(interface: "127.0.0.1", port: 0),
    )

  Mailbox(
    port: server.port,
    provisioning_file: file,
    node: running,
    server:,
    path:,
  )
}

/// The provisioning capability in a file a mailbox issued.
pub fn read_provision(
  path: String,
) -> Result(capability.Capability(capability.Provision), Nil) {
  let assert Ok(bytes) = simplifile.read_bits(path)
  capability.from_bytes(bytes)
}

/// A configuration for a daemon on `directory` that uses `mailbox` over
/// loopback.
pub fn daemon_config(mailbox: Mailbox, directory: String) -> Config {
  let assert Ok(port) = endpoint.port(mailbox.port)

  config.new(
    directory,
    config.Mailbox(
      endpoint: endpoint.Loopback(port),
      provisioning_file: mailbox.provisioning_file,
    ),
    endpoint.TorOrLoopback,
  )
}

/// Starts a daemon on a fresh directory.
pub fn start_daemon(mailbox: Mailbox) -> #(api.Daemon, Config) {
  let settings = daemon_config(mailbox, fresh("state"))
  let assert Ok(daemon) = node.start(settings)

  #(daemon, settings)
}

/// Polls `check` every 50 ms until it returns `Some`, and panics after
/// `timeout_ms`. The panic is the test failing.
pub fn eventually(timeout_ms: Int, check: fn() -> Option(a)) -> a {
  let waited =
    poll.until(within: timeout_ms, every: 50, attempt: fn() {
      case check() {
        Some(value) -> poll.Done(value)
        None -> poll.Retry
      }
    })

  case waited {
    poll.Answered(value:) -> value
    poll.Failed(error: Nil) -> panic as "the probe cannot succeed"
    poll.Expired -> panic as "the condition did not become true in time"
  }
}

/// `Some(Nil)` when `condition` holds, for `eventually`.
pub fn when(condition: Bool) -> Option(Nil) {
  case condition {
    True -> Some(Nil)
    False -> None
  }
}

/// The current instant, from the same clock the daemons use.
pub fn now() -> time.Instant {
  let clock = config.system_clock()
  let Instant(seconds) = clock()
  Instant(seconds)
}

/// Takes the mailbox off the network: its HTTP listener dies and its port
/// refuses connections. The node and its store are untouched.
pub fn stop_listener(mailbox: Mailbox) -> Nil {
  let supervisor = mailbox.server.supervisor.pid

  // The listener's supervisor is linked to the test process, and killing it
  // would otherwise take the test down with it.
  process.unlink(supervisor)
  process.kill(supervisor)

  // The port is free once the listener's socket is closed.
  let gone =
    poll.until(within: 5000, every: 20, attempt: fn() {
      case process.is_alive(supervisor) {
        True -> poll.Retry
        False -> poll.Done(Nil)
      }
    })

  let assert poll.Answered(Nil) = gone as "the listener stops"
  Nil
}

/// Brings a stopped mailbox back on the port it had.
pub fn restart_listener(mailbox: Mailbox) -> Mailbox {
  let assert Ok(server) =
    mailbox_http.start(
      mailbox.node,
      mailbox_http.Config(interface: "127.0.0.1", port: mailbox.port),
    )
    as "the port is free again"

  Mailbox(..mailbox, server:)
}

/// Takes the daemon database's write lock from outside, as a stuck backup
/// tool would, so the daemon's next commit cannot get in.
pub fn hold_database(directory: String) -> sqlight.Connection {
  let assert Ok(connection) = sqlight.open(directory <> "/daemon.db")
  let assert Ok(Nil) = sqlight.exec("PRAGMA busy_timeout=5000", connection)
  let assert Ok(Nil) = sqlight.exec("BEGIN IMMEDIATE", connection)

  connection
}

/// Lets a held database go.
pub fn release_database(connection: sqlight.Connection) -> Nil {
  let assert Ok(Nil) = sqlight.exec("ROLLBACK", connection)
  let assert Ok(Nil) = sqlight.close(connection)

  Nil
}

/// A dialer that reaches loopback only, for tests that talk to the mailbox
/// themselves.
pub fn loopback_dialer() -> transport.Dialer {
  transport.new_dialer(endpoint.TorOrLoopback, fn(_, _, _, _) {
    Error(transport.ConnectFailed)
  })
}

/// The envelopes the mailbox holds for an inbox right now, without waiting.
pub fn stored_in(inbox: route.Inbox) -> List(envelope.StoredEnvelope) {
  let request =
    protocol.Fetch(
      queue: inbox.queue,
      read: inbox.read,
      wait_seconds: 0,
      max_envelopes: 16,
    )

  let assert Ok(protocol.Batch(envelopes:)) =
    mailbox_client.call(
      loopback_dialer(),
      inbox.endpoint,
      "test",
      request,
      5000,
    )

  envelopes
}

/// Flips one byte inside an envelope the mailbox stored, behind its back, as
/// a mailbox whose disk or operator damaged it after answering `Appended`
/// would. Byte 20 is inside the ratchet message, past the length prefix and
/// the frame tag, so the copy can no longer be decrypted.
pub fn corrupt_stored(
  mailbox: Mailbox,
  queue: id.Id(id.Queue),
  envelope: id.Id(id.Envelope),
) -> Nil {
  let connection = mailbox_database(mailbox)
  let assert Ok([stored]) =
    sqlight.query(
      "SELECT ciphertext FROM envelopes WHERE queue_id = ? AND envelope_id = ?",
      on: connection,
      with: [
        sqlight.blob(id.to_bytes(queue)),
        sqlight.blob(id.to_bytes(envelope)),
      ],
      expecting: decode.field(0, decode.bit_array, decode.success),
    )
  let assert <<before:bytes-size(20), byte, after:bytes>> = stored
  let flipped = <<
    before:bits,
    { int.bitwise_exclusive_or(byte, 0xFF) },
    after:bits,
  >>
  let assert Ok(_) =
    sqlight.query(
      "UPDATE envelopes SET ciphertext = ? WHERE queue_id = ? AND envelope_id = ?",
      on: connection,
      with: [
        sqlight.blob(flipped),
        sqlight.blob(id.to_bytes(queue)),
        sqlight.blob(id.to_bytes(envelope)),
      ],
      expecting: decode.success(Nil),
    )
  let assert Ok(Nil) = sqlight.close(connection)

  Nil
}

/// Deletes an envelope the mailbox stored, behind its back and leaving no
/// tombstone, as a mailbox that lost it after answering `Appended` would.
pub fn lose_stored(
  mailbox: Mailbox,
  queue: id.Id(id.Queue),
  envelope: id.Id(id.Envelope),
) -> Nil {
  let connection = mailbox_database(mailbox)
  let assert Ok(_) =
    sqlight.query(
      "DELETE FROM envelopes WHERE queue_id = ? AND envelope_id = ?",
      on: connection,
      with: [
        sqlight.blob(id.to_bytes(queue)),
        sqlight.blob(id.to_bytes(envelope)),
      ],
      expecting: decode.success(Nil),
    )
  let assert Ok(Nil) = sqlight.close(connection)

  Nil
}

/// One stored envelope row, copied whole, as a backup of the mailbox's
/// database holds it.
pub type BackedUp {
  BackedUp(
    seq: Int,
    queue: BitArray,
    envelope: BitArray,
    digest: BitArray,
    deadline: Int,
    size: Int,
    ciphertext: BitArray,
  )
}

/// Copies every envelope the mailbox stores for `queue`, as a backup taken
/// at this moment would hold them.
pub fn back_up_queue(
  mailbox: Mailbox,
  queue: id.Id(id.Queue),
) -> List(BackedUp) {
  let connection = mailbox_database(mailbox)
  let assert Ok(rows) =
    sqlight.query(
      "SELECT seq, queue_id, envelope_id, digest, deadline, size, ciphertext
       FROM envelopes WHERE queue_id = ? ORDER BY seq",
      on: connection,
      with: [sqlight.blob(id.to_bytes(queue))],
      expecting: {
        use seq <- decode.field(0, decode.int)
        use queue <- decode.field(1, decode.bit_array)
        use envelope <- decode.field(2, decode.bit_array)
        use digest <- decode.field(3, decode.bit_array)
        use deadline <- decode.field(4, decode.int)
        use size <- decode.field(5, decode.int)
        use ciphertext <- decode.field(6, decode.bit_array)
        decode.success(BackedUp(
          seq:,
          queue:,
          envelope:,
          digest:,
          deadline:,
          size:,
          ciphertext:,
        ))
      },
    )
  let assert Ok(Nil) = sqlight.close(connection)

  rows
}

/// Puts backed-up envelopes the mailbox has since acknowledged back where
/// they were, as restoring the mailbox from that backup would: the same
/// row under its old `seq` (so at the head of its queue), its tombstone
/// gone, and its bytes counted against the queue again.
pub fn restore_backup(mailbox: Mailbox, rows: List(BackedUp)) -> Nil {
  let connection = mailbox_database(mailbox)
  let assert Ok(Nil) = sqlight.exec("BEGIN IMMEDIATE", connection)

  list.each(rows, fn(row) {
    let key = [sqlight.blob(row.queue), sqlight.blob(row.envelope)]
    let assert Ok(_) =
      sqlight.query(
        "DELETE FROM tombstones WHERE queue_id = ? AND envelope_id = ?",
        on: connection,
        with: key,
        expecting: decode.success(Nil),
      )
    let assert Ok(_) =
      sqlight.query(
        "INSERT INTO envelopes
           (seq, queue_id, envelope_id, digest, deadline, size, ciphertext)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        on: connection,
        with: [
          sqlight.int(row.seq),
          sqlight.blob(row.queue),
          sqlight.blob(row.envelope),
          sqlight.blob(row.digest),
          sqlight.int(row.deadline),
          sqlight.int(row.size),
          sqlight.blob(row.ciphertext),
        ],
        expecting: decode.success(Nil),
      )
    let assert Ok(_) =
      sqlight.query(
        "UPDATE queues SET bytes_used = bytes_used + ? WHERE queue_id = ?",
        on: connection,
        with: [sqlight.int(row.size), sqlight.blob(row.queue)],
        expecting: decode.success(Nil),
      )
    Nil
  })

  let assert Ok(Nil) = sqlight.exec("COMMIT", connection)
  let assert Ok(Nil) = sqlight.close(connection)

  Nil
}

/// Deletes every tombstone of `queue`, as the sweep does once their
/// retention deadline passes, so the mailbox no longer remembers the
/// envelopes it acknowledged there.
pub fn sweep_tombstones(mailbox: Mailbox, queue: id.Id(id.Queue)) -> Nil {
  let connection = mailbox_database(mailbox)
  let assert Ok(_) =
    sqlight.query(
      "DELETE FROM tombstones WHERE queue_id = ?",
      on: connection,
      with: [sqlight.blob(id.to_bytes(queue))],
      expecting: decode.success(Nil),
    )
  let assert Ok(Nil) = sqlight.close(connection)

  Nil
}

/// A second connection to a running mailbox's database. The mailbox's own
/// connection holds no long transaction, so a short write here gets in.
fn mailbox_database(mailbox: Mailbox) -> sqlight.Connection {
  let assert Ok(connection) = sqlight.open(mailbox.path)
  let assert Ok(Nil) = sqlight.exec("PRAGMA busy_timeout=5000", connection)
  connection
}

/// A clock for a daemon's `Config.clock` that runs on the wall clock plus a
/// shift the test sets with `shift_clock`, so a test can let a window of
/// seconds pass at once. `name` keeps one test's shift from another's.
pub fn shiftable_clock(name: String) -> fn() -> time.Instant {
  let wall = config.system_clock()

  fn() {
    let Instant(seconds) = wall()
    Instant(seconds + clock_shift(name))
  }
}

/// A clock that stands at the seconds last given to `shift_clock` under
/// `name`, for a test that needs every edge to be exact.
pub fn fixed_clock(name: String) -> fn() -> time.Instant {
  fn() { Instant(clock_shift(name)) }
}

/// An inbox of no daemon, for tests that need capabilities.
pub fn test_inbox() -> Result(route.Inbox, Nil) {
  let assert Ok(port) = endpoint.port(7000)
  route.new_inbox(primitive_suite.suite(), endpoint.Loopback(port))
}

/// Moves a `shiftable_clock` to `seconds` ahead of the wall clock.
@external(erlang, "daemon_test_ffi", "set_clock_shift")
pub fn shift_clock(name: String, seconds: Int) -> Nil

@external(erlang, "daemon_test_ffi", "clock_shift")
fn clock_shift(name: String) -> Int

/// An environment variable, if set.
@external(erlang, "daemon_test_ffi", "env")
pub fn env(name: String) -> Result(String, Nil)

/// Starts collecting everything written to standard error.
@external(erlang, "daemon_test_ffi", "capture_start")
pub fn capture_start() -> Nil

/// Stops collecting and returns what was written since `capture_start`.
@external(erlang, "daemon_test_ffi", "capture_stop")
pub fn capture_stop() -> BitArray

/// What has been captured so far, without stopping the capture.
@external(erlang, "daemon_test_ffi", "capture_peek")
pub fn capture_peek() -> BitArray

/// Captured bytes as text, with the spaces and newlines a pretty printer
/// puts inside a long byte list removed, so `spellings` find a value
/// however OTP's formatter wrapped it.
pub fn flatten(captured: BitArray) -> String {
  let text = case bit_array.to_string(captured) {
    Ok(text) -> text
    Error(Nil) -> ""
  }

  text
  |> string.replace(" ", "")
  |> string.replace("\n", "")
}

/// Every way a crash report could spell `bytes`: as text, as Erlang's
/// decimal byte list, and as lowercase hex.
pub fn spellings(bytes: BitArray) -> List(String) {
  let decimal =
    byte_list(bytes)
    |> list.map(int.to_string)
    |> string.join(",")
  let text = case bit_array.to_string(bytes) {
    Ok(text) -> [text]
    Error(Nil) -> []
  }

  [decimal, string.lowercase(bit_array.base16_encode(bytes)), ..text]
}

fn byte_list(bytes: BitArray) -> List(Int) {
  case bytes {
    <<byte, rest:bytes>> -> [byte, ..byte_list(rest)]
    _ -> []
  }
}

/// The real suite, except that sealing a plaintext that holds `marker`
/// raises from OpenSSL with a key one byte short, so the exception's stack
/// frame carries the key and the plaintext as arguments.
pub fn crashing_suite(marker: BitArray) -> Suite {
  let real = primitive_suite.suite()
  Suite(..real, aead_seal: fn(key, nonce, aad, plaintext) {
    seal_or_crash(key, nonce, aad, plaintext, marker)
  })
}

@external(erlang, "daemon_test_ffi", "seal_or_crash")
fn seal_or_crash(
  key: BitArray,
  nonce: BitArray,
  aad: BitArray,
  plaintext: BitArray,
  marker: BitArray,
) -> Result(BitArray, Nil)

/// The key `crashing_suite` handed OpenSSL when it crashed.
@external(erlang, "daemon_test_ffi", "sealing_key")
pub fn sealing_key() -> BitArray

/// Arms one crash for `role`: the next `crash_if_armed(role)` raises from a
/// BIF with `secret` as an argument and disarms it.
@external(erlang, "daemon_test_ffi", "arm_crash")
pub fn arm_crash(role: String, secret: BitArray) -> Nil

/// Raises if a crash is armed for `role`, in the calling process.
@external(erlang, "daemon_test_ffi", "crash_if_armed")
pub fn crash_if_armed(role: String) -> Nil

/// Whether a crash armed for `role` has not happened yet.
@external(erlang, "daemon_test_ffi", "is_armed")
pub fn is_armed(role: String) -> Bool

/// How many messages wait in a process's mailbox.
@external(erlang, "daemon_test_ffi", "queue_length")
pub fn queue_length(pid: process.Pid) -> Int
