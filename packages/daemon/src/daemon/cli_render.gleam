//// What the `pondline` CLI prints for a successful response.
////
//// Machine-readable output (`--json`) is the response line unchanged and
//// needs no rendering. Human output is built here from the response's
//// `result`, using total decoders: a result that does not have the shape
//// the command expects is an error message, never a crash.
////
//// Output is bytes, not text, because `receive --raw` writes a payload that
//// need not be UTF-8. Anything that is not a payload goes on standard out
//// as text, one record per line, with fields separated by spaces so a shell
//// script can split it.
////
//// ## Flow
////
//// 1. `render` picks the renderer for the action that was run. `invitation`,
////    `ticket`, `code_invite` and `code_outcome` read the results that
////    the runner handles itself.
//// 2. `contacts`, `deliveries`, `audit` and `incidents` print one line for
////    each record, and `health` one for each field.
//// 3. `messages` groups the audit log into an inbox with `conversations`,
////    and `messages_json` gives the same inbox to a program.
//// 4. `name` and `names_held` print published names, with the record to
////    publish, and `intros` and `intro_approval` the requests sent to them.
//// 5. Text from outside is escaped on the way: `printable` and `inline` for
////    a peer's, and `untrusted` for a stranger's, which may be any bytes.

import core/id
import daemon/cli.{
  type Action, type ContactEntry, type Decoding, AcceptInvite, Acknowledge,
  ApproveContact, ApproveIntro, CloseContact, CreateInvite, CreateName,
  DeclineContact, DeclineIntro, DecodeText, KeepEncoded, ListContacts,
  ListIntros, ListSent, MessageStatus, RaiseBudget, Raw, ReceiveMessages,
  RemoveName, RenameContact, RequestIntro, RotateName, SendMessage, ShowAudit,
  ShowHealth, ShowIncidents, ShowMessages, ShowNames,
}
import daemon/local_api_protocol as protocol
import gleam/bit_array
import gleam/dict
import gleam/dynamic.{type Dynamic}
import gleam/dynamic/decode
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string

/// What a command prints: the bytes for standard output and a line for
/// standard error. Standard error carries only what a script must not
/// parse out of the payload stream, such as the id of a raw message.
pub type Rendered {
  Rendered(stdout: BitArray, stderr: String)
}

/// The invitation bytes of a `create invite` result.
///
/// ## Examples
///
/// ```gleam
/// cli_render.invitation(result)
/// // -> Ok(<<...>>)
/// ```
pub fn invitation(result: Dynamic) -> Result(BitArray, String) {
  use text <- result.try(field(result, "invitation", decode.string))

  bit_array.base64_decode(text)
  |> result.replace_error("the daemon sent a malformed invitation")
}

/// The ticket's text of a `create invite --ticket` result (ADR-009).
///
/// ## Examples
///
/// ```gleam
/// cli_render.ticket(result)
/// // -> Ok("pl1...")
/// ```
pub fn ticket(result: Dynamic) -> Result(String, String) {
  field(result, "ticket", decode.string)
}

/// What `invite create --code` got back before it waits: the run to wait
/// for, the code to print, and the slot's expiry by the mailbox's clock.
pub type CodeInvite {
  CodeInvite(run: String, code: String, expires_at: Int)
}

/// How a spoken-code pairing ended, as the daemon reported it (ADR-016).
pub type CodeOutcome {
  /// The hand-off completed; the contact when this side joined.
  CodePaired(contact: option.Option(String))

  /// The code expired with nobody using it.
  CodeNeverClaimed

  /// The exchange stopped before any confirmation verdict, or the run's
  /// guess was refused at the cap.
  CodeStalled

  /// The code did not match, or the exchange was interrupted after the
  /// joiner's confirmation.
  CodeConfirmationFailed
}

/// The run, code and expiry of an `invite create --code` result.
///
/// ## Examples
///
/// ```gleam
/// cli_render.code_invite(result)
/// // -> Ok(CodeInvite(run: "00..", code: "482719-cradle-noble-velvet", expires_at: 1700000600))
/// ```
pub fn code_invite(result: Dynamic) -> Result(CodeInvite, String) {
  use run <- result.try(field(result, "run", decode.string))
  use code <- result.try(field(result, "code", decode.string))
  use expires_at <- result.try(field(result, "expires_at", decode.int))

  Ok(CodeInvite(run:, code:, expires_at:))
}

/// The outcome of a spoken-code run, from an `await_code` or a code
/// `accept` result. An outcome name this build does not know is a malformed
/// result, never a guess.
///
/// ## Examples
///
/// ```gleam
/// cli_render.code_outcome(result)
/// // -> Ok(CodePaired(contact: None))
/// ```
pub fn code_outcome(result: Dynamic) -> Result(CodeOutcome, String) {
  use name <- result.try(field(result, "outcome", decode.string))
  use contact <- result.try(field(
    result,
    "contact",
    decode.optional(decode.string),
  ))

  // The names are the local API's four; anything else is not an answer.
  case name {
    "paired" -> Ok(CodePaired(contact:))
    "never_claimed" -> Ok(CodeNeverClaimed)
    "stalled" -> Ok(CodeStalled)
    "confirmation_failed" -> Ok(CodeConfirmationFailed)
    _ -> Error("the daemon sent a malformed result")
  }
}

/// Renders a result for human reading. `names` are the contacts the daemon
/// lists, which `messages` uses to title each section. `CreateInvite` renders nothing:
/// `cli_run` writes the file and prints the ticket or path itself.
///
/// ## Examples
///
/// ```gleam
/// cli_render.render(Acknowledge(message), result, [])
/// // -> Ok(Rendered(<<"ok\n">>, ""))
/// ```
pub fn render(
  action: Action,
  result: Dynamic,
  names: List(ContactEntry),
) -> Result(Rendered, String) {
  case action {
    // `cli_run` hands out an invitation itself, before rendering.
    CreateInvite(..) -> Ok(Rendered(<<>>, ""))

    AcceptInvite(..) -> contact_line(result)
    ListContacts -> contacts(result)

    ApproveContact(..)
    | DeclineContact(..)
    | CloseContact(..)
    | RaiseBudget(..)
    | RenameContact(..)
    | RemoveName(..)
    | DeclineIntro(..)
    | Acknowledge(..) -> Ok(text("ok"))

    CreateName(..) | RotateName(..) -> name(result)
    ShowNames(..) -> names_held(result)
    ListIntros(..) -> intros(result)
    ApproveIntro(..) -> intro_approval(result)
    RequestIntro(..) -> intro_requested(result)
    ListSent(..) -> intros_sent(result)

    SendMessage(..) -> message_line(result)
    ReceiveMessages(view:, ..) -> deliveries(result, view)
    MessageStatus(..) -> state_line(result)
    ShowAudit(..) -> audit(result)
    ShowMessages(decoding:, ..) -> messages(result, names, decoding)
    ShowIncidents(..) -> incidents(result)
    ShowHealth -> health(result)
  }
}

/// Standard output with one line of text.
fn text(line: String) -> Rendered {
  Rendered(<<line:utf8, "\n">>, "")
}

/// Reads one named field of a result.
fn field(
  result: Dynamic,
  name: String,
  decoder: decode.Decoder(a),
) -> Result(a, String) {
  decode.run(result, decode.field(name, decoder, decode.success))
  |> result.replace_error("the daemon sent a malformed result")
}

/// The `contact` of an accept result.
fn contact_line(result: Dynamic) -> Result(Rendered, String) {
  use contact <- result.try(field(result, "contact", decode.string))
  Ok(text(contact))
}

/// The `message` of a send result.
fn message_line(result: Dynamic) -> Result(Rendered, String) {
  use message <- result.try(field(result, "message", decode.string))
  Ok(text(message))
}

/// The `state` of a status result.
fn state_line(result: Dynamic) -> Result(Rendered, String) {
  use state <- result.try(field(result, "state", decode.string))
  Ok(text(state))
}

/// The contacts as one line each:
/// `<contact> <phase> budget=<used>/<granted> held=<n> <description>`.
/// `trouble=<name>` comes before the description of a contact that has one.
fn contacts(result: Dynamic) -> Result(Rendered, String) {
  let row = {
    use contact <- decode.field("contact", decode.string)
    use phase <- decode.field("phase", decode.string)
    use description <- decode.field("description", decode.string)
    use granted <- decode.field("budget_granted", decode.int)
    use used <- decode.field("budget_used", decode.int)
    use held <- decode.field("held", decode.int)

    // A daemon from before this field was added leaves it out.
    use trouble <- decode.optional_field(
      "trouble",
      None,
      decode.optional(decode.string),
    )

    // Only a contact in trouble has the extra word, so every other line is
    // what it always was.
    let trouble = case trouble {
      Some(name) -> ["trouble=" <> name]
      None -> []
    }

    decode.success(string.join(
      list.flatten([
        [
          contact,
          phase,
          "budget=" <> int.to_string(used) <> "/" <> int.to_string(granted),
          "held=" <> int.to_string(held),
        ],
        trouble,
        [description],
      ]),
      " ",
    ))
  }

  use lines <- result.try(field(result, "contacts", decode.list(row)))
  Ok(lines_of(lines))
}

/// One delivery as the CLI needs it.
type Row {
  Row(
    message: String,
    contact: String,
    content_type: String,
    payload: BitArray,
    received_at: Int,
  )
}

/// Decodes a delivery, turning its base64 payload into bytes.
fn row_decoder() -> decode.Decoder(Row) {
  use message <- decode.field("message", decode.string)
  use contact <- decode.field("contact", decode.string)
  use content_type <- decode.field("content_type", decode.string)
  use payload <- decode.field("payload", decode.string)
  use received_at <- decode.field("received_at", decode.int)

  // The payload crosses the wire as base64, so a bad one is a malformed result and not a crash.
  case bit_array.base64_decode(payload) {
    Ok(payload) ->
      decode.success(Row(
        message:,
        contact:,
        content_type:,
        payload:,
        received_at:,
      ))

    Error(Nil) -> decode.failure(Row("", "", "", <<>>, 0), "base64 payload")
  }
}

/// The deliveries. Encoded, each is a header line
/// `<message> <contact> <content-type> bytes=<n> at=<seconds>` followed by
/// its payload as base64. Raw, the one message's bytes alone go to standard
/// output and its id and contact to standard error, so `ack` can follow.
fn deliveries(
  result: Dynamic,
  view: cli.PayloadView,
) -> Result(Rendered, String) {
  use rows <- result.try(field(result, "deliveries", decode.list(row_decoder())))

  // Raw output carries the one message alone, while the encoded view lists every delivery.
  case view, rows {
    Raw, [row, ..] ->
      Ok(Rendered(
        row.payload,
        "message " <> row.message <> " contact " <> row.contact,
      ))

    Raw, [] -> Ok(Rendered(<<>>, ""))

    _, _ ->
      Ok(
        lines_of(
          list.flat_map(rows, fn(row) {
            [
              string.join(
                [
                  row.message,
                  row.contact,
                  inline(row.content_type),
                  "bytes=" <> int.to_string(bit_array.byte_size(row.payload)),
                  "at=" <> int.to_string(row.received_at),
                ],
                " ",
              ),
              bit_array.base64_encode(row.payload, True),
            ]
          }),
        ),
      )
  }
}

/// The audit log as one line per entry:
/// `<at> <direction> <contact> <message> <content-type> <payload>`, where
/// the payload is its text, quoted, when it is UTF-8 and `base64:` followed
/// by its bytes otherwise.
fn audit(result: Dynamic) -> Result(Rendered, String) {
  let row = {
    use at <- decode.field("at", decode.int)
    use direction <- decode.field("direction", decode.string)
    use contact <- decode.field("contact", decode.string)
    use message <- decode.field("message", decode.string)
    use content_type <- decode.field("content_type", decode.string)
    use payload <- decode.field("payload", decode.string)

    decode.success(string.join(
      [
        int.to_string(at),
        direction,
        contact,
        message,
        inline(content_type),
        show_payload(payload),
      ],
      " ",
    ))
  }

  use lines <- result.try(field(result, "entries", decode.list(row)))
  Ok(lines_of(lines))
}

/// One message of the audit log, with the payload still base64 as the daemon
/// sent it.
type Entry {
  Entry(
    contact: String,
    message: String,
    direction: String,
    at: Int,
    content_type: String,
    payload: String,
  )
}

/// One contact's messages, oldest first, with the name the operator knows the
/// contact by when there is one.
type Conversation {
  Conversation(contact: String, name: Option(String), entries: List(Entry))
}

/// The audit entries of an `audit` result, newest first as the daemon sends
/// them.
fn entries(result: Dynamic) -> Result(List(Entry), String) {
  let row = {
    use at <- decode.field("at", decode.int)
    use direction <- decode.field("direction", decode.string)
    use contact <- decode.field("contact", decode.string)
    use message <- decode.field("message", decode.string)
    use content_type <- decode.field("content_type", decode.string)
    use payload <- decode.field("payload", decode.string)

    decode.success(Entry(
      contact:,
      message:,
      direction:,
      at:,
      content_type:,
      payload:,
    ))
  }

  field(result, "entries", decode.list(row))
}

/// The entries grouped into an inbox: one conversation per contact, the
/// contact with the most recent message first, and each contact's messages
/// oldest first, in the order they were said.
///
/// The daemon answers newest first so that a limit keeps the most recent
/// messages. Taking contacts in the order they first appear therefore sorts
/// them by latest activity, and reversing each contact's own list restores
/// the order of the conversation.
fn conversations(
  all: List(Entry),
  names: List(ContactEntry),
) -> List(Conversation) {
  all
  |> list.map(fn(entry) { entry.contact })
  |> list.unique
  |> list.map(fn(contact) {
    let mine = list.filter(all, fn(entry) { entry.contact == contact })

    Conversation(
      contact:,
      name: name_of(contact, names),
      entries: list.reverse(mine),
    )
  })
}

/// The name the operator gave a contact, if the daemon still lists it.
fn name_of(contact: String, names: List(ContactEntry)) -> Option(String) {
  list.find(names, fn(known) { id.to_hex(known.contact) == contact })
  |> result.map(fn(known) { known.description })
  |> option.from_result
}

/// The audit log as an inbox for a person to read: a section for each
/// contact, then each message as a header, `<UTC time> <-|-> <content type>
/// <message prefix>`, with its payload indented below it. Contacts and
/// messages are separated by a blank line.
///
/// A peer chooses both the payload and the content type, so both are shown
/// with control characters escaped: a raw escape sequence would otherwise
/// reach the operator's terminal. A name is the operator's own and is
/// escaped as well, since it is printed on one line.
fn messages(
  result: Dynamic,
  names: List(ContactEntry),
  decoding: Decoding,
) -> Result(Rendered, String) {
  use all <- result.try(entries(result))

  // A blank element between two sections is the blank line between them.
  let sections =
    conversations(all, names)
    |> list.map(fn(conversation) { conversation_text(conversation, decoding) })

  Ok(lines_of(list.intersperse(sections, "")))
}

/// One contact's section of the inbox.
fn conversation_text(conversation: Conversation, decoding: Decoding) -> String {
  let prefix = string.slice(conversation.contact, 0, 8)

  // A contact with a name is titled by it and its prefix; one the daemon no
  // longer lists is titled by the prefix alone.
  let heading = case conversation.name {
    Some(name) -> inline(name) <> "  (" <> prefix <> ")"
    None -> prefix
  }

  let bodies =
    list.map(conversation.entries, fn(entry) { entry_text(entry, decoding) })

  string.join([heading, ..list.intersperse(bodies, "")], "\n")
}

/// One message: its header line and its payload below it.
fn entry_text(entry: Entry, decoding: Decoding) -> String {
  let header =
    string.join(
      [
        utc_time(entry.at),
        arrow(entry.direction),
        inline(entry.content_type),
        string.slice(entry.message, 0, 8),
      ],
      "  ",
    )

  // Decoding is the only difference between the two views: kept encoded, the
  // payload is the base64 the daemon sent and nothing is interpreted.
  let body = case decoding {
    DecodeText -> message_text(entry.payload)
    KeepEncoded -> "base64:" <> entry.payload
  }

  "  " <> header <> "\n" <> indent_by(body, "    ")
}

/// The same inbox as JSON for a program, as one answer in the usual envelope:
/// `{"contacts": [{"contact", "description", "messages": [...]}]}`.
///
/// A message carries `text` when decoding is on and its payload is UTF-8, and
/// the base64 `payload` otherwise, so a program always gets exactly one of
/// the two. `cli_run` owns the output mode and calls this for `--json`.
///
/// ## Examples
///
/// ```gleam
/// cli_render.messages_json(result, [], cli.DecodeText)
/// // -> Ok("{\"ok\":true,\"result\":{\"contacts\":[]}}")
/// ```
pub fn messages_json(
  result: Dynamic,
  names: List(ContactEntry),
  decoding: Decoding,
) -> Result(String, String) {
  use all <- result.try(entries(result))

  let contacts =
    conversations(all, names)
    |> json.array(fn(conversation) {
      json.object([
        #("contact", json.string(conversation.contact)),
        #("description", json.nullable(conversation.name, json.string)),
        #(
          "messages",
          json.array(conversation.entries, fn(entry) {
            entry_json(entry, decoding)
          }),
        ),
      ])
    })

  Ok(protocol.success_json(json.object([#("contacts", contacts)])))
}

/// One message as a JSON object.
fn entry_json(entry: Entry, decoding: Decoding) -> json.Json {
  let decoded =
    bit_array.base64_decode(entry.payload)
    |> result.try(bit_array.to_string)

  // Exactly one of `text` and `payload` is present.
  let body = case decoding, decoded {
    DecodeText, Ok(text) -> #("text", json.string(text))
    DecodeText, Error(Nil) | KeepEncoded, _ -> #(
      "payload",
      json.string(entry.payload),
    )
  }

  json.object([
    #("message", json.string(entry.message)),
    #("direction", json.string(entry.direction)),
    #("at", json.int(entry.at)),
    #("time", json.string(utc_time(entry.at))),
    #("content_type", json.string(entry.content_type)),
    body,
  ])
}

/// `<-` for a message that arrived and `->` for one that was sent.
fn arrow(direction: String) -> String {
  case direction {
    "inbound" -> "<-"
    "outbound" -> "->"
    other -> inline(other)
  }
}

/// A base64 payload as printable text when it is UTF-8, else as base64.
fn message_text(encoded: String) -> String {
  let decoded =
    bit_array.base64_decode(encoded)
    |> result.try(bit_array.to_string)

  // Text is shown as text, and bytes that are not text as the base64 they
  // arrived in, so nothing is lost and nothing is misread.
  case decoded {
    Ok(text) -> printable(text)
    Error(Nil) -> "base64:" <> encoded
  }
}

/// Every line of `text` behind `margin`.
fn indent_by(text: String, margin: String) -> String {
  string.split(text, "\n")
  |> list.map(fn(line) {
    // A blank line stays empty, so no line ends in trailing spaces.
    case line {
      "" -> ""
      _ -> margin <> line
    }
  })
  |> string.join("\n")
}

/// Whether a newline and a tab stay as they are or are escaped like any other
/// control character.
type Layout {
  /// Multi-line text, where line breaks are the text's own layout.
  KeepLayout

  /// A field on one line, where a line break would start a forged line.
  EscapeLayout
}

/// Multi-line peer text with control characters other than a newline or a tab
/// written as `\xNN`, so it cannot move the cursor or retitle the terminal.
fn printable(text: String) -> String {
  escape_controls(text, KeepLayout)
}

/// A peer's one-line field, such as a content type, with every control
/// character written as `\xNN`, newline and tab included. A newline kept here
/// would let the peer start a line of its own that reads as a header.
fn inline(text: String) -> String {
  escape_controls(text, EscapeLayout)
}

/// Writes controls out as `\xNN` and leaves every other codepoint alone.
fn escape_controls(text: String, layout: Layout) -> String {
  string.to_utf_codepoints(text)
  |> list.map(fn(point) {
    let code = string.utf_codepoint_to_int(point)

    // Layout is the only difference between the two callers: it decides
    // whether a newline or a tab counts as a control to write out.
    let is_layout = case layout {
      KeepLayout -> code == 10 || code == 9
      EscapeLayout -> False
    }

    // Layout stays, and any other control is written out, since a terminal
    // would act on it.
    case is_layout || !is_control(code) {
      True -> string.from_utf_codepoints([point])
      False -> "\\x" <> hex_digits(code, 2)
    }
  })
  |> string.concat
}

/// Whether a codepoint is a C0 control, DEL or a C1 control. The C1 range
/// (0x80 to 0x9f) acts as escape sequences on some terminals.
fn is_control(code: Int) -> Bool {
  code < 32 || code == 127 || { code >= 128 && code <= 159 }
}

/// `value` in lowercase hex, padded with zeros to `width` digits.
fn hex_digits(value: Int, width: Int) -> String {
  string.pad_start(string.lowercase(int.to_base16(value)), width, "0")
}

/// Unix seconds as `YYYY-MM-DD HH:MM:SSZ` in UTC. The calendar part is the
/// civil-from-days algorithm: days are counted from 0000-03-01 so a leap day
/// falls at the end of a year.
fn utc_time(seconds: Int) -> String {
  let seconds = int.max(seconds, 0)
  let days = seconds / 86_400
  let rest = seconds % 86_400

  let z = days + 719_468
  let era = z / 146_097
  let day_of_era = z - era * 146_097
  let year_of_era =
    {
      day_of_era
      - day_of_era
      / 1460
      + day_of_era
      / 36_524
      - day_of_era
      / 146_096
    }
    / 365
  let day_of_year =
    day_of_era - { 365 * year_of_era + year_of_era / 4 - year_of_era / 100 }
  let shifted_month = { 5 * day_of_year + 2 } / 153
  let day = day_of_year - { 153 * shifted_month + 2 } / 5 + 1

  // The year starts in March, so January and February belong to the next
  // calendar year and their shifted months are 10 and 11.
  let month = case shifted_month < 10 {
    True -> shifted_month + 3
    False -> shifted_month - 9
  }

  // January and February fall in the year after the March-based one.
  let year = case month <= 2 {
    True -> year_of_era + era * 400 + 1
    False -> year_of_era + era * 400
  }

  int.to_string(year)
  <> "-"
  <> two_digits(month)
  <> "-"
  <> two_digits(day)
  <> " "
  <> two_digits(rest / 3600)
  <> ":"
  <> two_digits(rest % 3600 / 60)
  <> ":"
  <> two_digits(rest % 60)
  <> "Z"
}

/// A non-negative number below 100 as two digits.
fn two_digits(value: Int) -> String {
  string.pad_start(int.to_string(value), 2, "0")
}

/// The incidents as one line per entry:
/// `<at> <kind> contact=<hex|-> message=<hex|-> attempts=<n|->`. An
/// incident carries no payload, so there is none to show.
fn incidents(result: Dynamic) -> Result(Rendered, String) {
  // An absent identifier or count is `null` on the wire and `-` here.
  let text_or_dash =
    decode.optional(decode.string)
    |> decode.map(option.unwrap(_, "-"))
  let count_or_dash =
    decode.optional(decode.int)
    |> decode.map(fn(count) {
      option.map(count, int.to_string) |> option.unwrap("-")
    })

  let row = {
    use at <- decode.field("at", decode.int)
    use kind <- decode.field("kind", decode.string)
    use contact <- decode.field("contact", text_or_dash)
    use message <- decode.field("message", text_or_dash)
    use attempts <- decode.field("attempts", count_or_dash)

    decode.success(string.join(
      [
        int.to_string(at),
        kind,
        "contact=" <> contact,
        "message=" <> message,
        "attempts=" <> attempts,
      ],
      " ",
    ))
  }

  use lines <- result.try(field(result, "incidents", decode.list(row)))
  Ok(lines_of(lines))
}

/// One published name, as `name create` and `name rotate` print it.
fn name(result: Dynamic) -> Result(Rendered, String) {
  decode.run(result, name_decoder())
  |> result.map(fn(shown) { names_rendered([shown]) })
  |> result.replace_error("the daemon sent a malformed result")
}

/// Every published name asked for, with a blank line between two.
fn names_held(result: Dynamic) -> Result(Rendered, String) {
  use found <- result.map(field(result, "names", decode.list(name_decoder())))

  names_rendered(found)
}

/// Names on standard output. What has to be said about a record that was
/// handed out goes to standard error, once, so it cannot be read as part of
/// the record.
fn names_rendered(shown: List(#(String, Option(String)))) -> Rendered {
  let lines = list.map(shown, fn(one) { one.0 })
  let advice =
    list.filter_map(shown, fn(one) { option.to_result(one.1, Nil) })
    |> list.unique
    |> string.join("\n")

  Rendered(..lines_of(list.intersperse(lines, "")), stderr: advice)
}

/// A published name as `field value` lines. The record's lines come last,
/// and only when there is a record, so a script reads `txt-value` exactly
/// when there is something to publish. Each value is the daemon's own.
/// `name show` also says how what is published compares. The second value
/// is what must be said beside a record.
fn name_decoder() -> decode.Decoder(#(String, Option(String))) {
  let key = {
    use hash <- decode.field("hash", decode.string)
    use age <- decode.field("age_seconds", decode.int)

    decode.success(hash <> " age=" <> int.to_string(age) <> "s")
  }

  let record = {
    use owner <- decode.field("owner", decode.string)
    use ttl <- decode.field("ttl", decode.int)
    use value <- decode.field("text", decode.string)
    use url <- decode.field("well_known_url", decode.string)
    use body <- decode.field("well_known_body", decode.string)

    decode.success([
      "txt-owner " <> owner,
      "txt-ttl " <> int.to_string(ttl),
      "txt-value " <> value,
      "well-known-url " <> url,
      "well-known-body " <> string.trim_end(body),
    ])
  }

  use name <- decode.field("name", decode.string)
  use status <- decode.field("status", decode.string)
  use approval <- decode.field("approval", decode.string)
  use current <- decode.field("key", key)
  use previous <- decode.field("previous_key", decode.optional(key))
  use left <- decode.field("overlap_seconds_left", decode.optional(decode.int))
  use record <- decode.field("record", decode.optional(record))
  use publish_now <- decode.optional_field(
    "publish_now",
    None,
    decode.optional(decode.string),
  )
  use live <- decode.optional_field("live", [], live_decoder())
  use trouble <- decode.optional_field(
    "trouble_text",
    None,
    decode.optional(decode.string),
  )

  // A line whose value is absent is left out.
  let shown = [
    Some("name " <> name),
    Some("status " <> status),
    option.map(trouble, fn(text) { "trouble " <> text }),
    Some("approval " <> approval),
    Some("key " <> current),
    option.map(previous, fn(key) { "previous-key " <> key }),
    option.map(left, fn(seconds) {
      "overlap-left " <> int.to_string(seconds) <> "s"
    }),
  ]

  let lines =
    list.flatten([option.values(shown), live, option.unwrap(record, [])])
    |> string.join("\n")

  decode.success(#(lines, publish_now))
}

/// How a name's published record compares, as lines. Only a signed lookup
/// that found exactly this daemon's record is a match. A result this build
/// does not know is a malformed one, and never a match.
fn live_decoder() -> decode.Decoder(List(String)) {
  use compared <- decode.field("result", decode.string)
  use found <- decode.field("found", decode.optional(decode.string))
  use explanation <- decode.field("explanation", decode.optional(decode.string))

  let details =
    option.values([
      option.map(found, fn(record) { "live-record " <> inline(record) }),
      option.map(explanation, fn(text) {
        "live-reason " <> inline(string.replace(text, "\n", " "))
      }),
    ])

  // Each result is spelled out, so that one cannot be read as another.
  case compared {
    "matches" -> decode.success(["live matches", ..details])
    "differs" ->
      decode.success([
        "live DIFFERS: the published record is not this one",
        ..details
      ])
    "missing" ->
      decode.success([
        "live MISSING: the zone's signed answer has no usable record",
        ..details
      ])
    "unknown" ->
      decode.success([
        "live UNKNOWN: the lookup failed, so this was not checked",
        ..details
      ])
    "not_compared" ->
      decode.success([
        "live not checked: there is no record to publish now",
        ..details
      ])
    _ -> decode.failure([], "a comparison")
  }
}

/// What `intro request` saved. The request's line is on standard output.
/// What happens next, and the web origin's caution, are on standard error.
fn intro_requested(result: Dynamic) -> Result(Rendered, String) {
  use outcome <- result.try(field(result, "outcome", decode.string))
  use line <- result.try(field(result, "request", sent_decoder()))
  use caution <- result.try(field(
    result,
    "caution",
    decode.optional(decode.string),
  ))

  // An outcome this build does not know is a malformed result.
  use next <- result.map(case outcome {
    "saved" ->
      Ok(
        "saved; it is being sent in the background, and pondline intro sent shows how far it got",
      )
    "already_saved" -> Ok("already saved under this key; nothing new was sent")
    _ -> Error("the daemon sent a malformed result")
  })

  let notes = [next, ..option.values([option.map(caution, printable)])]
  Rendered(..text(line), stderr: string.join(notes, "\n"))
}

/// The requests this daemon sent, one to a line.
fn intros_sent(result: Dynamic) -> Result(Rendered, String) {
  use lines <- result.map(field(result, "requests", decode.list(sent_decoder())))

  lines_of(lines)
}

/// One outgoing request as a line:
/// `<request> <state> <name> deadline=<UTC time> vouched=<dnssec|web_origin>
/// contact=<hex|-> called=<quoted> trouble=<quoted|->`. Both texts are
/// quoted by `untrusted`, and every other value has its controls escaped.
fn sent_decoder() -> decode.Decoder(String) {
  use request <- decode.field("request", decode.string)
  use state <- decode.field("state", decode.string)
  use name <- decode.field("name", decode.string)
  use deadline <- decode.field("deadline", decode.int)
  use vouched <- decode.field("vouched_by", decode.string)
  use contact <- decode.field("contact", decode.optional(decode.string))
  use called <- decode.field("contact_name", decode.string)
  use trouble <- decode.field("trouble_text", decode.optional(decode.string))

  let quoted = fn(text: String) { untrusted(<<text:utf8>>) }

  decode.success(string.join(
    [
      inline(request),
      inline(state),
      inline(name),
      "deadline=" <> string.replace(utc_time(deadline), " ", "T"),
      "vouched=" <> inline(vouched),
      "contact=" <> inline(or_dash(contact)),
      "called=" <> quoted(called),
      "trouble=" <> or_dash(option.map(trouble, quoted)),
    ],
    " ",
  ))
}

/// The change that an `approval_needed` response asks about, as text for
/// the operator to compare: both records in full, who vouched for each,
/// when the old one was accepted, every cause, the identifier, and what to
/// do before approving it. Every value has its control characters escaped.
///
/// ## Examples
///
/// ```gleam
/// cli_render.change(line)
/// // -> Ok("name agents@example.com\naccepted 2027-01-15 ...")
/// ```
pub fn change(line: String) -> Result(String, String) {
  let side = {
    use record <- decode.field("record", decode.string)
    use vouched <- decode.field("vouched_by", decode.string)

    decode.success(inline(record) <> " (vouched by " <> inline(vouched) <> ")")
  }

  let cause = {
    use name <- decode.field("cause", decode.string)
    use from <- decode.optional_field("from", "", decode.string)
    use to <- decode.optional_field("to", "", decode.string)

    // Only the move to the web origin has no two values.
    decode.success(case from, to {
      "", "" -> inline(name)
      _, _ -> inline(name) <> " from " <> inline(from) <> " to " <> inline(to)
    })
  }

  let decoder = {
    use name <- decode.field("name", decode.string)
    use accepted <- decode.field("accepted", side)
    use at <- decode.subfield(["accepted", "at"], decode.int)
    use found <- decode.field("found", side)
    use causes <- decode.field("causes", decode.list(cause))
    use id <- decode.field("id", decode.string)
    use advice <- decode.field("advice", decode.string)
    use caution <- decode.field("caution", decode.optional(decode.string))

    let lines =
      list.flatten([
        [
          "name: " <> inline(name),
          "accepted " <> utc_time(at) <> ": " <> accepted,
          "found now: " <> found,
        ],
        list.map(causes, fn(one) { "cause: " <> one }),
        [printable(advice)],
        option.values([option.map(caution, printable)]),
        ["to approve exactly this change: --accept-change " <> inline(id)],
      ])
    decode.success(string.join(lines, "\n"))
  }

  json.parse(line, decode.at(["error", "change"], decoder))
  |> result.replace_error("the daemon sent a malformed response")
}

/// What the CLI shows of an intro request.
type Intro {
  Intro(
    request: String,
    name: String,
    state: String,
    deadline: Int,
    description: Option(BitArray),
    contact_description: Option(String),
    budget: Option(Int),
    contact: Option(String),
  )
}

/// Decodes an intro request. The stranger's description crosses the wire as
/// base64, so a bad one is a malformed result.
fn intro_decoder() -> decode.Decoder(Intro) {
  let bytes = {
    use encoded <- decode.then(decode.string)

    // Anything that is not base64 fails the whole result.
    case bit_array.base64_decode(encoded) {
      Ok(decoded) -> decode.success(decoded)
      Error(Nil) -> decode.failure(<<>>, "base64 bytes")
    }
  }

  use request <- decode.field("request", decode.string)
  use name <- decode.field("name", decode.string)
  use state <- decode.field("state", decode.string)
  use deadline <- decode.field("deadline", decode.int)
  use description <- decode.field(
    "unverified_description_base64",
    decode.optional(bytes),
  )
  use contact_description <- decode.field(
    "contact_description",
    decode.optional(decode.string),
  )
  use budget <- decode.field("budget", decode.optional(decode.int))
  use contact <- decode.field("contact", decode.optional(decode.string))

  decode.success(Intro(
    request:,
    name:,
    state:,
    deadline:,
    description:,
    contact_description:,
    budget:,
    contact:,
  ))
}

/// The intro requests as one line each:
/// `<request> <state> <name> deadline=<UTC time> contact=<hex|-> budget=<n|->
/// called=<quoted|-> unverified=<quoted|->`. The stranger's text is last,
/// so nothing in it can read as another field, and both texts are quoted by
/// `untrusted`.
fn intros(result: Dynamic) -> Result(Rendered, String) {
  use found <- result.map(field(
    result,
    "requests",
    decode.list(intro_decoder()),
  ))

  lines_of(
    list.map(found, fn(one) {
      let called =
        option.map(one.contact_description, fn(called) {
          untrusted(<<called:utf8>>)
        })

      string.join(
        [
          one.request,
          one.state,
          one.name,
          "deadline=" <> string.replace(utc_time(one.deadline), " ", "T"),
          "contact=" <> option.unwrap(one.contact, "-"),
          "budget=" <> or_dash(option.map(one.budget, int.to_string)),
          "called=" <> or_dash(called),
          "unverified=" <> or_dash(option.map(one.description, untrusted)),
        ],
        " ",
      )
    }),
  )
}

/// A value, or `-` for none.
fn or_dash(value: Option(String)) -> String {
  option.unwrap(value, "-")
}

/// What an approval did, and the choices that stand. A repeat says so,
/// because the options just given may not be the ones that stand.
fn intro_approval(result: Dynamic) -> Result(Rendered, String) {
  use outcome <- result.try(field(result, "outcome", decode.string))
  use approved <- result.try(field(result, "request", intro_decoder()))

  let called =
    option.map(approved.contact_description, fn(called) {
      untrusted(<<called:utf8>>)
    })
  let choices =
    "called="
    <> or_dash(called)
    <> " budget="
    <> or_dash(option.map(approved.budget, int.to_string))

  // An outcome this build does not know is a malformed result, not a guess.
  case outcome {
    "approved" -> Ok(text("approved " <> choices))

    "already_approved" ->
      Ok(text(
        "already approved, and the first choices stand: "
        <> choices
        <> " state="
        <> approved.state,
      ))

    _ -> Error("the daemon sent a malformed result")
  }
}

/// A stranger's bytes in double quotes, on one line, so that whoever reads
/// them cannot be misled about where they end or what they hold.
///
/// - A backslash and a double quote are written `\\` and `\"`. Any other
///   backslash is therefore an escape, and only the quote that ends the
///   text is bare.
/// - A byte that is not part of valid UTF-8 is written `\xNN`.
/// - A codepoint that a terminal acts on, or that a reader cannot see, is
///   written `\u{NNNN}` (`is_hidden`).
/// - Everything else is written as it is.
///
/// `inline` and `printable` escape control characters alone. They leave
/// direction marks and invisible characters as they are, take only UTF-8,
/// and do not escape their own backslash.
///
/// ## Examples
///
/// ```gleam
/// assert cli_render.untrusted(<<"hi":utf8, 27, 0xff>>)
///   == "\"hi\\u{001b}\\xff\""
/// ```
pub fn untrusted(bytes: BitArray) -> String {
  "\"" <> string.concat(list.reverse(untrusted_loop(bytes, []))) <> "\""
}

/// Escapes one codepoint, or one byte that is not part of one, at a time,
/// with the pieces so far in reverse.
fn untrusted_loop(bytes: BitArray, done: List(String)) -> List(String) {
  case bytes {
    <<point:utf8_codepoint, rest:bytes>> ->
      untrusted_loop(rest, [untrusted_codepoint(point), ..done])

    <<byte, rest:bytes>> ->
      untrusted_loop(rest, ["\\x" <> hex_digits(byte, 2), ..done])

    _ -> done
  }
}

/// One codepoint of a stranger's text.
fn untrusted_codepoint(point: UtfCodepoint) -> String {
  let code = string.utf_codepoint_to_int(point)

  // The two characters this quoting itself uses come first.
  case code, is_control(code) || is_hidden(code) {
    0x5c, _ -> "\\\\"
    0x22, _ -> "\\\""
    _, True -> "\\u{" <> hex_digits(code, 4) <> "}"
    _, False -> string.from_utf_codepoints([point])
  }
}

/// Whether a codepoint changes how the text around it is drawn, or draws
/// nothing a reader can see: direction marks, overrides and isolates,
/// joiners and other zero-width characters, variation selectors and tags,
/// fillers, line and paragraph separators, spaces other than the ordinary
/// one, and private-use and unassigned-by-design codepoints. Combining
/// marks are not here, because ordinary text in many scripts needs them.
fn is_hidden(code: Int) -> Bool {
  list.any(hidden_ranges, fn(range) { code >= range.0 && code <= range.1 })
}

/// The codepoints `is_hidden` is about, as inclusive ranges in order.
const hidden_ranges = [
  #(0xa0, 0xa0),
  #(0xad, 0xad),
  #(0x34f, 0x34f),
  #(0x61c, 0x61c),
  #(0x115f, 0x1160),
  #(0x1680, 0x1680),
  #(0x17b4, 0x17b5),
  #(0x180b, 0x180f),
  #(0x2000, 0x200f),
  #(0x2028, 0x202f),
  #(0x205f, 0x206f),
  #(0x2800, 0x2800),
  #(0x3000, 0x3000),
  #(0x3164, 0x3164),
  #(0xe000, 0xf8ff),
  #(0xfdd0, 0xfdef),
  #(0xfe00, 0xfe0f),
  #(0xfeff, 0xfeff),
  #(0xffa0, 0xffa0),
  #(0xfff0, 0xfffb),
  #(0xfffe, 0xffff),
  #(0x1bca0, 0x1bca3),
  #(0x1d173, 0x1d17a),
  #(0xe0000, 0x10ffff),
]

/// A base64 payload as quoted text when it is UTF-8, else as base64.
fn show_payload(encoded: String) -> String {
  let decoded =
    bit_array.base64_decode(encoded)
    |> result.try(bit_array.to_string)

  // The audit log shows text when the payload is UTF-8 and base64 when it is not.
  case decoded {
    Ok(text) -> string.inspect(text)
    Error(Nil) -> "base64:" <> encoded
  }
}

/// The health fields as `name=value` lines.
fn health(result: Dynamic) -> Result(Rendered, String) {
  use fields <- result.try(
    decode.run(result, decode.dict(decode.string, decode.string))
    |> result.replace_error("the daemon sent a malformed result"),
  )

  let lines =
    fields
    |> dict.to_list
    |> list.map(fn(pair) { pair.0 <> "=" <> pair.1 })
    |> list.sort(string.compare)

  Ok(lines_of(lines))
}

/// Lines of text as standard output, each ending in a newline.
fn lines_of(lines: List(String)) -> Rendered {
  case lines {
    [] -> Rendered(<<>>, "")
    _ -> text(string.join(lines, "\n"))
  }
}
