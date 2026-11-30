//// Chain assembly: the recorded conversations with two real resolvers,
//// replayed to chains that verify, and every way a hostile resolver can
//// try to mislead the client or keep it asking.
////
//// Each hostile test asserts the exact questions that were asked, because
//// the number of queries is what a resolver would be trying to raise.

import core/dns/assembly.{
  ChainTooLarge, NoRecords, ResponseRefused, SignerNotAllowed, SignersDisagree,
  Stop, TooManyZones, Unsigned,
}
import core/dns/message.{
  type Question, Delegation, Question, ServerAnswered, Text, ZoneKeys,
}
import core/dns/support
import core/dnssec/anchors
import core/dnssec/chain
import core/dnssec/support as dnssec
import core/dnssec/wire.{type Record}
import core/limits
import gleam/bit_array
import gleam/list
import gleam/result
import gleam/string

// --------------------------------------------------------------- recordings

/// Replays a recording that starts at `owner`. Each query made must be the
/// recorded one, byte for byte, and the result is the assembled chain.
fn replay(owner: String, exchanges: List(support.Exchange)) -> BitArray {
  let assert [first, ..] = exchanges
  let id = support.id(support.id_of(first.query))

  replay_from(assembly.start(support.name(owner), id), exchanges)
}

fn replay_from(
  step: assembly.Step,
  exchanges: List(support.Exchange),
) -> BitArray {
  case step, exchanges {
    assembly.Ask(assembly:, query:), [exchange, ..rest] -> {
      assert query == exchange.query

      let next = case rest {
        [following, ..] -> support.id_of(following.query)
        [] -> 0
      }
      let assert Ok(step) =
        assembly.feed(assembly, exchange.response, support.id(next))
      replay_from(step, rest)
    }
    assembly.Assembled(chain:), [] -> chain
    assembly.Assembled(_), [_, ..] -> panic as "the chain ended early"
    assembly.Ask(..), [] -> panic as "the recording ended early"
  }
}

fn check_recording(file: String, owner: String) -> Nil {
  let recording = support.recording(file)
  let bytes = replay(owner, recording.exchanges)

  assert list.length(recording.exchanges) == 6
  let assert Ok([_, ..]) =
    chain.verify(
      dnssec.verifier(),
      anchors.root(),
      bytes,
      owner,
      recording.captured,
    )
  Nil
}

pub fn the_rsa_recording_assembles_and_verifies_test() {
  check_recording("torproject_org_rsa.dns", "_dmarc.torproject.org")
}

pub fn the_ecdsa_recording_assembles_and_verifies_test() {
  check_recording("cloudflare_com_ecdsa.dns", "_dmarc.cloudflare.com")
}

/// This one is from the second default resolver, 9.9.9.9.
pub fn the_mixed_recording_assembles_and_verifies_test() {
  check_recording("ietf_org_mixed.dns", "_dmarc.ietf.org")
}

/// The recorded Ed25519 zone has no TXT RRset, so this conversation starts
/// with an invented one that claims the zone as its signer. The rest is
/// the recording, and the zone's keys verify from it.
pub fn the_ed25519_zone_recording_assembles_and_verifies_test() {
  let recording = support.recording("ed25519_nl_zone.dns")
  let owner = "_pondline.ed25519.nl"
  let assert [first, ..] = recording.exchanges
  let invented =
    support.Exchange(
      asked: "TXT",
      query: message.encode_query(
        Question(support.name(owner), Text),
        support.id(1),
      ),
      response: support.write(
        support.reply(Question(support.name(owner), Text), 1, [
          support.txt(owner, "x"),
          support.rrsig(owner, 16, "ed25519.nl"),
        ]),
      ),
    )
  let bytes =
    replay(owner, [invented, first, ..list.drop(recording.exchanges, 1)])

  let assert Ok([_, ..]) =
    chain.zone_key_tags(
      dnssec.verifier(),
      anchors.root(),
      bytes,
      "ed25519.nl",
      recording.captured,
    )
}

// ------------------------------------------------------- scripted resolvers

/// How a conversation with a scripted resolver ended, and every question
/// it was asked, in order.
type Transcript {
  Transcript(
    outcome: Result(BitArray, assembly.Stop),
    asked: List(#(message.Kind, String)),
  )
}

/// Runs a conversation to its end. `answer` gives the resolver's response
/// to the question with this id.
fn converse(
  owner: String,
  answer: fn(Question, Int) -> BitArray,
) -> Transcript {
  converse_from(assembly.start(support.name(owner), support.id(1)), answer, [])
}

fn converse_from(
  step: assembly.Step,
  answer: fn(Question, Int) -> BitArray,
  asked: List(#(message.Kind, String)),
) -> Transcript {
  case step {
    assembly.Assembled(chain:) ->
      Transcript(outcome: Ok(chain), asked: list.reverse(asked))
    assembly.Ask(assembly:, query:) -> {
      let question = question_of(query)
      let id = support.id_of(query)
      let asked = [#(question.kind, text_of(question.name)), ..asked]

      // A bound well above the limit turns a runaway into a failed test.
      assert list.length(asked) < 300

      case assembly.feed(assembly, answer(question, id), support.id(id + 1)) {
        Ok(step) -> converse_from(step, answer, asked)
        Error(stop) ->
          Transcript(outcome: Error(stop), asked: list.reverse(asked))
      }
    }
  }
}

/// The question a query asks, read back from its bytes.
fn question_of(query: BitArray) -> Question {
  let assert <<_:bytes-size(12), rest:bytes>> = query
  let #(labels, rest) = labels_of(rest)
  let assert Ok(name) = wire.from_labels(labels)
  let assert <<kind:size(16), _:bytes>> = rest
  case kind {
    16 -> Question(name, Text)
    48 -> Question(name, ZoneKeys)
    43 -> Question(name, Delegation)
    _ -> panic as "a query asks for one of three types"
  }
}

fn labels_of(bytes: BitArray) -> #(List(BitArray), BitArray) {
  case bytes {
    <<0, rest:bytes>> -> #([], rest)
    <<length, label:bytes-size(length), rest:bytes>> -> {
      let #(labels, rest) = labels_of(rest)
      #([label, ..labels], rest)
    }
    _ -> panic as "a query's name is whole"
  }
}

fn text_of(name: wire.Name) -> String {
  let labels =
    list.map(wire.name_labels(name), fn(label) {
      let assert Ok(text) = bit_array.to_string(label)
      text
    })

  string.join(labels, ".") <> "."
}

/// Every name above `text`, nearest first, ending with the root.
fn parent_of(text: String) -> String {
  case string.split_once(text, ".") {
    Ok(#(_, "")) | Error(Nil) -> "."
    Ok(#(_, rest)) -> rest
  }
}

/// A resolver that answers with one record of the right type and one
/// RRSIG whose signer `signer` chooses.
fn signing(signer: fn(Question) -> String) -> fn(Question, Int) -> BitArray {
  fn(question: Question, id) {
    support.write(support.reply(
      question,
      id,
      signed(question, [signer(question)]),
    ))
  }
}

/// The data a question asks for, with one RRSIG for each signer.
fn signed(question: Question, signers: List(String)) -> List(Record) {
  let owner = text_of(question.name)
  let data = case question.kind {
    Text -> support.txt(owner, "x")
    ZoneKeys -> support.dnskey(owner)
    Delegation -> support.ds(owner)
  }

  [
    data,
    ..list.map(signers, support.rrsig(owner, support.type_of(question.kind), _))
  ]
}

/// The signers an honest tree with these zones would name.
fn honest(question: Question, zone: String) -> String {
  let name = text_of(question.name)
  case question.kind {
    Text -> zone
    ZoneKeys -> name
    Delegation -> parent_of(name)
  }
}

const owner = "agents.user._pondline.example.com"

/// The zone cut in which the shape tests put the owner.
fn example(question: Question) -> String {
  honest(question, "example.com.")
}

// ---------------------------------------------------------- the normal walk

pub fn the_walk_asks_for_keys_and_delegations_up_to_the_root_test() {
  let Transcript(outcome:, asked:) = converse(owner, signing(example))

  assert asked
    == [
      #(Text, owner <> "."),
      #(ZoneKeys, "example.com."),
      #(Delegation, "example.com."),
      #(ZoneKeys, "com."),
      #(Delegation, "com."),
      #(ZoneKeys, "."),
    ]

  // The chain holds every record once, and nothing else.
  let assert Ok(bytes) = outcome
  let assert Ok(records) = wire.decode(bytes)
  assert list.length(records) == 12
}

/// An answer signed by its own name is at the apex of its own zone, which
/// is a place a name can be.
pub fn an_owner_may_be_its_own_zone_test() {
  let Transcript(outcome:, asked:) =
    converse("a.com", signing(honest(_, "a.com.")))

  assert list.map(asked, fn(entry) { entry.1 })
    == ["a.com.", "a.com.", "a.com.", "com.", "com.", "."]
  let assert Ok(_) = outcome
}

/// A zone may skip labels: its parent zone need not be one label up.
pub fn a_zone_cut_may_skip_labels_test() {
  let Transcript(outcome:, asked:) =
    converse(
      owner,
      signing(fn(question) {
        case question.kind {
          Text -> "_pondline.example.com."
          ZoneKeys -> text_of(question.name)
          Delegation -> "."
        }
      }),
    )

  assert asked
    == [
      #(Text, owner <> "."),
      #(ZoneKeys, "_pondline.example.com."),
      #(Delegation, "_pondline.example.com."),
      #(ZoneKeys, "."),
    ]
  let assert Ok(_) = outcome
}

/// A signer in another case chooses the same zone, and the query that
/// follows is in our own spelling, so no byte a resolver chose is sent.
pub fn queries_use_our_own_spelling_test() {
  let Transcript(outcome:, asked:) =
    converse(
      owner,
      signing(fn(question) { string.uppercase(example(question)) }),
    )

  assert list.drop(asked, 1)
    == [
      #(ZoneKeys, "example.com."),
      #(Delegation, "example.com."),
      #(ZoneKeys, "com."),
      #(Delegation, "com."),
      #(ZoneKeys, "."),
    ]
  let assert Ok(_) = outcome
}

/// Each query is under the id that was given for it, and an answer under
/// the previous query's id is refused.
pub fn each_query_has_its_own_id_test() {
  let assert assembly.Ask(assembly: first, query:) =
    assembly.start(support.name(owner), support.id(0x1111))
  assert support.id_of(query) == 0x1111

  let answer = signing(example)
  let response = answer(question_of(query), 0x1111)
  let assert Ok(assembly.Ask(assembly: second, query:)) =
    assembly.feed(first, response, support.id(0x2222))
  assert support.id_of(query) == 0x2222

  let stale = answer(question_of(query), 0x1111)
  assert assembly.feed(second, stale, support.id(0x3333))
    == Error(Stop(ZoneKeys, ResponseRefused(message.WrongId)))
}

// -------------------------------------------------------- hostile resolvers

/// Runs the honest walk, with the answer to one question replaced, and
/// checks where it stopped and after how many questions.
fn stops(
  replace: fn(Question, Int) -> Result(BitArray, Nil),
  with stop: assembly.Stop,
  after queries: Int,
) -> Nil {
  let Transcript(outcome:, asked:) =
    converse(owner, fn(question, id) {
      replace(question, id)
      |> result.lazy_unwrap(fn() { signing(example)(question, id) })
    })

  assert outcome == Error(stop)
  assert list.length(asked) == queries
}

/// Replaces the signers of the answer to one kind of question.
fn signers_at(
  kind: message.Kind,
  signers: List(String),
) -> fn(Question, Int) -> Result(BitArray, Nil) {
  fn(question: Question, id) {
    case question.kind == kind {
      False -> Error(Nil)
      True ->
        Ok(
          support.write(support.reply(question, id, signed(question, signers))),
        )
    }
  }
}

pub fn a_signer_that_is_not_an_ancestor_is_refused_test() {
  list.each(["example.org.", "xample.com.", "a." <> owner, "evil."], fn(name) {
    signers_at(Text, [name]) |> stops(Stop(Text, SignerNotAllowed), 1)
    signers_at(ZoneKeys, [name]) |> stops(Stop(ZoneKeys, SignerNotAllowed), 2)
    signers_at(Delegation, [name])
    |> stops(Stop(Delegation, SignerNotAllowed), 3)
  })
}

/// A DNSKEY RRset signed from above could never verify, so the walk ends
/// there and does not skip to the parent.
pub fn keys_signed_by_another_zone_are_refused_test() {
  list.each(["com.", "."], fn(name) {
    signers_at(ZoneKeys, [name]) |> stops(Stop(ZoneKeys, SignerNotAllowed), 2)
  })
}

/// A DS RRset signed by its own zone is the repeat that would loop.
pub fn a_zone_that_signs_its_own_delegation_is_refused_test() {
  signers_at(Delegation, ["example.com."])
  |> stops(Stop(Delegation, SignerNotAllowed), 3)
}

/// A signer below the zone would send the walk back down.
pub fn a_delegation_signed_from_below_is_refused_test() {
  signers_at(Delegation, ["_pondline.example.com."])
  |> stops(Stop(Delegation, SignerNotAllowed), 3)
}

pub fn signers_that_disagree_are_refused_test() {
  signers_at(Text, ["example.com.", "com."])
  |> stops(Stop(Text, SignersDisagree), 1)

  signers_at(Delegation, ["com.", "."])
  |> stops(Stop(Delegation, SignersDisagree), 3)
}

/// Two RRSIGs by one signer are a key rollover or two algorithms. The case
/// of the signer's name does not make it two signers.
pub fn several_signatures_by_one_signer_are_accepted_test() {
  let answer = fn(question: Question, id) {
    let signer = example(question)
    let records = signed(question, [signer, string.uppercase(signer)])
    support.write(support.reply(question, id, records))
  }
  let Transcript(outcome:, asked:) = converse(owner, answer)

  let assert Ok(_) = outcome
  assert list.length(asked) == 6
}

/// A resolver that makes every label its own zone is stopped at the
/// eighth. This is the most that any resolver can cause to be asked: the
/// TXT RRset, two RRsets for each of seven zones, and the keys of the
/// eighth.
pub fn endless_delegations_stop_at_the_zone_limit_test() {
  let deep = string.repeat("a.", 40) <> "com"
  let Transcript(outcome:, asked:) =
    converse(deep, signing(honest(_, deep <> ".")))

  assert outcome == Error(Stop(ZoneKeys, TooManyZones))
  assert list.length(asked) == 2 * limits.max_dnssec_zones
  assert list.length(asked) == 16
}

/// A chain of exactly the limit, whose eighth zone is the root, completes
/// with the same number of queries. One zone more does not.
pub fn the_zone_limit_includes_the_root_test() {
  let at_limit = string.repeat("a.", limits.max_dnssec_zones - 2) <> "com"
  let Transcript(outcome:, asked:) =
    converse(at_limit, signing(honest(_, at_limit <> ".")))
  let assert Ok(_) = outcome
  assert list.length(asked) == 16

  let over = "a." <> at_limit
  let Transcript(outcome:, asked:) =
    converse(over, signing(honest(_, over <> ".")))
  assert outcome == Error(Stop(ZoneKeys, TooManyZones))
  assert list.length(asked) == 16
}

/// Large answers are stopped when the chain passes its limit and not when
/// it is complete. Each answer here is about 15 KiB, so the third passes
/// 32 KiB. The whole walk would be six questions.
pub fn oversized_answers_stop_as_they_arrive_test() {
  let Transcript(outcome:, asked:) =
    converse(owner, fn(question, id) {
      let name = text_of(question.name)
      let filler = case question.kind {
        Text -> wire.Txt(list.repeat(<<0:size(2000)>>, 58))
        ZoneKeys -> wire.Dnskey(257, 3, 8, <<0:size(117_000)>>)
        Delegation -> wire.Ds(1, 8, 2, <<0:size(117_000)>>)
      }
      let records = [
        wire.Record(support.name(name), 300, filler),
        ..signed(question, [example(question)])
      ]
      let response = support.write(support.reply(question, id, records))
      assert bit_array.byte_size(response) <= limits.max_dns_message_bytes

      response
    })

  assert outcome == Error(Stop(Delegation, ChainTooLarge))
  assert list.length(asked) == 3
}

/// A chain of exactly the limit is one that the verifier would still read.
pub fn the_byte_limit_is_inclusive_test() {
  assert conversation_of(0) == Ok(limits.max_dnssec_chain_bytes)
  assert conversation_of(1) == Error(Stop(ZoneKeys, ChainTooLarge))
}

/// A two-question walk for a name signed by the root. Its root answer is
/// padded so that the chain is `extra` bytes over the limit.
fn conversation_of(extra: Int) -> Result(Int, assembly.Stop) {
  let first = Question(support.name("com"), Text)
  let padding =
    wire.Record(
      support.name("com"),
      300,
      wire.Txt(list.repeat(<<0:size(2000)>>, 62)),
    )
  let text = [padding, ..signed(first, ["."])]
  let last = Question(support.name("."), ZoneKeys)
  let plain = signed(last, ["."])
  let size = fn(records) { bit_array.byte_size(wire.encode(records)) }

  // The root's filler key takes its eleven fixed bytes and four of data.
  let room =
    limits.max_dnssec_chain_bytes - size(text) - size(plain) - 15 + extra
  let filler =
    wire.Record(
      support.name("."),
      300,
      wire.Dnskey(257, 3, 8, <<0:size({ room * 8 })>>),
    )

  let Transcript(outcome:, asked:) =
    converse("com", fn(question, id) {
      let records = case question.kind {
        Text -> text
        ZoneKeys | Delegation -> [filler, ..plain]
      }
      support.write(support.reply(question, id, records))
    })
  assert list.length(asked) == 2

  result.map(outcome, bit_array.byte_size)
}

// ------------------------------------------------------------ plain refusals

/// Each refusal of a response ends the walk where it happened, after that
/// question and no other.
pub fn a_refused_response_ends_the_walk_test() {
  let errors = [
    #(0x8182, message.ServerFailed),
    #(0x8183, message.NoSuchName),
    #(0x8185, message.QueryRefused),
    #(0x8184, message.OtherCode),
  ]

  list.each(errors, fn(entry) {
    let #(flags, error) = entry
    let refuse = fn(kind) {
      fn(question: Question, id) {
        case question.kind == kind {
          False -> Error(Nil)
          True -> {
            let parts = support.reply(question, id, [])
            Ok(support.write(support.Parts(..parts, flags:)))
          }
        }
      }
    }

    let reason = ResponseRefused(ServerAnswered(error))
    refuse(Text) |> stops(Stop(Text, reason), 1)
    refuse(ZoneKeys) |> stops(Stop(ZoneKeys, reason), 2)
    refuse(Delegation) |> stops(Stop(Delegation, reason), 3)
  })
}

pub fn the_wrong_id_or_question_ends_the_walk_test() {
  let wrong_id = fn(question: Question, id) {
    Ok(signing(example)(question, id + 1))
  }
  stops(wrong_id, Stop(Text, ResponseRefused(message.WrongId)), 1)

  let wrong_question = fn(_, id) {
    Ok(signing(example)(Question(support.name("example.com"), Text), id))
  }
  stops(wrong_question, Stop(Text, ResponseRefused(message.WrongQuestion)), 1)

  // The right name under the wrong type.
  let wrong_type = fn(question: Question, id) {
    Ok(signing(example)(Question(..question, kind: Delegation), id))
  }
  stops(wrong_type, Stop(Text, ResponseRefused(message.WrongQuestion)), 1)
}

pub fn an_alias_ends_the_walk_test() {
  list.each([wire.type_cname, wire.type_dname], fn(rtype) {
    list.each([#(Text, 1), #(ZoneKeys, 2), #(Delegation, 3)], fn(entry) {
      let #(kind, queries) = entry
      let aliased = fn(question: Question, id) {
        case question.kind == kind {
          False -> Error(Nil)
          True -> {
            let alias =
              wire.Record(question.name, 300, wire.Alias(rtype, <<0>>))
            let records = [alias, ..signed(question, [example(question)])]
            Ok(support.write(support.reply(question, id, records)))
          }
        }
      }

      aliased
      |> stops(Stop(kind, ResponseRefused(message.AliasRefused)), queries)
    })
  })
}

/// A missing RRset, with or without its RRSIGs, and an unsigned one end
/// the walk without saying anything about the name.
pub fn missing_and_unsigned_answers_end_the_walk_test() {
  list.each([#(Text, 1), #(ZoneKeys, 2), #(Delegation, 3)], fn(entry) {
    let #(kind, queries) = entry
    let only = fn(keep) {
      fn(question: Question, id) {
        case question.kind == kind {
          False -> Error(Nil)
          True -> {
            let records = keep(signed(question, [example(question)]))
            Ok(support.write(support.reply(question, id, records)))
          }
        }
      }
    }

    only(fn(_) { [] }) |> stops(Stop(kind, NoRecords), queries)
    only(list.drop(_, 1)) |> stops(Stop(kind, NoRecords), queries)
    only(list.take(_, 1)) |> stops(Stop(kind, Unsigned), queries)
  })
}

/// A walk that finishes on invented signatures gives a chain, and the
/// verifier refuses it. Assembly never stands in for verification.
pub fn an_assembled_chain_is_not_a_verified_one_test() {
  let Transcript(outcome:, ..) = converse(owner, signing(example))
  let assert Ok(bytes) = outcome

  let now = support.recording("ietf_org_mixed.dns").captured

  let assert Error(_) =
    chain.verify(dnssec.verifier(), anchors.root(), bytes, owner, now)
}
