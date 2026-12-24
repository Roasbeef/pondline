//// Collects the records of a DNSSEC chain from a resolver, one RRset at a
//// time (ADR-017, "Resolution queries DNS over TCP").
////
//// `core/dnssec/chain` can verify a chain but says nothing about how to get
//// one. A recursive resolver has every record of it and will hand them over
//// one question at a time. The questions after the first depend on the
//// answers, because only a signature says which zone signed an RRset. This
//// module is that conversation as a pure state machine: a response message
//// goes in, and the next query or the finished chain comes out. The shell
//// owns the stream, the randomness and the deadline.
////
//// ## Flow
////
//// `start` asks for the TXT RRset. Each response goes to `feed`, which
//// decodes it, adds its records with `collect` and lets `advance` choose the
//// next question. The questions are the signer's DNSKEY RRset, then that
//// zone's DS RRset, which names the parent zone, and so on until the root's
//// DNSKEY RRset arrives.
////
//// ## Why a hostile resolver cannot keep it asking
////
//// The signer names that choose the next question are the resolver's own
//// words, and nothing is verified until the chain is whole. Four rules bound
//// what they can do, and each is applied before the next query is made:
////
//// - **A signer is only used to choose one of our own names.** It must equal
////   the name it signs for, or a suffix of it, and the zone asked about next
////   is that suffix of the owner name this module was given. No byte a
////   resolver sent is ever put in a query.
//// - **Every step goes up.** The TXT RRset may be signed by its own name or
////   an ancestor, a DNSKEY RRset only by its own zone, and a DS RRset only by
////   a proper ancestor. These are the verifier's own signer rules. Each
////   zone's name is therefore shorter than the one before it, so a loop or a
////   repeated zone cannot happen. Every RRSIG over an RRset must name the
////   same signer. Otherwise the resolver would be choosing which to follow.
//// - **The zones are counted.** At most `limits.max_dnssec_zones` are
////   visited. The last one allowed must be the root, so the DS RRset of any
////   other zone there is never asked for. That bounds the queries too: one
////   for the TXT RRset, two for each zone and one for the root, which is 16
////   at most. A separate query counter could never stop anything first, so
////   there is none.
//// - **The bytes are counted as they arrive.** The chain's encoded size is
////   checked after every response against `limits.max_dnssec_chain_bytes`.
////   A chain that is already too large ends the conversation at once.
////
//// ## What the result means
////
//// Nothing that comes out of here has been verified. An assembled chain is
//// only bytes for `chain.verify` to judge. A stop is not proof of anything
//// either: an absent record, an unsigned one and an error code are all
//// things an untrusted resolver can say about a name that exists and is
//// signed (ADR-017: "Nonexistence is never proved").

import core/dns/message.{
  type Answer, type Kind, type QueryId, type Question, type ResponseError,
  Question,
}
import core/dnssec/canonical
import core/dnssec/wire.{type Name}
import core/limits
import gleam/bit_array
import gleam/bool
import gleam/list
import gleam/result

/// A conversation waiting for the response to the question it last asked.
/// Opaque, so the only way to move it is `feed`. Only `Ask` carries one, so
/// a finished conversation cannot be fed.
pub opaque type Assembly {
  Assembly(
    /// What was asked, and the id it was asked under. The question's name
    /// is the owner name or a suffix of it.
    asked: Question,
    id: QueryId,
    /// How many zones have been entered.
    zones: Int,
    /// The chain so far, as encoded records with the newest first, and
    /// their total size.
    encoded: List(BitArray),
    bytes: Int,
  )
}

/// What to do next.
pub type Step {
  /// Send this query message, then feed its response to the assembly.
  Ask(assembly: Assembly, query: BitArray)

  /// The conversation is over, and this is the chain for `chain.verify`.
  Assembled(chain: BitArray)
}

/// Why a conversation stopped, and at which of a chain's three kinds of
/// RRset. A stop proves nothing about the name.
pub type Stop {
  Stop(at: Kind, reason: StopReason)
}

/// What stopped a conversation. No variant carries any byte of a response.
pub type StopReason {
  /// The response was refused (`core/dns/message`). This covers error
  /// codes, aliases, and responses to something that was not asked.
  ResponseRefused(error: ResponseError)

  /// The response has no record of the RRset. At a DS RRset this usually
  /// means that the parent does not sign the delegation, so the name has no
  /// chain.
  NoRecords

  /// The RRset arrived without an RRSIG.
  Unsigned

  /// The RRset's RRSIGs name different signers.
  SignersDisagree

  /// The signer may not sign this RRset: it is not an ancestor, or it is
  /// the same name where only a proper ancestor may sign, or an ancestor
  /// where only the zone itself may.
  SignerNotAllowed

  /// The chain would cross more than `limits.max_dnssec_zones` zones.
  TooManyZones

  /// The chain is already larger than `limits.max_dnssec_chain_bytes`.
  ChainTooLarge
}

/// Starts with the TXT RRset at `owner`.
///
/// ## Examples
///
/// ```gleam
/// let assert Ask(assembly:, query:) = assembly.start(owner, id)
/// ```
pub fn start(owner: Name, id: QueryId) -> Step {
  ask(Assembly(
    asked: Question(name: owner, kind: message.Text),
    id:,
    zones: 0,
    encoded: [],
    bytes: 0,
  ))
}

/// Takes one response message, without its length prefix, and says what to
/// do next. `next_id` is the id for the next query if there is one, and
/// must be freshly random.
///
/// ## Examples
///
/// ```gleam
/// assembly.feed(assembly, response, next_id)
/// // -> Ok(Ask(assembly, query))
/// ```
pub fn feed(
  assembly: Assembly,
  response: BitArray,
  next_id: QueryId,
) -> Result(Step, Stop) {
  let at = assembly.asked.kind

  // Every stop is reported against the RRset that was being asked for.
  result.map_error(
    {
      use answer <- result.try(
        message.decode_response(response, assembly.asked, assembly.id)
        |> result.map_error(ResponseRefused),
      )
      use signer <- result.try(the_signer(answer))
      use collected <- result.try(collect(assembly, answer))

      advance(Assembly(..collected, id: next_id), signer)
    },
    Stop(at, _),
  )
}

/// The one signer every RRSIG of the answer names.
fn the_signer(answer: Answer) -> Result(Name, StopReason) {
  use <- bool.guard(answer.data == [], Error(NoRecords))

  // The first signer is the reference that the others must match, without
  // case.
  case answer.signatures {
    [] -> Error(Unsigned)
    [first, ..rest] -> {
      let reference = canonical.name_wire(first.signer)
      let agree =
        list.all(rest, fn(signature) {
          canonical.name_wire(signature.signer) == reference
        })

      // A disagreement would leave the resolver to choose which to follow.
      case agree {
        True -> Ok(first.signer)
        False -> Error(SignersDisagree)
      }
    }
  }
}

/// Adds an answer's records to the chain, and stops if the chain is now too
/// large for the verifier.
fn collect(assembly: Assembly, answer: Answer) -> Result(Assembly, StopReason) {
  let signatures =
    list.map(answer.signatures, fn(signature) { signature.record })
  let encoded =
    list.append(answer.data, signatures)
    |> list.map(wire.encode_record)
    |> bit_array.concat
  let bytes = assembly.bytes + bit_array.byte_size(encoded)

  // The size is judged now and not when the chain is whole, so a resolver
  // that sends large answers is stopped at the first one too many.
  case bytes > limits.max_dnssec_chain_bytes {
    True -> Error(ChainTooLarge)
    False ->
      Ok(Assembly(..assembly, encoded: [encoded, ..assembly.encoded], bytes:))
  }
}

/// Chooses what comes after an accepted answer. Each arm applies the same
/// signer rule `chain.verify` will, so a chain that could not verify ends
/// here with no more queries.
fn advance(assembly: Assembly, signer: Name) -> Result(Step, StopReason) {
  let name = assembly.asked.name
  let labels = wire.name_labels(name)

  // The root has no labels, which is how its two arms are told apart.
  case assembly.asked.kind, labels {
    // The answer's signer is its own name or an ancestor. A name can be the
    // apex of its own zone.
    message.Text, _ -> {
      use zone <- result.map(own_suffix(labels, signer))
      enter(assembly, zone)
    }

    // The root's keys complete the chain. The anchors judge them, so there
    // is no DS RRset to ask for.
    message.ZoneKeys, [] -> {
      use _ <- result.map(same_name(name, signer))
      Assembled(chain: bit_array.concat(list.reverse(assembly.encoded)))
    }

    // Any other zone needs its DS RRset. That leads to one more zone, so the
    // last zone allowed cannot be followed.
    message.ZoneKeys, [_, ..] -> {
      use Nil <- result.try(same_name(name, signer))
      use <- bool.guard(
        assembly.zones >= limits.max_dnssec_zones,
        Error(TooManyZones),
      )

      Ok(ask(Assembly(..assembly, asked: Question(name, message.Delegation))))
    }

    // A DS RRset is the parent's, so only the labels above the zone are
    // searched. A zone therefore never vouches for its own delegation.
    message.Delegation, [_, ..above] -> {
      use zone <- result.map(own_suffix(above, signer))
      enter(assembly, zone)
    }

    // The root has no DS RRset, and one is never asked for.
    message.Delegation, [] -> Error(SignerNotAllowed)
  }
}

/// Asks for the keys of the next zone up, and counts the zone.
fn enter(assembly: Assembly, zone: Name) -> Step {
  ask(
    Assembly(
      ..assembly,
      asked: Question(zone, message.ZoneKeys),
      zones: assembly.zones + 1,
    ),
  )
}

/// The query for the assembly's current question.
fn ask(assembly: Assembly) -> Step {
  Ask(assembly:, query: message.encode_query(assembly.asked, assembly.id))
}

/// A DNSKEY RRset is signed at its own apex and nowhere else.
fn same_name(name: Name, signer: Name) -> Result(Nil, StopReason) {
  case canonical.name_wire(name) == canonical.name_wire(signer) {
    True -> Ok(Nil)
    False -> Error(SignerNotAllowed)
  }
}

/// The suffix of our own labels that the signer names, the root included.
/// Returning our own spelling, and not the signer's, keeps a resolver's
/// bytes out of the queries that follow.
fn own_suffix(
  labels: List(BitArray),
  signer: Name,
) -> Result(Name, StopReason) {
  use candidate <- result.try(
    wire.from_labels(labels) |> result.replace_error(SignerNotAllowed),
  )

  // The longest suffix is tried first, and each step drops one label until
  // only the root is left.
  case canonical.name_wire(candidate) == canonical.name_wire(signer), labels {
    True, _ -> Ok(candidate)
    False, [_, ..rest] -> own_suffix(rest, signer)
    False, [] -> Error(SignerNotAllowed)
  }
}
