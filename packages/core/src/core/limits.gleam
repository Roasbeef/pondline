//// The provisional limits of the core specification (`docs/spec.md`, §11.3),
//// held in one module so that no bound is restated in the code that obeys
//// it.
////
//// Every value here is an engineering starting point rather than a measured
//// optimum, and none is a wire contract until `CryptoProfileV1` and the
//// mailbox binding freeze. Changing one is a one-line edit; the decision to
//// change it belongs in an ADR, because a peer or a mailbox may already
//// advertise the old value.
////
//// Sizes are in bytes and durations in seconds.

import gleam/list

/// How long an invitation may wait to be redeemed (24 hours).
pub const invitation_window_seconds = 86_400

/// The default lifetime of a temporary support relationship (2 hours).
pub const support_relationship_seconds = 7200

/// The longest an ordinary message is retained, before the relationship's own
/// policy narrows it (7 days).
pub const message_retention_seconds = 604_800

/// How far below the mailbox's maximum retention a sender's default
/// retention deadline sits, by the sender's own clock (1 hour). A mailbox
/// refuses a deadline past its `now + message_retention_seconds`, so this
/// is how far a sender's clock may run ahead of the mailbox's and still be
/// accepted on the first offer. A clock kept by NTP is within a second; an
/// unsynchronised one drifts by seconds a day, and a daylight-saving slip is
/// one hour, which this still covers because the mailbox reads its clock
/// after the sender does. It costs every envelope an hour of a week's
/// retention (`docs/adr/008-deadline-slack.md`).
pub const retention_slack_seconds = 3600

/// The most retention deadlines one append offers the mailbox (4): the
/// default, then up to three more after `BadDeadline` refusals, each
/// halving the lifetime of the one before. Three halvings reach a deadline
/// the mailbox accepts for a clock up to about six days ahead, and the
/// bound caps what a clock that far off costs at three extra round trips
/// per attempt (`core/retention`).
pub const max_deadline_offers = 4

/// The largest application body one message may carry (64 KiB).
pub const max_body_bytes = 65_536

/// The largest ciphertext a mailbox stores for one envelope (256 KiB).
pub const max_ciphertext_bytes = 262_144

/// The sizes a ciphertext is padded up to, smallest first. The largest is
/// `max_ciphertext_bytes`, so a ciphertext that fits no bucket is one the
/// mailbox would refuse anyway.
pub const padding_buckets = [4096, 16_384, 65_536, 262_144]

/// The most envelopes one `Fetch` returns.
pub const fetch_batch_envelopes = 16

/// The most ciphertext bytes one `Fetch` returns (1 MiB).
pub const fetch_batch_bytes = 1_048_576

/// The longest a `Fetch` waits for activity before answering empty.
pub const long_poll_seconds = 25

/// A new queue's storage allowance (64 MiB). Message-count and rate limits
/// are separate and not yet fixed.
pub const queue_capacity_bytes = 67_108_864

/// The most message keys a ratchet will derive and store to cover one gap in
/// a chain (1000, Signal's figure). A header claiming a larger gap is
/// refused outright, so a forged message number costs one comparison rather
/// than an unbounded KDF loop. A mailbox that reorders or drops more than
/// this many messages in a row has broken the conversation anyway.
pub const max_skip_per_message = 1000

/// The most skipped message keys one ratchet state retains across all of its
/// chains (2000, twice the per-gap bound, so one full gap fits in each of two
/// chains). The store is also what a serialized state grows by, so the bound
/// caps the state's size. Storing past it evicts the oldest keys rather than
/// refusing: a message whose key was evicted is undecryptable, as any lost
/// message is, but a session never wedges because earlier messages were lost.
pub const max_skipped_message_keys = 2000

/// The largest message number a chain can carry: a header holds it in 32
/// bits, so a sending chain that has used every number must stop rather than
/// wrap and reuse a message key.
pub const max_message_number = 4_294_967_295

/// The most application messages held over budget at once, per relationship.
/// A message past it is refused without advancing the ratchet (256).
pub const max_held_messages = 256

/// The most application messages one pairing's budget may ever grant, so a
/// budget always fits its u64 snapshot field and a raise cannot overflow
/// (one million).
pub const max_budget_messages = 1_000_000

/// How long a sender waits, after the mailbox stored a message, for the
/// peer's receipt before it sends the same ciphertext again under a new
/// envelope identifier (1 hour). Each later retransmit waits twice as long
/// as the copy before it, so a receiver that is merely offline is not
/// flooded (`docs/adr/006-end-to-end-retransmit.md`).
pub const receipt_window_seconds = 3600

/// The most times one message's committed ciphertext is sent again under a
/// new envelope identifier (5). With `receipt_window_seconds` doubling, the
/// last retransmit leaves 31 hours after the first copy was stored, well
/// inside `message_retention_seconds`. It also bounds how often a receiver
/// regenerates a receipt for one message, so a mailbox replaying a stored
/// ciphertext cannot make it answer without end.
pub const max_retransmits = 5

/// The most times one inbound envelope is handed to the core without its
/// outcome committing (5). The next time the mailbox serves it, the daemon
/// quarantines it: records it for the operator, drops it and acknowledges
/// it, so one envelope that cannot be processed cannot block every later
/// one on its queue. The fetcher backs off between rounds (0.5 s doubling),
/// so five failures take about fifteen seconds. Dropping an honest message
/// this way loses nothing for good: its sender heard no receipt, so it
/// sends the same ciphertext again under a new envelope once the receipt
/// window passes (`docs/adr/010-dedup-and-quarantine.md`).
pub const max_process_attempts = 5

/// The longest idempotency key a caller may give a send, in bytes (128):
/// room for a UUID, a hash in hex, or a caller's own prefix and counter. A
/// key is at least one byte (`docs/adr/011-idempotent-accept-and-send.md`).
pub const max_send_key_bytes = 128

/// How long a send's idempotency key is remembered (7 days, the message
/// retention). A retry later than that cannot be about a message still in
/// flight: the message has expired at the mailbox and at its reader, so the
/// key is forgotten and a send under it is a new message.
pub const send_key_seconds = message_retention_seconds

/// The longest content type, in bytes (128).
pub const max_content_type_bytes = 128

/// The longest human-readable description, in bytes (256).
pub const max_description_bytes = 256

/// The most message identifiers one receipt names (64).
pub const max_receipt_ids = 64

/// The largest encoded message: the body bound plus framing, the content
/// type and a full receipt (64 KiB + 2 KiB).
pub const max_message_bytes = 67_584

/// The largest encoded `Hello`: a route, a description and framing (1 KiB).
pub const max_hello_bytes = 1024

/// The largest invitation file: the bundle (13 736 bytes, most of it the
/// inviter's hybrid identity and the two hybrid prekey signatures), a
/// route and a description, with framing (16 KiB). The largest file the
/// codecs can produce is about 14.6 KB.
pub const max_invitation_bytes = 16_384

/// The largest sealed invitation a mailbox holds for a ticket
/// (ADR-009): an invitation file of `max_invitation_bytes` plus the blob's
/// version byte, its 32-byte commitment and the 16-byte AEAD tag (49
/// bytes), rounded up to 16.25 KiB. It is charged to the inviter's queue
/// like any stored envelope.
pub const max_ticket_blob_bytes = 16_640

/// The longest ticket text a decoder reads (192 bytes). An onion ticket is
/// 130 characters and a loopback one 74; the bound only stops a decoder
/// from walking a pasted document.
pub const max_ticket_bytes = 192

/// The longest mailbox provisioning grant token a decoder reads (192 bytes).
/// An onion grant token (`plg1...`) is 131 characters and a loopback one 75.
pub const max_grant_token_bytes = 192

/// How many decimal digits a rendezvous nameplate has (ADR-016). With
/// `max_live_rendezvous` slots in a space of a million, a claim made
/// without knowing a nameplate hits a live one at most once in a thousand.
pub const nameplate_digits = 6

/// How many words a pairing code carries (ADR-016): three from a list of
/// 2048, so 33 bits of password.
pub const pairing_code_words = 3

/// The longest pairing code text a decoder reads (64 bytes). A code is a
/// six-digit nameplate and three words of at most eight letters, 33
/// characters at most; the bound only stops a decoder from walking a
/// pasted document.
pub const max_pairing_code_bytes = 64

/// How long a rendezvous slot lives from the moment it is opened (ten
/// minutes, ADR-016): long enough to read a code over the phone.
pub const rendezvous_seconds = 600

/// How long a rendezvous slot lives once it is claimed (two minutes),
/// unless its opening lifetime ends sooner. The exchange is four messages.
pub const rendezvous_claimed_seconds = 120

/// The largest rendezvous message body (2 KiB). The largest the exchange
/// sends is 1694 bytes: a CPace share and a masked ML-KEM key.
pub const max_rendezvous_body_bytes = 2048

/// How many messages each side of a rendezvous may store (ADR-016). The
/// exchange needs two from each.
pub const max_rendezvous_messages = 4

/// How many rendezvous slots one provisioning grant may hold open at once.
pub const max_grant_rendezvous = 4

/// How many rendezvous slots a mailbox holds open at once (ADR-016). An
/// open beyond this is refused, which is what keeps the nameplate space
/// sparse.
pub const max_live_rendezvous = 1000

/// How many failed confirmations a daemon tolerates at one rendezvous
/// endpoint inside `rendezvous_failure_window_seconds` before it refuses
/// pairing codes there (ADR-016). Each failure may be a spent guess.
pub const max_rendezvous_failures = 3

/// The window `max_rendezvous_failures` is counted over (24 hours).
pub const rendezvous_failure_window_seconds = 86_400

/// How many intro requests one intro queue holds pending (ADR-017). At
/// `max_intro_request_bytes` padded this is 1 MiB per name, at the mailbox
/// and at the named daemon alike.
pub const max_pending_intro_requests = 256

/// How many intro appends a mailbox admits per intro queue in a sliding
/// hour (ADR-017). Postage prices each append; this caps what any amount
/// of postage can buy, and is checked before the postage is.
pub const max_intro_appends_per_hour = 60

/// The padded size a mailbox stores and charges for every intro request:
/// the smallest padding bucket (ADR-017). On the wire a request is exactly
/// `intro_request_bytes`.
pub const max_intro_request_bytes = 4096

/// The exact length of a sealed intro request (crypto profile §13):
/// version, key prefix, ephemeral key, ML-KEM ciphertext, commitment, and
/// the sealed plaintext with its tag.
pub const intro_request_bytes = 2169

/// The fixed length an intro request's plaintext is padded to. The
/// largest plaintext, a ticket and a description at their limits with
/// their lengths and the deadline, is 459 bytes.
pub const intro_plaintext_bytes = 512

/// The length of an intro key document: a version byte, an X25519 public
/// key and an ML-KEM-1024 encapsulation key (crypto profile §13).
pub const intro_key_bytes = 1601

/// How many intro key documents an intro queue holds: the current key
/// and, during a rotation, its predecessor (ADR-017).
pub const max_intro_keys = 2

/// The largest name record string: one TXT character-string.
pub const max_name_record_bytes = 255

/// The TTL `name create` writes into the record it prints (one hour).
pub const name_record_ttl_seconds = 3600

/// The longest TTL the rotation overlap allows for (24 hours). `name
/// show` warns when the live record's TTL is longer.
pub const max_name_record_ttl_seconds = 86_400

/// How long a named daemon keeps a rotated-out intro key (49 hours): the
/// longest record TTL, the invitation window, and the hour of clock
/// difference by which a sealed deadline may exceed that window. A request
/// sealed against a record cached just before the operator changed DNS can
/// then still be opened, if the change was made as soon as the record was
/// given out. The daemon cannot see when DNS changes.
pub const intro_key_overlap_seconds = 176_400

/// How many names one daemon holds, counting those it is still removing
/// (8, ADR-017). Each live name keeps an intro queue, a long poll and up to
/// `max_pending_intro_requests` stored requests of under a kilobyte each,
/// so this bounds what strangers can make a daemon store before its
/// operator decides at about 2 MB. A removed name counts until its
/// overlap ends, which stops a daemon that creates and removes names in a
/// loop from collecting key pairs.
pub const max_published_names = 8

/// How many requests one name approves by itself in
/// `auto_approval_seconds` (16, ADR-017). An approval with nobody watching
/// makes a relationship that is never deleted, a queue that spends the
/// daemon's provisioning allowance, and a fetcher. The mailbox's hourly
/// rate is no bound on that, because the mailbox itself can seal requests.
/// A request past this waits for the operator like any other.
pub const max_auto_approvals = 16

/// The window `max_auto_approvals` is counted over (24 hours). It is a
/// fixed window, so up to twice the number can fall around its boundary.
pub const auto_approval_seconds = 86_400

/// The inbound budget of a contact that a name approved by itself (10
/// messages). It is far below the daemon's default for an `accept`, since
/// nobody chose this contact; the operator raises it for one worth keeping.
pub const auto_approval_budget = 10

/// The largest DNSSEC authentication chain the verifier reads (32 KiB).
pub const max_dnssec_chain_bytes = 32_768

/// The most zones a DNSSEC chain may cross, the root included.
pub const max_dnssec_zones = 8

/// The most signature verifications one DNSSEC chain may cost, across
/// every zone (ADR-017). A chain of `max_dnssec_zones` zones has at most
/// 16 RRsets, so this is four attempts each. Key tags are 16 bits and may
/// collide, so without it a chain could pair many keys with many
/// signatures and make the verifier try them all (CVE-2023-50387).
pub const max_dnssec_verifications = 64

/// The largest DNS response the resolver client reads (16 KiB, ADR-017).
/// DNS over TCP allows 64 KiB. A response that is any use holds one RRset of
/// one chain, and the largest whole chain captured on 2026-11-29 is 4 KiB,
/// so this is four times a whole chain. A length prefix above it is refused
/// before any of the message is read.
pub const max_dns_message_bytes = 16_384

/// The most records the resolver client decodes from one DNS answer (64).
/// An answer is one RRset and its signatures. The largest captured one has
/// 5 records, so 64 leaves room for a key rollover. Every record decoded
/// costs at most one name expansion of 255 bytes and one signer, and a
/// count above this is refused before the first record is read.
pub const max_dns_answer_records = 64

/// The most compression pointers followed in reading one DNS name (10).
/// Each pointer must also point strictly before the part of the name it
/// was reached from, so a loop is impossible; this bounds the cost of a
/// long chain of pointers that all point backwards. Real servers use one
/// pointer, or two, for a name.
pub const max_dns_name_pointers = 10

/// The least proof-of-work difficulty a mailbox may ask of an intro
/// append, in leading zero bits (ADR-017).
pub const min_intro_pow_bits = 16

/// The most proof-of-work difficulty a requester will spend on, in
/// leading zero bits. A challenge above it is refused, so a mailbox cannot
/// demand unbounded work.
pub const max_intro_pow_bits = 28

/// How long one proof-of-work challenge epoch lasts (10 minutes). The
/// mailbox accepts the current epoch's challenge and the previous one's.
pub const intro_challenge_seconds = 600

/// How long an outgoing intro request lives (23 hours): the invitation
/// window less `retention_slack_seconds`. Its invitation, the deadline
/// sealed inside it and the retention it asks for all end then, by the
/// requester's clock. The intro mailbox allows no deadline more than the
/// invitation window ahead of its own clock, so the missing hour is how far
/// ahead a requester's clock may be (ADR-008, ADR-017). The named daemon
/// allows an hour more than the window.
pub const intro_request_seconds = 82_800

/// How many proofs of work one outgoing intro request may have solved for
/// it (8), counted durably before each one starts. A mailbox that refuses
/// every proof therefore costs a bounded amount of work, however often the
/// daemon restarts: at the highest difficulty, 8 proofs are 2^31 hashes on
/// average. An honest mailbox needs one, and another only if its first
/// challenge expired before the request arrived.
pub const max_intro_proofs = 8

/// How many postage offers one intro queue makes, at most one of each kind
/// (ADR-017). Proof of work is the only kind there is. L402, MPP charges
/// and MPP sessions may each need one, which would make four, and the other
/// four places are spare. Requesters refuse a longer list, so raising this
/// breaks those built before the change. With `max_intro_offer_bytes` and
/// each offer's kind and length bytes, a full list is at most 1040 bytes.
pub const max_intro_offers = 8

/// The largest body of one postage offer. A proof of work's is 33 bytes, a
/// challenge and a difficulty. The rest is room for a price and a short
/// identifier, and not for an invoice: the shortest Lightning invoice is
/// over 200 characters, and ADR-017 does not let `GetIntroKey` make one.
/// No paid offer has been designed, so the admission ADR must check its
/// real format against this. It must also fit the one byte that carries an
/// offer's length. Requesters refuse a larger body.
pub const max_intro_offer_bytes = 128

/// The largest body of an intro admission. A proof of work's is 8 bytes.
/// Any other kind is read and then refused (ADR-017). An MPP credential
/// repeats its challenge, invoice included, and one with 20 route hints was
/// measured at 4330 bytes. 16,384 is the most that Stoa's MPP package
/// accepts, and it holds a credential with the longest invoice Stoa can
/// issue. A lower limit could refuse a credential after it was paid for. No
/// paid admission has been designed, so the admission ADR must check the
/// real formats against this. A larger body is malformed. With the largest
/// body, a whole `IntroAppend` is 18,597 bytes.
pub const max_intro_admission_bytes = 16_384

/// How long an admitted intro append counts towards its queue's hourly rate
/// and its admission row is kept: one hour, the period
/// `max_intro_appends_per_hour` names. A row is in the window while
/// its age is less than this and out of it at exactly this age. It must be
/// longer than the two challenge epochs a proof can be spent in
/// (the mailbox's `intro_test` checks it), or a deleted row's proof could be spent again.
pub const intro_window_seconds = 3600

/// The difficulty, in leading zero bits, of every intro queue this build
/// creates (ADR-017). The mailbox sets it and stores it with the queue, so a
/// later build with another default changes only the queues it creates.
///
/// A proof takes about four million hashes on average. On one core of the
/// laptop this was measured on, the BEAM does three million a second, so
/// that is 1.3 seconds, and one proof in ten thousand takes over 12. A
/// machine ten times slower still finds all but that one in ten thousand
/// within about two minutes, well inside the ten that a challenge is always
/// good for. Two more bits would take that to eight minutes. Fewer bits
/// would lower the price of a slot, and little else, because the hourly
/// rate is what stops a flood.
pub const intro_pow_bits = 22

/// The length of the secret that keys the proof-of-work challenges.
pub const mailbox_secret_bytes = 32

/// The largest well-known name document read over HTTPS.
pub const max_well_known_bytes = 1024

/// The largest encoded route: an onion hostname, a port, a queue identifier
/// and a capability, with framing (512 bytes).
pub const max_route_bytes = 512

/// The largest stored snapshot: a ratchet state holding a full skipped-key
/// store, with room for the rest (1 MiB).
pub const max_snapshot_bytes = 1_048_576

/// The padded size of a ciphertext of `size` bytes: the smallest bucket that
/// holds it. A ciphertext larger than every bucket has no padded size and
/// must be refused before it is stored, so the caller gets `Error(Nil)`
/// rather than a bucket that would truncate it.
///
/// ## Examples
///
/// ```gleam
/// limits.padded_size(5000)
/// // -> Ok(16_384)
///
/// limits.padded_size(300_000)
/// // -> Error(Nil)
/// ```
pub fn padded_size(size: Int) -> Result(Int, Nil) {
  list.find(padding_buckets, fn(bucket) { size <= bucket })
}
