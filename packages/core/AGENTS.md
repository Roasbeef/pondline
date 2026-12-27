# core

## Purpose

The pure protocol core: the domain types, the wire codecs, the
cryptographic protocols and (next) the pairing and relationship state
machines, written as `transition(model, event)` functions with time,
randomness, network and storage outcomes arriving as arguments rather
than reached for (`docs/spec.md` §10.1).

`core` is held to the portable subset by lint R6: no `@external` of any
target, and no `gleam_erlang` or `gleam_otp`, in source or in
`gleam.toml`. That is what lets a property test enumerate states,
interleavings and crash points without spawning a process. Cryptography
reaches `core` only through `core/crypto/suite.Suite`, a record of
primitive functions the shell builds from `packages/primitives`.

That rule holds for the spoken-code PAKE of ADR-016 too. CPaceOQUAKE is
written here in Gleam over the `Suite` (the X25519 multiplications,
ML-KEM, HKDF and the AEAD run in OpenSSL), and the parts OpenSSL has no
call for, the Elligator 2 map and the Kemeleon encoding, are big-integer
arithmetic on the BEAM, which is not constant time. ADR-016 accepts that
on a stated argument and records it as assumed, not shown. No outside
cryptographer has reviewed this code.

## Key Types

- `core/id`: `Id(kind)`, sixteen random bytes with a phantom kind
  (`Agent`, `Contact`, `Queue`, `Envelope`, `Message`, `Invitation`,
  `Blob`, `Rendezvous`), so one kind of identifier cannot stand in for
  another. `Rendezvous` (ADR-016) names a slot at a mailbox; the inviter
  draws it, and it doubles as the PAKE's session identifier.
- `core/capability`: `Capability(authority)`, thirty-two random bytes held
  as a `Secret`, typed `Append`, `Read`, `Admin`, `Provision` or
  `Retrieve` (a ticket's blob, ADR-009).
- `core/secret`: `Secret`, bytes held inside a closure so `inspect`, logs
  and crash reports print `#Fun<..>`; `expose` is the only way out.
- `core/endpoint`: `Endpoint` is a v3 `Onion` or a `Loopback` port, with no
  constructor for a public host; `parse` and `to_string` convert `HOST:PORT` text, and `admit` checks a `CarrierPolicy`. An
  `OnionAddress` also holds its decoded label (`onion_bytes`, 35 bytes),
  and `onion_from_bytes` is the inverse.
- `core/envelope`: `Padded`, a ciphertext at exactly a bucket size, built
  only by `pad` or `from_wire`; `StoredEnvelope`.
- `core/time`: `Instant` in Unix seconds; `is_past` treats the deadline
  itself as still valid.
- `core/limits`: the spec's §11.3 provisional limits and the ratchet's
  skip bounds, as named constants, and `padded_size`. The shell's bounds
  live here too: `max_process_attempts` (ADR-010), `max_send_key_bytes` and
  `send_key_seconds` (ADR-011). ADR-016's are `nameplate_digits` (6),
  `pairing_code_words` (3), `max_pairing_code_bytes` (64),
  `rendezvous_seconds` (600), `rendezvous_claimed_seconds` (120),
  `max_rendezvous_body_bytes` (2048), `max_rendezvous_messages` (4 per
  side), `max_grant_rendezvous` (4), `max_live_rendezvous` (1000),
  `max_rendezvous_failures` (3) and `rendezvous_failure_window_seconds`
  (86 400). The last two are the daemon's: `daemon/api` refuses a code at
  an endpoint once that many confirmations failed there inside the window.
  ADR-017's named daemon adds `max_published_names` (8),
  `max_auto_approvals` (16 for each name in `auto_approval_seconds`,
  86 400) and `auto_approval_budget` (10 messages).
  ADR-017's requester adds `intro_request_seconds` (the invitation window
  less `retention_slack_seconds`) and `max_intro_proofs` (8 for each
  request).
- `core/tlv`: a BOLT #1 TLV codec (BigSize, `parse`/`Stream`, a `use`-style
  `Decoder` with `required`/`optional`/`run`, field codecs, `Builder`).
  Canonical by construction.
- `core/mailbox/protocol` and `core/mailbox/codec`: the mailbox protocol as
  typed `Request`/`Response` values and their TLV bytes; type tables in the
  codec's module doc; `refusal/1` maps decode errors to a `Refusal`.
  `PutBlob`/`GetBlob` and `BlobStored`/`SealedBlob` carry a ticket's
  sealed invitation (ADR-009). ADR-016 added the rendezvous:
  `OpenRendezvous`, `ClaimRendezvous`, `RendezvousSend`, `RendezvousFetch`
  and `CloseRendezvous` (request kinds 8 to 12), answered by
  `RendezvousOpened`, `RendezvousClaimed`, `RendezvousSent`,
  `RendezvousMessages` and `RendezvousClosed` (response kinds 9 to 13),
  with field types 40 to 54 and `RendezvousMessage(index, body)`. The wire
  carries `RendezvousFetch.after + 1` (type 52), because `after` starts at
  `-1`; an index past the per-side bound is left to the mailbox's
  `QuotaExceeded` rather than refused as malformed. ADR-017 added intro
  queues: `CreateIntroQueue`, `PutIntroKey`, `GetIntroKey` and `IntroAppend`
  (request kinds 13 to 16), `IntroKeyStored` and `IntroKeyServed` (response
  kinds 14 and 15), field types 56 to 62, and the refusal `BadAdmission`
  (code 9). `CreateIntroQueue` is its own request and reads no append
  capability, so no request can ask for an intro queue with one. It is
  answered with `QueueCreated`, and `IntroAppend` with `Appended`, whose
  digest is of the unpadded request. `IntroAppend` names no envelope, its
  request is exactly `intro_request_bytes`. `IntroKeyServed(keys, offers)`
  lists the queue's postage as `Offer`s: `ProofOfWorkOffer(challenge,
  difficulty)`, or `UnknownOffer(kind)` for a kind this build does not
  know. An `IntroAppend` carries one `Admission`: `ProofOfWork(nonce)` or
  `UnknownAdmission`. The codec alone knows the kind numbers (0 is
  reserved, 1 is proof of work). A known kind with a wrong body is
  malformed. An unknown kind decodes and its body is dropped, so a
  requester can skip the offer, and a mailbox answers the admission with
  `BadAdmission` while nothing can record its body. That makes these two
  fields the exception to decoded messages encoding back to the same
  bytes. A list has 1 to `max_intro_offers` offers of different kinds,
  each body at most `max_intro_offer_bytes`. An admission's body is at most
  `max_intro_admission_bytes`, which is Stoa's own limit for an MPP
  credential, so that nobody pays for one that is then refused as too long. `IntroKeys` is one or two documents, sent as
  two fixed slots with zeros for an absent second, so for one set of offers
  `GetIntroKey` answers one size. The difficulty is not bounded in the
  codec, because `intro_pow.solve` refuses one out of range with an error
  of its own. A digest pins the bytes of every earlier message
  (`earlier_messages_keep_their_bytes_test`).
- `core/nameplate` (ADR-016): `Nameplate`, an integer below
  10^`nameplate_digits` with exactly one spelling, its six zero-padded
  digits; `parse` reads ASCII digits itself because `int.parse` accepts a
  sign. Public: it finds a slot and carries no secret.
- `core/pairing_code` (ADR-016): `PairingCode` (a nameplate and the words
  as a `Secret`, opaque) and the text `NNNNNN-word-word-word`; `generate`
  takes the first 33 bits of a five-byte `suite.random` draw as three
  eleven-bit indices, `decode` returns a `CodeError` (`TooLong`,
  `BadShape`, `BadNameplate`, `UnknownWord(position)`), and `password` is
  the words joined by hyphens, the PAKE's password.
  `core/pairing_code/words` is the BIP-39 English list (SHA-256
  `2f5eed53...`) as one binary constant of nine-byte slots, with
  `word_at` and a binary-search `index_of`.
- `core/rendezvous` (ADR-016): the spoken-code run as type-state steps.
  The inviter goes `invite` then `inviter_answer` (on `m1`) then
  `inviter_release` (on `m3`, returning `Released(message, transcript_hash)`);
  the joiner goes `join` (making `m1`) then `joiner_confirm` (on `m2`) then
  `joiner_receive` (on `m4`, returning the ticket text as a `Secret`). The
  states (`InviterWaiting`, `InviterAnswered`, `JoinerSent`,
  `JoinerConfirmed`) are opaque. `RunError` is `MalformedMessage`,
  `LowOrderShare`, `ConfirmationFailed` (the only one that may be a spent
  guess), `TicketLength` and `PrimitiveFailed`. `public_context` frames
  the label, the nameplate and the rendezvous identifier. Message sizes
  are `join_message_bytes` (34), `answer_message_bytes` (1694),
  `confirm_message_bytes` (1632) and `max_release_message_bytes()` (208).
- `core/codex32`: the bech32 alphabet and prefix expansion with BIP-93's
  long codex32 BCH checksum (fifteen symbols, any eight substitutions
  detected up to 1023 symbols), and strict byte/5-bit regrouping.
- `core/ticket` (ADR-009): `Ticket` (an endpoint and a 32-byte secret `K`,
  opaque), `encode`/`decode` of the `pl1` text (130 characters onion, 74
  loopback), `keys` (locator, retrieve capability, AEAD key and nonce,
  commitment key, each under its own HKDF label), `seal` and `open` (the
  AEAD, then the HMAC commitment to the plaintext).
- `core/intro_key` (ADR-017): `IntroKey` (the public 1635-byte document:
  version 1, P-521 public key (packed, 66 bytes), ML-KEM-1024 encapsulation key; opaque),
  `IntroKeyPair` (the document plus both private halves as typed secret
  keys; opaque, prints without them), `KeyHash` (SHA-256 of the document,
  32 bytes, opaque) with `prefix` (its first 8 bytes). `generate`,
  `encode`/`decode` (`DecodeError`: `WrongLength`, `UnknownVersion`),
  `to_secret`/`from_secret` (the store form, 4869 bytes). `decode` does
  not run FIPS 203 §7.2's key check; the suite's encapsulation (OpenSSL)
  does, and `intro_seal.seal` reports it as `EncapsulationFailed`.
- `core/intro_seal` (ADR-017, profile §13): `seal(suite, intro_key,
  Fields)` and `open(suite, Held, request)`. `Fields` is the ticket (a
  `Secret`), the deadline and the description; `Held` is the current key
  and an optional previous one. `open` returns `Error(Nil)` for every
  refusal, in the profile's order: length, version, prefix, the
  P-521 agreement (an ephemeral key on the curve), decapsulation, AEAD, commitment, lengths, zero padding. The key
  schedule is one private function shared by both directions.
  `encode_plaintext`/`decode_plaintext` are the strict 512-byte plaintext
  codec; `seal_plaintext` seals a ready plaintext so tests can build
  validly sealed but ill-formed requests.
- `core/name_record` (ADR-017, spec §4.1): `Name` (made only by
  `parse_name`; one lowercase LDH user label, a lowercase ASCII domain that
  is not `onion` or under it, has at least two labels, and whose last label
  is not a number, meaning all digits, or `0x` and zero or more hex
  digits), `owner_name`
  (`<user>.user._pondline.<domain>`, at most 255 bytes in wire form),
  `Record` (an onion address, a port, an intro queue id and a `KeyHash`,
  so a non-onion mailbox is unrepresentable), the line
  `pondline:v=1;mb=...;q=...;ik=...` (`encode`/`decode`), the TXT RRset
  rule (`from_txt_strings`: exactly one `pondline:` string), the
  well-known document (`decode_well_known`: the line and one final
  newline), and the pin rules. The decoder works on bytes, never
  graphemes.
- The pins in `core/name_record`: `check_pin(sha256, pin, finding,
  approval, at)` compares a `Finding` (name, record, `DnssecVouched` or
  `WebOriginVouched`) with the name's `Pin`, and takes the identifier the
  operator typed, or `None`. Any change to the record needs approval,
  whoever vouches for it, and so does a move from DNSSEC to the web origin.
  The result is `FirstContact`, `SameRecord`, `Updated` (only the same record
  moving from the web origin to DNSSEC), `Approved`, or
  `NeedsApproval(change, given)`. An identifier that nothing needed is
  `ApprovalNotNeeded`. A `Change` has a non-empty `Causes` and an identifier
  (`change_id`): the SHA-256 of its canonical text in hex, as text. A
  `ChangeId` comes only from `parse_change_id`. A `PinWrite` holds the pin to
  store and the one it replaces, for a compare-and-swap in the transaction
  that commits the request. `pin_to_row` and `pin_from_row` are the stored
  form. The module doc has the whole table and the text's layout.
- `core/intro_pow` (ADR-017, profile §13): `epoch`, `challenge(hmac,
  mailbox_secret, queue, epoch)`, `verify(sha256, ...)` and `solve(sha256,
  ...)` for the hashcash over SHA-256 that admits an intro append. They
  take the hash and HMAC as functions, not a `Suite`, so a mailbox needs no
  suite. Difficulty must lie in `min_intro_pow_bits` to `max_intro_pow_bits`.
  `envelope_id(request_digest)` is the identifier a request is stored under,
  the first 16 bytes of its SHA-256. The mailbox and the daemon both use it,
  and it refuses anything but a whole 32-byte digest.
- `core/intro_request` (ADR-017): the named party's state for one pending
  request, `transition(model, event)` over `Pending`, `Approved`,
  `Redeemed`, `Declined`, `Failed`, `Expired` and the events
  `Approve(now)`, `Redeem`, `RedemptionFailed` (a permanent redemption
  failure; a retryable one sends no event), `Decline`, `Tick(now)`; a
  refusal is a typed `Refusal` and the model is unchanged.
- `core/grant` (ADR-015): `GrantToken` (an `Endpoint` and a 32-byte `Capability(Provision)`, opaque), `encode`/`decode` of the `plg1` codex32 text (131 characters onion, 75 loopback), domain-separated from `pl1` tickets.
- `core/http1`: pure, total HTTP/1.1 framing for the mailbox binding; an
  incremental response parser bounded as bytes arrive.
- `core/crypto/keys`, `identity`, `hkdf`: typed P-521 agreement keys (66 bytes,
  packed; ADR-022), Schnorr, ML-DSA-65 and ML-KEM keys, and `HybridSignature` (Schnorr and ML-DSA-65 over one
  message); the per-relationship `Identity` (two signing keys and an
  agreement key) whose `PublicIdentity` exists only with a verified hybrid
  binding; RFC 5869 HKDF.
- `core/crypto/suite`: `Suite`, the record of primitive functions. It
  gained `sha512` for CPace, the only SHA-512 user in the profile.
- The hybrid PAKE of `draft-vos-cfrg-pqpake-03`, configuration
  `cpaceoquake-x25519-mlbuaskem1024` (ADR-016), one module per layer:
  `core/crypto/elligator2` (RFC 9380's map onto Curve25519, over `Int`);
  `core/crypto/pake_common` (the configuration's `dst`, `lv_encode`,
  `encode_public_context`, and `transcript_hash` with the DST as an
  argument); `core/crypto/cpace` (CPace over X25519 and SHA-512 in the
  draft's Appendix B wrapper, `CpaceError`); `core/crypto/kemeleon` (the
  rejection-free encoding of an ML-KEM-1024 key at `t = 132`, 1596
  bytes, with opaque `Randomness`); `core/crypto/bua_skem` (ML-BUA-sKEM:
  `keygen`, `split` at byte 1564, `combine`, `encapsulate`,
  `decapsulate`); `core/crypto/oquake` (OQUAKE, messages of 1660 and 1600
  bytes); `core/crypto/cpace_oquake` (the sequential combiner, `msg1` 34,
  `msg2` 1694, `msg3` 1600 bytes, `CombinerError`). The steps that draw
  randomness have variants that take it as an argument
  (`cpace.init_with_scalar`, `oquake.init_with`,
  `cpace_oquake.respond_with`, `kemeleon.randomness_from_multiples`,
  `bua_skem.key_pair_from` and their siblings) so the draft's vectors can
  drive them; nothing but a test calls them.
- `core/crypto/pqxdh`: opaque `Bundle` (hybrid signatures verified on
  decode), `Prekeys`, `InitialMessage` (with the joiner's hybrid transcript
  signature), `initiate` and `respond`.
- `core/crypto/ratchet`: the Double Ratchet as `encrypt`/`decrypt`
  returning `#(State, output)`, and a total, bounded state codec.
- `core/plan`: what a transition returns (`Plan`, `Record`, `Effect`),
  including `Fingerprint` and the `Remembered` record, the receiver's memory
  of a ciphertext it stored a message from, and `RepeatedMessage`, the
  record of an ignored repeated identifier (ADR-010).
- `core/relationship`: the relationship state machine; `fingerprint` and
  `resend_receipt` answer a ciphertext that arrives again with the same
  logical receipt (ADR-006). An inbound ratchet message is received in two
  steps: `open` decrypts it into an opaque `Opened`, the shell looks
  `opened_message` up and answers with an `IdHistory` (`FreshId`,
  `UsedId`), and `receive(opened, history)` decides (ADR-010).
- `core/retransmit`: end-to-end retransmission (ADR-006). `due_at` is the
  schedule (`limits.receipt_window_seconds`, doubling, at most
  `limits.max_retransmits` copies, never past the deadline);
  `retransmit(suite, relationship, Unreceipted, now)` returns a
  `Retransmission` (a fresh envelope for a copy of a stored row's bytes) or
  a `Stop`.
- `core/retention`: the retention deadlines a sender offers a mailbox
  (ADR-008). `offers(expires_at:, now:)` returns the default,
  `retention_slack_seconds` below the mailbox's maximum and never past
  `expires_at`, and up to `max_deadline_offers - 1` shorter ones, each
  halving the lifetime, all after `now`.
- `core/dnssec` (ADR-017): the pure verifier for an RFC 9102 DNSSEC chain,
  in four modules. `wire` is a total decoder and encoder for the chain, an
  unordered set of uncompressed records. It refuses compression, classes
  other than IN, chains over `limits.max_dnssec_chain_bytes`, and every
  type but TXT, DNSKEY, DS, RRSIG, CNAME and DNAME. `canonical` holds the
  RFC 4034 section 6 forms, key tags, DS digest input and RFC 1982
  comparison. `anchors` holds the root KSKs 20326 and 38696 as DS records.
  `chain.verify(verifier, anchors, chain, name, now)` returns the TXT
  records at a name as `List(BitArray)`, or a `ChainError` that carries no
  chain bytes. Each element is one record's character-strings joined, with
  no UTF-8 check, in canonical order and without exact duplicates;
  `name_record.from_txt_strings` counts and decodes them, so a malformed
  second record is counted and not lost. Signature functions and hashes
  come in as a `chain.Verifier`; `primitives/dnssec_verifier.new()` builds
  the production one. No function here reads a clock.
- `core/dnssec/chain` bounds its work in two ways, and both must stay.
  `authenticate` settles each zone above the name once, from the root
  down, and stores failures too; a signature's signer is only looked up.
  Checking the parents again for each signature made forged signatures
  multiply at every level: 43,690 checks on a test chain that now takes 37.
  One budget, `limits.max_dnssec_verifications`, covers the whole call, and
  the check that would pass it fails the chain as `TooMuchWork` (key tags
  collide; CVE-2023-50387). `test/core/dnssec/work_test.gleam` pins both by
  counting verifier calls. The verifier also refuses CNAME, DNAME, wildcard
  expansions, revoked and non-zone keys, RSA keys under 1024 bits, more
  than `limits.max_dnssec_zones` zones, and a DS signed by its own zone.
  Its tests use chains captured from live DNS
  (`fixtures/capture_chain.py`) and chains signed with fresh Ed25519 keys.
- `core/dns` (ADR-017): the pure half of the resolver client, in two
  modules. `message` encodes a query (RD and DO set, under a `QueryId` made
  from two random bytes), frames it for TCP (`frame`, `new_framer`, `feed`)
  and decodes a response to one question. It follows compression pointers,
  which `core/dnssec/wire` refuses. Only an answer's owner name is ever
  expanded. Each record is then rebuilt without compression and read by
  `wire.decode`, which refuses a compressed RRSIG signer. `assembly` is the
  conversation as a step function: `start`, then `feed(assembly, response,
  next_id)`, which returns `Ask(assembly, query)`, `Assembled(chain)` or a
  `Stop`. Nothing it returns has been verified, and no `Stop` proves
  anything about the name. Both are tested against raw responses from
  1.1.1.1 and 9.9.9.9 (`test/core/dns/fixtures/capture_responses.py`).

## Relationships

Depends on `gleam_stdlib` alone. Depended on by `primitives` (which builds
the `Suite`), `mailbox`, `daemon`.

## Traffic

None. `core` sends no messages and owns no processes.

## Invariants

- The largest padding bucket equals `max_ciphertext_bytes`, so padding
  never admits a ciphertext the mailbox would refuse
  (`test/core/limits_test.gleam`).
- Every limit is named in `core/limits` and imported; a literal restating
  one at a call site is a review finding (`docs/gleam-style.md` Part IV §8).
- The TLV decoder is total and strict: strictly increasing types, minimal
  BigSize, bounded input, unknown even types fail closed, unknown odd
  types are never readable; anything it accepts re-encodes byte for byte
  (`test/core/tlv_test.gleam`).
- The mailbox codec checks the version before any other field; its errors
  hold type numbers only, so no capability reaches an error rendering
  (`test/core/mailbox/codec_test.gleam`).
- Every `core/http1` bound is exact, and any chunking of a response parses
  identically (`test/core/http1_test.gleam`).
- A DNS name cannot loop. A compression pointer must target an offset
  before the start of the run of labels it was reached from, and not merely
  before itself, so the targets strictly decrease.
  `limits.max_dns_name_pointers`, `limits.max_dns_answer_records` and
  `limits.max_dns_message_bytes` bound the rest. The authority and
  additional sections are walked without following a pointer, and the OPT
  record's extended response code counts (`test/core/dns/message_test.gleam`,
  which also bounds the worst response by reductions).
- A hostile resolver cannot keep `core/dns/assembly` asking. A signer only
  ever chooses a suffix of the owner name the caller gave, every step goes
  to a shorter name, and the last zone allowed must be the root. That makes
  16 queries at most, and no resolver bytes are ever sent back. The chain's
  size is checked after every answer. Each hostile case in
  `test/core/dns/assembly_test.gleam` asserts its exact number of queries.
- A ratchet state is never changed by `encrypt` or `decrypt`; a failed
  decrypt consumes nothing, and a key is spent exactly when the caller
  keeps the returned state (spec §5.3). Encryption is deterministic in the
  state, so a ciphertext must not leave the process before its state is
  committed.
- Authentication is hybrid (`docs/adr/005-hybrid-authentication.md`):
  every signature check (identity binding, both prekey signatures, the
  joiner's transcript) requires the Schnorr and the ML-DSA-65 half, and
  `keys` has no function that verifies one half alone. `respond` verifies
  the transcript before any agreement. Each check is mutation-tested in
  `packages/primitives/test/primitives/hybrid_auth_test.gleam`.
- `pqxdh.wire_version` names the handshake and its classical signature scheme
  (2 is secp256k1 Schnorr; 1 was Ed25519 and is refused, ADR-021), and
  `snapshot.format_version` moves with it. A new scheme takes a new number.
  `snapshot.is_older` lets the daemon tell an older release's state from a
  damaged one.
- Skip bounds are checked before any key is derived; the skipped-key store
  evicts its oldest keys rather than refusing, and `decode_state` refuses
  a stored count over the bound.
- A sender never offers the mailbox's full retention by its own clock: the
  first offer sits `retention_slack_seconds` below it, the list of offers is
  finite (`max_deadline_offers`), no offer is past the row's deadline, and
  for a row whose deadline is still ahead no offer is `now` or earlier (a
  row exactly at its deadline is offered the deadline, which the mailbox
  refuses) (`test/core/retention_test.gleam`, with properties). A mailbox
  whose clock trails the sender's by up to the slack accepts the first
  offer, and one up to 529 650 s (about 6.1 days) behind accepts some
  offer. The pure simulation does not model clock skew and still stores
  envelopes under the row's deadline.
- A ticket's decoder is total and strict: lowercase, the checksum before
  the payload, exact lengths, zero padding; whatever it accepts re-encodes
  to the same text, and every single substitution and any eight are
  caught (`test/core/ticket_test.gleam`, with properties; the checksum
  against BIP-93's vector 5 in `codex32_test.gleam`). `open` returns
  nothing that has not passed both the AEAD and the commitment, and every
  derived value has its own label. Mutation-checked: dropping the
  commitment check, or deriving the commitment key under the AEAD key's
  label, each fail a test there.
- An intro request opens to nothing unless every check of profile §13
  passes in order, and the refusal is one opaque `Error(Nil)`. The
  checks that precede a primitive (length, version, prefix) are tested
  with a suite that panics if a primitive runs. Mutation-checked: skipping
  the commitment, accepting nonzero padding or a ticket or description
  length past its limit, ignoring the prefix, dropping `key_hash` from or
  reordering the extract's inputs, a mistyped label, an unbound header and
  leaving the ephemeral key out of the schedule each fail a test in
  `test/core/intro_seal_test.gleam` or in
  `packages/primitives/test/primitives/intro_seal_test.gleam`, which
  reproduces the independent vectors in `intro_seal_vectors.txt` byte for
  byte through the test-only FIPS 203 reference. Dropping `key_hash` from
  both directions at once survives the round trip and is caught only by
  the vectors.
- A name record has one spelling: lowercase names and hex, a port without
  sign or leading zero, printable ASCII only, one `pondline:` string per
  RRset, and an owner name that mirrors BIP 353 (`.user._pondline.`).
  Mutation-checked in `test/core/name_record_test.gleam`. Never cut a
  record's newline with a grapheme function: CR LF is one grapheme.
- A pin change that needs approval cannot become a pin without the
  operator's identifier. `Pin`, `Change` and `ChangeId` are opaque. Only
  `check_pin` turns a finding into a pin. `pin_from_row` reads back a stored
  one, so never build a row from a lookup. An identifier matches one exact
  change, on the whole hash of the old pin (its date and revision included)
  and the new finding. Make a `ChangeId` only from what the operator typed.
  The types cannot enforce that, because `change_id`'s text can be parsed.
  No cause hides another, and all 32 combinations are tested. The permission
  to use the web origin is `resolver.OriginPolicy`, which is separate, and
  neither grants the other.
- A pin's revision is 1 at first contact and rises by one each time the pin
  is replaced, so no two pins of a name are equal while it keeps one.
  Compare the whole pin, the revision included, in the compare-and-swap. A
  date is not enough: it is in whole seconds, and a clock can be set back. A
  pin could then move away and back, and an old identifier or `PinWrite`
  would work again. Deleting a pin or restoring a backup resets this.
- A proof of work is judged on the leading bits of byte 0 downward, within
  16 to 28 bits, over the label, queue, challenge, request digest and
  nonce in that order; the challenge is checked against an independent
  Python computation in the primitives test.
- A pending intro request is never newly `Approved` after its deadline,
  and the clock never ends an `Approved` one: `Tick` expires only
  `Pending`, so a crash after the relationship committed and before `Redeem`
  was recorded still resumes to `Redeemed`. Only redemption's outcome ends
  `Approved`, as `Redeemed` or, for a permanent failure, `Failed`. This
  module does not stop a late contact. The daemon's engine checks the
  sealed deadline when it makes one, and the accept path checks the
  invitation's own, which a custom requester can make later. Final states stay final, a late
  `RedemptionFailed` never undoes `Redeemed`, and an accepted event
  repeated changes nothing (`test/core/intro_request_test.gleam`, with
  properties; mutation-checked).
- An application message the relationship would store under an identifier
  it already used (`UsedId`) is ignored: the session advances, the plan is
  the `Processed` record and one `RepeatedMessage`, with no delivery, receipt
  or budget; only application messages consult the history
  (`test/core/dedup_test.gleam`, ADR-010). Mutation-checked: ignoring the
  history fails it.
- The fake `Suite` used by tests lives under `test/` only, so it cannot be
  compiled into a release (spec §13.3).
- A retransmit is the same committed padded ciphertext under a new envelope
  identifier, never a re-encryption; only application messages (while
  `Active`) and `Accept`/`Reject`/`Close` are sent again, never receipts or
  the handshake. A receiver answers a known fingerprint with
  `resend_receipt` and never delivers it again, at most
  `max_retransmits` extra times per ciphertext and never after the message
  expired (`test/core/retransmit_test.gleam`).
- The pure simulation (`test/core/world.gleam`, §13.1) models the shell as
  production behaves: an outbox row stops being resent once the mailbox
  answered it, the mailbox keeps a tombstone for every acknowledged
  envelope and sweeps envelopes past their retention deadline, and a stored
  row whose receipt window passes is retransmitted (`Retransmit`). The heal
  phase (`world.heal`) only turns faults off and lets time pass, moving the
  clock through the receipt windows, so a message a mailbox corrupted or lost
  (`Corrupt`, `Lose`) must still be delivered once and receipted. The
  remaining excuses are `receiver-closed`, `message-expired`,
  `message-expired-before-receipt`, `sender-closed`, `close-expired` and
  `row-for-a-queue-never-created`. Mutation-checked: never scheduling a
  retransmit fails the swarm with "committed message was never delivered",
  and never remembering a fingerprint with "delivered message was never
  receipted". HeldFull is reached by `held_full_test`, not by random
  schedules; its refused messages are now delivered by their retransmit
  once the budget is raised.
- Swarm seeds (`test/core/swarm.gleam`): byte 0 mode (chaotic or benign,
  approval, budget), bytes 1..2 the fault mask (one bit per `world.Fault`,
  nine classes, `Loss` the newest at bit 8),
  then three-byte ops. `swarm_test` plays 40 generated seeds and checks that
  a seed replays to an identical world. For a campaign, build with
  `gleam test` once, then
  `erl -noshell -pa build/dev/erlang/*/ebin -eval 'core@swarm:campaign(5000, 7), halt().'`
  (prints the seed and run index of the first failure); replay one seed
  with `PONDLINE_REPLAY=<hex> gleam test` or
  `core@swarm:replay("<hex>")`.
- `core/tlv`, `limits.padded_size`, `envelope.pad`/`unpad`/`from_wire`,
  `retention.offers` and `retransmit.due_at` are transcribed into Lean and
  proved (`formal/lean`, `docs/formal/lean.md`), and so is the arithmetic
  of spoken pairing codes (ADR-016): `kemeleon.encode` and `decode`,
  `nameplate.from_int`, `parse` and `to_string`, the index slicing inside
  `pairing_code.generate`, `pake_common.lv_encode` and
  `encode_public_context`, `rendezvous.public_context`, and
  `elligator2.map_to_curve`, `decode_u_coordinate` and
  `encode_u_coordinate` (`formal/lean/Pondline/Kemeleon.lean`,
  `Nameplate.lean`, `PairingCode.lean`, `PakeCommon.lean`,
  `Elligator2.lean`). The proofs hold for Gleam only while
  `test/core/formal_vectors_test.gleam` passes: it replays the 12 995
  generated vectors in `test/core/formal_vectors.txt` against the real
  functions. Changing any of these functions means changing its Lean
  definition and rerunning `formal/lean/check.sh --write`; never edit the
  vectors by hand. For Elligator 2 only the output range and two
  symmetries are proved; that its output lies on the curve is tested,
  not proved. Mutation-checked: a non-minimal BigSize, a repeated type,
  ignored unknown even types, an off-by-one halving, a dropped slack, `<`
  for `<=` on the retransmit deadline or on a bucket, a miscounted
  length prefix, a big-endian or draft-bound `vector_encode`, ten-bit
  index fields and an unreduced Elligator 2 `x2` each fail it
  (`docs/formal/lean.md` has the table, and the Lean-side mutants).
- `fake_suite.seeded(n)` draws identifiers from a seeded counter, so a
  simulation run depends only on its seed; `fake_suite.suite()` keeps a
  process-wide counter for tests that build several suites. Its `sha512`
  is a deterministic 64-byte stand-in, not SHA-512.

The spoken-code PAKE and run (ADR-016). Implemented and tested as below;
assumed, per the ADR, are that the draft's argument carries over to a
store-and-forward rendezvous, that the confirmation and hand-off
derivations are sound uses of the session key, and the timing argument.

- Kemeleon's encoding differs from `draft-irtf-cfrg-kemeleon-02` §4.1 at
  exactly one point. `vector_encode` reduces the draw into
  `(2^3128 - 1 - value) / 3329^256 + 1` multiples, one fewer than the
  draft's inclusive bound for the single polynomial value
  `2^3128 mod 3329^256`, whose largest draft multiple sums to exactly
  2^3128 and so cannot be written in 391 bytes (it came out as zeros and
  decoded to another key). Every other value has the draft's range, so no
  draft vector moves, and the encoding is a bijection onto 391-byte
  strings (proved in Lean; found by writing the round trip as a theorem;
  tracked upstream as Roasbeef/pondline#10). Pinned by
  `kemeleon_test.the_drafts_overflow_point_round_trips_test` and by the
  two `kem.enc` vectors at that value and their `kem.dec` lines in
  `formal_vectors.txt`; reverting to the draft's bound fails both.
- Kemeleon's `decode` is total: every string of `encoded_key_bytes`
  decodes to a well-formed ML-KEM-1024 encapsulation key, so a wrong
  password at OQUAKE unmasks to something indistinguishable from a key.
  That is the property OQUAKE rests on, checked over arbitrary bytes with
  the test file's own FIPS 203 decoder
  (`decode_is_total_and_yields_valid_keys_test` in
  `test/core/crypto/kemeleon_test.gleam`) and, over the real primitives,
  as a key OpenSSL accepts
  (`every_string_of_the_right_length_is_a_public_key_test` in
  `packages/primitives/test/primitives/bua_skem_test.gleam`). The formal
  model finds Kemeleon load-bearing for the hybrid claim specifically:
  without it the code falls to an X25519 break alone
  (`docs/formal/crypto.md`, rendezvous finding 2).
- OQUAKE's `finish` and the combiner's `responder_finish` never report a
  wrong password. A tag that does not verify, or a failed decapsulation,
  yields a fresh random key, drawn whether or not it is used, so both
  outcomes make the same suite calls. Completion is therefore no evidence
  the peer held the words, and `core/rendezvous` confirms explicitly
  (`a_changed_tag_finishes_with_the_fallback_test`,
  `e4_changed_tag_gives_an_unrelated_key_test`).
- CPace aborts with `LowOrderShare` when the shared point is the
  identity, checked in `cpace` itself as well as by the suite's X25519,
  so the abort does not rest on OpenSSL refusing zero
  (`the_abort_holds_for_a_suite_that_returns_zero_test`; over the real
  primitives, cpace-21 B.1.10 and pqpake-03 E.5.4).
- `pairing_code.decode` is total and strict: at most
  `max_pairing_code_bytes`, lowercase ASCII letters, digits and single
  hyphens, exactly six nameplate digits and three listed words, no case
  folding or trimming. What it accepts re-encodes to the same text, so a
  mistyped word is refused locally and never spends the code. No
  `CodeError` carries any of the text; `UnknownWord` carries a position
  (`errors_never_carry_the_text_test`, and the properties in
  `test/core/pairing_code_test.gleam`). `nameplate.parse` accepts only the
  zero-padded spelling.
- The rendezvous states fix the order of the steps but not single use:
  a Gleam value can be stepped twice. Each step run on a second message at
  the same index hands the peer another guess at the words, so the shell
  MUST take only the first message at each index and drop the run on any
  `RunError`. Nothing in `core` enforces this; `daemon/pairing` does, and
  `packages/daemon/test/daemon/pairing_test.gleam` checks it against a
  mailbox that serves two messages at one index.
- `m4` is sealed once. The hand-off key and nonce are fixed by the
  session key, so `inviter_release` is the only sealing path, it seals
  only after `confirm_J` matched in constant time, and the caller keeps
  and resends the returned bytes. The release is deterministic in the
  run, which the tests state as a property
  (`the_release_is_deterministic_in_the_run_test`,
  `a_release_is_the_same_bytes_every_time_test`).
- Secrets stay opaque: the password, generator, scalars, shared points,
  decapsulation key, Kemeleon randomness, every session key, the
  confirmation key and the ticket are `Secret`s or live inside opaque
  states, and no `CpaceError`, `CombinerError`, `RunError` or `CodeError`
  carries bytes. Each module's test file renders its values and checks
  that no secret appears (in `primitives`, `nothing_prints_a_secret_test`
  for the whole run).
- Every message's length is checked before anything else, so a message
  of the wrong shape is `MalformedMessage`, never a counted guess.
  `MalformedMessage` and `LowOrderShare` are interference; only
  `ConfirmationFailed` may be a spent guess.
- What the draft's vectors pin, through fixtures in
  `packages/primitives/test/vectors/`: cpace-21 B.1 the CPace suite
  (generator, shares, shared point, key) and B.1.10 its low-order aborts;
  pqpake-03 E.4 the CPace wrapper, the OQUAKE stage and CPaceOQUAKE end
  to end for both roles, and E.5.4 the neutral-element abort; E.2 OQUAKE
  alone under its own DST; E.1.2 ML-BUA-sKEM (the vector key re-encodes
  byte for byte, and its key, ciphertext and secret follow from its
  seeds). The run's key schedule and public context
  are pinned by a vector from an independent script, not from the draft.
  Elligator 2 is also checked against cpace-21 A.5's reference map, run
  in Python on inputs that take both branches.
- ML-KEM's own steps inside the vectors are reproduced from their seeds,
  in `primitives`' tests only. The vectors fix ML-KEM's randomness
  (`keygen_seed`, `encaps_m`), which OTP cannot take, so a test-only FIPS
  203 reference (`packages/primitives/test/primitives/mlkem_reference.gleam`,
  held to NIST ACVP and to OpenSSL first) derives the key pair, ciphertext
  and shared secret, which must equal the vector's. The vector tests
  replace only the suite's encapsulation with the reference's seeded one,
  for the derived key alone; decapsulation is OpenSSL's with the derived
  key, and everything OQUAKE computes runs for real. The draft's values
  cannot pin `z`, the second half of `keygen_seed` (it enters only the
  implicit-rejection key; ACVP pins it). The reference is under `test/`
  and cannot reach a release.
- In `core`'s own tests ML-KEM is a stand-in: `kem_suite` in
  `test/core/crypto/oquake_test.gleam` and, made public for
  `rendezvous_test`, in `test/core/crypto/cpace_oquake_test.gleam`. The
  fake suite's ML-KEM keys fail Kemeleon's modulus check, so these
  replace the three ML-KEM fields with a KEM whose keys are well formed
  and whose secret is a hash of key and ciphertext. It is no KEM against
  an attacker; it keeps only what agreement depends on.
- Mutation results recorded in the test files cover the code text, not
  the cryptography: `nameplate_test` (both range bounds, and a digit
  guard admitting `+`, which only a stray byte mid-string exposes) and
  `pairing_code_test` (uppercase admitted, a fourth word accepted,
  ten-bit fields, a four-byte draw, a wrong slot width, a skipped first
  bit; `search` was not mutated). The PAKE and run tests record no
  mutation runs; the arithmetic under them is mutated through the Lean
  conformance vectors instead (above).
- `elligator2` and `kemeleon` compute over Gleam's `Int`, which is a
  float on the JavaScript target; they are correct on the BEAM only.

## Deep Docs

- `docs/spec.md` §10.1 (functional core), §11.3 (limits), §13 (invariants
  and test strategy).
- `docs/adr/006-end-to-end-retransmit.md` (retransmission and
  regenerated receipts).
- `docs/adr/008-deadline-slack.md` (retention slack and shorter offers).
- `docs/adr/009-invitation-tickets.md` (tickets, the sealed blob) and
  `docs/crypto-profile-v1.md` §11.
- `docs/adr/010-dedup-and-quarantine.md` (repeated identifiers).
- `docs/adr/017-named-intro-endpoints.md` (named intro endpoints) and
  `docs/crypto-profile-v1.md` §13 (the seal and the proof of work).
- `docs/adr/016-spoken-pairing-codes.md` (the spoken code, the PAKE, the
  rendezvous), `docs/crypto-profile-v1.md` §12 (its bytes), and
  `docs/formal/crypto.md`, "Spoken pairing codes" (the ProVerif model).
- `docs/crypto-profile-v1.md` (the profile, byte for byte),
  `docs/adr/002-pq-crypto-over-otp.md` and
  `docs/adr/005-hybrid-authentication.md`.
- `docs/gleam-style.md` Part IV §5 (purity layering).
- `docs/formal/lean.md` (the Lean proofs and the conformance vectors).
