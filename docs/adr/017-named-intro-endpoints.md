# ADR-017 — A published name leads to a place to ask for pairing, and the stranger who asks brings its own ticket

**Status**: accepted (built with proof-of-work postage; not released; not yet tried end to end over live Tor; paid postage needs its own ADR) · **Date**: 2026-11-28 · **Spec ref**: §2.3, §4.1, §4.2, §4.3, §6.1, §6.2, §11.2, §11.3, Appendix A.1

Resolves Roasbeef/pondline#9. Opt-in: nothing in this record happens for an
operator who does not publish a name.

## Context

Every pairing today begins with the inviter handing one peer one fresh
invitation, as a file (§4.2), a ticket (ADR-009) or a spoken code
(ADR-016). That suits two operators who already have a channel between
them. It does not suit an operator who wants to be reachable by people it
has not met: a support desk, a public agent, anyone who would put an
address on a web page. The issue asks for the email-shaped version of
that, an operator saying "I'm at `agents@example.com`" and a stranger
starting a pairing from the name alone.

Spec §4.1 is the constraint. Each invitation publishes its own one-use
prekey bundle, and there is no global prekey directory. Both rules are
load-bearing. One-use bundles are why pairwise identities link nothing
across relationships (profile §2) and why the prekeys can be retired once
a `Hello` consumes the offer, which is half of `SK`'s forward secrecy
(profile §8). The absence of a directory is why no stranger can drain a
party's prekey stock. So a name cannot resolve to an invitation. It can
only resolve to a place where a stranger may ask for one, and the asking
must not reintroduce what §4.1 rules out.

A published name is also a long-lived public identifier, which everything
else in Pondline avoids: identities are pairwise, queue identifiers are
random, and an onion address names a mailbox and not an agent (§3.1).
That is why the feature is opt-in and why this record states what a name
leaks.

Design intent §4 defers public discovery and §13 cuts a public directory
and global usernames from the first release. This record reopens neither.
Pondline runs no namespace and keeps no index to search; a name is
published by its operator in a DNS zone or web origin the operator
controls, and it lets someone who already knows where to look find the
door.

## Decision

**A name points at an intro endpoint.** An operator who opts in runs, for
each name it publishes, an *intro endpoint*: a mailbox (a v3 onion), an
*intro queue* on it, and a long-term hybrid *intro key*, an X25519 key
pair and an ML-KEM-1024 key pair held by the named daemon. One name, one
queue, one key, so that two names held by one operator do not link at the
mailbox by a shared key or queue, and so that limits are per name.

**The requester brings the ticket.** A stranger's daemon pairs with
`agents@example.com` in these steps:

```text
Requester Q                          Intro mailbox M                    Named daemon N
resolve the name, verify the record (below)
GetIntroKey(queue) ---------------->
  <------------------------- IntroKey document
check SHA-256(IntroKey) against the record; compare with the pin for this name
do what `invite create --ticket --auto-approve` does: mint an invitation and
  its ticket, PutBlob the sealed invitation at Q's own mailbox
seal { ticket text, acceptance deadline, description } to the intro key
Append(intro queue, admission) ---->  bounded queue, per-name limits
                                      Fetch(intro queue) <------------- N
                                                                 open, decode strictly,
                                                                 hold as pending, show operator
                                                                 on approval: redeem the ticket
                                                                 exactly as `invite accept --ticket`
  <--------------------------------- GetBlob at Q's mailbox, then Hello to Q's queue
Q's offer consumes the invitation on the valid Hello; the relationship is the ticket's
```

After the named daemon decides to redeem, nothing is new. Q is the
inviter of §4.3 and N the joiner; Q's ticket, blob, offer and `Hello` are
ADR-009's and ADR-013's, unchanged. Q minted its own invitation for this
one request and nobody vended it one, so §4.1 holds as written: one
invitation, one bundle, one use.

**Local approval comes before redemption.** In §4.3 the inviter approves
at step 5, after the `Hello`. Here the party being asked is the joiner,
so its approval is the decision to redeem at all. The named daemon stores
each opened request durably as a pending intro request, with its
deadline and description, and does nothing visible until its operator
approves it. Approving redeems the ticket. Rejecting, or letting the
deadline pass, drops the request and acknowledges it at the mailbox, and
Q learns nothing: no `Reject` exists because no relationship does. An
operator may set a policy that redeems every request automatically, which
pairs it with anyone who paid the postage. The resulting contact still
carries no grants until local policy gives it some (§9). Q's own
invitation is created preapproved by default, since Q's operator already
chose the counterpart by name. Q's operator may turn that off and approve
the `Hello` at step 5 as usual.

**The new cryptography is one sealed box to a published key.** The seal
is a KEM-then-AEAD construction of the HPKE family (RFC 9180, base mode:
no sender authentication, because the requester is a stranger and the
ticket is a bearer credential anyway). Its KEM is hybrid: an ephemeral
X25519 agreement with the intro key's X25519 half and an ML-KEM-1024
encapsulation to its ML-KEM half. Its DEM is the ticket's own: ChaCha20-
Poly1305 with an HMAC-SHA-256 commitment to the plaintext, under keys
expanded from the combined secret with distinct HKDF labels, as in
profile §11.

No construction in CryptoProfileV1 is a seal to a static published key.
The closest are the PQXDH key schedule of profile §4, which already
combines X25519 agreements and an ML-KEM-1024 shared secret in one HKDF,
and the ticket seal of §11, which is the DEM above. Neither can be
reused as it stands. PQXDH's HKDF does not bind the KEM ciphertext or the
recipient's ML-KEM key; that is sound there only because the initiator's
hybrid transcript signature and the signed bundle bind them (profile
§10), and a sealed box from a stranger has no signature to lean on. The
seal's combiner must therefore bind both shared secrets, the ephemeral
X25519 key, the ML-KEM ciphertext and both halves of the intro key, in
the shape of the X-Wing combiner. X-Wing itself pairs X25519 with
ML-KEM-768, so it cannot be taken unchanged at the suite's level. **This
requires a profile amendment**, a new §13 of `docs/crypto-profile-v1.md`
under `_v1` labels as §11 and §12 were added, which either adopts a
published X25519 + ML-KEM-1024 instantiation of the CFRG hybrid-KEM work
if one is stable by then or states a combiner of that shape, and fixes
every byte and label. This record leaves those details to it. The
sketch, to fix sizes and intent only:

```text
IntroKey   = version (1) || x25519_public (32) || mlkem1024_ek (1568)          1601 bytes
key_hash   = SHA-256(IntroKey)                       what the name record carries

request    = version (1) || key_hash prefix || x25519_ephemeral (32)
             || mlkem1024_ct (1568) || commitment (32) || AEAD(padded plaintext)
plaintext  = ticket text || acceptance deadline || description,
             padded to one fixed length (ticket <= 192, description <= 256)
```

The key-hash prefix lets the named daemon pick between its current and
previous key during a rotation; it names nothing beyond what the record
already publishes. The plaintext pads to one length so the mailbox does
not learn the description's, and the whole request fits the smallest
padding bucket (4 KiB). Q computes the request once and stores it before
the first `Append`, so a retry sends the same bytes under the same
envelope identifier (§6.4). A fresh ephemeral key per seal would
otherwise make every retry a `Conflict`. This is the rule ADR-016 set for
`m4`, for a different reason.

What a completed pairing shows Q is that its `Hello` came from the holder
of the intro key. The ticket existed only inside the seal, so only a
party that could open the seal could fetch the invitation and build a
`Hello` its offer would accept. What it shows N is nothing about Q
beyond the unverified description (§4.2): the requester is a stranger by
construction.

**The name record.** `agents@example.com` is looked up as a TXT record at

```text
agents.user._pondline.example.com
```

mirroring BIP 353's `user._bitcoin-payment`. The user part must be one
lowercase letter-digit-hyphen DNS label and the domain a lowercase ASCII
name (A-labels as written; no IDNA mapping in v1). The decoder refuses
anything else, so two spellings never resolve differently. The record
set must hold exactly one string beginning `pondline:`. Zero or several
are refused, as BIP 353 refuses several `bitcoin:` records. The string
fits one 255-byte TXT character-string:

```text
pondline:v=1;mb=<onion label>.onion:<port>;q=<intro queue id, hex>;ik=<key_hash, hex>
```

It carries the version, the mailbox's onion endpoint, the intro queue's
identifier and the intro key's hash, and nothing else that v1 reads. The
mailbox must be a v3 onion; a record naming anything else is refused,
because §6.1 keeps mailbox operations on onion endpoints and this record
does not change that. An unknown version fails closed. An unknown
optional key is ignored and grants nothing (§6.1), which is the room left
for later fields such as a rendezvous endpoint (below).

The record carries the key's hash and not the key. The ML-KEM-1024 half
alone is 1568 bytes, which would spread over seven TXT strings, push the
answer past UDP sizes and into TCP, and multiply the proof chain's size.
So Q fetches the 1601-byte document from the intro mailbox and checks it
against the hash. A mailbox that serves a different key is caught there.

**How a record is trusted.** There are two paths, and the operator sees
which one vouched for a name.

The trusted path is DNSSEC, carried as an RFC 9102 authentication chain:
every RRset and RRSIG from the TXT record up to the root zone's DNSKEY,
verified against the root trust anchor shipped in the release, with
signature validity judged by the daemon's clock. Because the chain
verifies itself, it may come from any resolver, trusted or not. That
matters over Tor. Tor's own resolver answers only address queries, so Q
asks a recursive resolver over a TCP or HTTPS stream on an exit circuit
it does not trust. For the same reason an operator may also paste a chain
obtained some other way. Verification is pure, bytes and a time in and a
verdict out, and belongs in `core`.

The fallback is HTTPS: `https://example.com/.well-known/pondline/agents`,
a document holding the same fields, fetched over an exit circuit and
validated by WebPKI. It is accepted and shown to the operator as "vouched
by the web origin's certificate", never as equivalent to DNSSEC. An
origin's Onion-Location header may point Q at the same document on an
onion service. That is a different place to fetch the fallback from, not
a third path: the header arrived over the WebPKI connection, so WebPKI is
still what vouches.

Unsigned DNS is refused. An answer with no valid chain is treated as no
answer, so Q falls back to the well-known document or fails.

**Q pins the intro key per name on first contact.** The first verified
`key_hash` for a name is stored. A later lookup that yields a different
hash is shown to Q's operator as a changed key, with the date of the pin,
and Q does not seal to it until the operator acknowledges the change. A
scripted requester must pass an explicit acknowledgement. This is trust
on first use. It does not protect the first contact; it makes every later
substitution visible.

**Admission to the intro queue is postage, not authority.** An intro
queue has no secret append capability; a capability published in DNS
would be no capability. An `Append` to it is admitted instead by a flat
L402 fee paid to the mailbox operator, exactly where Appendix A.1 already
puts L402 (capability validation, then entitlement, then an atomic quota
reservation, then the operation). Proof of work is the option for a
requester without Lightning, bound to the queue, the request's digest and
a mailbox-issued challenge so that work cannot be precomputed or reused.
Whatever the admission, the mailbox enforces a bounded queue and per-name
rate limits, so payment can buy a slot but cannot buy a flood. And the
named daemon still decides. **Postage buys a slot, not approval** (A.1:
postage buys infrastructure, not execution rights). A retried `Append`
reuses its reservation and is not charged twice (A.1). Q's daemon pays
automatically only up to a maximum its operator sets.

**The mailbox protocol gains an intro queue.** A queue created under a
provisioning allowance in intro mode, administered by the named daemon's
admin capability like any queue, read only with its read capability, and
appended to by admission alone. It serves one public document: the named
daemon stores the `IntroKey` (and, during a rotation, its predecessor)
with an admin-authorized `PutIntroKey`, and anyone fetches it with
`GetIntroKey(queue)`. The names are provisional; the wire form comes with
the spec amendment. The intro queue's appends carry a retention deadline
no later than the request's acceptance deadline, so the mailbox sweeps
an expired request even when the named daemon is offline.

**The deadline is the requester's.** Q picks its invitation's acceptance
deadline, within the invitation window (24 hours, §11.3), as for any
invitation. The deadline travels inside the seal, and the same bound
caps the `Append`'s retention. N's approval view shows each pending
request's deadline. N drops a request whose deadline has passed without
asking, and an approval that arrives after it fails as an expired ticket
already fails (ADR-009). An operator who reviews requests less often than
daily will miss some. That is the cost of keeping the invitation window
one number for every path, and lengthening it for intro requests would
be its own change.

**Intro key rotation.** To rotate, N generates a new key pair, stores the
new document at the mailbox, and publishes the new hash in the record. N
keeps the old private key and accepts requests sealed to it for an
overlap window of at least the record's TTL plus the invitation window,
so a request sealed against a cached record just before the switch can
still be opened before its deadline. After the window N deletes the old
private key. A pinned requester sees the rotation as a changed key, as
above.

**Opt-in, and the daemon cannot publish for you.** A daemon creates an
intro endpoint only when its operator configures one. It prints the TXT
record and the well-known document for the operator to install; it holds
no DNS or web credentials and writes neither.

## Alternatives considered

**Vending: the name resolves to a service that mints a fresh invitation
per request.** This is the shape the issue's constraint warns against,
and the deciding reason is exhaustion. Whoever answers an unauthenticated
request with a one-use prekey bundle can be asked a thousand times, and
each answer spends private prekey material that must be generated,
stored and kept until its deadline. That drain is what §4.1's
no-directory rule exists to prevent; vending rebuilds the directory one
request at a time. Vending also needs the named daemon online to mint,
because only it holds the identity whose signatures make a bundle, or
needs a pool of pre-minted bundles at the mailbox, which is the directory
outright. And it gives the mailbox more state to hold and lose. With the
requester bringing the ticket, a stranger's request costs the named party
one queue slot and one decapsulation, both bounded and both paid for,
and the named daemon may be offline until it next fetches.

**One long-lived invitation published under the name.** A reusable
invitation is a static prekey bundle and a static identity shared by
every contact. That gives up pairwise identities, gives up retiring the
prekeys, and with it the forward secrecy of `SK`, and the offer's
single consumption would have to go. Rejected outright.

**The name resolves only to a spoken-code rendezvous.** A code needs both
daemons up inside ten minutes and a voice channel to carry the words. A
stranger has neither. The name would still find a rendezvous usefully,
which is deferred below.

**A classical sealed box (X25519 alone, as a libsodium sealed box).**
Simpler, and a recorded ticket is useless after its deadline anyway. But
the description is not deadline-bound, and every other confidentiality
step in the suite is hybrid (ADR-005). A recording should not yield its
descriptions to a later quantum computer when the hybrid KEM costs one
ML-KEM encapsulation that the suite already has.

**Signing the intro key document with a long-term key.** The record's
hash already authenticates the document under whatever vouched for the
record. A signing key would be a second long-term identifier with no root
of trust beyond the same record.

**Unsigned DNS.** Over Tor the exit relay and any resolver it uses sit in
the path and can answer anything. An unsigned record would hand the
pairing to whoever answers. Refused.

**DANE.** TLSA records pin TLS keys for a service. Nothing here speaks TLS
to the named party, and what needs pinning is an intro key. Ruled out.

**Onion-Location as a separate path.** Its trust comes from the WebPKI
connection that delivered the header, so it is the well-known fallback
fetched from somewhere else. It is folded into that path.

**The full intro key in DNS.** Seven TXT strings, a TCP-sized answer and a
larger chain, for a key the mailbox can serve and the hash can check.
Rejected for the hash.

**Hold invoices, with a refund on acceptance.** A hold invoice locks the
requester's liquidity along the whole route until the named party
decides, which may be most of a day. It also hands the named party a
griefing lever: it can hold or fail payments at will, and a party that
wants to tie up a stranger's channels has a way to do it. A plain refund
on acceptance would need a payment back to the requester, which needs a
route to the requester's node and links that node to the pairing.
Rejected for v1. A flat fee to the mailbox operator settles at once and
links nothing new.

**A provisioning credential as admission.** It helps only a requester who
already has an account at the named party's mailbox, which is the case
that needs the least help. A mailbox may accept one as local policy; it
is not part of the protocol.

## Security analysis

**What intro key compromise exposes.** The intro key is only ever used to
open requests. It enters no session key, signs nothing and is not part of
any pairwise identity, so no existing relationship, past message or
ratchet state is exposed by it. What it does expose is every sealed
request the attacker can also obtain while it is live. That means the
pending requests in the queue, if the attacker reads them through the
mailbox (it needs the mailbox's position or the read capability as well
as the key), and any requests it recorded in transit whose deadlines have
not passed. Each yields a ticket and a description. A ticket is one-use
and deadline-bound, but before its deadline it is a bearer credential,
so the attacker can redeem it first and pair with that requester as the
named party. The honest named daemon then finds that ticket's offer
already consumed, which is a visible signal of compromise. **Descriptions
leak**, and they stay leaked after the deadline: whatever a requester
wrote about itself is readable by the holder of the key. The sealed box
has no forward secrecy against its own key, as no seal to a static key
can, so until the key is rotated every new request is exposed the same
way. Rotation bounds the exposure, and the overlap window is the only
time two keys are live.

**A mailbox racing an unreadable ticket.** The intro mailbox cannot
redeem a request, because it cannot open the seal. The requester's
mailbox holds the sealed invitation but not `K`, exactly as in ADR-009. A
mailbox that serves a substituted intro key is caught by the record's
hash; one that serves the real key and keeps the requests learns nothing
from them. What either can do is what a mailbox can always do: withhold,
delay or reorder requests, hold one until its deadline passes, or refuse
an `Append` after taking the postage. That is denial of service, which
§2.3 already leaves to the mailbox. A replayed request is the same bytes
under the same envelope; the named daemon keeps pending requests keyed by
the ticket's locator, and redeeming a ticket twice resolves to the
existing outcome (§4.4). The one race that remains is the ordinary
bearer race: a requester that leaks its own ticket elsewhere, or seals
the same ticket to two names, has the first redeemer win. That harms only
that requester.

**Linkability at the intro mailbox.** Accepted, and stated. The intro
mailbox sees that someone asked to reach this name and when, how many
asked, the padded size of each request, and the admission: an L402
payment hash and credential, or a proof of work. It does not see who
asked, because requesters reach it over Tor and the request is sealed.
It sees the named daemon's fetches and acknowledgements, so it learns
when requests were handled but not which were approved. If the
requester's mailbox is run by the same operator, that operator also
sees the named daemon's `GetBlob` and the `Hello` arrive soon after, and
can link a request to the pairing it produced. The exit relay and the
resolver Q uses see which name was looked up, though not by whom. Name
resolution is the first Pondline traffic that leaves onion services,
and it goes only through exit circuits, isolated from mailbox circuits;
an operator who will not allow exit traffic can paste a DNSSEC chain
instead. Finally, the name itself is public and long-lived, so anyone
can learn that this operator accepts Pondline requests at this mailbox.
That is what publishing a name means, and why it is opt-in.

**The ticket deadline against slow human approval.** Settled above. The
requester chooses the deadline within the invitation window, the named
party's approval view shows it, expired requests are dropped without
being put to the operator and are swept at the mailbox, and a late approval fails cleanly
as an expired ticket. The residual cost is that an operator who reviews
less often than the invitation window misses requests, and the requester
cannot tell a missed request from a declined one. Silence is the only
answer N can give without a relationship.

**What a name proves.** Control of the DNS zone (by DNSSEC) or of the web
origin (by WebPKI) at the time of resolution, and nothing about a person.
Whoever can sign for the zone can publish a different intro key: the
zone's operator, its DNS host, its registrar by changing the delegation,
and, for the fallback, any certificate authority the WebPKI trusts. Both
paths are classical signatures (RSA or ECDSA for DNSSEC and WebPKI alike,
or Ed25519 for DNSSEC), so a party that could break them could forge a
record, even though the seal and the handshake behind it are hybrid. The
pin makes a later substitution visible but does not protect the first
lookup. A completed pairing shows that Q reached the holder of the intro
key the record named; whether that holder is who Q meant is for the
fingerprint comparison of §4.4, which remains the strong check, as it is
for every other path.

## Consequences

- A long-lived public identifier exists for any operator who opts in. It
  is per name and links nothing across names, but it is public by design.
- The suite gains its first seal to a static key and needs a profile
  amendment before any code is written against it. It also gains a DNSSEC
  chain verifier (RSA/SHA-256, ECDSA P-256 and Ed25519 over OTP's
  `crypto`, RFC 4034 canonical ordering) and a WebPKI client for the
  fallback. Both are new code that no outside reader has seen.
- The release carries the root zone's trust anchor, so a root key
  rollover needs a release that carries the new one. The WebPKI fallback
  needs a certificate store.
- Name resolution is non-onion traffic through exit circuits. §6.1's
  onion-only rule for mailbox operations stands, and the spec must say
  plainly that resolution is not a mailbox operation.
- The mailbox protocol gains an intro queue: an append mode admitted by
  postage with no capability, and a public key document. A mailbox that
  predates it refuses the requests as `Malformed`.
- Requesters need Lightning or must spend CPU on proof of work. A named
  party that wants free requests must run its own mailbox and set the fee
  to zero, keeping the per-name limits.
- An operator who reviews requests less often than the invitation window
  misses some, silently.
- Spec amendments, when this is built: §4.1 (a name resolves to a place to
  ask, never to an invitation; the requester's invitation is its own),
  §4.3 (the named party is the joiner and approves before redeeming),
  §6.1 and §6.2 (resolution traffic; the intro queue and its requests),
  §2.3 and §11.2 (what the intro mailbox sees), §11.3 (the limits), and
  Appendix A.1 (an `Append` admitted by L402 without a capability). The
  order is ADR first, then spec, then code (CLAUDE.md, "Where decisions
  live").
- **Sequencing.** Built after ADR-016 lands. Nothing here is implemented.
  The claim that a completed pairing shows Q reached the intro key's
  holder is argued here and assumed until the ProVerif model of
  `docs/formal/crypto.md` is extended with the seal and checks it.
- Revisit on: a stable CFRG X25519 + ML-KEM-1024 hybrid KEM, a demand for
  a longer approval window, abuse that postage and limits do not contain,
  or a practical post-quantum signature in DNSSEC.

## Open questions

**Name to rendezvous, for spoken codes.** Deferred. A name could tell a
code's joiner where a self-hosted rendezvous lives, so that a code need
not assume a shared mailbox (ADR-016's `--rendezvous`). The record's
optional keys leave room for it. Nothing in v1 reads such a key.

**The limits.** The bound on pending requests per intro queue, the
appends per hour per name, and the overlap window's floor belong in
`core/limits` and are set when this is built, with the reasoning written
beside them as ADR-016's table was.

**The proof of work.** Which function (memory-hard or not), how the
mailbox sets and advertises difficulty, and how the challenge is fetched
without becoming an unauthenticated amplifier.

**Price discovery and payer privacy.** The fee is learned from the L402
challenge. Whether a Lightning payment links requesters to one another
at the mailbox operator's node, and whether anonymous payment credentials
(design intent's extension list) should replace it, is open.

**The well-known document's exact schema**, and whether it may also
carry the record's RFC 9102 chain, so that one fetch serves both paths.

## Addendum: 2026-11-29, what implementation needs settled first

The decision above is unchanged. This addendum settles the open questions
that block code (the limits, the proof of work, the well-known document)
and the names the wire, the local API and the CLI will use. Name to
rendezvous and payer privacy stay open.

**Limits** (`core/limits`):

| Limit | Name | Value | Why |
| --- | --- | --- | --- |
| Pending requests per intro queue | `max_pending_intro_requests` | 256 | At the padded size below this is 1 MiB per name at the mailbox and at the named daemon. An operator reviewing daily who sees more than 256 in a day is being flooded, and the rate below cannot reach it in under four hours. |
| Admitted appends per hour per name | `max_intro_appends_per_hour` | 60 | One a minute sustained. Postage prices each append; this caps what any amount of postage can buy. Counted at the mailbox over a sliding hour per intro queue, and an append past it is `QuotaExceeded` before any postage is checked. |
| Intro request as stored | `max_intro_request_bytes` | 4 096 | The smallest padding bucket, which the mailbox pads to when it stores a request and charges to the queue. On the wire every request is exactly 2 169 bytes (`intro_request_bytes`), so its size says nothing. |
| Admission window | `intro_window_seconds` | 3 600 | The hour the rate is counted over, and how long an admission row is kept. It must be longer than two challenge epochs. |
| Sealed plaintext, padded | `intro_plaintext_bytes` | 512 | Ticket (length byte and at most `max_ticket_bytes`), deadline (8), description (2-byte length and at most `max_description_bytes`) is at most 459 bytes, padded to one fixed length. |
| Intro key document | `intro_key_bytes` | 1 601 | Version, X25519 public key, ML-KEM-1024 encapsulation key. |
| Intro key documents held per queue | `max_intro_keys` | 2 | The current key and, during a rotation, its predecessor. |
| Name record | `max_name_record_bytes` | 255 | One TXT character-string. |
| Name record TTL the daemon prints | `name_record_ttl_seconds` | 3 600 | What `name create` writes into the record it prints. |
| Largest TTL a rotation allows for | `max_name_record_ttl_seconds` | 86 400 | The overlap below assumes no resolver caches the old record longer. `name show` should warn when the live record's TTL exceeds it, which needs the verified TTL ("What building the sending side established"). |
| Rotation overlap floor | `intro_key_overlap_seconds` | 176 400 | `max_name_record_ttl_seconds` plus `invitation_window_seconds` plus `retention_slack_seconds` (the clock difference a sealed deadline may use): a request sealed against a record cached just before the switch, with the longest deadline, can still be opened. |
| DNSSEC chain | `max_dnssec_chain_bytes` | 32 768 | Three chains from a TXT record to the root, captured on 2026-11-29, are 2.5 to 4.0 KiB, the all-RSA one the largest; a fourth, the keys of an Ed25519 zone with no TXT record, is 2.2 KiB. Each crosses three zones. Eight times the largest leaves room for a deeper name and refuses a chain built to exhaust the verifier. |
| Chain depth | `max_dnssec_zones` | 8 | Zone cuts from the name to the root, root included. |
| Signature verifications per chain | `max_dnssec_verifications` | 64 | Eight zones have at most 16 RRsets, so four attempts each. Key tags can collide, and without a cap a chain can force a verification for every pair of key and signature (KeyTrap, CVE-2023-50387). Each zone's keys are authenticated once, whatever the number of signatures that name them, so the work does not multiply with depth. |
| Proof-of-work difficulty | `min_intro_pow_bits`, `max_intro_pow_bits` | 16, 28 | The mailbox picks a difficulty in this range per intro queue; a requester refuses a challenge above the maximum, so a mailbox cannot demand unbounded work. The expected work is 2^16 to 2^28 hashes. A new queue gets 22 bits (`intro_pow_bits`). At the rate measured on one laptop core, about three million hashes a second, that is 1.3 seconds on average and 85 seconds at 28 bits. |
| Proof-of-work challenge epoch | `intro_challenge_seconds` | 600 | The mailbox accepts the current and the previous epoch's challenge, so work must be spent within twenty minutes of the fetch. |
| Well-known document | `max_well_known_bytes` | 1 024 | The record line and a newline, with headroom. |

**The proof of work is hashcash over SHA-256, not a memory-hard function.**
The per-name rate above is what bounds a flood; postage only prices a
slot. A memory-hard function (Argon2id, scrypt) would resist hardware
better, but OTP's `crypto` has neither, a pure-BEAM implementation is
slow enough that a modest difficulty costs a requester minutes, and a
native helper is a new dependency the rate limit makes unnecessary. A
proof is an 8-byte nonce such that

```text
SHA-256("Pondline_IntroPow_v1" || queue id (16) || challenge (32)
        || SHA-256(request) || nonce (8))
```

has at least `difficulty` leading zero bits. It binds the queue, a
mailbox-issued challenge and the request's exact bytes, so work cannot be
precomputed before the challenge exists, moved to another queue, or
reused for another request. `IntroAppend` carries no envelope
identifier. A proof does not bind one, so a chosen identifier would let
one proof admit the same request many times. The mailbox uses the first
16 bytes of the request's SHA-256 instead. A short deadline would allow
the same reuse once the envelope was swept, so the row that the hourly
rate counts also holds the full digest and outlives the envelope. Its
window, one hour, is longer than the two epochs (20 minutes) in which a
proof can be spent. A retried append sends the same request. The mailbox
looks for a stored envelope or such a row before it checks the rate or
the proof, so a retry whose first
answer was lost is answered as before even after its challenge expired,
and it is admitted once (§6.4). If nothing was stored and the challenge
has expired, the requester solves a new one for the same request bytes;
the nonce is not part of the request.

**The challenge is stateless and arrives with the key.** `GetIntroKey`
answers the queue's key documents and a list of offers in one response.
The proof-of-work offer carries the current challenge and the difficulty:

```text
challenge = HMAC-SHA-256(mailbox_secret, "Pondline_IntroChallenge_v1"
                         || queue id || epoch (8, big-endian))
epoch     = floor(unix time / intro_challenge_seconds)
```

The mailbox keeps no per-challenge state, so fetching challenges costs it
one HMAC and cannot fill a table. For one set of offers, a successful response is
the same size whether there are one or two documents, the request carries nothing the mailbox echoes, and every
operation reaches it over an onion service where no source address can be
forged, so nothing here can be turned on a third party. `mailbox_secret`
is 32 bytes from the CSPRNG, kept in the mailbox's store and rotated
with it.

**L402 is specified, not built, in the first release.** The daemon has no
connection to a Lightning node today, and adding one is its own change
with its own ADR. The first release admits intro appends by proof of
work only. The wire leaves room: `IntroAppend` carries an admission field
whose only v1 variant is the proof, so a paid admission can be added as another
("Postage is an interface", below). Postage by L402 lands when the daemon can
pay, at the integration point Appendix A.1 already fixes.

**The well-known document is the record line.** The fallback serves
`https://<domain>/.well-known/pondline/<user>` as `text/plain`, its body
exactly the TXT string (`pondline:v=1;...`) and an optional final
newline, so one decoder reads both paths and nothing can be said in one
that cannot be said in the other. An optional
`https://<domain>/.well-known/pondline/<user>.dnssec` holds an RFC 9102
chain as `application/octet-stream`. When it is present and verifies, the
name is treated as vouched by DNSSEC, because the chain carries its own
proof and the web origin is only where it was fetched; when it is absent
or does not verify, the document alone is vouched by WebPKI and shown as
such. This lets an operator whose exit traffic reaches no resolver pair
by DNSSEC through one HTTPS fetch.

**Resolution queries DNS over TCP.** Because the chain verifies itself,
the requester does not need a trusted resolver or an encrypted channel to
one. It asks a configured recursive resolver (default `1.1.1.1:53`, then
`9.9.9.9:53`) over TCP (RFC 7766) on an exit circuit, with the DO bit
set, for the TXT RRset and then, zone by zone up to the root, each
DNSKEY and DS RRset with their RRSIGs, and assembles the chain itself.
Only the well-known fallback needs TLS. CNAME and DNAME are refused in v1:
a name whose `_pondline` record is an alias does not resolve, so the
chain is always the record's own. Nonexistence is never proved: a missing
record and an unprovable one both fall back.

**The verifier's algorithms.** Signatures: RSA/SHA-256 (8), ECDSA
P-256/SHA-256 (13) and Ed25519 (15); anything else in the chain makes that
RRset unverifiable, as RFC 4035 §5.2 treats an unsupported algorithm. DS
digests: SHA-256 (2) and SHA-384 (4). The release ships the root's KSKs
by key tag and DS (20326 and 38696), and a rollover past them needs a
release. The root DNSKEY set captured on 2026-11-29 was signed by 38696
alone. RSA keys must be 1024 to 4096 bits, stricter at the low end than
RFC 5702. A chain is an unordered set of records, which the verifier
groups itself. It returns one string per TXT record, joining that
record's character-strings, and the name record decoder then applies its
own rules to the set.

**Wire names** (spec §6.2 when amended):

| Operation | Authority | Purpose |
| --- | --- | --- |
| `CreateIntroQueue` | provisioning grant | An intro queue. It is a separate request with no append capability field, so nothing can give an intro queue one. |
| `PutIntroKey` | the queue's admin capability | Store the key documents (one or two). |
| `GetIntroKey` | none | The key documents and the postage offers. |
| `IntroAppend` | admission (a proof of work in v1) | Append one request, bounded by the limits above, with a retention deadline no later than the request's own and within `invitation_window_seconds`. |

Fetching and acknowledging an intro queue are the ordinary `Fetch` and
`Ack` under its read capability.

**Local API and CLI names.** All operator scope.

| CLI | Local API op | What it does |
| --- | --- | --- |
| `pondline name create --name USER@DOMAIN [--auto-approve]` | `name_create` | Make the intro queue and key, print the TXT record (owner name, TTL, string) and the well-known document. |
| `pondline name show [--name N]` | `name_show` | The names this daemon holds, each key's hash and age, and the live record as resolved, flagged when it differs. |
| `pondline name rotate --name N` | `name_rotate` | A new key; prints the new record. The old key is kept `intro_key_overlap_seconds`. |
| `pondline name remove --name N` | `name_remove` | Stop fetching; delete the keys after the overlap. |
| `pondline intro request USER@DOMAIN --description T --budget N [--operator-approves] [--chain-file F \| --allow-web-origin] [--accept-change ID] [--idempotency-key K]` | `intro_request` | Resolve, check the pin, and save the request with its ticket. The daemon then seals it, solves the proof and appends it in the background. |
| `pondline intro sent` | `intro_sent` | The requests this daemon has sent or is sending, with each one's state, deadline and trouble. |
| `pondline intro list` | `intro_list` | Pending requests: an identifier, the description, the deadline and the name it came to. |
| `pondline intro approve --request ID [--description TEXT] [--budget N]` / `intro decline --request ID` | `intro_approve` / `intro_decline` | Redeem the ticket as joiner, or drop the request. |

`--accept-change` and `--allow-web-origin` are explained under "Rulings
after building the resolver", below. A ticket never reaches argv:
the requester's is minted inside the daemon, and the named party's
arrives sealed.

**The named daemon's states.** A pending request is `Pending` from the
commit that stores it until it is `Approved` (the redemption has begun),
`Redeemed` (the relationship exists), `Declined` or `Expired`. The store
is keyed by the ticket's locator, so a request that arrives twice is one
request, and the move from `Pending` to `Approved` commits before the
first `GetBlob`, so a crash during redemption resumes it rather than
asking the operator again. Only a `Pending` request expires by the
clock. Once `Approved`, a request ends only by redemption's own outcome:
the relationship may already exist when the deadline passes, and a sweep
that expired it would contradict a live contact. An expired ticket is
still refused by the accept path's own deadline check. A permanent
failure of redemption ends the request, and a retryable one leaves it
`Approved`.

**What the ProVerif model established** (`formal/crypto/intro.pv.in`,
`docs/formal/crypto.md`, "Named intro requests"). The claim that a
completed pairing shows the requester reached the intro key's holder,
assumed in Consequences above, now holds in the symbolic model while the
intro key and at least one half of the hybrid stand. So does the secrecy
of the sealed ticket and description. A leaked intro key, a skipped hash
check and a redemption without approval each break the property they
should. Leaving the ciphertext and `key_hash` out of the combiner alone
gave no attack, because the associated data already binds the header. An
attack appears only when the ciphertext is in neither place and the KEM
is not ciphertext-binding, and what breaks is non-malleability, not
secrecy or authentication. No row shows `key_hash` in the extract to be
necessary. Both bindings stay, for the computational argument the model
cannot check. The model does not cover the pin, how a record is vouched
for, deadlines, the proof of work, a collision of key prefixes, crashes,
or single redemption.

**What building the mailbox established.** The order of the checks, the
answers and the time floor are in spec §6.2.

- **The window alone did not stop a proof being spent twice.** A clock
  that jumps ahead lets the mailbox delete an admission row. When the
  clock is set back, the old challenge is valid again and nothing records
  that its proof was spent. The stored time floor prevents that. While the
  clock is behind the floor, the challenge stays the same, so it can be
  accepted for more than 20 minutes of real time. A jump ahead can also
  admit more than 60 requests in one real hour. Admissions made while the
  clock is ahead keep counting until the clock passes them by an hour, so
  sixty of them close the queue until then.
- **The proof of work does not stop one sender from taking every slot.**
  Sixty proofs at 22 bits are about 80 seconds of one laptop core. For
  that each hour, a sender can take the name's whole hourly rate, and
  everyone else gets `QuotaExceeded`. An acknowledgement frees a pending
  place but not an hourly one. If the operator does not decide, a sender
  that uses 24-hour deadlines fills all 256 pending places in just over
  four hours. Even at 28 bits, sixty proofs are about 85 minutes of that
  core an hour, so two cores are enough, and each honest requester waits
  85 seconds on average. No difficulty in the range fixes this. The limits
  protect the mailbox and the named daemon, not a stranger's access. A
  price in money is the remedy this record has, which is a reason to build
  L402. Until then a published name can be closed cheaply to new
  requests. Existing relationships are not affected.
- **Recreating a queue forgets its admissions.** A queue deleted and
  created again under the same identifier accepts a spent proof once more
  while its challenge lives. That needs the queue's admin capability and
  unused allowance, so a stranger cannot do it. Restoring a backup from
  before the admission has the same effect. Both are accepted.
- **Whoever copies the mailbox's database can compute its challenges in
  advance**, because `mailbox_secret` is stored as it is. "Cannot be
  precomputed" above holds only against everyone else. The secret grants
  no authority, and the rate still applies.
- **A refused append takes the mailbox's one write lock**, because the
  checks share a transaction with the insert. It writes nothing, and costs
  at most one hash of the request, two HMACs and two proof hashes.
- **The daemon must allow for clocks that differ.** A requester whose
  clock is ahead and that asks for the full 24 hours gets `BadDeadline`,
  so it needs the slack or the shorter offers of ADR-008. A known request
  keeps its first deadline, so a shorter first offer cannot be extended.

**Rulings for the named daemon.** These settle what the decision left
open, and the first replaces part of it.

- **A request is acknowledged once it is stored, not once it is
  decided.** The decision above acknowledges a rejected or expired
  request when it is dropped, which would let undecided requests fill the
  mailbox's 256 pending places. The daemon commits each opened request as
  pending and then acknowledges it, as for any message (§8.3). It holds at
  most `max_pending_intro_requests` pending requests for each name. Once
  it is full, it leaves new requests at the mailbox until there is room.
  It acknowledges and drops a request it cannot open or whose ticket does
  not decode, and records nothing from it.
- **The requester's description never becomes the contact's name.**
  Petnames choose whom the operator sends to, and a stranger chooses its
  description, so using it as the petname would let a stranger be
  messaged as someone else. The contact's description is what the
  operator gives when approving, or `intro-` and the first eight hex
  digits of the request's identifier. An automatically approved request
  always gets the second. The requester's text appears only in the
  pending list, escaped and marked unverified.
- **The ticket is erased when the request ends.** The daemon keeps a
  redeemed, failed, declined or expired request's locator until its
  deadline, so that a repeat is recognised, and erases its ticket and
  description in the transaction that ends it.
- **Approval commits the local choices too.** The contact's description
  and budget are stored with `Approved`, so a redemption resumed after a
  crash uses what the operator chose.

**Postage is an interface, and L402 and MPP are optional methods.**
Proof of work is built first. A mailbox will be able to offer L402, or
MPP (the Machine Payments Protocol), as well as proof of work or instead
of it. Neither a mailbox nor a requester needs a Lightning node unless
its operator turns a paid method on. The protocol code will come from
Stoa, a separate library. These rules let both be added without changing
the intro messages again:

- **The mailbox lists what it accepts.** `GetIntroKey` answers a list of
  *offers*, each with a kind, a length and a body. The proof-of-work offer
  holds the challenge and the difficulty. A requester skips a kind it does
  not know. It uses one offer that it supports and its operator allows,
  and reports an error if there is none. An unknown offer grants nothing.
- **Each offer has a matching admission.** `IntroAppend` carries one
  admission of one kind, and a mailbox accepts only the kinds that the
  queue offers. Any valid one admits the request. A well-formed admission
  of a kind the mailbox does not know, or that the queue does not offer,
  is `BadAdmission`. It is not `Malformed`, because the message itself is
  well formed. A known kind with a malformed body is `Malformed`, even if
  the queue does not offer that kind.
- **The list has at least one offer and at most one of each kind.** An
  empty list could admit nothing, and nothing says which of two offers of
  one kind to use. A method with several prices puts them in one body.
  The order of the list means nothing. Kind 0 is never assigned, and
  kind 1 is proof of work. A v1 decoder drops the body of a kind that it
  does not know. For an admission it drops the kind as well, so a paid
  credential that it cannot use never reaches a log or the database.
- **The limits are hard to raise.** A requester refuses the whole answer
  if it has too many offers or one that is too long, even if it could
  have used another. The limits therefore leave room now
  (`max_intro_offers`, `max_intro_offer_bytes` and
  `max_intro_admission_bytes`). There may be four kinds already: proof of
  work, L402, and MPP charges and sessions. MPP requires servers to
  handle credentials of at least 4 KB. The paid admission ADR must check
  its real formats against these limits.
- **A queue's kind does not depend on its postage.** A queue that offers
  only a paid method has no difficulty to store, so the schema does not
  require one.
- **Each method is a variant, in one module on each side.** A mailbox
  module makes the offers and judges the admissions. A daemon module turns
  an offer and the operator's policy into an admission. Nothing else names
  a method. The variants are the interface, so the compiler finds every
  place a new method must be handled, and no plugin mechanism is needed.
- **Judging an admission makes no network call.** It runs inside the
  append's transaction, under the mailbox's one write lock, and a method
  that needs to remember what was spent writes it in that transaction.
  Making an invoice needs a Lightning node, so it must happen elsewhere,
  through a request of its own. It must not happen in `GetIntroKey`, where
  anyone could make the node create invoices at no cost.
- **The limits stay in front.** Every method is judged after the rate,
  the pending bound and the deadline, so none of them can buy its way past
  the limits.
- **Nothing is spent without the operator's policy.** The daemon's policy
  names the methods it may use, and for a paid method the most it may
  spend on one request. The default allows proof of work alone.

Adding the paid methods needs its own ADR. That ADR covers the Lightning
connection, the invoice request, what a credential binds, how a spent
payment is remembered and for how long, what happens to a payment that
arrives after a limit is reached, and payer privacy, which is still open.
Once a kind is known, its credential is no longer dropped on decoding, so
it must be a `Secret` from the decoder onwards. MPP requires TLS, and an
onion service is not TLS. The ADR must either use a protected HTTP
endpoint or define Pondline's own binding and not call it MPP. Until a
paid method is built, the warning above about one sender taking every
slot still applies.

**Rulings after building the resolver.** The resolver is
`daemon/resolver`. Some of these rules replace text above.

- **The web origin is used only when the requester allows it.** The
  decision above accepts the fallback and shows it to the operator.
  Anyone who can block DNS, such as an exit relay, can force the
  fallback, and so can a wrong clock on the requester's machine. A
  warning does not protect a script. By default a requester accepts only
  a record vouched for by DNSSEC, and it never contacts the web origin.
  `--allow-web-origin` permits the fallback for one request. That
  includes fetching the origin's `.dnssec` file, because the request
  tells the origin which user was looked up. If DNSSEC fails without the
  flag, the error gives the reason and says that the flag exists.
- **The pin covers the whole record and who vouched for it.** A pin of
  the key hash alone misses a web record that keeps the key but names
  another mailbox. Whoever controls that mailbox cannot read the
  requests, but can drop them and see when they arrive. A pin therefore
  holds the mailbox, the queue, the key hash and whether DNSSEC or the
  web origin vouched for them. **Any change to the record, and any move
  from DNSSEC to the web origin, needs approval, whoever vouches for
  it.** Only a move from the web origin to DNSSEC with the same record is
  accepted without asking, and it updates the pin. A DNSSEC signature
  shows that the zone's owner signed the record, not that the record is
  current. An older one can be replayed until its signatures expire. If
  its changes were accepted automatically, it could return a requester
  to a mailbox the owner had left. An owner who really moves has to ask
  its requesters to approve the change.

  **An approval names one exact change.** `--accept-change ID` replaces
  `--accept-key-change`. A flag without a value cannot say which change
  the operator saw. The identifier is the whole SHA-256, in hex, of the
  change's canonical text. That text has eight lines, joined by line
  feeds with none at the end: `pin-change-v1`, the name, the old record,
  who vouched for it, the old pin's date in Unix seconds, its revision,
  the new record, and who vouches for that. No field can contain a line
  feed, so the text has only one reading. When approval is needed,
  nothing is sent, and the command shows both records, every cause and
  the identifier. To approve, the operator repeats the request with the
  identifier. The daemon looks the name up again, and the identifier
  must match the change that lookup finds. Otherwise nothing is sent,
  and the new change is shown with its own identifier. No pending
  approval is stored, so no other request can replace what the operator
  saw. The pin is replaced only if it is still the one in the change.

  **A pin has a revision.** It starts at 1 and goes up by one each time
  the pin is replaced. Dates are whole seconds and a clock can be set
  back, so a pin that moves away and back can have its old contents and
  date again. Without a revision, an old identifier would match again
  and an old write would pass the comparison. The store compares the
  whole pin, revision included. It writes the new pin in the transaction
  that commits the request to be sealed to it. When the record has not
  changed, the same transaction still compares the stored pin. Deleting
  a pin starts again at revision 1, and restoring a backup brings back
  an old one. After either, an old identifier can match only if every
  field in its text, including the date, is the same again. This is
  accepted.

  **An approved request can be lost between its commit and its send.**
  The pin has then changed, so repeating the command with the same
  identifier is the error for an identifier that is not needed. That
  error must tell the operator to look for the existing request first,
  so that it is not sent twice. The identifier must come only from what
  the operator typed, and never from the change that a lookup found. An
  end-to-end test must show that a first lookup cannot approve itself. An
  identifier given when no change needs approval is an error, and
  nothing is sent. The operator should confirm a change with the name's
  owner some other way. Going back from a mistaken approval is another
  change, and it is shown with both records.

  The pin's date is when the whole pin was last accepted. It does not
  say how long the key has been in use. Approving a change does not
  allow the web fallback, and allowing the fallback does not approve a
  change. A chain the operator supplies counts as DNSSEC. The first
  contact is still not protected.
- **A signed answer is final.** An answer with no valid chain is still
  no answer. Once the TXT RRset verifies, it is the zone's own answer.
  If it has no `pondline:` record, several of them or a malformed one,
  the name does not resolve, and no other resolver or web document is
  asked. An old signed answer can be replayed until its signatures
  expire, so it can block the name until then. It can also return an
  older valid record. A requester with a pin is asked about the change,
  but one with no pin cannot tell.
- **An unproven alias is no answer.** The assembler never follows CNAME
  or DNAME. An alias sent by a resolver proves nothing, so it does not
  end the lookup. It allows the web origin only if the requester did.
- **Some domains are refused before any lookup.** They are `onion` and
  every name under it, which must not be sent to DNS (RFC 7686), IPv4
  addresses, and names with one label. Any domain whose last label is
  all digits, or is `0x` followed by zero or more hex digits, is refused
  as well, because a program might read it as an IPv4 address.
- **A supplied chain holds only the records.** This applies to `.dnssec`
  and `--chain-file`. RFC 9102's TLS extension puts a two-byte lifetime
  before the chain, and these files leave it out.
- **The web document needs a plain response.** The status must be 200,
  and the body must have a `Content-Length` and not be chunked. Nothing
  is followed. Some content delivery networks send chunked responses, so
  the setup guide must say this.
- **TLS does not check for revoked certificates.** There is no CRL or
  OCSP check. An authority that revokes a certificate does not stop it
  from vouching for a record until it expires.
- **The daemon's switch for exit streams sets both the sidecar and the
  resolver.** If only the resolver were switched off, the sidecar would
  still open exit streams. A configuration with no DNS resolvers is
  refused, because it would leave only the web origin. The daemon limits
  how many lookups run at once.

**What building the named daemon established.**

- **The relationship and `Redeemed` commit together.** The earlier text
  accepts the ticket and then records the result. A crash between the
  two would leave a contact whose request still says `Approved`. With
  one commit, that state cannot exist. Redemption and the ordinary
  accept path share the same ticket checks, which happen before that
  commit. Redemption also looks for an open contact from the same
  invitation before it checks any deadline.
- **One gap is accepted.** An operator can also accept a request's
  ticket by hand. If its blob can then never be fetched, the request
  ends as `Failed` while that contact stays. Redemption cannot cause
  this. Closing the gap would mean keeping the locators of contacts'
  tickets after their deadlines, which the daemon otherwise deletes.
- **The daemon draws each request's identifier at random.** A stranger
  computes the locator, so it could search for one whose first digits
  make the contact name it wants. Commands take the whole identifier.
- **The contact's name is not sent to a stranger.** It is the operator's
  private label, so the `Hello` for an intro contact has an empty
  description. `invite accept` still sends its description to the peer.
  Whether it should is a separate question.
- **Each redemption failure has a class.** A ticket or invitation that
  can never work ends the request at once. A missing blob, or one that
  does not open, ends it only after the sealed deadline. An unreachable
  mailbox or other retryable trouble ends it 24 hours after that
  deadline. An engine or store error never ends it. The sweep never ends
  an approved request, so it can stay `Approved` for about 49 hours after
  it arrives, plus one more attempt and its backoff. This needs a running
  daemon, a working store and a clock that moves forward.
- **The overlap covers the clock difference, but not late publication.**
  A sealed deadline may be 25 hours ahead, so the overlap is now 49
  hours. It is counted in observed running time from when the new record
  is first handed out, so time when the daemon is stopped does not count,
  and the wall clock is never used. Old records can stay cached for a TTL
  after DNS changes, so the operator must publish the new record as soon
  as it is given out. If it is published late, requests sealed to the old
  key may be dropped. The setup guide and the command's output must say
  so. `name show` gives the record again without restarting the overlap.
- **A removed name keeps its keys for the overlap, as decided, although
  they no longer open anything new.** After its queue is deleted, no
  request can arrive. Keeping the keys longer only means that someone who
  takes the daemon's files can open requests recorded earlier. Deleting
  them once the mailbox confirms the queue is gone would be better. It
  needs a removed name's row without keys, and can be done later.
- **Automatic approval is limited, but unattended use is not safe.** Each
  name approves at most 16 requests in a fixed 24-hour window, so up to
  32 around its boundary. Each contact starts with a budget of 10
  messages. There is no lifetime limit, and the daemon does not delete
  a closed contact's mailbox queue. An unattended name that approves
  everything therefore uses up its queue allowance in the end. The
  operator must watch it. Deleting closed queues is separate work.
- **A clock set forward does lasting harm.** It expires pending requests,
  and they do not come back when it is corrected. It also raises the
  floor, so new requests with a deadline at or below it are refused until
  real time catches up, for at most about 25 hours. A clock more than an
  hour slow refuses honest requests that use the full 24 hours.
- **The daemon does not recover a queue that the mailbox lost.** The name
  must be removed and created again, which gives it a new record. A
  delayed old `PutIntroKey` could also replace newer keys, and nothing
  sends them again.
- **Erased is not wiped.** The store is not encrypted. SQLite can keep
  erased bytes in its write-ahead log or its free pages. Erasing a ticket
  removes it from the rows, but not necessarily from the disk.

**What building the sending side established.** The requester's side is
`daemon/intro_send` and `daemon/intro_sender`, and `daemon/postage` is
the only daemon module that names a payment method.

- **One transaction saves a request.** It compares the whole pin, writes
  any new pin, and stores the offer, the ticket and the request. The
  command returns after it, and the rest happens in the background. The
  bytes are sealed once, to the document whose hash is the pinned key,
  and stored before they are sent. Every append sends those bytes. The
  ticket and the description are erased when the request is sealed or
  ends.
- **The first append is saved as begun before its bytes can be had.** No
  append starts at or after the deadline. Only a matching receipt, the
  `Hello` or the deadline ends a request. A request that began no append
  can end as `expired`. After one began, it ends as `unconfirmed` unless
  a receipt or the `Hello` says otherwise, because the answer may have
  been lost. A mailbox that always refused it gives the same end,
  because its answers are not trusted. The last trouble says what
  happened. There is no cancel command, because after the first append
  nobody can say whether the request was sent.
- **A request lasts 23 hours (`intro_request_seconds`), and only two
  retention deadlines are safe.** They are its deadline D and D - 1 hour.
  The mailbox accepts one of them when the requester's clock is up to two
  hours fast, and the named daemon then accepts the sealed D. ADR-008's
  halved deadlines are not used. The mailbox could store a request with
  one and the named daemon could then drop it without any notice. If
  both are refused, the request waits, because D gets closer. This
  assumes that the mailbox's clock and the named daemon's agree. If they
  differ, a request shown as `delivered` can still be dropped.
- **The first append may have an invalid admission on purpose.** A
  mailbox that already has the request answers with its receipt, and one
  that is full refuses it, so neither costs a proof. Only
  `BadAdmission` leads to one. The mailbox usually takes its write lock
  twice, and can see how long the proof took.
- **At most 8 proofs per request (`max_intro_proofs`).** Each one is
  counted in the store before it starts, so restarts do not reset the
  count. One process does all the hashing in small pieces. It checks
  before each piece whether the request may still be sent. At most four
  requests are sent at once, so four slow mailboxes can hold up the
  others for up to 40 minutes.
- **At most four lookups run at once.** A lookup ends when the client
  that asked for it leaves. A request may have been saved by then, so a
  repeat must be safe.
- **A repeat never sends twice by accident.** With `--idempotency-key`,
  the key covers the whole daemon. The same arguments give the saved
  request, and different ones are refused. Lookup options do not count,
  because a saved request is not looked up again. Without a key, another
  request to the same name is refused until the first one's deadline.
  Such a repeat of an approved request is refused before any lookup, so
  it does not get the error for an identifier that is not needed. Both
  errors say to look at `intro sent`.
- **A change that needs approval is not a success.** The answer is
  `ok: false` with the category `approval_needed`, and the command exits
  with status 7. An older client fails on the category.
- **`--chain-file` and `--allow-web-origin` cannot be used together.** A
  supplied chain is all of the evidence, and it makes no lookup.
- **A missing certificate file stops only the web path.** The daemon
  checks the file when a command names it. It does not check a saved one
  when it starts. Messages do not need the file, and a lookup that does
  need it fails closed. Any other bad lookup setting stops the daemon.
- **The requester needs an onion mailbox.** The sealed ticket names it.
- **`name show` cannot warn about the TTL yet.** The verifier returns
  only the TXT strings. It must also return the signature's original
  TTL. The TTL in a resolver's answer is not signed and must not be
  used.

These risks are accepted for now:

- **A key's digest can confirm a guess.** A keyed request keeps a SHA-256
  of its arguments, with the private description in them, for at least a
  week. Anyone who has the database can check a guess of a short
  description against it.
- **Erased is still not wiped.** In a test with SQLite's write-ahead log,
  the log kept copies of the ticket, the description and the sealed
  bytes after the rows were erased. A truncating checkpoint removed them
  from the log. SQLite does not promise that erased bytes leave the disk.
- **A mailbox that refuses a new queue is not reported.** If the
  requester's own mailbox refuses the queue, the request stays
  `preparing` with no trouble until it expires. The log has the refusal.
- **A clock set forward ends requests early.** A request made while the
  clock is ahead lasts longer once the clock is corrected.
- **No request has been sent over live Tor.** The tests use real daemons
  and a real mailbox, but not a real Tor network.

**What the TLA+ models established** (`formal/tla/IntroRequest.tla`,
`formal/tla/IntroAdmission.tla`, `docs/formal/tla.md`). The models explore
every order of steps within their bounds, crashes and clock changes
included.

- **No contact is made after the sealed deadline.** The text above relied
  on the accept path's own check, which compares only the invitation's
  expiry. A custom requester could seal an early deadline around an
  invitation that lasts longer. An approval given in time could then make
  a contact after the deadline that the operator saw. The job that makes
  the contact now checks both. The deadline itself is still in time. A
  contact that the invitation already has is found before either check.
- **A copy that is not timely keeps nothing, even as a repeat.** A
  requester can seal one ticket twice. If the later copy comes while its
  deadline is too far ahead, it is settled without changing how long the
  locator is kept. If it comes again after the request was deleted, it can
  be stored as a new request. The daemon must not keep the locator until
  that copy's deadline. A stranger chooses that deadline, and one far in the
  future would keep the row and then raise the floor over every later
  request. The requester could also send the later copy for the first time
  after the deletion. A copy that was stored, or recognised while it was
  timely, is never stored again.
- **A restart can cause one extra `GetBlob`.** A redeemer's old attempts
  can take steps after its replacement starts. In the model, a new attempt
  can then write `GetBlob` after an old one ended the request. The approval
  had committed, and there is still at most one contact. This was not
  reproduced on the BEAM, and it is accepted.
- **The mailbox's limits follow its clock.** The pending limit is checked
  at each append, by the clock at that time. If the clock is set back,
  expired requests that were not swept count again and can exceed it. The
  queue's capacity always holds. A clock that jumps ahead can also sweep
  the records of a request early. Once the clock is set back, and intro
  time is a whole window after the first admission, the same bytes can be
  admitted again before their first deadline. That needs a new proof,
  because a spent proof never admits a second append.

### What sizing the paid credentials established

- **An admission's body may be 16,384 bytes**
  (`max_intro_admission_bytes`), up from 4096. The text above took the MPP
  core draft's 4 KB as if it were a maximum. It is the least that a server
  must handle, and the draft gives no maximum. An MPP credential with
  20 route hints in its invoice was measured at 4330 bytes. The largest
  that Stoa's L402 package accepts is 5534. Stoa's MPP package accepts at
  most 16,384, which holds a credential with the longest invoice and realm
  it can issue. With the same limit here, nobody pays and is then refused
  because the credential is too long. The largest `IntroAppend` is now
  18,597 bytes, far below what a mailbox already reads. Nothing has been
  released with the lower limit, so no deployed mailbox enforces it.
- **The paid admission ADR must still check this.** Stoa's MPP package is
  not released, and its limit can change.

### What release-smoke checks

- **`make release-smoke` checks refusals and does not pair by name.** A
  daemon with a loopback mailbox will neither publish a name nor send a
  request to one. A daemon with an onion mailbox refuses a chain whose root
  is not trusted. Each check looks for the refusal's own message and that
  nothing was saved. The chain is valid in every other way, and core's
  tests check that.
- **The release has no setting to change either rule.** Pairing by name
  over loopback would need one for each. Whoever could change the trusted
  root could forge any name.
- **One real pairing by name comes before the first release with names.**
  It uses the packaged release, Tor, and a DNSSEC-signed domain that the
  operator controls. Until then, pairing by name is tested only in process,
  by the daemon's tests and the simulation, with a test root.

### What a first pass over the commands changed

*2026-12-24.* The `name` commands also take the name as a bare word, as
`intro request` does: `pondline name create agents@example.com`. `--name`
still works, and giving both is refused. `health` now has `intros_waiting`,
the number of requests that wait for the operator. Without it, an operator
who did not think to run `intro list` would never learn of a request before
its deadline. It is a number alone, so the agent's credential may read it. It
is `unknown` when it cannot be counted, because a wrong zero would hide a
request. `docs/names.md` is the guide for both sides.

### Why a name is still publishing

*2026-12-24.* `name show` has a `trouble` line, and the local API the fields
`trouble` and `trouble_text`, for a name whose mailbox has not confirmed what
it is owed. Before this, a grant with no queue left and a mailbox that was
down for a minute both read as `publishing`, and only the log told them
apart. The cause is what the last attempt met, held in memory by
`daemon/status` for the name's current revision. Nothing decides anything
from it, and it is one of a fixed set of words, so nothing the mailbox wrote
reaches the operator through it.

## Addendum: 2026-12-27, the classical half of the intro key is P-521

[ADR-022](022-p521-key-agreement.md) amends this record. The intro key is a
P-521 key, packed into 66 bytes, and an ML-KEM-1024 key, so the document is
1635 bytes (`intro_key_bytes`) and a request 2203 (`intro_request_bytes`).
The ephemeral key of a request is P-521 too. Wherever this record says
X25519 for the seal, read P-521. The combiner, its labels and its version
bytes are unchanged, since no release has made a request. The all-zero
check is gone: P-521 has a prime order, so an agreement either fails, for a
key that is no point of the curve, or gives a secret nobody chose. The
padded size a mailbox stores, 4 KiB, did not move. "X-Wing's shape" still
describes the combiner. X-Wing itself is X25519 with ML-KEM-768, so it was
never this exact instance.
