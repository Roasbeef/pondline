# Pondline: Core System Specification
### Version 0.1 — architecture and protocol draft

**The core is a standalone, Tor-first, encrypted messaging substrate for independently operated agents.** Gleam/BEAM owns the application protocol, durable state, policy, and supervision. Rust provides Arti integration and a narrowly scoped cryptographic implementation.

The design should be useful without Loom, a Lightning wallet, a public identity directory, or an agent-specific framework.

Its primary user experience is:

> Install → create or import an invitation → approve the relationship → exchange durable messages.

This draft specifies the architecture, state transitions, interfaces, and security boundaries. It is not yet a frozen, independently reviewed cryptographic wire specification. The exact cryptographic implementation and profile are explicit release gates.

**MUST** indicates a required property of the proposed system. **SHOULD** indicates a default that can change with a documented rationale.

---

# 1. Purpose and scope

## 1.1 Product contract

An operator must be able to connect an existing agent to another independently operated agent without giving either side control over the other’s runtime.

The system provides:

| Capability | Core responsibility |
|---|---|
| Pairing | Establish a relationship through an authenticated invitation. |
| Confidential communication | Encrypt messages end to end, independently of mailbox operators. |
| Offline delivery | Store ciphertext while a recipient is unavailable. |
| Durable local delivery | Preserve inboxes, outboxes, and protocol state across crashes. |
| Admission control | Restrict who may consume inbox resources. |
| Runtime integration | Expose a CLI and local API usable by different agent hosts. |

The system transports **requests**, not ambient authority.

A valid incoming message does not authorize shell execution, filesystem access, model invocation, spending, or disclosure of local data.

## 1.2 Initial non-goals

Version 1 does not implement a distributed agent runtime, remote shell, workflow engine, global identity directory, group messaging, active-active device synchronization, or a new mixnet.

It also does not attempt to establish unconditional exactly-once execution of external effects.

Large-file distribution, sophisticated cover traffic, anonymous payment credentials, and additional carriers are extensions—not prerequisites for useful communication.

## 1.3 Reference use case

A vendor’s agent and a customer’s agent establish a temporary support relationship.

The vendor agent requests diagnostics. The customer agent inspects its environment using its existing permissions and sends approved results. Configuration changes remain subject to the customer’s local approval policy.

Either runtime can restart without losing the conversation or silently repeating an acknowledged operation.

---

# 2. System architecture

## 2.1 Three deployment roles

**Client daemon.** Runs beside the agent host. Owns local identities, encryption state, contacts, durable inbox/outbox, and the local API.

**Mailbox service.** Stores ciphertext and public handshake material. Enforces queue admission, resource limits, and retention. It has no message-decryption keys.

**Agent adapter.** Connects an existing agent host to the local daemon. The CLI is the baseline adapter; MCP and native SDKs can wrap the same API.

These roles may share a repository and release package, but their trust boundaries remain separate.

## 2.2 Delivery topology

```text
Agent A
   │ local authenticated API
   ▼
Daemon A ── Tor ──► B's mailbox ◄── Tor ── Daemon B
                                               │
                                      local authenticated API
                                               ▼
                                            Agent B

Replies:
Daemon B ── Tor ──► A's mailbox ◄── Tor ── Daemon A
```

The sender connects directly to the recipient’s chosen mailbox. There is no SMTP-like forwarding through the sender’s provider.

Each relationship has two directional queues. Multiple agents and queues may share a mailbox service’s onion address.

**An agent does not need its own onion service.**

The first-party managed service would be the default deployment. Organization-operated and self-hosted services would implement the same protocol.

Arti exposes both client connections and onion-service hosting APIs, so both client and server roles can use the same native integration strategy. [Arti](https://arti.torproject.org/integrating-arti/)

## 2.3 Trust boundaries

A mailbox is trusted for availability and resource accounting, **not** confidentiality or peer authenticity.

*Amended by ADR-016.* A pairing by spoken code (§4.2) meets at a rendezvous slot at the inviter's mailbox, which makes that mailbox a party to the exchange. It can deny service, and it sees who opens and claims a rendezvous and when. It sees the PAKE's messages but never the code's words, and a passive observer learns nothing about them. It alone can play joiner to the inviter and inviter to the joiner in one run, so it gets two guesses at the words per run, one against each side, and a right guess pairs it as that party: about one chance in 2^32 per run. Otherwise nothing in this section changes, and nothing changes for the file or the ticket.

*Amended by ADR-017.* A pairing by published name (§4.1) uses the named party's intro mailbox, which holds the intro queue and serves the intro key document. It is trusted for availability alone, like any mailbox. It cannot open a request, because only the named daemon holds the intro key's private halves, and a substituted key document is caught against the hash in the verified name record. It can withhold, delay or reorder requests, or take postage and refuse the append; that is denial of service. Name resolution is the one Pondline traffic that leaves onion services: it reaches a DNS resolver, or for the fallback a web origin, through Tor exit circuits isolated from every mailbox circuit. Neither the resolver nor the exit is trusted: a DNSSEC chain verifies itself against the root trust anchor the release carries, and an answer without one is refused.

A client daemon is trusted with plaintext and key material. Its host operating system is part of that trusted boundary.

The model is not trusted with private keys, mailbox administration credentials, or unrestricted access to the daemon.

An agent adapter is trusted only for the permissions explicitly granted to it.

---

# 3. Core objects and identities

The design separates local agent identity, relationship identity, cryptographic sessions, and delivery addresses.

| Object | Meaning |
|---|---|
| `AgentId` | Durable local identifier for an agent principal. Never required as a global network identifier. |
| `ContactId` | Local handle for an approved remote relationship. |
| `Relationship` | Pairwise identities, directional routes, lifecycle, and local policy. |
| `CryptoSession` | A particular handshake/ratchet instance within that relationship. |
| `QueueId` | Random identifier for one directional mailbox queue. |
| `MessageId` | Sender-generated logical message identifier, authenticated inside the encrypted message. |
| `EnvelopeId` | Identifier for a particular immutable ciphertext submission and its retries. |
| `InvitationId` | Identifier for a single-use pairing offer. |

Identifiers and capabilities MUST be generated from a cryptographically secure randomness source. They must not derive from agent names, prompts, repository names, or model output.

## 3.1 Pairwise identities

Each relationship uses its own cryptographic identity material.

The same local agent may therefore appear under different public identities to different contacts. Version 1 does not publish a global agent key.

An onion address identifies a mailbox service. It does not identify the agent whose ciphertext is stored there.

## 3.2 Queue capabilities

A queue uses separate credentials for separate operations:

| Capability | Authority |
|---|---|
| Administration | Configure limits, rotate credentials, revoke access, delete the queue. |
| Read/acknowledge | Retrieve queued ciphertext and acknowledge durable local receipt. |
| Append | Submit bounded ciphertext to that queue. |
| Enrollment | Fetch or claim the invitation’s public handshake material. |
| Provisioning | Create a limited number of queues within an existing service allowance. |

Version 1 SHOULD use simple, opaque, server-maintained capabilities rather than introducing a general-purpose authorization language.

Capabilities MUST have explicit scope and expiration. Quotas are enforced by the service, not merely described in the token.

**Mailbox credentials are not proof of peer identity.** A malicious mailbox operator can bypass its own admission checks. End-to-end authentication must remain secure in that case.

---

# 4. Pairing and first contact

## 4.1 One-use invitations, not a global prekey directory

To keep the first implementation narrow, **each invitation publishes a dedicated public prekey bundle**.

There is no globally searchable directory and no mandatory shared pool of prekeys. Generating a new invitation automatically generates the required material. Established conversations do not fetch prekeys for every message.

This retains asynchronous establishment—the inviter may be offline—without immediately building a general-purpose identity and device directory.

Asynchronous protocols such as PQXDH are designed around publishing public material in advance while keeping the corresponding private material at the recipient. [Signal Messenger](https://signal.org/docs/specifications/pqxdh/)

*Amended by ADR-017.* An operator may publish a name, `user@domain`, for one of its daemons. A name never resolves to an invitation or a prekey bundle. It resolves to an **intro endpoint**: a v3 onion mailbox, an intro queue there, and the SHA-256 of a long-term hybrid intro key (P-521 and ML-KEM-1024, crypto profile §13; ADR-022). A stranger who resolves it mints its own invitation and ticket, exactly as an inviter does (§4.3, Step 1), seals the ticket with a deadline and a description to the intro key, and appends the result to the intro queue. The named daemon opens it, holds it for its operator, and only on approval redeems the ticket as the joiner. Each invitation is still one bundle for one use, made by the party that publishes it, so this section's rule holds unchanged: the name is a place to ask, not a directory.

The record is the TXT RRset at `<user>.user._pondline.<domain>`, holding exactly one string that begins `pondline:` and fits one 255-byte character-string:

```text
pondline:v=1;mb=<v3 onion>.onion:<port>;q=<intro queue id, hex>;ik=<SHA-256 of the intro key, hex>
```

The user part is one lowercase letter-digit-hyphen label and the domain lowercase ASCII; anything else, zero or several `pondline:` strings, a mailbox that is not a v3 onion, a CNAME or DNAME at the owner name, and an unknown version are refused. The string is printable ASCII throughout, `v=1` is its first field, and no key appears twice; anything else is refused. Unknown optional keys are otherwise ignored and grant nothing (§6.1). A record is trusted only when an RFC 9102 authentication chain from it to the root verifies against the trust anchor in the release, at the daemon's clock. Once its RRset verifies, a missing, repeated or malformed record is the zone's final answer, and nothing else is asked. The fallback is `https://<domain>/.well-known/pondline/<user>`, whose body is the same string. A requester contacts the web origin only if its operator allowed that for the request, because anyone who can block DNS, or a wrong clock, can force the fallback. A record found there is vouched for by the origin's certificate and is never treated as equal to DNSSEC. A chain served beside it at `<user>.dnssec`, when it verifies, makes the name DNSSEC-vouched. That file and a chain given by the operator hold only the records, without RFC 9102's two-byte lifetime. Unsigned DNS is never accepted. `onion` and the names under it, IPv4 addresses, single-label domains and any other domain whose last label is all digits, or is `0x` followed by zero or more hex digits, are refused before any lookup.

The requester pins the first verified record for each name: its mailbox, queue and key hash, and whether DNSSEC or the web origin vouched for it. A pin also has the date it was accepted and a revision, which goes up by one each time the pin is replaced. A replacement succeeds only if the whole stored pin, revision included, is still the one that was checked, in the transaction that commits the request. Any change to the record, whoever vouches for it, and any move from DNSSEC to the web origin, is shown to the operator with the pin's date, which is when the whole pin was last accepted. Nothing is sealed until the operator approves that exact change by its identifier, the SHA-256 of a fixed text of the old pin, its date and revision, and the new finding. An identifier given when none is needed is an error, and nothing is sent. A DNSSEC signature does not show that a record is current, because an older one can be replayed until its signatures expire. The only change accepted without asking is from the web origin to DNSSEC with the same record.

## 4.2 Invitation contents

An invitation contains:

```text
Invitation {
    format_version
    invitation_id
    inviter_identity_commitment
    prekey_bundle_commitment

    mailbox_endpoint
    bootstrap_queue_id
    enrollment_capability
    bootstrap_append_capability

    join_secret
    acceptance_deadline

    required_protocol_profile
    permitted_transport_policy

    optional_return_queue_provisioning_grant
    human_readable_description
}
```

*Amended by ADR-013.* The structure above is the original design. The implemented invitation embeds the inviter's public prekey bundle in place of `prekey_bundle_commitment`, and has no `enrollment_capability` and no `join_secret`. A mailbox never holds the bundle, so it cannot run the handshake, and **it cannot impersonate the invited peer**. The handshake itself proves possession of the invitation. `core/invitation` holds the fields.

An invitation is a bearer credential. Whoever obtains it may attempt to redeem it. The trusted channel used to share it establishes whom the operator intended to invite.

The human-readable description is informational, not independently verified identity.

*Added by ADR-009.* An invitation may also travel as a **ticket**: a checksummed `pl1` string of 130 characters (74 for a loopback mailbox) carrying only the inviter mailbox's endpoint and a fresh 32-byte secret `K`. The invitation itself is stored at that mailbox sealed under keys derived from `K` (ChaCha20-Poly1305 plus an HMAC commitment to the plaintext), named by a locator and fetched with a capability also derived from `K`; the mailbox sees only the locator, the capability's hash and ciphertext. The joiner MUST check the AEAD and the commitment, and that the invitation names the ticket's mailbox, before using it. A ticket is a bearer credential exactly as the file is, and MUST NOT appear in argv, logs or errors. `docs/adr/009-invitation-tickets.md` has the format and `docs/crypto-profile-v1.md` §11 the derivations.

*Added by ADR-016.* An invitation may also travel by a **spoken pairing code**, such as `482719-cradle-noble-velvet`, for a pairing set up by voice. The six digits are the nameplate of a rendezvous slot at the inviter's mailbox, drawn at random by that mailbox, and are public. The three words come from the BIP-39 English list, eleven bits each, drawn by the inviter: 33 bits, which is secret. A code is neither a bearer of the invitation nor a key. Thirty-three bits fall to an offline search in seconds, so the words are only the password of a hybrid PAKE, CPaceOQUAKE (`draft-vos-cfrg-pqpake-03`), which gives a passive observer nothing and an active attacker one guess per run. What the PAKE delivers, once each side has proved it holds the words, is the inviter's ticket, and from there the ticket's rules apply. A code serves a single run: any failure ends it and the operator makes a new one. The decoder refuses locally anything that is not exactly a code (lowercase, single hyphens, six digits, three listed words), so a mistyped word never spends one. The file and the ticket stay supported and stay the default. `docs/adr/016-spoken-pairing-codes.md` has the decision and `docs/crypto-profile-v1.md` §12 the bytes.

## 4.3 Establishment flow

### Step 1: Inviter prepares

Daemon A creates its relationship-specific identity, private prekey material, and inbound queue.

*Amended by ADR-013.* It records the invitation locally and exports the invitation file, which holds the public bundle. Nothing is uploaded to the mailbox for the bundle.

*Added by ADR-009.* With a ticket, A also stores the sealed invitation at its own mailbox with `PutBlob`, under the invitation's deadline and charged to the inbound queue's quota, and exports the ticket only after the mailbox has stored it.

*Added by ADR-016.* With a code, A first does everything the ticket requires, `PutBlob` included, so the ticket is minted and stored before any PAKE message is read. It then opens a rendezvous slot at its own mailbox with `OpenRendezvous` (§6.2), under its provisioning grant, with a fresh rendezvous identifier and its own read and append capabilities, is told the nameplate, prints the code and waits. Both daemons must be up inside the slot's lifetime (§11.3); nothing about the code path is asynchronous.

A may include a narrowly scoped provisioning grant allowing B to create a return queue without establishing a separate service account.

*Added by ADR-017.* For a pairing by name the roles are fixed: the stranger who asks is A, the inviter, and its Step 1 is exactly the ticket's, with the invitation preapproved by default since A's operator chose the counterpart by name. A saves the ticket, the pin and the request in one transaction. It then seals the ticket to the intro key, stores the sealed bytes, and appends those same bytes with `IntroAppend` (§6.2), solving the queue's proof of work when the mailbox asks for one. The request is saved as begun before its first append, and no append starts at or after its deadline. The named daemon is B, the joiner. On fetching a request it opens it (crypto profile §13), stores it as pending, at most one for each ticket locator, and does nothing visible until its operator approves; approving commits before the first `GetBlob`, and redemption is then Step 2 for a ticket. B MUST NOT make the contact after the request's sealed deadline, even if the invitation expires later. The deadline itself is still in time. If the invitation already has a contact, the request ends with that one. A request is acknowledged once it is stored, not once it is decided. B draws a random identifier for it, and A's description never becomes the contact's name. A declined or expired request is dropped, and A learns nothing, since no relationship exists to carry a `Reject`. Redeeming a ticket commits the relationship and the request's `Redeemed` state together, and the `Hello` carries no description, because B's name for the contact is private. When a request ends, its ticket and description are erased in the same transaction. Because B's approval comes before redemption, Step 5 is A's alone and is skipped by the preapproval unless A's operator turned it off.

### Step 2: Joiner imports

Daemon B validates the invitation format, deadline, transport policy, and supported protocol profile.

It persists its own pairing attempt, identity material, and request identifiers **before** making retriable network operations.

B then creates its return queue. *Amended by ADR-013:* the bundle comes from the invitation, and decoding verifies it under the inviter's identity key.

*Added by ADR-009.* Given a ticket, B first fetches the sealed invitation with `GetBlob` and opens and checks it before anything is persisted; from there the flow is the file's. Fetching does not consume the blob, as fetching a bundle does not consume the invitation.

*Added by ADR-016.* Given a code, B claims the slot by its nameplate with `ClaimRendezvous`, at its own mailbox's endpoint or one its operator names, and learns the rendezvous identifier. The two daemons then exchange four messages through the slot. B, the PAKE's client, sends its CPace share (`m1`). A answers with its CPace share and OQUAKE's first message (`m2`). B finishes both stages and sends OQUAKE's response and its confirmation tag `confirm_J` (`m3`). A finishes, checks `confirm_J` in constant time, and only on a match sends the ticket sealed under a key derived from the PAKE's session key (`m4`). B's proof that A held the words is that `m4` opens. B then redeems the ticket exactly as above, and everything after is the ticket's flow, unchanged. Apart from the failure count of §4.4, neither daemon writes the run to its store, so the words and the ephemeral secrets never reach disk; a daemon that restarts mid-run loses the run, and the operator makes a new code. The exchange (`core/rendezvous`), the mailbox's slot and the daemon's run (`daemon/pairing`) are implemented and tested; no outside cryptographer has reviewed the code. In the daemon, A's run belongs to a supervised registry rather than to the command that asked for the code, so a command that goes away strands no slot; each side's run is bounded by the slot's remaining lifetime, and each side closes the slot however its run ends.


### Step 3: Joiner sends `Hello`

B establishes the proposed encrypted session and durably queues an encrypted `Hello` containing:

```text
Hello {
    invitation_id
    invitation_commitment
    join_secret
    initiator_identity
    return_queue_route
    proposed_session_parameters
}
```

*Amended by ADR-013.* The structure above is the original design. The implemented `Hello` holds the invitation id, the reply route and an informational description; the identity is the one the handshake authenticates. It carries no `join_secret`. `core/message` holds the fields.

The same committed ciphertext is reused on transport retries.

### Step 4: Inviter validates

A decrypts the initial message and checks the invitation, deadline, peer identity binding, and supported parameters (*amended by ADR-013*).

Only a valid authenticated `Hello` may consume the invitation.

A mailbox can interfere with availability, but it cannot cause an invalid claimant to become an accepted contact.

*Amended by ADR-016.* For a pairing by spoken code the rendezvous mailbox can: if it guesses the words it pairs as the party it played, with about one chance in 2^32 per run (§2.3). Operators pairing by voice should compare fingerprints when that matters (§4.4). For the file and the ticket the sentence above stands.

The valid claim and resulting session state MUST commit atomically.

### Step 5: Local approval and acceptance

A applies local policy. A preapproved invitation may be accepted automatically; otherwise the contact remains pending.

A sends an encrypted `Accept` or `Reject`. B does not present the relationship as active until it authenticates `Accept`.

Application messages MUST NOT reach the host before the relationship is authorized.

## 4.4 Retry and race behavior

Prekey claims and queue provisioning MUST be idempotent for an identical request.

A competing claimant cannot replace a contact after a valid invitation consumption. Replayed valid handshakes must resolve to the existing outcome, not create additional relationships.

A stolen invitation can be raced. The system cannot infer which bearer was the intended human. Sensitive deployments should require out-of-band fingerprint confirmation or an independently pinned peer identity.

*Added by ADR-016.* A spoken code is good for one run, and there is no retry within a run. Each side MUST act only on the first message at each index and MUST end the run on any error, because a step run on a second message would give the peer a second guess. A stranger who claims the slot before the joiner spends the code, and the run fails closed. A run ends as paired, never claimed, claimed then stalled, or confirmation failed, and the operator is told which. A guess is spent when a side's answer computed from the words can reach the peer: the joiner's `m3`, which carries `confirm_J`, and the inviter's verdict on `m3`. Each daemon MUST durably reserve a guess before it spends one and MUST NOT spend it when the reservation is refused, and MAY release the reservation only once the other side has proved it holds the words. Each daemon keeps these reservations per rendezvous endpoint, and with 3 standing within 24 hours refuses further guesses and codes at that endpoint and points the operator to a ticket and a fingerprint comparison. A word misheard as another listed word passes the local check and counts as a failure. A code is weaker than a ticket by construction, one guess in 2^33 per attempt against a 256-bit bearer secret, so the fingerprint advice above applies to it with more force. *Amended by ADR-016, addendum of 2026-11-28.* The daemon implements the count as follows. The joiner reserves after it computes `m3` and before the first attempt to send it, and releases only when `m4` opens; the inviter reserves when `m3` arrives and before it judges `confirm_J`, and releases only on a match, before it sends `m4`. A refused reservation ends the run as stalled with nothing sent or judged. Every other ending after a reservation, a refused or interfered send or wait, the slot's end, a crash or a deadline, leaves it counted, so `confirmation failed` is always counted and `stalled` is counted when it came after the reservation; an honest run that stalls after reserving is counted too, which is the accepted cost. The count is kept per rendezvous endpoint as `endpoint.to_string` spells it (for the inviter its own mailbox, for the joiner the rendezvous it dialled), one row per reservation in the `rendezvous_failures` table with the time it was made. One transaction prunes the rows older than the window, counts the endpoint's rows and inserts the new one only below 3, so runs at one endpoint cannot pass the cap together, and an engine that does not answer a reservation is a refusal. The same count is read when `invite create --code` or `invite accept --code` starts, so a capped endpoint is refused before a ticket is minted or a slot claimed. Each daemon therefore gives at most 3 failed guesses per rendezvous endpoint in any 24 hours, whatever happens to its runs.

---

# 5. Cryptographic profile and key lifecycle

## 5.1 Required properties

The cryptographic component must support asynchronous session establishment, authenticated encryption, evolving session keys, bounded out-of-order reception, and explicit state serialization.

The proposed reference construction is **PQXDH followed by an established ratcheting protocol**, rather than a custom handshake or custom symmetric-key schedule.

PQXDH strengthens initial confidentiality against quantum adversaries but its specified authentication still relies on classical assumptions. Pondline's profile does not inherit that: every authentication step MUST require both a classical and a post-quantum proof, with identity bindings, prekey signatures and an initiator transcript signature each made with BIP 340 Schnorr over secp256k1 and ML-DSA-65 together (`docs/adr/005-hybrid-authentication.md`, `docs/adr/021-schnorr-identities.md`, `docs/crypto-profile-v1.md`). A classical Double Ratchet alone does not provide continuous post-quantum recovery after compromise; Signal documents separate post-quantum and hybrid ratchets for that purpose. [Signal Messenger](https://signal.org/docs/specifications/pqxdh/)

The product must describe the guarantees of the selected profile accurately, rather than label the whole system simply “post-quantum.”

## 5.2 Crypto profile freeze

Before an interoperable release, `CryptoProfileV1` MUST fix:

- Handshake, ratchet, algorithms, encodings, and domain separation.
- Authenticated transcript fields and identity bindings.
- Header-visibility properties.
- Limits on skipped keys, candidate sessions, and handshake sizes.
- State serialization and upgrade compatibility.
- Known-answer and cross-implementation test vectors.

The existing Rust `libsignal` implementation is a candidate to evaluate, not an assumed stable dependency: its maintainers explicitly state that external use is unsupported and APIs may change. [GitHub](https://github.com/signalapp/libsignal)

**Building a new application protocol does not require building new cryptographic primitives.**

## 5.3 Transactional crypto interface

The crypto adapter must support a prepare/commit model:

```text
prepare_send(current_state, plaintext, context)
    -> candidate_state, ciphertext, key_changes

prepare_receive(current_state, ciphertext, context)
    -> candidate_state, plaintext, key_changes
```

These operations MUST NOT irreversibly advance hidden native state before the application commits its database transaction.

A candidate state becomes authoritative only after persistence succeeds. Failed transactions discard the candidate.

This requirement is central: an opaque NIF resource that silently advances a ratchet cannot be the sole source of truth.

## 5.4 Key retention and deletion

Private prekeys remain local. They must survive for the full permitted lifetime of a valid queued initiation, including an explicit delivery/skew allowance.

They must not be deleted merely because the mailbox reports a fetch.

After establishment commits, one-time private material can be retired according to the selected protocol, with replay handling supported by durable handshake records.

Local ratchet state, private keys, and retained plaintext MUST be protected at rest. Secrets must not enter logs, tracing attributes, crash reports, or model context.

Deletion is a storage-policy claim, not a guarantee that every filesystem snapshot or backup has erased old material. Ratchet specifications explicitly identify secure deletion and retained keys as implementation concerns. [Signal Messenger](https://signal.org/docs/specifications/doubleratchet/)

---

# 6. Mailbox protocol

## 6.1 Transport and encoding

The initial network binding SHOULD use **HTTP/1.1 with bounded binary bodies over Arti onion streams**.

This reuses ordinary request/response semantics and permits a later standard HTTP payment challenge without inventing another transport encryption protocol.

Application encryption remains independent of the onion connection.

The client MUST accept only configured v3 onion endpoints in the core profile. It MUST disable automatic redirects, ambient proxy fallback, and public-network fallback for mailbox operations.

Protobuf is a reasonable initial body encoding. Security-sensitive commitments must cover explicitly specified bytes; implementations MUST NOT assume that decoding and reserializing a message produces a universal canonical representation.

Unknown required features fail closed. Unknown optional fields must not grant authority.

*Amended by ADR-017.* Name resolution (§4.1) is not a mailbox operation, and the onion-only rule above is unchanged for every mailbox operation, the intro queue's included. A daemon resolving a name reaches a DNS resolver over TCP (RFC 7766), or a web origin over HTTPS for the fallback, only through Tor exit circuits, and only for resolution. Every exit stream has an isolation token of its own, so it never shares a circuit with a mailbox stream or with another exit stream. An operator who forbids exit traffic can supply a chain obtained another way.

## 6.2 Minimum operations

| Operation | Purpose |
|---|---|
| `CreateQueue` | Allocate a queue within a provisioning allowance. |
| `Append` | Submit immutable ciphertext with an envelope ID and retention request. |
| `Fetch` | Retrieve a bounded batch; optionally wait for activity. |
| `Ack` | Acknowledge specific envelopes after local durable processing. |
| `UpdatePolicy` / `Revoke` | Change queue limits or credentials under administration authority. |
| `PutBlob` / `GetBlob` | *Added by ADR-009.* Store a sealed invitation under a ticket's locator until a deadline, authorized by a queue's admin capability and charged to its quota; fetch it, without deleting it, with the ticket's retrieve capability. |
| `OpenRendezvous` | *Added by ADR-016.* Open a short-lived rendezvous slot under a provisioning grant, with the opener's read and append capabilities; the mailbox draws its nameplate. |
| `ClaimRendezvous` | *Added by ADR-016.* Bind a second side's read and append capabilities to the unclaimed live slot a nameplate names, and learn the slot's identifier. |
| `RendezvousSend` / `RendezvousFetch` | *Added by ADR-016.* Store one numbered message for the other side; return the other side's messages past an index, optionally waiting for one. |
| `CloseRendezvous` | *Added by ADR-016.* Delete the slot and its messages; either side may. |
| `CreateIntroQueue` | *Added by ADR-017.* Allocate an intro queue within a provisioning allowance, with read and admin capabilities only. |
| `PutIntroKey` | *Added by ADR-017.* Store an intro queue's key documents (the current one and, during a rotation, its predecessor) under the queue's admin capability. |
| `GetIntroKey` | *Added by ADR-017.* Unauthenticated: return an intro queue's key documents and its postage offers, which in v1 are one proof-of-work challenge and its difficulty. |
| `IntroAppend` | *Added by ADR-017.* Append one sealed request to an intro queue, admitted by postage instead of a capability. |

*Added by ADR-016.* A rendezvous is the one mailbox structure with two parties, and the mailbox tells them apart only by which stored capability hash a presented capability matches. It stores per slot the identifier, the nameplate, the expiry, the requested lifetime, the grant the slot is charged to, the SHA-256 of each of the four capabilities, and each message body with its digest; never the code's words, a key or an identity. A slot charges no queue's quota. A missing slot, an expired slot and a capability of neither side all answer the same `Unauthorized`, so the mailbox is no oracle for which slots or nameplates exist, and a slot is invisible from the instant it expires, whether or not it has been swept.

`OpenRendezvous` is authorized by a provisioning grant and spends none of its queue allowance. The requested lifetime is clamped to between 1 second and the slot lifetime of §11.3. The nameplate is drawn uniformly among the six-digit values no live slot holds; a mailbox that cannot find one answers `Unavailable`. The identical open (same identifier, grant, capabilities and clamped lifetime) answers the same nameplate and the slot's current expiry; any other open under the identifier is a `Conflict`. An open is refused `QuotaExceeded` when its grant already holds the per-grant number of live slots or the mailbox the per-mailbox number (§11.3); the second cap is what keeps the nameplate space sparse.

`ClaimRendezvous` carries no credential beyond the nameplate, because a joiner need not have an account at the rendezvous. It binds the claimant's pair to an unclaimed live slot and shortens the slot's life to the earlier of its expiry and the claim time plus the claimed lifetime of §11.3. The identical claim answers the same. The first claim stands: a different claim on a claimed slot, an unknown or expired nameplate, and a claim presenting either of the opener's own capabilities are all `Unauthorized`.

`RendezvousSend` is authorized by either side's append capability and files the message under that side. The index runs from 0 to one less than the per-side message bound, and anything else is `QuotaExceeded`; a body over the size bound is `TooLarge`. The same bytes at an index are the same message and answer as before; different bytes at a filed index are a `Conflict` and never replace the first.

`RendezvousFetch` is authorized by either side's read capability and returns only the other side's messages whose index is greater than `after` (`-1` for all), in index order. It may wait up to `wait_seconds`, clamped to the long-poll bound, for one to arrive, and answers an empty list if none does. The opener may fetch before the slot is claimed and gets an empty list.

`CloseRendezvous` is authorized by either side's read capability, deletes the slot with its messages, and ends both sides' waiting fetches. A second close finds no slot and is `Unauthorized`.

*Added by ADR-017.* An **intro queue** is created by `CreateIntroQueue` under a provisioning allowance. The request has no append capability to give, and `Append` and `PutBlob` on an intro queue are `Unauthorized`. `Fetch`, `Ack` and `DeleteQueue` are unchanged; deleting the queue deletes its keys and admission rows. The mailbox sets the queue's difficulty when it creates the queue (§11.3).

`GetIntroKey` answers the key documents and the queue's postage offers. Each offer has a kind byte, a length byte and a body of at most `max_intro_offer_bytes`. The list holds at least one offer, at most `max_intro_offers` (§11.3) and at most one of each kind. Anything else is refused, as is a known kind with a malformed body. The order means nothing. Kind 0 is never assigned, and kind 1 is proof of work. The proof-of-work offer holds the current challenge and the queue's difficulty. A requester skips an offer whose kind it does not know, and such an offer grants nothing. For one set of offers, a successful answer has one size whether there are one or two documents. The mailbox stores nothing per challenge. A missing queue, an ordinary queue and an intro queue that has no key yet all answer `Unauthorized`.

`IntroAppend` carries the queue identifier, the request, a retention deadline and an admission, and no envelope identifier. The mailbox derives that as the first 16 bytes of the request's SHA-256, so one proof cannot admit the same bytes under many identifiers. The admission has a kind byte and a body of at most `max_intro_admission_bytes`, and its kind must be one the queue offers. In v1 the only kind is a proof of work, a nonce. The mailbox tries it against the current and the previous epoch's challenge. A well-formed admission of any other kind decodes and is `BadAdmission` at step 6, whether its kind is unknown or just not offered by the queue. An unknown kind's body is dropped while decoding. A known kind with a malformed body is `Malformed`. L402 (Appendix A.1) and MPP will be further kinds, optional for both the mailbox and the requester. The first check that fails is the answer:

1. The request is exactly `intro_request_bytes` long, or `Malformed`. This depends on the request alone, so it reveals nothing about a queue.
2. The queue is an intro queue that has a key, or `Unauthorized`.
3. If the mailbox already knows the request from its envelope, a tombstone or an admission row in the window, it answers with the first receipt and the first deadline. It stores nothing, counts nothing and wakes no waiting fetch, and it needs no valid proof. A different full digest under the same identifier is a `Conflict`.
4. The queue has room under the hourly rate, the pending bound (§11.3) and its byte quota, or `QuotaExceeded`.
5. The deadline is after now and at most `invitation_window_seconds` away, or `BadDeadline`.
6. The admission is of an offered kind and is valid, or `BadAdmission`. Checking it makes no network call. The requester then fetches the offers again and makes a new admission for the same bytes. Its first append may have an invalid admission on purpose, so that a known request or a full queue costs no proof.

Steps 2 to 6, the admission row and the stored envelope are one transaction. The request is padded to its bucket only when it is stored; the receipt's digest covers the bytes before padding, and whoever fetches the request removes the padding before opening it. The mailbox cannot open a request. It cannot compare the retention deadline with the one sealed inside either, so the requester must keep it no later than that one. A requester offers only the sealed deadline, or that deadline less `retention_slack_seconds`. It never offers ADR-008's halved deadlines, because the mailbox could store a request that the named daemon then drops.

An **admission row** holds an admitted request's full digest, accepted deadline and time. It outlives the envelope until it is `intro_window_seconds` old, and the hourly rate counts these rows. The window is longer than the two epochs in which a proof can be spent. That is not enough if the mailbox's clock jumps ahead and is then set back, because the row could be deleted while its challenge becomes current again. The mailbox therefore keeps a **time floor**. Deleting rows raises the floor, in the same transaction, to the time when the newest deleted row left the window. Epochs and the window use the later of the clock and the floor. Deadlines and the pending bound use the clock alone. The pending bound is checked at each append. If the clock is set back, expired requests that were not swept count again and can exceed it. The records of a request last only until they are swept. A clock that jumps ahead can remove them early, and the same bytes can then be admitted again with a new proof.

The network binding should translate into typed domain commands. Storage logic must not depend on HTTP objects.

This is the extension point for a later non-Tor carrier.

## 6.3 Outer envelope

The mailbox sees approximately:

```text
StoredEnvelope {
    protocol_version
    queue_id
    envelope_id
    requested_retention_deadline
    padded_ciphertext
}
```

It also sees the presented admission credential and transport activity.

Agent names, task IDs, repository names, application correlation IDs, and message content MUST NOT be added to the outer envelope.

The encrypted content carries its own authenticated validity bounds. A mailbox cannot extend an application message’s validity by editing storage metadata.

## 6.4 Append semantics

For a given `(QueueId, EnvelopeId)`:

**Same bytes, repeated request:** return the original acceptance result.

**Different bytes:** return a conflict.

**Expired or revoked authorization:** reject.

Quota reservation and durable insertion MUST occur atomically. The server must not acknowledge storage before the committed record is durable under its advertised storage configuration.

The response binds the queue, envelope, content digest, and accepted retention deadline. It is evidence of the provider’s acceptance—not proof that the provider will behave honestly.

*Amended by ADR-008.* The mailbox judges a requested retention deadline by its own clock and refuses one that is not in the future or exceeds its maximum retention. A client offers a deadline `retention_slack_seconds` below that maximum by its own clock, never past the message's expiry, so a clock modestly ahead is still accepted. A client refused for the deadline offers the same envelope again with the lifetime halved, at most `max_deadline_offers` offers per attempt, and treats a refusal of the last as a retryable failure bounded by the message's expiry, never as a permanent rejection.

## 6.5 Fetch and acknowledgment

`Fetch` is non-destructive.

`Ack` identifies exact envelopes; it must not implicitly delete unseen messages through a cumulative cursor.

The recipient acknowledges only after its local transaction succeeds. Repeated acknowledgments are harmless.

The service retains bounded deduplication records so that a retry after deletion cannot recreate an already acknowledged message indefinitely. Record retention must cover the operation’s permitted retry/validity window.

Queue ordering is a delivery convenience, not a cryptographic guarantee. Clients must tolerate duplication, reordering, delay, and omission.

---

# 7. Message model and delivery semantics

## 7.1 Inner message

```text
Message {
    message_id
    relationship_epoch
    kind
    expires_at

    optional_in_reply_to
    optional_application_namespace
    optional_application_correlation_id

    content_type
    body
}
```

The core understands a small number of message kinds:

**Application message:** opaque structured content or bytes.

**Receipt:** recipient-level acknowledgment of durable processing.

**Relationship control:** acceptance, close, route update, or another explicitly specified lifecycle operation.

The core should not embed a full agent-task framework. A host may encode `request`, `progress`, `result`, or `cancel` inside application messages.

A cancellation request is not proof that execution stopped.

## 7.2 User-visible states

```text
LocallyQueued
    → StoredByMailbox
    → ReceivedByPeer
    → ConsumedByLocalAdapter
```

The last state is observed on the receiving side unless the application explicitly reports it.

Failures include expiration, rejection, revocation, unsupported profile, and unresolved delivery.

**Task execution is a separate application state machine.**

## 7.3 Recipient receipts

`ReceivedByPeer` requires an authenticated receipt generated after the receiver’s durable transaction.

A mailbox acknowledgment cannot establish this state.

Receipts do not request further recipient receipts; otherwise the protocol creates acknowledgment loops. Receipt delivery still uses ordinary mailbox storage and retry semantics.

A receiver should retain enough information to regenerate the same logical receipt when an already processed envelope is delivered again.

*Amended by ADR-006.* The receiver retains, per relationship, the digest of every ciphertext it stored an application message from (SHA-256 of the ratchet message inside the padding) with the message identifier and the message's expiry. An envelope whose ciphertext matches one of these is a retransmit or a replay: the receiver records it processed, acknowledges it, and answers it with the same logical receipt, a new receipt message naming the same message identifier. It MUST NOT deliver the message again. It answers one ciphertext at most `max_retransmits` times beyond the first receipt, and not after the message expires; past either it drops and acknowledges the envelope. A receipt for a message already `ReceivedByPeer` changes nothing.

## 7.4 Small artifacts

Version 1 supports bounded binary content inside an ordinary encrypted message. This is sufficient for diagnostic summaries, small log extracts, and compact patches.

Bulk object storage and chunk reassembly are deferred.

The daemon MUST NOT automatically follow external URLs, generate link previews, or fetch arbitrary attachment locations.

---

# 8. Persistence and crash recovery

## 8.1 Storage model

Use SQLite for the initial client and mailbox implementations, with schema migrations and an explicit durability configuration.

For durable acknowledgments, the baseline SHOULD use WAL mode with `synchronous=FULL`, tested on supported filesystems. SQLite distinguishes this from WAL `NORMAL`, where recently committed transactions can be lost after power failure. [SQLite](https://www.sqlite.org/pragma.html)

This is a single-node durability contract, not replicated storage.

The client’s logical tables include:

```text
agents
relationships
invitations
crypto_sessions
private_prekeys
outbox
inbox
delivery_receipts
local_event_log
adapter_grants
scheduled_work
```

The mailbox additionally maintains queues, capability records, public bundles, claims, stored envelopes, quotas, and deduplication tombstones.

## 8.2 Outbound transaction

Sending follows this sequence:

1. Validate the local caller’s grant and requested operation.
2. Read the current session and its version.
3. Prepare the ciphertext and candidate cryptographic state.
4. Atomically compare/update the session version, persist key changes, insert immutable ciphertext into the outbox, and append the local event.
5. Only after commit, schedule network transmission.

A database conflict discards the candidate. It does not transmit it.

Once committed, transport retries reuse the same ciphertext. They do not rerun encryption merely because a response was lost.

*Amended by ADR-006.* The same holds for end-to-end retransmission. An application message, or an `Accept`, `Reject` or `Close`, that the mailbox stored but that has no peer receipt within a receipt window is sent again: the same committed padded ciphertext under a new envelope identifier, because the mailbox's tombstone for the old identifier would answer without storing. The window starts when the mailbox stores the copy and doubles with each copy; at most `max_retransmits` copies are sent, none past the message's expiry, and an application message is sent again only while its relationship is active. Receipts and the handshake are never sent again; a lost receipt is regenerated by the receiver when the retransmit arrives (§7.3). The copy is an outbox row committed like any other, so it too is sent only after commit.

## 8.3 Inbound transaction

Receiving follows the corresponding sequence:

1. Bound and parse the fetched envelope.
2. Detect exact duplicates using durable records.
3. Authenticate and decrypt new ciphertext.
4. Validate relationship state, expiry, message identity, and policy.
5. Atomically commit session changes, prekey consumption where applicable, inbox/deduplication records, local events, and any required receipt work.
6. Acknowledge the mailbox only after commit.

Authenticated but expired content may require cryptographic state advancement; it must not be delivered to the agent as actionable work.

An invalid ciphertext must not mutate authoritative session state.

*Amended by ADR-010.* Message identity is checked against the relationship's
own deliveries: an authenticated application message under an identifier the
relationship already stored a message under MUST NOT be delivered again. It
advances the session, is recorded processed and acknowledged, earns no
receipt and spends no budget, and is recorded for the operator. Distinct
from §7.3, a known ciphertext is matched by its fingerprint before it is
opened. An envelope that is not an exact duplicate is counted durably before
it is processed, and one that has failed `max_process_attempts` times is
quarantined: recorded processed as dropped, acknowledged, and recorded for
the operator, so one envelope cannot block its queue. Quarantine changes no
relationship state, so an honest message set aside this way is recovered by
its sender's retransmit (§8.2). Acknowledgement after commit covers a queue
whose relationship closed in the same batch: what was committed is
acknowledged before its reader stops.

## 8.4 Single-writer ownership

A relationship has one logical writer for cryptographic state.

An actor serializes ordinary operations; database version checks remain the correctness backstop.

The daemon also takes an exclusive ownership lock on its state directory.

This does not protect against someone copying the directory onto another machine and running both copies. Independent clones of a live session are unsupported.

## 8.5 Host consumption

The local API provides durable events and explicit acknowledgment.

If an adapter crashes before acknowledging, the event is redelivered. The adapter must persist its own processing outcome before acknowledging.

For external effects, the host still needs idempotency keys, transactional integration, or an explicit “outcome unknown” state.

**The system promises durable, replay-aware delivery—not universal exactly-once effects.**

*Amended by ADR-011.* The daemon's own commands that a caller retries after
an unknown outcome do not duplicate their effect. Accepting an invitation the
daemon already accepted MUST return the first relationship and start no
second one. A send MAY carry a caller-chosen idempotency key, scoped to the
relationship, at most `max_send_key_bytes` bytes and remembered for
`send_key_seconds`: a send whose key is remembered with the same content type,
payload and reply target returns the first message's identifier and queues
nothing, and one whose key names a different request is refused.

---

# 9. Local API and agent permissions

## 9.1 Access model

The client API SHOULD initially use a Unix-domain socket protected by filesystem permissions and a scoped adapter credential.

A daemon may host multiple local agent principals. Each adapter credential restricts which principal, contacts, and operations it can access.

A generic agent integration SHOULD be allowed to send, receive, and inspect status for approved relationships. It SHOULD NOT automatically be allowed to approve contacts, export invitations, change providers, or alter retention policy.

Local administration is a separate privilege.

## 9.2 CLI surface

Illustrative commands:

```sh
pondline daemon

pondline invite create --profile support --out session.invite
pondline invite accept --file session.invite

pondline contacts list --json
pondline send --contact customer --file diagnostics.json
pondline receive --contact customer --wait --json
pondline acknowledge --delivery <delivery-id>

pondline status --message <message-id>
pondline contact close --contact customer
```

Secrets should be passed through protected files, descriptors, or standard input—not exposed in command-line arguments.

*Added by ADR-009.* `pondline invite create ... --ticket` prints a ticket on standard output (and still writes the file with `--out`); `pondline invite accept --ticket (--file F | --stdin)` redeems one. `--ticket` is a flag and never takes the ticket as a value.

*Added by ADR-016.* `pondline invite create --code` does what `--ticket` does, opens a rendezvous at the inviter's mailbox, prints a code such as `482719-cradle-noble-velvet` and waits for the joiner. `pondline invite accept --code` reads a code from `--stdin` or a prompt and pairs, at the joiner's own mailbox's endpoint unless `--rendezvous HOST:PORT` names another. The inviter's command is `pondline invite create --description TEXT --budget N [--auto-approve] --code`, with `--code` given without `--out` or `--ticket`; it prints the code alone on standard output and waits. The joiner's is `pondline invite accept --code [--file FILE | --stdin] [--rendezvous HOST:PORT] [--description TEXT] [--budget N]`, which prompts for the code on standard error when neither `--file` nor `--stdin` is given. `--code` is a flag, so a code is never taken from the arguments, and the joiner trims the code and refuses one that does not decode before the daemon is asked. A run ends with one of four outcomes, named `paired`, `never_claimed`, `stalled` and `confirmation_failed` in the local API; `paired` exits 0, and the other three exit 5, the refusal status, with a message saying what to do next. With `--json` the inviter prints two response lines, the first carrying `run`, `code` and `expires_at`, the second the outcome.

Machine-readable output and stable exit/error categories are required.

MCP and Loom integrations should invoke this same local API rather than implementing independent protocol logic.

## 9.3 Wake and execution policy

The daemon may notify an explicitly configured host adapter that messages are available.

An incoming message cannot name an executable, set an arbitrary callback URL, or install a wake hook.

Whether notification causes model invocation is a host policy decision. Tool execution and disclosure permissions remain host-enforced.

If the agent’s tools can read the daemon’s files or memory, the local security boundary has already been weakened. Strong deployments should isolate the daemon and untrusted execution using operating-system permissions or sandbox boundaries—not rely on opaque NIF handles alone.

---

# 10. Gleam/BEAM implementation architecture

## 10.1 Functional core, processful shell

Protocol logic should use pure transitions:

```text
transition(model, event)
    -> proposed_state_changes
     + durable_work
     + effects_allowed_after_commit
```

Time, randomness, network outcomes, and storage outcomes enter as explicit events or dependencies.

The core must not perform hidden network calls or mutate native session state as an incidental consequence of evaluating a transition.

Expected conditions—unreachable peer, expired invitation, exhausted capacity—are typed results. Broken internal invariants should fail visibly and trigger supervision.

## 10.2 Process organization

```text
Client supervisor
├── Storage coordinator
├── Native runtime bridge
├── Relationship registry/supervisor
│   └── Active relationship actors
├── Delivery scheduler
├── Provider connection workers
├── Local API server
└── Event subscribers

Mailbox supervisor
├── Storage coordinator
├── Onion-service bridge
├── Admission/request workers
├── Queue notification registry
└── Expiration and quota maintenance
```

Actors are runtime ownership mechanisms, not durable identities.

Inactive relationships need not retain an actor. They can be reconstructed from durable state when work arrives.

Do not create a permanent process for every stored message or every queue ever allocated.

## 10.3 Native boundary

The Rust networking component owns Arti and its asynchronous executor. Its interface should remain narrow:

```text
start_runtime(config)
open_stream(endpoint, isolation_group)
start_onion_service(config)

write(stream, bytes)
grant_read_credit(stream, bytes)
close(stream)
cancel(operation)

stop_runtime()
```

Operations return references promptly. Results arrive as bounded events through a dedicated bridge process.

Arti stream handling must not block normal BEAM schedulers. Erlang’s NIF documentation supports dispatching work to threads and returning results asynchronously; it also warns that lengthy native calls harm VM responsiveness. [Erlang.org](https://www.erlang.org/doc/apps/erts/erl_nif.html)

Cryptographic and database operations likewise need appropriate execution strategies when they can exceed normal scheduler budgets.

## 10.4 Backpressure and lifecycle

The native bridge MUST enforce:

**Read credit.** Rust cannot flood an unbounded BEAM mailbox with stream data.

**Bounded writes.** Excess queued data returns backpressure instead of allocating indefinitely.

**Operation ownership.** Each operation belongs to a live process/resource generation. Late completions from a replaced owner cannot mutate a new session accidentally.

**Cancellation and deadlines.** Cancelling an operation stops local work where possible; it does not imply that bytes already sent were never delivered.

**Shutdown cleanup.** Owner death closes or cancels associated resources. Native upgrades must account for outstanding resources; version 1 may require a controlled daemon restart.

Unknown network values must never become dynamically allocated Erlang atoms. Untrusted input must not be decoded as arbitrary Erlang terms.

## 10.5 Failure boundary

A NIF is inside the VM. A native crash can crash the whole BEAM; actor supervision cannot isolate it. The service must therefore also have an external process supervisor and tested restart recovery. [Erlang.org](https://www.erlang.org/doc/apps/erts/erl_nif.html)

BEAM distribution is not part of the external protocol. Remote agents never become trusted Erlang nodes.

---

# 11. Privacy, limits, and latency

## 11.1 Initial privacy profile

Version 1 uses a single explicit profile:

> **Tor-only interactive delivery, padded ciphertext, no claim of mixnet-grade traffic-analysis resistance.**

Clients send promptly and retrieve through bounded long-polling or an equivalent established receive channel.

Padding uses a small fixed set of buckets. It reduces precise length disclosure but does not conceal activity timing.

No cover-traffic claim should be made until an actual scheduler and its leakage have been analyzed.

Tor itself does not promise protection against an observer capable of correlating relevant traffic at both ends. [Support](https://support.torproject.org/about-tor/security/attacks-on-onion-routing/)

## 11.2 Known leakage

The mailbox can observe queue identifiers, repeated credentials, padded sizes, arrival and retrieval times, retention classes, and provisioning relationships.

The selected crypto profile may also expose handshake or ratchet headers.

The recipient knows the content it receives and can retain or disclose it. Sending content to a hosted model discloses it to that processing environment.

No part of the product should be described as “zero metadata.”

*Amended by ADR-017.* An operator who publishes a name publishes a long-lived identifier: anyone can learn that this name accepts Pondline requests at this mailbox. The intro mailbox sees how many requests arrive for the name and when, their single padded size, the admission (a proof of work, or an L402 payment hash and credential), and when the named daemon fetches and acknowledges them, but not who asked or which were approved. A mailbox operator who also runs the requester's mailbox can link a request to the `GetBlob` and `Hello` that follow its approval. The resolver and the exit relay see which name was looked up, not by whom. Two names held by one daemon share no key and no queue, so they do not link at the mailbox through either.

## 11.3 Proposed initial defaults

These are engineering starting points, not measured optimal values.

| Limit | Initial proposal |
|---|---|
| Invitation acceptance window | 24 hours |
| Temporary support relationship | 2 hours, configurable |
| Ordinary message retention | Up to 7 days, constrained by relationship policy |
| Application body | 64 KiB maximum |
| Stored ciphertext | 256 KiB maximum |
| Padding buckets | 4, 16, 64, and 256 KiB |
| Fetch batch | At most 16 envelopes and 1 MiB |
| Long-poll wait | At most 25 seconds |
| Receipt window before an end-to-end retransmit | 1 hour, doubling per copy (ADR-006) |
| End-to-end retransmits per message | At most 5 (ADR-006) |
| Retention slack below the mailbox's maximum | 1 hour (ADR-008) |
| Retention deadlines offered per append | At most 4, each halving the lifetime (ADR-008) |
| Sealed invitation held for a ticket | At most 16 640 bytes, charged to the inviter's queue, deadline within the message retention bound (ADR-009) |
| Ticket text | At most 192 bytes read; tickets are 130 (onion) or 74 (loopback) characters (ADR-009) |
| Processing attempts before an envelope is quarantined | 5 (ADR-010) |
| Send idempotency key | 1 to 128 bytes, remembered 7 days (ADR-011) |
| Pairing code | A nameplate of 6 digits (`nameplate_digits`) and 3 words (`pairing_code_words`); at most 64 bytes read (`max_pairing_code_bytes`) (ADR-016) |
| Rendezvous slot lifetime | 600 s from opening (`rendezvous_seconds`); after a claim, the earlier of that and 120 s from the claim (`rendezvous_claimed_seconds`) (ADR-016) |
| Rendezvous message | At most 2048 bytes (`max_rendezvous_body_bytes`), at most 4 per side (`max_rendezvous_messages`) (ADR-016) |
| Live rendezvous slots | At most 4 per provisioning grant (`max_grant_rendezvous`) and 1000 per mailbox (`max_live_rendezvous`) (ADR-016) |
| Confirmation failures per rendezvous endpoint | 3 (`max_rendezvous_failures`) within 24 hours (`rendezvous_failure_window_seconds`), then codes are refused there; enforced by the daemon (ADR-016) |
| Intro queue | At most 256 pending requests (`max_pending_intro_requests`) and 60 admitted appends per sliding hour (`max_intro_appends_per_hour`) per intro queue; every request is 2169 bytes on the wire (`intro_request_bytes`) and stored padded to the 4 KiB bucket (ADR-017) |
| Intro key | 1601-byte documents (`intro_key_bytes`), at most 2 per queue (`max_intro_keys`); a rotated-out key is kept 49 hours (`intro_key_overlap_seconds`) (ADR-017) |
| Name record | At most 255 bytes (`max_name_record_bytes`), printed with a 1-hour TTL (`name_record_ttl_seconds`), TTLs over 24 hours flagged (`max_name_record_ttl_seconds`); the well-known document at most 1024 bytes (`max_well_known_bytes`) (ADR-017) |
| DNSSEC chain | At most 32 KiB (`max_dnssec_chain_bytes`) across at most 8 zones, the root included (`max_dnssec_zones`), costing at most 64 signature verifications in all (`max_dnssec_verifications`) (ADR-017) |
| Intro postage | 1 to 8 offers (`max_intro_offers`), each with a body of at most 128 bytes (`max_intro_offer_bytes`); an admission body is at most 16,384 bytes (`max_intro_admission_bytes`). A requester that predates a higher limit on offers refuses the whole answer (ADR-017) |
| Intro admission window | 1 hour (`intro_window_seconds`), which must stay longer than two challenge epochs (ADR-017) |
| Intro proof of work | 16 to 28 leading zero bits (`min_intro_pow_bits`, `max_intro_pow_bits`), 22 on every new queue (`intro_pow_bits`), challenges good for the current and previous 10-minute epoch (`intro_challenge_seconds`) (ADR-017) |
| Initial queue capacity | 64 MiB, with separate message/rate limits |
| Ratchet work limits | Fixed by the crypto profile; never unbounded |

The effective retention is constrained by the provider’s allowance, message validity, relationship lifetime, and required key-retention horizon.

Quota enforcement must include both bytes and operations. Many tiny requests can exhaust resources without consuming much storage.

## 11.4 Latency expectations

Interactive mode introduces no deliberate delivery delay.

Delivery latency includes Tor connection establishment when needed, request transit, mailbox persistence, recipient retrieval, and local persistence.

“Seconds-scale on warm connections” may be an engineering target, but no latency guarantee should be published before measurement.

A message arriving at the daemon does not imply immediate model execution.

---

# 12. Lifecycle, deployment, and recovery

## 12.1 Relationship lifecycle

```text
Invited
    → Pairing
    → PendingApproval
    → Active
    → Closing
    → Closed

Terminal alternatives:
Rejected / Expired / Revoked
```

Local revocation takes effect immediately for local delivery and wake policy, even if the provider is unreachable.

Provider capability revocation stops future admission when applied. Neither operation can erase data already copied by the peer.

Closing should send a best-effort authenticated notice, disable new local sends, revoke queue credentials where possible, and apply the configured retention policy.

## 12.2 Restarts, backups, and migration

Ordinary restarts resume committed state.

Restoring an old snapshot is different. The daemon cannot reliably detect all rollback or cloning from local state alone.

Version 1 should require a recovery/re-pairing flow rather than silently resume potentially stale ratchet state. Coordinated live migration and active-active devices are deferred.

This is a real session-management concern: asynchronous messaging specifications explicitly address orphaned sessions and divergence caused by backup restoration and device-state changes. [Signal Messenger](https://signal.org/docs/specifications/sesame/)

## 12.3 Packaging

Ship platform-specific release bundles containing the required ERTS runtime, Gleam application, and native libraries.

The user installs one product. They do not separately install Erlang, Rust, Tor, or a NIF.

Releases should include signed artifacts, a dependency inventory, explicit protocol compatibility, and a reproducible build path.

The first-party provider configuration must be replaceable. Operators can choose another provider without changing the local agent API, although moving an existing relationship requires authenticated route updates or re-pairing.

Independent-provider failover is not silently implied by self-hostability.

## 12.4 Observability

Expose local status for Tor bootstrap, provider reachability, queue capacity, pending outbox work, oldest undelivered message, and relationship state.

Logs must exclude invitation secrets, capabilities, plaintext, and serialized crypto state.

Metrics should avoid remote queue IDs and contact identifiers as labels. Opt-in diagnostic exports must redact secrets before leaving the daemon.

---

# 13. Verification and implementation sequence

## 13.1 Required invariants

The implementation must demonstrate:

| Invariant | Required result |
|---|---|
| No send before commit | Network ciphertext always corresponds to committed local crypto state. |
| No delete before commit | Mailbox acknowledgment follows durable local processing. |
| No mailbox-driven identity substitution | Wrong bundles or identities fail invitation validation. |
| No invitation double consumption | One accepted claimant produces one relationship. |
| No replay-driven local redelivery | Retries do not create new inbox events within the specified deduplication contract. |
| No authority escalation | Delivery permission cannot create execution or administration permission. |
| No silent transport downgrade | Core mailbox traffic cannot fall back to a public transport. |
| Bounded adversarial work | Input sizes, retries, skips, pending operations, and native buffers have hard limits. |

*Amended by ADR-016.* "No mailbox-driven identity substitution" holds for the file and the ticket. For a pairing by spoken code, the rendezvous mailbox can substitute itself for either party if it guesses the words, with about one chance in 2^32 per run (§2.3), and the failure count of §4.4 bounds how many runs it gets.

## 13.2 Test strategy

Use deterministic simulations of the pure state machines with injectable clocks, randomness, transport results, and storage failures.

Crash tests should stop execution at every important boundary: after crypto preparation, before commit, after commit, after network submission, after remote acceptance, before local receipt persistence, and before mailbox acknowledgment.

Property tests should reorder, duplicate, omit, and corrupt envelopes; race invitation claims; expire capabilities; and exhaust quotas.

Fuzz the wire decoders, native event boundary, invitation parser, and cryptographic integration.

An integration suite must exercise two real daemons and a mailbox over Arti, not only mocked byte streams.

The release gate includes tests that sensitive data does not appear in logs, command arguments, or diagnostic exports.

## 13.3 Milestones

**First: durable messaging skeleton.** Local API, mailbox operations, persistence, and deterministic failure tests using a test-only crypto provider.

**Second: real pairing and encryption.** Freeze the crypto profile, implement single-use invitations, and prove atomic state handling.

**Third: Arti integration.** Real onion connections, bounded NIF events, service hosting, and restart recovery.

**Fourth: agent usability.** Packaged CLI, scoped adapters, customer-support flow, and operational diagnostics.

**Fifth: security hardening.** Fuzzing, independent review, dependency review, load limits, and adversarial integration testing.

The test crypto provider must never be available as a selectable production mode.

---

# Appendix A — L402 and Lightning onion-message extensions

These extensions should attach to the core’s existing admission and delivery interfaces. They must not require redesigning end-to-end sessions.

## A.1 L402: paid mailbox capacity

L402 can fund queue provisioning, storage leases, longer retention, and delegated return postage.

Its standard HTTP flow returns a payment challenge and accepts a credential together with the payment preimage. Credentials can be delegated and restricted. [Lightning Engineering Docs](https://docs.lightning.engineering/the-lightning-network/l402)

The proposed integration point is:

```text
Mailbox request
    → ordinary capability validation
    → resource-entitlement validation
    → atomic quota reservation
    → ordinary mailbox operation
```

A paid entitlement does not replace contact authorization.

**Postage buys infrastructure; it does not buy execution rights.**

The client should normally purchase bounded capacity in advance, avoiding a payment round trip for every message.

A support invitation can include prepaid return capacity so the customer needs no wallet.

Usage limits require durable accounting even when payment authorization can be checked cryptographically. Retries must reuse the same reservation and must not charge twice.

Longer retention must remain compatible with recipient policy and key-retention horizons.

*Added by ADR-017.* An `IntroAppend` is the one mailbox operation admitted by postage with no capability at all: the first step of the flow above is empty, and the entitlement is the postage itself. The rate and pending limits of the intro queue are checked before the postage, so a payment can buy a slot but never more slots than the limits allow, and never the named party's approval. A retried append presents the same request, with any admission, and is not charged again. In v1 the admission is a proof of work. L402 and MPP will be optional kinds of offer and admission (ADR-017, "Postage is an interface").

## A.2 Lightning onion messages: non-Tor ingress

A mailbox may expose an additional ingress:

```text
LN-native sender
    │
    │ Lightning onion message
    ▼
Mailbox LN adapter
    │
    │ Same typed Append command
    ▼
Admission + quota + durable storage
    ▲
    │ Tor retrieval
    │
Recipient daemon
```

**The sender need not use Tor.** It can deliver an already end-to-end-encrypted envelope to the mailbox through Lightning.

The mailbox’s LN endpoint terminates the Lightning routing layer, not the agent encryption layer.

The adapter should accept only explicitly supported mailbox operations addressed to that service. It must not become an unrestricted proxy for arbitrary Tor destinations.

BOLT 4 defines onion messages as unreliable and does not require intermediate storage. Its recommended packet sizes are 1,366 or 32,834 bytes, which are not equivalent to available application payload. [GitHub](https://github.com/lightning/bolts/blob/master/04-onion-routing.md)

Therefore the initial extension should support small envelopes, invitations or enrollment exchanges that fit, receipts, and control messages. It must advertise a carrier-specific size limit. Bulk fragmentation is a separate extension.

Offline persistence begins only when the mailbox accepts the message.

## A.3 Shared semantics

The LN ingress MUST preserve:

```text
QueueId
EnvelopeId
immutable ciphertext
admission scope
retention bounds
idempotency behavior
receipt semantics
```

Retries through an allowed alternative carrier must not create a second logical message or consume capacity twice.

A mailbox acceptance receipt should return through an explicit LN reply path or another agreed route. A complete LN-only client also needs a specified retrieval/notification mechanism; ingress alone is not a full bidirectional transport implementation.

## A.4 Synergy and limits

L402 can purchase access to the mailbox reached through onion messages. Credentials could be acquired through the HTTP endpoint first, or through a separately specified challenge exchange over LN.

That exchange would be a new binding; BOLT 4 does not supply it.

Payment funds the endpoint’s storage and admission service. It does **not** automatically compensate every forwarding node or solve routing-layer DoS.

The relationship must explicitly permit LN ingress. Transport changes cannot be treated as privacy-equivalent, and the system must not claim that application encryption makes the carrier’s metadata protections identical to Tor.

---

**The central design invariant is: every meaningful transition belongs to a durable, typed Gleam state machine; every network is a delivery mechanism; and every received message remains a request until local policy authorizes more.**
