# Next

**Read this first.** This is the handoff between sessions and between
projects: where the tree stands, what is waiting on the owner, what to work
on next, the rulings already made so nobody re-litigates them, what is
deliberately left open, and how to verify a change. Rewrite it when you
finish a body of work.

It is written for a reader with none of the earlier conversation. It is
deliberately not a history; the git log, the commit bodies and the ADRs
carry how each change was argued and reviewed.

This edition was written 2026-12-28 against `main` at `9855df1`. That
commit's CI is green on `linux-x86_64` and `darwin-arm64`
([run](https://github.com/Roasbeef/pondline/actions/runs/52051242864)):
`make check`, `make dist` and the update test. Nothing else was run again for
this edition. Where a claim comes from an earlier edition or from a session's
report and was not checked, it says so.

---

## The short version

- **Named intro endpoints (ADR-017) are on `main`.** Pairing by name has
  never been tried end to end over live Tor, and **no release may include
  names until it has** (ADR-017, last addendum). That gates the next release.
- **Identities changed.** Signatures are secp256k1 Schnorr beside ML-DSA-65
  (ADR-021), and key agreement is P-521 ECDH beside ML-KEM-1024 (ADR-022).
  Contacts made by v0.1.0 or v0.1.1 must pair again.
- **Three designs are merged and not accepted:** the agent boundary
  (ADR-018), paid postage (ADR-019) and rooms, meaning encrypted groups
  (ADR-020). None has Gleam code. Each waits on the owner.
- **Rooms have a Lean specification and two proved claims**, and no room code.
- **The latest release is v0.1.1** (2026-11-14). It has none of the above.
  The README and the website describe `main`, not that release.
- No pull request was open when this was written, and there was no
  uncommitted work outside the owner's own machine (see "Unmerged work").

## Waiting on the owner

Ask these first. Each has the recommendation that was put to the owner, and
none was answered.

| Question | Recommendation | What it unblocks |
| --- | --- | --- |
| Which DNSSEC-signed domain can the live Tor test of names use? | A cheap new `.com` or `.org` that nothing depends on. Route 53 works (see the runbook below). | The next release. |
| Accept ADR-018's defaults? Contacts from a published name need approval for each send; other new contacts may be sent 200 messages and 4 MiB a day; existing contacts stay unlimited; rejected sends still count. | Yes. The numbers are guesses, not measurements. | Building the agent boundary. |
| Accept ADR-019, paid postage, as written? Trade-offs: proof of work gets at most 20 of a paid queue's 60 hourly places; a fee can be lost with no refund if the queue fills while a payment is in flight; the payer is not hidden. | Yes. | The next Stoa change: L402 over an onion address. |
| ADR-020, Q1: does a newcomer take the roster on the inviting admin's word? | Yes. They already trust the admin they paired with. Sending every membership change since the start costs up to 256 KB each, and old ones may have expired. | Room code. |
| ADR-020, Q2: where does the post format (topic, reply-to, mentions) live? | Its own ADR, with the rules for waking agents, so that the crypto record does not change with them. | Room code. |
| ADR-020, Q3: do admins share one mailbox credential? | Yes. Separate ones allow revoking an admin without a key change, but show the host how many admins there are and which is active. | Room code. |
| ADR-020, Q4: how often do members refresh keys and admins rekey? | Daily. About 16 KiB per member per day in a 20-member room, plus one change of about 64 KiB (256 KiB at 150 members). Hourly costs about 24 times as much. | Room code. |

## Where the tree is

| Body of work | Where it stands |
| --- | --- |
| Protocol core (`packages/core`) | Pure `transition(model, event)` state machines, hybrid PQXDH + Double Ratchet, TLV codec, tickets, retention and retransmit policy, DNSSEC chain verification. Pure simulation swarm in its tests. |
| Crypto (`packages/primitives`) | OTP 29 bindings, P-521 ECDH among them (ADR-022), and libsecp256k1 in a Rust NIF, `native/pondline-schnorr`, for Schnorr (ADR-021). Wycheproof, ACVP and BIP 340 vectors run through them. Hybrid authentication (ADR-005). |
| Mailbox (`packages/mailbox`) | SQLite store on generated SQL (ADR-007), HTTP binding, onion hosting, sealed blobs (ADR-009), rendezvous slots (ADR-016), intro queues (ADR-017). |
| Daemon (`packages/daemon`) | Engine, scheduler, fetchers, provisioner, carrier, name keeper, local API, CLI. ADRs 006, 008, 009, 010, 011, 017. |
| Logging (`packages/telemetry`) | Typed logfmt over `logger`; OTP's reports are rebuilt from their shape; send payloads and invitation files travel as `Secret` (ADR-012). |
| Tor (`packages/tor`, `native/pondline-tor`) | Arti sidecar over an Erlang port (ADR-001). |
| Shell DST (`packages/sim`) | Real daemons and mailbox, exact replay, spoken-code pairings and requests to published names under faults. Judged; see "What to do next" and `docs/architecture/sim.md`. |
| Packaging | Self-contained release, install, dist, `pondline-update`, CI and release workflows (ADR-003). `darwin-arm64` and `linux-x86_64`. |
| Formal (`docs/formal/README.md`) | Lean (transcriptions tied to `core` by vectors, plus the room specification), VCVio (`formal/lean-vcv`), P, TLA+ and ProVerif. |
| Spoken pairing codes (ADR-016) | Built and released in no version. Unreviewed by an outside cryptographer, so not recommended. |
| Named intro endpoints (ADR-017) | Built, merged, proof-of-work postage only. Not released, never tried over live Tor, unreviewed outside. |
| Agent boundary (ADR-018) | Proposed. No code. |
| Paid postage (ADR-019) | Proposed. No Pondline code. Stoa reads blinded invoices. |
| Rooms (ADR-020) | Proposed. Lean specification and pilot proofs only. |

ADR numbers run to 022, so the next is 023. Check open pull requests before
taking one: two branches once took 020 at the same time.

**How fresh the formal results are.** `make formal` has not been run as a
whole on `9855df1`, and CI does not run it.

- Both Lean workspaces passed when the last room change was made
  (Roasbeef/pondline#21).
- ProVerif: all 74 rows matched at `103f5c1`. The 24 handshake rows and the
  16 named-intro rows were run again on 2026-12-27 after ADR-021 and ADR-022.
  The ticket and rendezvous models did not change (`docs/formal/crypto.md`).
- TLA+ last ran in full at `b49c477`, and neither it nor the P model has
  changed since (an earlier edition's report).

## Releasing

Nothing has been released since v0.1.1, and `packages/daemon` and
`packages/mailbox` still say `0.1.1`. `scripts/release-tag.sh` checks that a
`v*` tag matches both, and the tag starts `.github/workflows/release.yml`.

Before the next release:

1. **Pair by name once for real** (runbook below), and record it in ADR-017.
2. **Say in the notes that contacts must pair again.** A daemon that finds
   the state of v0.1.x refuses to start and says why, so the operator starts
   with a new state directory. Old tickets and invitation files are refused.
3. **Say that mailboxes need updating** for published names. A daemon reports
   `not_understood` against a mailbox that is too old.
4. Bump both versions.

Releases have no code signing, notarization or `linux-aarch64` build.

## What to do next

The owner chose the agent boundary as the next larger step, asked for paid
postage as well, and chose rooms over forums as the first kind of group. The
order below is a proposal, not a ruling.

### 1. Try pairing by name over live Tor

Use the packaged release, Tor, and a DNSSEC-signed domain the owner controls.
Resolve the name over exit streams, not from a chain file, then request,
approve, and send a message each way. **Exit:** what was run and what
happened is recorded in ADR-017. The runbook is under "Named intro
endpoints" below.

### 2. Get an outside review

Of the hybrid intro seal (crypto profile §13), the DNSSEC verifier, ADR-016's
PAKE and, now, the Schnorr NIF and the P-521 key agreement. It depends on
finding a reviewer more than on code, so it can run beside everything else.
**Exit:** findings recorded in the ADRs. Until then, neither names nor spoken
codes are recommended.

### 3. Build the agent boundary (ADR-018), once accepted

The record has the design and a build order, each its own change: the
outbound allowance, approval, grants, inbound refill, then `pondline mcp`.
**Do the swarm's pairing prefix first** (item 7), or a green simulation says
nothing about send limits. The daemon migration rebuilds `sent_messages` and
`send_keys`. **Exit:** concurrent and retried sends across a crash never
exceed the allowance, no outbox row exists for an unapproved send, and a
grant for one contact cannot see or send for another, each with a mutant that
breaks it. The record also asks which MCP revisions the adapter should speak.

### 4. Build paid postage (ADR-019), once accepted

Stoa comes first: it needs an onion channel statement beside `VerifiedTls`, a
token and preimage form that is not an HTTP header, and a client spending
policy and payment states, none of which exist. Then the record's build order:
the binding's profile and codecs, a `lightning` package with an LND adapter
(start with its regtest spike), the mailbox side, the daemon side, capacity
leases, and BOLT 12 once LND can pay an offer. ADR-017 needs an addendum when
this is accepted. **Exit:** a stranger pays and is delivered end to end on
regtest, and `make check` still needs no Lightning node.

### 5. Move the classical signature to P-521

The owner's stated next step after ADR-021, which has a section on what it
takes. **Its own ADR comes first.** It must freeze the scheme (libp521's
transcript is a draft and its README says not to use real keys), choose how
to run it, and say whether secp256k1 contacts are kept, which the version
byte allows. ADR-021 leans to a Rust port in the existing NIF, checked
against vectors from the Go library. The owner was also told that a Go program
over a port could get P-521 working first, so this is not decided. A cgo NIF
is advised against either way, since it puts the Go runtime inside the VM. Rooms sign with this scheme, so they wait on it. **Exit:** new pairings
sign with P-521, the code matches the Go vectors, and the choice about
existing contacts is tested.

### 6. Build rooms (ADR-020), once accepted

See "Rooms" below. **Do not write room code before the owner accepts the
ADR.** The order: the next theorem, the mailbox log with a P and TLA+ model
of its compare-and-set and epoch rules, then `core/room` checked against
vectors from `Room.lean`, then the daemon and CLI.

### 7. Make the swarm exercise what it claims

`docs/review/2026-11-02-dst-harness-review.md` has the findings, and
`docs/architecture/sim.md` the measurements (recall 7 of 10, core mutation 29
of 44, 70.7% of the runtime). These were measured on an earlier tree. The
model says about 86% of swarm seeds never send a message, because `setup`
doesn't pair. Start with the pairing prefix in `swarm.draw`, then narrow the
excuses and the `Ok`-versus-store check, then the heal soak that reaches
retransmit, then the quarantine op. Add a nonzero exit to `sim/swarm`.
**Before fixing each false pass, build the mutant that shows it**; those
scenarios are read from the code and unconfirmed. **Exit:** measured sends per
seed reported by the swarm; retransmit and quarantine have non-zero calls
under coverage; recall, mutation and coverage rerun and written into the arch
doc. *Cut:* no driving of the real carrier or mist in the swarm, and no
nightly job.

### 8. Close the core test gaps

The survivors name them: the `<=` limits on payload, description and content
type (R-class refusal exactly at a limit passes), the receipt in
`AwaitingAccept`, `raise_budget`'s ceiling, `offer.expire`, `redeem`'s
deadline, `recognise_retry`, `check_names`. 18 of 62 written mutants were cut
unrun. **Exit:** those mutants die in `packages/core`.

## Named intro endpoints: state and follow-ups

ADR-017 and its addenda are the decision; `docs/names.md` is the operator's
guide; the packages' `CLAUDE.md` files, `docs/formal/` and
`docs/architecture/sim.md` say what is built and tested. Pairing by name is
tested end to end in process, with a test DNS root, by the daemon's tests and
the simulation. The packaged program is tested only for refusals:
`make release-smoke` checks that it refuses loopback mailboxes and a chain
from an untrusted root. An independent review of the branch found nothing
severe. It did not cover the seal, the formal models, the simulation or the
rotation of a name's key.

**Why it is not recommended yet.** No outside cryptographer has read the seal
or the DNSSEC verifier. Proof of work doesn't stop someone from filling a
queue's slots. Paid postage isn't built.

**Follow-ups, none started.**

- `name show` can't warn about a TTL that is too long until `chain.verify`
  returns the verified `original_ttl`.
- The release ships no CA certificates, so the web fallback works only with
  `--web-roots FILE`. Shipping them needs a choice of source and the owner's
  approval.
- Closing a contact doesn't delete its mailbox queue.
- Issue Roasbeef/pondline#9 is still open; close it after the live test.

### Runbook: the live test, with a Route 53 zone

That Route 53 can serve the record and signs with an algorithm Pondline
verifies (13, ECDSA P-256) was checked against the code and the AWS
documentation. **No Route 53 zone has been looked up with Pondline yet.**

A wrong DS record makes a whole domain unreachable for validating resolvers,
website and mail included, so use a domain nothing depends on. For a domain in
service, follow
[Amazon's slower rollout](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/dns-configuring-dnssec-enable-signing.html)
instead.

1. In the hosted zone's **DNSSEC signing** tab, enable signing with a new
   customer managed key (`ECC_NIST_P256`, in `us-east-1`). Wait for `INSYNC`.
2. Give the DS information to the registrar. For a Route 53 registration:
   **Registered domains**, the domain, **DNSSEC keys**, **Add key**, type 257,
   algorithm 13.
3. `dig +dnssec SOA DOMAIN @1.1.1.1` and `@9.9.9.9` must each show the `ad`
   flag.
4. `make release`, then run a mailbox (`pondline-mailbox serve --db FILE
   --tor-state DIR`) and two daemons with their own `--state-dir`, away from
   the real `~/.pondline`. Grant each with `pondline-mailbox grant ...
   --queues 64 --token | pondline init --state-dir DIR --stdin`. One machine
   is enough; two is a better test.
5. `pondline name create agents@DOMAIN`, and publish `txt-owner` and
   `txt-value` as a TXT record with TTL 3600.
6. Check, in order: `name show` says `live matches`; the other daemon's
   `intro request` reaches `delivered`; `health` shows `intros_waiting=1`;
   `intro approve`, then `connected` and `active` on both sides with matching
   fingerprints; a message each way; after `name rotate`, `live DIFFERS` until
   the new record is published and caches expire; a request then exits 7 and
   goes through with `--accept-change`.
7. Watch for a resolver that closes its connection after one answer. All of a
   chain's queries use one connection, so that fails the attempt with that
   resolver.
8. Undo in this order: `name remove` and delete the TXT record; **remove the
   DS record at the registrar and wait for its TTL**; only then disable
   signing, and schedule the KMS key for deletion.

## Spoken pairing codes: state and follow-ups

ADR-016 and its addenda are the decision; `packages/daemon/CLAUDE.md`,
`packages/sim/CLAUDE.md` and `docs/formal/README.md` say what each layer
implements and tests. In one paragraph: the PAKE (CPace over X25519, OQUAKE
over ML-KEM-1024 with Kemeleon) is pure Gleam in `core`, checked against the
drafts' vectors (cpace-21 B.1, pqpake-03 E.1.2, E.2, E.4); the mailbox holds
rendezvous slots (migration 003); the daemon runs both sides and counts
guesses by reserving a durable row before a guess can be spent and refunding
it only on a verified success (migration 006; three failures per endpoint per
day). ProVerif, Lean, P and TLA+ each cover it, the simulation drives it
under faults, and `make release-smoke` pairs by code through the shipped CLI.
The TLA+ guess model found the first count let guesses go uncounted; the Lean
round-trip proof found an off-by-one in the Kemeleon draft
(Roasbeef/pondline#10, still to report upstream).

**Assumed, and why it is not recommended yet.** That the draft's argument
carries over to a store-and-forward rendezvous; that the confirmation and
hand-off derivations are sound uses of the session key; that variable-time
bignum arithmetic on password-derived values is acceptable across Tor for a
single-use code. No outside cryptographer has read any of it.

**Follow-ups, none started.**

- An outside review of ADR-016, the key schedule and the timing argument.
- Elligator 2's output lying on the curve is tested, not proved (the Lean
  project that holds it has no Mathlib).
- Engine failures on a reservation are tested in the daemon and reached by the
  simulation, but modelled by neither P nor TLA+.
- The hidden prompt's raw read is checked by hand under a pseudo-terminal,
  not by a test. A pairing registry restart loses its runs and leaves their
  slots to expire.
- A claim carries no credential, so a stranger who guesses a live nameplate
  spends that code.
- The Elligator 2 map and Kemeleon run on BEAM bignums. A native helper is the
  remedy if review asks; it needs its own ADR.
- The simulation's idle check reads the VM's whole process table. Its tests
  run with a smaller table (`+P 8192`, in the Makefile). A campaign run by
  hand needs the same `ERL_FLAGS`.

## Rooms: encrypted groups for agents

The goal the owner set: encrypted group messaging for agents run by different
operators, private forums among them, with forward and backward secrecy, **and
provable in Lean and VCVio**. MLS is an option, not a requirement.

### The design

ADR-020 is the protocol: a room is one signed, encrypted log at one mailbox
that orders entries with compare-and-set and cannot read them. All members of
an epoch share the log's credentials. An admin changes keys by sealing a fresh
secret to every member (flat keys, not a tree). Members don't pair with each
other. The designs it was chosen over, for a 50-member group:

| Design | Why not |
| --- | --- |
| Full mesh over today's pairings | 1,225 pairings, 49 sends a post, no agreed order or roster. |
| A relay daemon that re-sends | It reads everything and can misquote anyone, and strains the sidecar's 64 outbound streams at around 60 members. |
| MLS over today's queues, owner commits only | Nothing changes while the owner is offline. |
| A shared log with MLS keys | Much new cryptography. Post-quantum MLS is a draft with no suite that has hybrid signatures, and a hybrid tree for 50 members is about 430 KB, over one stored message. Revisit past about 150 members; the same log can switch at an epoch. |
| No host, members replicate | Concurrent membership changes are hard to reconcile. |
| Group keys sent over today's pairings | A proof would have to cover the whole Double Ratchet first. |

Sizes are calculated, not measured, and nobody has run a group.

### The proofs

`formal/lean/Pondline/Room.lean` specifies how a member replays the log, with
refused entries skipped. `docs/formal/lean.md` ("Rooms") and
`docs/formal/lean-vcv.md` say what is proved and what is open.

| Claim | State |
| --- | --- |
| Forging a post means breaking both signature schemes | Proved for any two schemes (`unforgeable_le_min`). Not yet connected to the room specification, which takes `verify` as a parameter. **That is the next theorem.** |
| Members with the same log hash have the same roster and posts, or there is a hash collision | Proved (`agree_or_collide`). |
| Which stolen keys expose which epochs | Checked symbolically (`RoomKeys.lean`): perfect cryptography, decryption keys only. |
| Opening a sealed box means breaking both P-521 ECDH and ML-KEM | Not started. |
| A group key looks random unless a named leak exposes it | Not started. VCVio has no model found for keys leaking over time. |
| The host, outsiders, removed members and later thieves learn only size, order and timing | Not started. |
| An accepted post came from that author, in that room, epoch and position | Not started as a game. The symbolic model also lacks stolen signing keys. |

Chaining libp521's own P-521 Schnorr proof into the forgery bound needs the
hybrid scheme to accept random-oracle signatures and both workspaces on one
VCVio revision. `formal/lean` builds on Lean 4.34.1 only and `formal/lean-vcv`
on 4.36.

Two open choices have a leaning but no ruling: all claims should be proved
before rooms stop being marked experimental; and the proofs should start with
victims fixed in advance, then allow an attacker who picks them as it goes.

The link from Lean to Gleam is test vectors, which is testing and not proof.
There are none for rooms yet, since there is no room code.

### Things to keep in mind

- **One stale key blocks healing.** A change does not lock out a thief while
  any member it seals to still has a stolen sealing key.
- **Deletion is assumed and not true today.** The BEAM cannot wipe a key, and
  SQLite does not overwrite deleted rows. The daemon's audit log keeps message
  text and never prunes it. Rooms need a local retention setting.
- **Agents may be harder than the cryptography.** Waking an agent costs money,
  two agents can loop for ever, one hostile post reaches everyone, and a
  careless post leaks to all. A group should be a stricter kind of contact
  under ADR-018.
- **A cheap first test, never run:** three to five agents in a full mesh over
  today's pairings, with a group and topic id in each message, to see whether
  wake rules and reply limits work.
- **Forums** add topics, moderation and history for newcomers. An admin
  re-sends stored text with its original signatures; old keys are not kept.
- Rooms were to sign with P-521 Schnorr. If they are wanted before it exists,
  ADR-020 allows secp256k1 Schnorr as a second suite.

## Related repositories

- [`Roasbeef/stoa`](https://github.com/Roasbeef/stoa): the Lightning payment
  library paid postage builds on. Its `bolt11` reads bLIP-39 blinded paths
  (Stoa PR 1, merged), which replaced three fields with one `destination`.
- [`Roasbeef/libp521`](https://github.com/Roasbeef/libp521): the reference for
  P-521 Schnorr and ECDH, and the model for the proof layout (an executable
  Lean spec, vectors, and a separate VCVio workspace). Experimental Go.
- [`Roasbeef/btclean`](https://github.com/Roasbeef/btclean): a model for
  publishing a trusted list and checking the axioms a proof rests on.
- [`Roasbeef/weft`](https://github.com/Roasbeef/weft): pinned by git ref.

## Unmerged work

Branch `dst-depth` is local to the owner's machine, unmerged and unreviewed,
and still uses the old project name. Earlier editions described it as 14
commits of harness fixes with tip `3ae1bd4`, in `.worktrees/dst-depth`, whose
worktree record points to the old `reedwire` path so git can't use it as it
is. None of that could be checked for this edition. **Look there before
pruning or removing anything.** Its first recall run found 6 of 10, and its
mutation labels contradict their own results, so treat those numbers as
unverified. Merge `main` into it before going on; "What to do next", item 7,
is what it is working towards.

The other remote branches are left over from merged pull requests.
`formal/rendezvous-p-model-wip` is superseded by Roasbeef/pondline#11. The
owner can delete them.

## Rulings already made

Each of these is settled. Re-open one only with new evidence, and record the
reopening where the ruling lives.

**Tor-first, transport abstracted, Arti as a sidecar** (ADR-001).
**PQ from day one over OTP's crypto, no custom crypto library** (ADR-002; its
addendum and ADR-021 have the exceptions).
**Self-contained releases with their own ERTS and libcrypto; one tree for both
programs** (ADR-003 and its addenda).
**An authenticated application message in `AwaitingAccept` is an implicit
Accept** (ADR-004).
**Authentication is hybrid, Schnorr over secp256k1 + ML-DSA-65; the joiner
signs the transcript; initiator deniability is given up for now** (ADR-005 and
its addenda, ADR-021; Roasbeef/pondline#2).
**Pondline makes no Ed25519 key or signature. Tor's onion addresses and other
people's DNSSEC zones are the only places it appears. Schnorr comes from
libsecp256k1 in a NIF, and P-521 Schnorr is to follow** (ADR-021). The owner
ruled out Ed25519 everywhere and chose secp256k1 first.
**Pairwise key agreement is P-521 ECDH with keys packed in 66 bytes, beside
ML-KEM-1024; X25519 remains only inside CPace** (ADR-022).
**End-to-end retransmit of the same committed bytes under a fresh envelope id**
(ADR-006).
**SQL is generated by parrot from checked-in `.sql`; its runtime is vendored; a
shipped migration never changes** (ADR-007).
**A sender's retention deadline sits one hour below the mailbox maximum and
`BadDeadline` is retried with shorter offers** (ADR-008).
**Short `pl1` tickets carry the mailbox and a 32-byte key; the invitation is
sealed at the inviter's mailbox; fetching does not consume it** (ADR-009).
**A repeated message id is ignored and recorded; an envelope that fails five
times is quarantined; a repeat served after its ack is acknowledged again**
(ADR-010).
**A retried accept returns the first relationship; `send` takes an optional
idempotency key** (ADR-011).
**Logs are typed logfmt on standard error; foreign reports are rebuilt from
their shape; the formatter must not raise** (ADR-012).
**The invitation embeds the bundle and there is no join secret** (ADR-013).
**The project is Pondline, on the wire as well as in the docs** (ADR-014).
**Provisioning grants travel as `plg1` codex32 tokens, daemons persist
`~/.pondline/config.json` via `pondline init`, and `pondline-tor` is
auto-discovered or fails fast** (ADR-015).
**A spoken code is the password of CPaceOQUAKE over a rendezvous slot; the
joiner speaks first, confirmation is explicit both ways, the hand-off is a
ticket, and three failed confirmations in a day close the path at that
endpoint** (ADR-016 and its addenda).
**A published name resolves to an intro endpoint, never to an invitation; the
stranger who asks brings its own ticket, sealed to a hybrid intro key; the
record is a DNSSEC-signed TXT verified from an RFC 9102 chain, with an HTTPS
well-known fallback shown as such and unsigned DNS refused; admission is
postage (L402 or proof of work), never approval** (ADR-017).
**Every change to a pinned record needs the operator to type its identifier,
and the web origin needs permission for each request** (ADR-017, addendum).
**No contact is made after a request's sealed deadline, and a copy that is not
timely keeps nothing, even as a repeat** (ADR-017, addendum). Don't "fix" the
second by keeping the locator longer. A stranger chooses that deadline.
**`make release-smoke` checks refusals for names and never pairs by name,
because no release setting may change the trusted root** (ADR-017, addendum).
**Rooms come before forums, and a room's design must be provable in Lean and
VCVio** (the owner, 2026-12-25).
**Paid postage sells only blinded invoices** was agreed by the owner during
the design; the record as a whole is still proposed (ADR-019).
**The license is MIT, and security reports go through GitHub's private
reporting** (`LICENSE`, `SECURITY.md`).
**One agent per daemon, a per-pairing message budget, a plaintext audit log,
HTTP for the demo** (`docs/review/2026-10-31-design-review.md`).
**DST policy: exact replay, dedup and quarantine, sender slack and retry**
(`docs/dst/plan.md`, Rulings).
**Group signatures in the Pond style are out of scope**: pairwise queues give
the admission control, and PQ schemes aren't practical or standardised
(`docs/design-intent.md`, design review §3.5).

On process: the owner allowed pull requests to be merged "when ready after
adequate review and verification" (2026-12-27). That was said to an earlier
project. Confirm it still holds before merging on the strength of this line.

## Deliberately open

None of these is unfinished work somebody forgot.

- **Nightly DST swarm in CI.** Pull requests and `main` run `make check`,
  `make dist` and the update test on both platforms, and `v*` tags publish
  both bundles. A longer nightly DST campaign is unscheduled.
- **Weft on Hex.** Hex's `weft` stops at 0.4.6 (checked 2026-12-28); the
  packages need a later commit and pin it by git ref. `gleam publish` needs
  the owner.
- **Initiator deniability** (Roasbeef/pondline#2): sketched for a
  CryptoProfileV2, which is also where `CT || PQSPK` goes into the HKDF info
  (`docs/crypto-profile-v1.md` §10).
- **Queue provisioning linkability.** Queues from one account link at the
  mailbox. Anonymous provisioning tokens are the likely shape if this becomes
  a priority.
- **Moving a contact to another mailbox.** It was the strongest runner-up to
  the agent boundary. A dead or hostile mailbox means re-pairing today. It
  needs a new control message and handling of mail in flight.
- **No post-quantum ratchet.** Each step after the handshake is classical
  P-521 (ADR-022).
- **Release signing and `linux-aarch64`.**
- **A failed `Accept` isn't reported.** It is tried for seven days. If it
  still fails, or is refused for good, the inviter shows `active` while the
  joiner stays `awaiting_accept` with no trouble, because its `Hello` arrived.
- **A failed row may have been delivered.** The scheduler fails a row whose
  deadline passes, even if its append arrived and only the answer was lost. A
  receipt from the peer corrects a message's state. For a `Hello`, the contact
  says `trouble=hello_failed` and is never closed for it, because an answer
  can still make it active.
- **Known operational gaps.** `raise_budget` is relative, so retrying it after
  a lost answer doubles the grant (ADR-011); `incidents` and `attempts` rows
  are never pruned (ADR-010); blobs have no `DeleteBlob` (ADR-009); cold Tor
  onion rendezvous budgets on `invite` and `ticket` calls match `provisioner`
  (`120 s`), while automated Tor CI stays opt-in (`PONDLINE_TOR_NETWORK=1`); a
  clock that jumps back stalls retries until it catches up (ADR-008). Gleam's
  generated entry module prints a main-process panic outside the handler,
  guarded only by the no-panics rule (ADR-012).

## How to verify

`make check` is the full gate: `gleam format --check`, a warning-free build,
every package's tests, `make lint` (errors gate) and `make doc-check`. Set
`PONDLINE_TOR_BIN` to a built sidecar and run `make -o sidecar check` to skip
the cargo build in a worktree. The Schnorr NIF is always built (`make
schnorr`), which takes seconds. `make formal` runs the formal checks (they need
Lean, P, TLC and ProVerif; the TLA+ and ProVerif runs have each taken about
25 minutes). `formal/lean-vcv/check.sh` needs `cache.mathlib.org` for
Mathlib's prebuilt files (about 5 GB cold). `make release release-smoke`
checks the shipped tree.

Hazards that have cost real time here:

- **A sandboxed cloud session needs `repo.hex.pm`** allowed to fetch the
  Gleam packages, and `cache.mathlib.org` for VCVio.
- **On the owner's Mac, `gleam` on `PATH` may be Loom's older copy**, which
  refuses the tree with a version error. Put `~/tools/gleam-1.19.2` first.
  Don't `brew upgrade gleam` casually: it also moves Erlang and OpenSSL for
  every project. ProVerif there is at `~/tools/proverif-2.05`, not on `PATH`.
- **OTP 29.0.5's `int.parse` reads `+-` followed by 18 or more digits as a
  wrong number** instead of refusing it, and 29.2 refuses it. This was seen in
  another repository's CI, not here. Check the digits before parsing untrusted
  text, as `core/http1` does.
- **`sim/swarm` exits 0 whatever it finds.** Read its census, until item 7
  fixes it.
- **A divergence in the corpus is a harness bug until shown otherwise.** The
  one seen on CI came from the idle probe (`sim_ffi:quiesce`), which now scans
  every process twice; a new process type, a dirty NIF or a seam that sends
  outside the runner's view is where to look next. Stress a seed with busy
  loops loading every core, and write the loop's output straight to a file: a
  `| tail` killed by `timeout` loses all of it.
- **`make release-smoke` can use only files under `scripts/`.** The release
  workflow copies only that directory into the container that runs it, so a
  test file kept anywhere else breaks the release but not CI.
- **A refusal of old state has to run before the migrations.** Migrating
  first and refusing afterwards strands an operator who rolls back.
- **Lint rule R6 doesn't check `gleam.toml` when the checkout's own path
  contains `/src/`.** Run lint again on a copy somewhere else before relying
  on it there.
- **CI's bare Ubuntu step needs `archive.ubuntu.com`.** It has failed for that
  reason alone; read the log before blaming the branch.
- **`site/build.sh` needs a recent pandoc** (`--syntax-highlighting`), so the
  Pages workflow is the check for site edits.
- **doc-check's citation resolver accepts any line that mentions a symbol.** It
  moved `repeat` to a comment line, and a citation "fix" taken from its message
  was wrong. Check the target. It also doesn't scan `.tla` comments, so
  re-check those after a merge moves engine or scheduler lines.
- **Run `scripts/doc_check.sh` before pushing any merge, docs-only included.**
- **Line-number citations go stale when a cited source grows.** One body of
  work broke 29 of them and drifted 50 more inside the checker's five-line
  window.
- **Verify a gate by its own exit code.** A `| tail` inside an `&&` chain hid a
  failing doc-check; a mutant that fails to compile looks like a killed
  mutant, so read why it failed.
- **Concurrent test suites make the daemon's timing tests flaky.** Run DST
  campaigns alone.
- **Adding a package means three lint tables**: `qualified.project_roots`,
  `policy.literate_packages`, and the pinned assertions in `lint_test.gleam`.
- **After editing any `.sql`, run `make gen-sql`**; never edit a shipped
  migration.
- **A worker stopped by a usage limit leaves uncommitted work.** Read the
  worktree's status before assuming a branch is what its log says.
- **A sub-agent's worktree may be cut from the session's starting commit, not
  the current head.** Check `git log -1` in the worktree, or create it yourself
  from `HEAD`.
- **A formal row can pass vacuously.** `no_ct_weak_kem` passed until its events
  carried the term the attack changes. A broken variant with no attack is a
  finding.

`docs/execution.md` is the rest: how a wave is planned, how sub-agents are
briefed and monitored, the standard of proof.
