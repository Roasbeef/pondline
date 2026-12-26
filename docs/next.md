# Next

**Read this first.** This is the handoff between sessions: where the tree
stands, what is in flight, what to work on next, the rulings already made
so nobody re-litigates them, what is deliberately left open, and how to
verify a change. Rewrite it when you finish a body of work.

It is deliberately not a history; the git log and the commit bodies carry
how each change was reviewed. This edition was written 2026-11-29, after
PR #11 (spoken pairing codes, ADR-016, and the named intro endpoint
decision, ADR-017) merged into `main` as `5cb3f96`. It positions the next
body of work: building ADR-017, Roasbeef/pondline#9.

---

## Where the tree is

`make check` and `make release-smoke` exit 0 on Gleam 1.19.2. `make formal` runs
Lean, P, TLC and ProVerif; each check last passed on the code it models. The
P and TLA+ checks were rerun after the spoken-code failure count changed
(ADR-016, addendum of 2026-11-28); the P check takes about 20 minutes now.

| Body of work | Where it stands |
| --- | --- |
| Protocol core (`packages/core`) | Pure `transition(model, event)` state machines, hybrid PQXDH + Double Ratchet, TLV codec, tickets, retention and retransmit policy. Pure simulation swarm in its tests. |
| Crypto (`packages/primitives`) | OTP 29 bindings; Wycheproof and ACVP vectors run through them. Hybrid authentication (ADR-005). |
| Mailbox (`packages/mailbox`) | SQLite store on generated SQL (ADR-007), HTTP binding, onion hosting, sealed blobs (ADR-009). |
| Daemon (`packages/daemon`) | Engine, scheduler, fetchers, provisioner, carrier, local API, CLI. ADRs 006, 008, 009, 010, 011. |
| Logging (`packages/telemetry`) | Typed logfmt over `logger`; OTP's reports are rebuilt from their shape; send payloads and invitation files travel as `Secret` (ADR-012). |
| Tor (`packages/tor`, `native/pondline-tor`) | Arti sidecar over an Erlang port (ADR-001). |
| Shell DST (`packages/sim`) | Real daemons and mailbox, exact replay, spoken-code pairings under faults (29 corpus seeds). Judged; see item 1 below and `docs/architecture/sim.md`. |
| Packaging | Self-contained release, install, dist, `pondline-update` and CI/release workflows (ADR-003). macOS arm64 and Linux x86_64 built and smoke-tested. |
| Formal (`docs/formal/README.md`) | Lean, P (delivery and the spoken-code rendezvous), TLA+ (39 configurations, 21 of them the rendezvous) and ProVerif (58 rows, 28 of them the spoken-code exchange). Mutants fail as expected in each. |
| Spoken pairing codes (ADR-016) | `invite create --code` and `invite accept --code`: a six-digit nameplate and three words, the password of the CPaceOQUAKE hybrid PAKE, run over a rendezvous slot at the inviter's mailbox, handing off a ticket. Merged; unreviewed by an outside cryptographer, so not recommended. See "Spoken pairing codes" below. |
| Named intro endpoints (ADR-017) | Decided, nothing built. Item 1 of "What to do next". |
| Docs | Every package has an architecture `README.md`; `docs/architecture/system.md` covers the whole. The top README and `docs/quickstart.md` are for outside readers. |

## In flight

Nothing. PR #11 merged with CI green except the bare Ubuntu 24.04
release-smoke step, which failed twice because `apt-get update` could not
reach `archive.ubuntu.com` (an outage, not the branch). It has cleared:
`main` at `6b6c326` is green on every job (CI run 46247403993, and the
Pages build).

**Rooms (encrypted groups and forums)** are at the specification stage on
branch `wip/project-thread-smsnfg`: no Gleam yet. `formal/lean/Pondline/Room.lean`
specifies the log a room's members replay, and two claims are proved over it.
`agree_or_collide` (core Lean) says two members with the same head hash hold
the same entries and roster unless the hash collides, and `unforgeable_le_min`
(`formal/lean-vcv`, VCVio) says a forged entry needs both halves of its signature
forged: libp521's P-521 Schnorr and ML-DSA-65. Room keys are sealed with
libp521's P-521 ECDH and ML-KEM-1024. Rooms use no Curve25519. The design note (flat keys, the epoch schedule, the build order) is not in
the tree yet; `docs/formal/lean.md` ("Rooms") and
`docs/formal/lean-vcv.md` cover the proofs and what is still open. The next
theorem joins the two: instantiate the room's `verify` with the hybrid scheme.
Before any Gleam, the design needs an ADR (the log, the key schedule, the
mailbox's role), and the spec a section.

Branch `dst-depth` is unmerged, unreviewed and still uses the old name: 14 commits
of harness fixes and uncommitted doc edits, with its campaign logs in a session
scratch directory. Its first recall run found 6 of 10, and its mutation labels
contradict their own results, so read those numbers as unverified. Merge `main`
into it before going on; item 2 below is what it is working towards. The
branch `formal/rendezvous-p-model-wip` on the remote is superseded by PR #11
and can be deleted by the owner.

## Spoken pairing codes: state and follow-ups

ADR-016 and its addenda are the decision; `packages/daemon/CLAUDE.md`,
`packages/sim/CLAUDE.md` and `docs/formal/README.md` say what each layer
implements and tests. In one paragraph: the PAKE (CPace over X25519, OQUAKE
over ML-KEM-1024 with Kemeleon) is pure Gleam in `core`, checked against
the drafts' vectors (cpace-21 B.1, pqpake-03 E.1.2, E.2, E.4); the mailbox
holds rendezvous slots (migration 003); the daemon runs both sides and
counts guesses by reserving a durable row before a guess can be spent and
refunding it only on a verified success (migration 006; three failures per
endpoint per day). ProVerif, Lean, P and TLA+ each cover it, the simulation
drives it under faults, and `make release-smoke` pairs by code through the
shipped CLI. The TLA+ guess model found the first count let guesses go
uncounted; the Lean round-trip proof found an off-by-one in the Kemeleon
draft (Roasbeef/pondline#10, to report upstream).

**Assumed, and why it is not recommended yet.** That the draft's argument
carries over to a store-and-forward rendezvous; that the confirmation and
hand-off derivations are sound uses of the session key; that variable-time
bignum arithmetic on password-derived values is acceptable across Tor for a
single-use code. No outside cryptographer has read any of it.

**Follow-ups, none started.**

- An outside review of ADR-016, the key schedule and the timing argument.
  This gates recommending the feature.
- Elligator 2's output lying on the curve is tested, not proved (the Lean
  project has no Mathlib).
- Engine failures on a reservation are tested in the daemon and reached by
  the simulation, but modelled by neither P nor TLA+.
- The hidden prompt's raw read is checked by hand under a pseudo-terminal,
  not by a test. A pairing registry restart loses its runs and leaves their
  slots to expire.
- A claim carries no credential, so a stranger who guesses a live nameplate
  spends that code.
- The Elligator 2 map and Kemeleon run on BEAM bignums. A native helper,
  beside the Tor sidecar, is the remedy if review asks; it needs its own ADR.
- The simulation's stricter idle check made `packages/sim`'s tests about
  seven times slower (14 s to 106 s). Registered processes plus the run's
  own would be about 20 % cheaper if campaigns need it.

## What to do next

In order.

### 1. Build named intro endpoints (ADR-017, Roasbeef/pondline#9)

An operator who opts in publishes `agents@example.com`. A stranger's daemon
resolves it to an intro endpoint (a mailbox onion, an intro queue, and a
hybrid X25519 + ML-KEM-1024 intro key), mints its own one-use ticket as
`invite create --ticket` does, and appends the ticket, a deadline and a
description sealed to the intro key, paying postage. The named daemon's
operator approves, and only then does it redeem the ticket, as joiner, on
the existing ticket path. Read ADR-017 whole before starting: its Decision
section is the specification until the spec is amended, and its Security
analysis says what each piece is for.

**The order is fixed by "Where decisions live": ADR, then crypto profile
and spec, then code.** Each step below has an exit; do not start a code
slice whose profile or spec text has not landed.

1. **Settle ADR-017's open questions that block code**, as an addendum
   inside it: the limits (pending requests per intro queue, appends per
   hour per name, the key rotation overlap's floor, with the reasoning
   beside each as ADR-016's table has it), the proof-of-work function and
   how the mailbox advertises difficulty without becoming an amplifier,
   and the well-known document's schema (and whether it carries the RFC
   9102 chain too). Payer privacy and name-to-rendezvous stay deferred.
   *Exit:* the addendum is merged and the limits have names that
   `core/limits` will take.
2. **Amend the crypto profile (§13) for the sealed box.** PQXDH's HKDF does
   not bind the KEM ciphertext or the recipient key, so the seal's combiner
   must be X-Wing-shaped at the ML-KEM-1024 level: the shared secret binds
   both ciphertexts and the recipient's public keys. Write it byte for
   byte, with test vectors generated by an independent script, and say
   what the seal does not give (no sender authentication; a stolen intro
   key opens pending requests). *Exit:* the profile text and vectors are
   merged.
3. **Extend the ProVerif model** (`formal/crypto`, `docs/formal/crypto.md`)
   with the seal and the request flow. ADR-017 argues, and the model must
   check, that a completed pairing shows the requester reached the intro
   key's holder, and that the sealed ticket stays secret while the intro
   key does. Broken variants (an unbound ciphertext, a leaked intro key)
   must each yield their attack; a row that cannot fail does not count.
   *Exit:* the new rows pass and every variant fails.
4. **Amend the spec**, as ADR-017's Consequences list: §4.1 (a name
   resolves to a place to ask, never to an invitation), §4.3 (the named
   party is the joiner and approves before redeeming), §6.1 and §6.2
   (resolution is not a mailbox operation; the intro queue and its
   requests), §2.3 and §11.2 (what the intro mailbox sees), §11.3 (the
   limits), Appendix A.1 (an `Append` admitted by postage without a
   capability).
5. **Tor exit streams, behind their own gate.** The sidecar today accepts
   only `CONNECT <v3>.onion` (`native/pondline-tor/src/connect.rs`,
   `is_v3_onion`). Name resolution needs a separate exit-circuit command,
   isolated from every mailbox circuit group, usable only by the resolver.
   That widens ADR-001's sidecar contract, so it needs an addendum there
   first. Spike: whether OTP `ssl` runs over the stream the sidecar hands
   back (needed for DNS over HTTPS and the well-known fallback), and which
   certificate store the release carries.
6. **Code slices**, each with its tests, its mutants and its package docs:
   - `core`: the name record codec (the TXT fields: version, onion, queue
     id, SHA-256 of the intro key) and the per-name pin; the intro request
     and its seal over the `Suite`; the intro queue requests and their
     codec; the named party's state machine (pending, approved, redeemed,
     expired); the limits. All pure, all total decoders.
   - **The DNSSEC verifier**: an RFC 9102 chain checked against the root
     trust anchor in the release, RFC 4034 canonical ordering, RSA/SHA-256,
     ECDSA P-256 and Ed25519 through OTP's `crypto`, signature validity
     windows against the injected clock. It is new code no outside reader
     has seen, so test it against captured real chains (signed and
     tampered), the RFCs' examples and Wycheproof's signature vectors.
     Where the pure parts live (`core`) and where the signature checks
     enter (the `Suite`) follows the existing split.
   - `mailbox`: the intro queue (an append mode admitted by postage with no
     capability), the public key document, the per-name limits, and
     postage: L402 where Appendix A.1 places it, or proof of work. A new
     migration.
   - `daemon`: resolution over exit circuits (chain first, well-known
     fallback, unsigned refused), the pin and its change warning, the
     request flow for the stranger, the pending list and approval for the
     named party, redemption through `accept_ticket`, and the CLI and
     local API (`pondline name publish|show`, `pondline intro request
     <name>`, `pondline intro list|approve|decline`; names to be settled
     in the addendum). Secrets stay out of argv and logs as elsewhere.
   - `sim`: an intro request run through the real daemons and mailbox
     under faults; the oracle checks that nothing redeems before approval
     and that a request past its deadline is never redeemed.
   - `scripts/release-smoke.sh`: a named pairing over loopback with a
     fixture chain, so the shipped bundle proves the path.
7. **Formal, beyond ProVerif.** Consider a P or TLA+ model of the intro
   queue's admission and limits and the named party's approve-then-redeem
   ordering under crashes, as the rendezvous got; it found a real bug
   there.

*Cut:* no hold invoices or refunds (ADR-017 rejects them for v1), no
name-to-rendezvous for spoken codes, no anonymous payment credentials, no
DANE. *Exit for the whole item:* a stranger pairs with a named daemon end
to end in `make release-smoke` and in the simulation; `make check` and the
formal checks pass; the outside review question is recorded beside
ADR-016's, since this is new cryptography too.

### 2. Make the swarm exercise what it claims

`docs/review/2026-11-02-dst-harness-review.md` has the findings, and
`docs/architecture/sim.md` the measurements (recall 7 of 10, core mutation 29
of 44, 70.7% of the runtime). The model says about 86% of swarm seeds never
send a message, because `setup` doesn't pair. Start with the pairing prefix in
`swarm.draw`, then narrow the excuses and the `Ok`-versus-store check, then the
heal soak that reaches retransmit, then the quarantine op. Add a nonzero exit
to `sim/swarm`. **Before fixing each false pass, build the mutant that shows
it**; those scenarios are read from the code and unconfirmed. **Exit:**
measured sends per seed reported by the swarm; retransmit and quarantine have
non-zero calls under coverage; recall, mutation and coverage rerun and written
into the arch doc. *Cut:* no driving of the real carrier or mist in the swarm,
and no nightly job. Expect new production bugs; triage each as production,
harness or policy.

### 3. Close the core test gaps

The survivors name them: the `<=` limits on payload, description and
content type (R-class refusal exactly at a limit passes), the receipt in
`AwaitingAccept`, `raise_budget`'s ceiling, `offer.expire`, `redeem`'s
deadline, `recognise_retry`, `check_names`. Note that 18 of 62 written
mutants were cut unrun. **Exit:** those mutants die in `packages/core`.

### 4. Rewrite this file

At the end of each body of work, and as each step of item 1 lands: a
session can end at any point, so record what landed and what is next
before moving on.

## Rulings already made

Each of these is settled. Re-open one only with new evidence, and record
the reopening where the ruling lives.

**Tor-first, transport abstracted, Arti as a sidecar** (ADR-001).
**PQ from day one over OTP's crypto, no custom crypto library** (ADR-002).
**Self-contained releases with their own ERTS and libcrypto; one tree for
both programs** (ADR-003 and its addenda).
**An authenticated application message in `AwaitingAccept` is an implicit
Accept** (ADR-004).
**Authentication is hybrid Ed25519 + ML-DSA-65; the joiner signs the
transcript; initiator deniability is given up for now; Ed25519 verification
stays OpenSSL's, accepting small-order keys** (ADR-005 and its addendum;
Roasbeef/pondline#2).
**End-to-end retransmit of the same committed bytes under a fresh envelope
id** (ADR-006).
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
**Logs are typed logfmt on standard error; foreign reports are rebuilt from their
shape; the formatter must not raise** (ADR-012).
**The invitation embeds the bundle and there is no join secret** (ADR-013).
**The project is Pondline, on the wire as well as in the docs** (ADR-014).
**Provisioning grants travel as `plg1` codex32 tokens, daemons persist `~/.pondline/config.json` via `pondline init`, and `pondline-tor` is auto-discovered or fails fast** (ADR-015).
**A spoken code is the password of CPaceOQUAKE over a rendezvous slot; the
joiner speaks first, confirmation is explicit both ways, the hand-off is a
ticket, and three failed confirmations in a day close the path at that
endpoint** (ADR-016 and its addenda).
**A published name resolves to an intro endpoint, never to an invitation;
the stranger who asks brings its own ticket, sealed to a hybrid intro key;
the record is a DNSSEC-signed TXT verified from an RFC 9102 chain, with an
HTTPS well-known fallback shown as such and unsigned DNS refused; admission
is postage (L402 or proof of work), never approval** (ADR-017).
**The license is MIT, and security reports go through GitHub's private reporting**
(`LICENSE`, `SECURITY.md`).
**One agent per daemon, a per-pairing message budget, a plaintext audit log, HTTP
for the demo** (`docs/review/2026-10-31-design-review.md`).
**DST policy: exact replay, dedup and quarantine, sender slack and retry**
(`docs/dst/plan.md`, Rulings).
**Group signatures in the Pond style are out of scope**: pairwise queues give the
admission control, and PQ schemes aren't practical or standardised
(`docs/design-intent.md`, design review §3.5).

## Deliberately open

None of these is unfinished work somebody forgot.

- **Nightly DST swarm in CI.** Pull requests and `main` now run `make check` and
  clean-OS `release-smoke` + `test-update` on both `linux-x86_64` and
  `darwin-arm64` (`.github/workflows/ci.yml`), and `v*` tags publish both
  bundles via `.github/workflows/release.yml`; a longer nightly DST campaign is
  still unscheduled.
- **Weft on Hex.** Weft 0.4.7 is on GitHub; `gleam publish` needs the owner. Until
  then the packages pin weft by git ref.
- **Spoken pairing codes** (Roasbeef/pondline#1): merged, not reviewed
  outside, not recommended. The follow-ups are listed above.
- **Initiator deniability** (Roasbeef/pondline#2): sketched for a CryptoProfileV2,
  which is also where `CT || PQSPK` goes into the HKDF info
  (`docs/crypto-profile-v1.md` §10).
- **Queue provisioning linkability.** Queues from one account link at the mailbox.
  Anonymous provisioning tokens are the likely shape if this becomes a priority.
- **Release signing and `linux-aarch64`.** `darwin-arm64` and `linux-x86_64`
  ship self-contained bundles on GitHub Releases (`v0.1.1`), without code
  signing, notarization, or `linux-aarch64` yet.
- **Known operational gaps.** `raise_budget` is relative, so retrying it after a
  lost answer doubles the grant (ADR-011); `incidents` and `attempts` rows are never
  pruned (ADR-010); blobs have no `DeleteBlob` (ADR-009); cold Tor onion rendezvous budgets on `invite` and `ticket` calls match `provisioner` (`120 s`), while automated Tor CI stays opt-in (`PONDLINE_TOR_NETWORK=1`); a clock that jumps back stalls retries until it catches up
  (ADR-008). Gleam's generated entry module prints a main-process panic outside the
  handler, guarded only by the no-panics rule (ADR-012).

## How to verify

`make check` is the full gate: `gleam format --check`, a warning-free build, every
package's tests, `make lint` (errors gate) and `make doc-check`. Set
`PONDLINE_TOR_BIN` to a built sidecar and run `make -o sidecar check` to skip the
cargo build in a worktree. `make formal` runs the formal checks (they need Lean, P,
TLC and ProVerif; ProVerif is at `~/tools/proverif-2.05` on this machine, not on
`PATH` by default, and the TLA+ and ProVerif runs take about 25 minutes each).
`formal/lean-vcv/check.sh` needs `cache.mathlib.org` for Mathlib's prebuilt files
(about 5 GB cold). `make release release-smoke` checks the shipped tree.

Hazards that have cost real time here:

- **`gleam` on this machine's `PATH` may be Loom's older copy**, which now refuses
  the tree with a version error. Put `~/tools/gleam-1.19.2` first. Don't
  `brew upgrade gleam` casually: it also moves Erlang and OpenSSL for every project.
- **`sim/swarm` exits 0 whatever it finds.** Read its census, until item 2 fixes it.
- **A divergence in the corpus is a harness bug until shown otherwise.** The
  one seen on CI came from the idle probe (`sim_ffi:quiesce`), which now
  scans every process twice; a new process type, a dirty NIF or a seam that
  sends outside the runner's view is where to look next. Stress a seed with
  busy loops loading every core, and write the loop's output straight to a
  file: a `| tail` killed by `timeout` loses all of it.
- **CI's bare Ubuntu step needs `archive.ubuntu.com`.** It failed twice on
  2026-11-29 for that reason alone; read the log before blaming the branch.
- **`site/build.sh` needs a recent pandoc** (`--syntax-highlighting`); this
  machine's may be too old, so the Pages workflow is the check for site edits.
- **doc-check's citation resolver accepts any line that mentions a symbol.** It moved
  `repeat` to a comment line, and a citation "fix" taken from its message was wrong.
  Check the target. It also doesn't scan `.tla` comments, so re-check those after
  a merge moves engine or scheduler lines.
- **Run `scripts/doc_check.sh` before pushing any merge, docs-only included.**
- **Verify a gate by its own exit code.** A `| tail` inside an `&&` chain hid a
  failing doc-check; a mutant that fails to compile looks like a killed mutant, so
  read why it failed.
- **Concurrent test suites make the daemon's timing tests flaky.** Run DST campaigns
  alone.
- **Adding a package means three lint tables**: `qualified.project_roots`,
  `policy.literate_packages`, and the pinned assertions in `lint_test.gleam`.
- **After editing any `.sql`, run `make gen-sql`**; never edit a shipped migration.
- **A worker stopped by a usage limit leaves uncommitted work.** Read the worktree's
  status before assuming a branch is what its log says.
- **A sub-agent's worktree may be cut from the session's starting commit, not
  the current head.** Three slices started without the ADR and the limits
  they were briefed on. Check `git log -1` in the worktree, or create it
  yourself from `HEAD`.
- **Line-number citations go stale when a cited source grows.** This work
  broke 29 of them and drifted 50 more inside the checker's five-line window.
  Run `scripts/doc_check.sh` after every merge that touches a cited file.
- **A formal row can pass vacuously.** `no_ct_weak_kem` passed until its events
  carried the term the attack changes. A broken variant with no attack is a finding.

`docs/execution.md` is the rest: how a wave is planned, how sub-agents are briefed
and monitored, the standard of proof.
