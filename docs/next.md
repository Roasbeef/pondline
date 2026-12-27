# Next

**Read this first.** This is the handoff between sessions: where the tree
stands, what is in flight, what to work on next, the rulings already made
so nobody re-litigates them, what is deliberately left open, and how to
verify a change. Rewrite it when you finish a body of work.

It is deliberately not a history; the git log and the commit bodies carry
how each change was reviewed. This edition was written 2026-11-30 on the
branch `named-intro-endpoints`, baselined against its commit `3971e2f`. It
builds ADR-017 (Roasbeef/pondline#9) on `main` at `0bd4466`. The state of
the tree and what is next were checked again. Older rulings were kept.

On 2026-12-27 the branch that replaces Ed25519 (ADR-021) and X25519
(ADR-022) added its own parts: the first entry under "In flight", item 3
of "What to do next" and the rulings. It did not check the rest again. PR 15, which this edition calls
open, has been merged.

The previous edition is wrong in these places now. ADR-017 is built, and
not just decided. Its step for `make release-smoke` can't be done as
written, and ADR-017's last addendum says why. The TLA+, ProVerif and
simulation seed counts grew. The simulation's tests no longer take 106 s.

---

## Where the tree is

On this branch, `make check`, `make release` and `make release-smoke`
passed on macOS arm64 at `3971e2f`, with a newly built sidecar. Only this
file and ADR-017's status line change after that. The tests that need the
live network were not part of those runs. The branch is PR 15, and its checks on
GitHub are the record of its Linux and macOS runs.
`main` at `0bd4466` is green (CI run 46338318529).

TLA+ last ran in full at `b49c477`, and ProVerif at `103f5c1`. ProVerif has
not run since the sealed-deadline fix (`4b19cad`). This branch did not
change the P model.

| Body of work | Where it stands |
| --- | --- |
| Protocol core (`packages/core`) | Pure `transition(model, event)` state machines, hybrid PQXDH + Double Ratchet, TLV codec, tickets, retention and retransmit policy. Pure simulation swarm in its tests. |
| Crypto (`packages/primitives`) | OTP 29 bindings, P-521 ECDH among them (ADR-022), and libsecp256k1 in a Rust NIF for Schnorr (ADR-021); Wycheproof, ACVP and BIP 340 vectors run through them. Hybrid authentication (ADR-005). |
| Mailbox (`packages/mailbox`) | SQLite store on generated SQL (ADR-007), HTTP binding, onion hosting, sealed blobs (ADR-009). |
| Daemon (`packages/daemon`) | Engine, scheduler, fetchers, provisioner, carrier, local API, CLI. ADRs 006, 008, 009, 010, 011. |
| Logging (`packages/telemetry`) | Typed logfmt over `logger`; OTP's reports are rebuilt from their shape; send payloads and invitation files travel as `Secret` (ADR-012). |
| Tor (`packages/tor`, `native/pondline-tor`) | Arti sidecar over an Erlang port (ADR-001). |
| Shell DST (`packages/sim`) | Real daemons and mailbox, exact replay, spoken-code pairings and requests to published names under faults (29 general and 30 named-intro corpus seeds). Judged; see item 4 below and `docs/architecture/sim.md`. |
| Packaging | Self-contained release, install, dist, `pondline-update` and CI/release workflows (ADR-003). macOS arm64 and Linux x86_64 built and smoke-tested. |
| Formal (`docs/formal/README.md`) | Lean, P (delivery and the spoken-code rendezvous), TLA+ (131 configurations, 92 of them named intro endpoints) and ProVerif (74 rows, 28 of them the spoken-code exchange). Mutants fail as expected in each. |
| Spoken pairing codes (ADR-016) | `invite create --code` and `invite accept --code`: a six-digit nameplate and three words, the password of the CPaceOQUAKE hybrid PAKE, run over a rendezvous slot at the inviter's mailbox, handing off a ticket. Merged; unreviewed by an outside cryptographer, so not recommended. See "Spoken pairing codes" below. |
| Named intro endpoints (ADR-017) | Built on this branch, with proof of work as the only postage. Not merged, not released, and never tried end to end over live Tor. See item 1 of "What to do next". Not recommended until an outside cryptographer has reviewed it and paid postage exists. |
| Docs | Every package has an architecture `README.md`; `docs/architecture/system.md` covers the whole. The top README and `docs/quickstart.md` are for outside readers. |

## In flight

**Ed25519 is replaced by Schnorr over secp256k1** (ADR-021), on the branch
`wip/project-thread-h2rgdj`. It bumps the handshake version and the snapshot
format, so contacts made by v0.1.0 or v0.1.1 must be paired again, and the
next release's notes have to say so. `make schnorr` is a new step of every
build. CI ran the macOS half of the release script and it passed.

**X25519 is replaced by P-521 ECDH** (ADR-022) on the same branch, for
identities, prekeys, the handshake, the ratchet and the intro seal, so the
one re-pairing covers both changes. Only CPace, inside spoken codes, still
uses X25519, because its draft's configuration names it. The Linux release
builder now builds OpenSSL with `enable-ec_nistp_64_gcc_128`, which makes
P-521 about six times faster. Names made by a build of `main` before this
must be created again.

**Named intro endpoints are PR 15**, from the branch
`wip/project-thread-bzj010`. It holds the local branch
`named-intro-endpoints` unchanged up to `0550c15`, and then a first pass
over the commands: bare names, `intros_waiting` in health, and the guide in
`docs/names.md`. One independent review of the whole branch, up to
`6fe3c84`, reported nothing severe, and its real findings are fixed or
listed below. It did not cover the seal, the formal models, the simulation
or the rotation of a name's key.

**Rooms (encrypted groups and forums)** are at the specification stage: no
Gleam yet. `formal/lean/Pondline/Room.lean` specifies the log a room's members
replay, and two claims are proved over it. `agree_or_collide` (core Lean) says
two members with the same head hash hold the same entries and roster unless
the hash collides. `unforgeable_le_min` (`formal/lean-vcv`, VCVio) says a
forged entry needs both halves of its signature forged: libp521's P-521
Schnorr and ML-DSA-65. Room keys are sealed with P-521 ECDH (ADR-022) and
ML-KEM-1024, so rooms use no Curve25519. `docs/formal/lean.md` ("Rooms") and
`docs/formal/lean-vcv.md` cover the proofs and what is still open.

ADR-020 proposes the protocol around that spec: the mailbox log with CAS
appends, shared per-epoch credentials, the key schedule, the seal, and joining
by welcome. It is not accepted. The four changes to `Room.lean` it asked for are made
and proved: skipping refused entries, bounding the whole sealed entry,
joining from a state, and binding epoch keys to the head.
Rooms also wait on a native P-521 in the crypto module. Don't start the room
code before the owner accepts the ADR.

Branch `dst-depth` is local, unmerged and unreviewed, and still uses the old
name. It is 14 commits of harness fixes, and its tip is `3ae1bd4`. Its
worktree's record points to the old `reedwire` path, so git can't use that
worktree as it is. An earlier edition said that it held uncommitted doc
edits and that its campaign logs were in a session's scratch directory.
Neither was checked again. **Look in `.worktrees/dst-depth` before pruning or
removing anything.** Its first recall run found 6 of 10, and its mutation
labels contradict their own results, so treat those numbers as unverified.
Merge `main` into it before going on; item 4 below is what it is working
towards. The remote branch `formal/rendezvous-p-model-wip` is superseded by
PR #11, and the owner can delete it.

## Named intro endpoints: state and follow-ups

ADR-017 and its addendum are the decision, with a section for what each
part established. The packages' `CLAUDE.md` files, `docs/formal/` and
`docs/architecture/sim.md` say what is built and how it is tested. Pairing
by name is tested end to end in process, with a test DNS root, by the
daemon's tests and the simulation. The packaged program is tested only for
refusals: `make release-smoke` checks that it refuses loopback mailboxes and
a chain from an untrusted root. The TLA+ model found that a contact could be
made after the request's sealed deadline. That is fixed and has a test.

**Assumed, and why it is not recommended yet.** No outside cryptographer has
read the seal (crypto profile §13) or the DNSSEC verifier. Proof of work
doesn't stop someone from filling a queue's slots. Paid postage isn't built.

**Follow-ups, none started.**

- `name show` can't warn about a TTL that is too long until `chain.verify`
  returns the verified `original_ttl`.
- The release ships no CA certificates, so the web fallback works only with
  `--web-roots FILE`. Shipping them needs a choice of source and the
  owner's approval.
- Closing a contact doesn't delete its mailbox queue.
- In the live run, watch for a resolver that closes its connection after
  one answer. All of a chain's queries use one connection, so that fails
  the attempt with that resolver.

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
- The simulation's idle check reads the VM's whole process table. Its tests
  run with a smaller table (`+P 8192`, in the Makefile), and with
  telemetry's they take about 38 s. A campaign run by hand needs the same
  `ERL_FLAGS`.

## What to do next

In order.

### 1. Finish named intro endpoints (ADR-017, Roasbeef/pondline#9)

1. **Land the branch.** Once the owner agrees, push it and open a PR to
   `main`. CI's macOS and Linux jobs both
   run the new smoke step. *Exit:* the PR is merged with every job green.
2. **Pair by name for real, once.** Use the packaged release, Tor, and a
   domain that the owner controls and that is signed with DNSSEC. Resolve
   the name over exit streams and not from a chain file, then request,
   approve, and send a message each way. If the web fallback will be
   offered, try it too. *Exit:* what was run and what happened is recorded
   in ADR-017. No release includes names before that.
3. **Get an outside review** of the seal and the DNSSEC verifier, together
   with ADR-016's. *Exit:* its findings are recorded in those ADRs. Until
   then neither feature is recommended.

*Cut:* no hold invoices or refunds (ADR-017 rejects them for v1), no
name-to-rendezvous for spoken codes, no anonymous payment credentials, no
DANE.

### 2. Paid postage for named intro endpoints

Optional L402 and MPP postage, through [Stoa](https://github.com/Roasbeef/stoa),
behind the postage interface that ADR-017 set. **Its own ADR comes first.**
That is ADR-019, proposed and not accepted. It leaves MPP out for now, adds
capacity leases, and puts changes to Stoa first.
"Adding the paid methods needs its own ADR" in ADR-017 lists what it must
cover. It must also check its real formats against `max_intro_offer_bytes`
and `max_intro_admission_bytes`. *Exit:* a paid admission passes end to end
on regtest, and proof of work still works with no Lightning node. *Cut:* no
payment without the operator's policy, and no invoice made in
`GetIntroKey`.

### 3. Move the classical signature to P-521

The owner's next step after ADR-021, which has a section on what it takes and
on the ways to reuse `Roasbeef/libp521`. **Its own ADR comes first.** It must
freeze the scheme (the library's transcript is a draft and its README says not
to use real keys), choose between a Rust port in the existing NIF and a Go
process, and say whether secp256k1 contacts are kept, which the version byte
allows. *Exit:* new pairings sign with P-521, the new code matches vectors
from the Go library, and the choice about existing contacts is tested. *Cut:*
no cgo NIF, and no change to the key agreement, which is P-521 already
(ADR-022).

### 4. Make the swarm exercise what it claims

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

### 5. Close the core test gaps

The survivors name them: the `<=` limits on payload, description and
content type (R-class refusal exactly at a limit passes), the receipt in
`AwaitingAccept`, `raise_budget`'s ceiling, `offer.expire`, `redeem`'s
deadline, `recognise_retry`, `check_names`. Note that 18 of 62 written
mutants were cut unrun. **Exit:** those mutants die in `packages/core`.

### 6. Rewrite this file

At the end of each body of work, and as each step of item 1 lands: a
session can end at any point, so record what landed and what is next
before moving on.

## Rulings already made

Each of these is settled. Re-open one only with new evidence, and record
the reopening where the ruling lives.

**Tor-first, transport abstracted, Arti as a sidecar** (ADR-001).
**PQ from day one over OTP's crypto, no custom crypto library** (ADR-002; its
addendum has the one exception).
**Self-contained releases with their own ERTS and libcrypto; one tree for
both programs** (ADR-003 and its addenda).
**An authenticated application message in `AwaitingAccept` is an implicit
Accept** (ADR-004).
**Authentication is hybrid, Schnorr over secp256k1 + ML-DSA-65; the joiner
signs the transcript; initiator deniability is given up for now** (ADR-005 and
its addenda, ADR-021; Roasbeef/pondline#2).
**Pondline makes no Ed25519 key or signature. Tor's onion addresses and other
people's DNSSEC zones are the only places it appears. Schnorr comes from
libsecp256k1 in a NIF, and P-521 Schnorr is to follow** (ADR-021).
**Pairwise key agreement is P-521 ECDH with keys packed in 66 bytes, beside
ML-KEM-1024; X25519 remains only inside CPace** (ADR-022).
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
**Every change to a pinned record needs the operator to type its identifier,
and the web origin needs permission for each request** (ADR-017, addendum).
**No contact is made after a request's sealed deadline, and a copy that is
not timely keeps nothing, even as a repeat** (ADR-017, addendum). Don't
"fix" the second by keeping the locator longer. A stranger chooses that
deadline.
**`make release-smoke` checks refusals for names and never pairs by name,
because no release setting may change the trusted root** (ADR-017,
addendum).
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
- **A failed `Accept` isn't reported.** It is tried for seven days. If it
  still fails, or is refused for good, the inviter shows `active` while the
  joiner stays `awaiting_accept` with no trouble, because its `Hello`
  arrived. It is older than ADR-017.
- **A failed row may have been delivered.** The scheduler fails a row whose
  deadline passes, even if its append arrived and only the answer was lost.
  A receipt from the peer corrects a message's state. For a `Hello`, the
  contact says `trouble=hello_failed` and is never closed for it, because an
  answer can still make it active.
- **Known operational gaps.** `raise_budget` is relative, so retrying it after a
  lost answer doubles the grant (ADR-011); `incidents` and `attempts` rows are never
  pruned (ADR-010); blobs have no `DeleteBlob` (ADR-009); cold Tor onion rendezvous budgets on `invite` and `ticket` calls match `provisioner` (`120 s`), while automated Tor CI stays opt-in (`PONDLINE_TOR_NETWORK=1`); a clock that jumps back stalls retries until it catches up
  (ADR-008). Gleam's generated entry module prints a main-process panic outside the
  handler, guarded only by the no-panics rule (ADR-012).

## How to verify

`make check` is the full gate: `gleam format --check`, a warning-free build, every
package's tests, `make lint` (errors gate) and `make doc-check`. Set
`PONDLINE_TOR_BIN` to a built sidecar and run `make -o sidecar check` to skip the
cargo build in a worktree. The Schnorr NIF is always built, which takes
seconds. `make formal` runs the formal checks (they need Lean, P,
TLC and ProVerif; ProVerif is at `~/tools/proverif-2.05` on this machine, not on
`PATH` by default, and the TLA+ and ProVerif runs take about 25 minutes each).
`formal/lean-vcv/check.sh` needs `cache.mathlib.org` for Mathlib's prebuilt files
(about 5 GB cold). `make release release-smoke` checks the shipped tree.

Hazards that have cost real time here:

- **`gleam` on this machine's `PATH` may be Loom's older copy**, which now refuses
  the tree with a version error. Put `~/tools/gleam-1.19.2` first. Don't
  `brew upgrade gleam` casually: it also moves Erlang and OpenSSL for every project.
- **`sim/swarm` exits 0 whatever it finds.** Read its census, until item 4 fixes it.
- **A divergence in the corpus is a harness bug until shown otherwise.** The
  one seen on CI came from the idle probe (`sim_ffi:quiesce`), which now
  scans every process twice; a new process type, a dirty NIF or a seam that
  sends outside the runner's view is where to look next. Stress a seed with
  busy loops loading every core, and write the loop's output straight to a
  file: a `| tail` killed by `timeout` loses all of it.
- **`make release-smoke` can use only files under `scripts/`.** The release
  workflow copies only that directory into the container that runs it, so
  a test file kept anywhere else breaks the release but not CI.
- **Lint rule R6 doesn't check `gleam.toml` when the checkout's own path
  contains `/src/`.** This one's does. Run lint again on a copy somewhere
  else before relying on it.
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
