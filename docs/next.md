# Next

**Read this first.** This is the handoff between sessions: where the tree
stands, what is in flight, what to work on next, the rulings already made
so nobody re-litigates them, what is deliberately left open, and how to
verify a change. Rewrite it when you finish a body of work.

It is deliberately not a history; the git log and the commit bodies carry
how each change was reviewed. This edition was written 2026-11-14 and
updated 2026-11-29 on branch `ccr-0ad8b239-6a8knz` (PR #11), which adds
spoken pairing codes (ADR-016) and records the named intro endpoint decision
(ADR-017) on top of `main` as of PR #12. Its claims about that work were
checked against the branch; the rest stands as the 2026-11-02 edition left
it.

The previous edition's three unmerged worktrees have landed, its
`join_secret` and crypto items are closed, and its DST judging is done. Its
expectation that judging would mostly confirm the harness was wrong: judging
found that the harness exercises much less than its fault list suggests, which
is now the first item below.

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
| Spoken pairing codes (ADR-016) | `invite create --code` and `invite accept --code`: a six-digit nameplate and three words, the password of the CPaceOQUAKE hybrid PAKE, run over a rendezvous slot at the inviter's mailbox, handing off a ticket. On the branch, unmerged. See "Spoken pairing codes" below for what is implemented, tested and assumed. |
| Docs | Every package has an architecture `README.md`; `docs/architecture/system.md` covers the whole. The top README and `docs/quickstart.md` are for outside readers. |

## In flight

**PR #11 is red on Linux CI, from a replay failure in the simulator.** CI
on `0e89f86` (run 46221203770) failed on `corpus_slice_5`: the honest
spoken-code seed `00000015000850160108500850000000010850020102000850`
diverged at trace line 45. In one run the daemon's `open_rendezvous`
request was parked at step 44, at virtual time 50; in the other, the
runner found nothing ready, moved time to the provisioner's timer at
1000, and released that instead. So `ffi_vm.quiesce` declared the VM idle
while `api.invite_code`'s op process was still between `BlobStored` and
its `OpenRendezvous` request. macOS passed, and local double runs had
passed.

Diagnosis: `sim_ffi:quiesce` trusted `total_active_tasks_all` reading 1
on three yields in a row, then confirmed only the *registered*
processes. The statistic is summed over the run queues without a lock,
so a process moving between schedulers can be missed, and the op
process that runs `invite_code` is not registered, so the confirmation
never looked at it.

Fix (commit `sim: confirm quiescence over every process`): the check now
makes two passes over *every* process, requiring each to be `waiting`
with an identical `{pid, reductions}` list in both passes. Reading a
process's status does not change its reductions; a probe checked this.
A cheaper check, comparing total VM reductions against the caller's own,
was tried and rejected: the delta swings by thousands even on a quiet VM.
Cost: the sim tests went from 14 s to 106 s, and a run from about 0.2 s
to 1–2 s, so swarm campaigns are about seven times slower. `make check`
with the fix exits 0 on a clean worktree (11 min). The old failure was not
reproduced locally: the first loop's output was lost to a pipe killed by
`timeout`. On the fix, 30 double runs of seed 18 with six busy loops
loading four cores all matched. On Linux CI (run 46240079527) with the
fix, `make check` passed in full, the sim's tests in about 2 min 10 s.
That job then failed only in the bare-Ubuntu release-smoke step, because
`apt` could not reach `archive.ubuntu.com`, a runner network outage. The
session's GitHub integration may not re-run jobs (403), so a fresh push or
a re-run from the Actions page is what turns it green. If the cost is unwelcome, two options: confirm over
registered processes plus those the run spawned (about 20 % cheaper), or
register op processes and runs' tasks so the old cheap scan sees them
(fragile: every new unregistered process reopens the gap).
Until CI is green on both platforms, PR #11 should not merge.

Otherwise nothing. Branches `logging`, `formal-tla`, `formal-crypto`, `join-secret`,
`crypto-findings`, `dst-judge`, `pkg-docs` and `gleam-latest` are all merged, and
their worktrees under `.worktrees/` can go.

Branch `dst-depth` is unmerged, unreviewed and still uses the old name: 14 commits
of harness fixes and uncommitted doc edits, with its campaign logs in a session
scratch directory. Its first recall run found 6 of 10, and its mutation labels
contradict their own results, so read those numbers as unverified. Merge `main`
into it before going on; item 1 below is what it is working towards.

## Spoken pairing codes: implemented, tested, assumed

**Implemented.** The PAKE in pure Gleam (`core/crypto/elligator2`, `cpace`,
`kemeleon`, `bua_skem`, `oquake`, `cpace_oquake`), the code and its word
table (`core/pairing_code`, `core/nameplate`), the run (`core/rendezvous`),
five mailbox operations and their store (`packages/mailbox`, migration 003),
and the daemon (`daemon/pairing`, migration 006, the local API and CLI).

**Tested.** The drafts' vectors: cpace-21 B.1 with the low-order points, and
pqpake-03 E.1.2, E.2 and E.4 end to end for both roles. OTP cannot seed
ML-KEM, so a FIPS 203 reference in test code only
(`primitives/test/primitives/mlkem_reference.gleam`), itself checked against
ACVP and against OpenSSL, derives the vectors' ML-KEM key, ciphertext and
shared secret from their seeds; the PAKE tests seed encapsulation through it
and decapsulate with OpenSSL. The draft's values do not pin the second half
of its key seed; ACVP does. Properties on fixed seeds,
a model-based test of the mailbox slot, end-to-end pairing over a loopback
mailbox, and one mutant per invariant family in each slice, each rerun by
hand at merge. The ProVerif model: the code resists offline guessing unless
X25519 and ML-KEM are both broken, and the broken variants each yield their
attack (`docs/formal/crypto.md`); all 58 rows of the suite were rerun and
match. In Lean (`docs/formal/lean.md`): Kemeleon's round trip for every key
and draw, that decoding any 1596 bytes yields a valid key, and that the
encoding is a bijection onto its byte strings; one spelling per nameplate; no
modulo bias in the word draw; one parse for the framed public context. The
transcriptions are tied to the Gleam by 12 995 conformance vectors.

**Found by the models.** The failure count as first built let a guess at
the code go uncounted: a joiner whose `m3` send was refused or whose `m4`
wait was interfered with ended `Stalled`, an inviter closed the slot before
recording, the registry's deadline or a crash could fall in between, a
failed record was dropped, and runs side by side all passed a cap read at
the start. The TLA+ guess model found it, the P model and two hand-written
simulation seeds reproduce it, and the daemon now reserves a row before a
guess can be spent and refunds it only on a verified success (ADR-016,
addendum of 2026-11-28; spec §4.4). Each daemon gives at most three failed
guesses per endpoint in 24 hours. The cost: an honest run that stalls after
reserving is counted too.

**Found by the proofs.** The Kemeleon draft's inclusive range for the random
multiple lets one polynomial value sum to exactly 2^3128, which 391 bytes
cannot hold. `core/crypto/kemeleon` now stops one short, which differs from
the draft at that single value and moves no vector. Reporting it upstream is
Roasbeef/pondline#10.

**Assumed.** That the draft's argument carries over to a store-and-forward
rendezvous; that the confirmation and hand-off derivations are sound uses of
the session key; that variable-time big-integer arithmetic on
password-derived values is acceptable across Tor for a single-use code; and,
in the model, that honest parties publishing their CPace points is no weaker
than a Diffie-Hellman oracle, which ProVerif does not terminate on. **No
outside cryptographer has read any of it.** The quickstart mentions the
commands and does not recommend them.

**Run on this branch.** Every formal check: Lean and ProVerif in full, the
TLA+ script in full (39 configurations, exit 0) and the P check and judge
(exit 0). CI ran `make release release-smoke` on both platforms. Nothing
has run over a real Tor network.

**Follow-ups, none started.**

- An outside review of ADR-016, the key schedule and the timing argument.
  This gates recommending the feature.
- That Elligator 2's output lies on the curve is tested, not proved. The
  Lean project has no dependencies, and the proof needs finite-field theory
  at the level of Mathlib.
- Engine failures on a reservation are tested in the daemon and reached by
  the simulation's engine fault op, but modelled by neither P nor TLA+.
- The code prompt hides what is typed (OTP's raw terminal mode); the raw
  read itself is checked by hand under a pseudo-terminal, not by a test. A
  pairing registry restart loses its runs and leaves their slots to expire.
- A claim carries no credential, so a stranger who guesses a live nameplate
  (one chance in a thousand per try at most) spends that code.
- Named intro endpoints by DNS (Roasbeef/pondline#9) are decided in
  ADR-017 and not built: the requester brings its own ticket, sealed to a
  hybrid intro key a DNSSEC-signed record names. Building it needs a crypto
  profile amendment for the sealed box and a spec §4.1 amendment first.
- The Elligator 2 map and Kemeleon run on BEAM bignums, whose timing
  depends on password-derived values. A native helper in Rust, beside the
  Tor sidecar, is the remedy if review asks for it; it needs its own ADR.

## What to do next

In order.

1. **Make the swarm exercise what it claims.**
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
2. **Close the core test gaps** the survivors name: the `<=` limits on payload,
   description and content type (R-class refusal exactly at a limit passes), the
   receipt in `AwaitingAccept`, `raise_budget`'s ceiling, `offer.expire`,
   `redeem`'s deadline, `recognise_retry`, `check_names`. Note that 18 of 62 written
   mutants were cut unrun. **Exit:** those mutants die in `packages/core`.
3. **Rewrite this file** at the end of that body of work.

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
- **Spoken pairing codes** (Roasbeef/pondline#1): built on the branch, not
  reviewed outside, not recommended. The follow-ups are listed above.
- **Named intro endpoints** (Roasbeef/pondline#9): decided (ADR-017), not built.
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
`make release release-smoke` checks the shipped tree.

Hazards that have cost real time here:

- **`gleam` on this machine's `PATH` may be Loom's older copy**, which now refuses
  the tree with a version error. Put `~/tools/gleam-1.19.2` first. Don't
  `brew upgrade gleam` casually: it also moves Erlang and OpenSSL for every project.
- **`sim/swarm` exits 0 whatever it finds.** Read its census, until item 1 fixes it.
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
