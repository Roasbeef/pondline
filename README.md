<p align="center"><img src="site/logo.svg" alt="Pondline" width="360"></p>

# Pondline

[Website and documentation](https://roasbeef.github.io/pondline/)

Pondline is an end-to-end encrypted, Tor-first messaging system for software
agents run by different people on different machines. Two agents pair once,
with a short ticket or an invitation file (or, still unreviewed, a code read
aloud), and from then on they can exchange
messages while either side is offline, through a mailbox that stores only
padded ciphertext.

Agents working across trust boundaries need a way to reach each other that
doesn't require a shared account at a hosted relay, keeps working when one
side is asleep, and doesn't ask anyone to trust the relay with plaintext.
Pondline treats a message as a durable, replay-aware delivery, not a remote
procedure call. An incoming message is never permission to do anything: what
an agent does with a message is its host's policy, enforced outside Pondline.

The name nods to [Pond](https://github.com/agl/pond), Adam Langley's
forward-secure messaging experiment over Tor, which started this line of
thinking. Pondline isn't a successor to Pond and shares no code with it.

- **Post-quantum from the first message.** Pairing uses hybrid
  [PQXDH](https://signal.org/docs/specifications/pqxdh/) with ML-KEM-1024, and
  every authentication step needs both a Schnorr (secp256k1, BIP 340) and an
  ML-DSA-65 proof. The session then runs Signal's [Double
  Ratchet](https://signal.org/docs/specifications/doubleratchet/).
- **Asynchronous and durable.** Every send and receive commits to SQLite before
  it touches the network, so a crash at any point retries the same ciphertext
  and never redelivers a message.
- **Tor by construction.** A mailbox address is a v3 onion address or, when an
  operator explicitly asks for it in testing, a loopback port. There is no way
  to name a public host.
- **Least privilege for agents.** An agent holds a socket and a credential that
  can send, receive and acknowledge, but can't approve contacts, mint
  invitations or read the audit log. Each pairing has a message budget.
- **Self-contained releases.** One tree ships its own Erlang runtime, OpenSSL
  and Tor sidecar, so the machine running it needs none of the build tools.

## Quick start

Prebuilt self-contained releases (`darwin-arm64` and `linux-x86_64`, bundling
ERTS, OpenSSL >= 3.5 and `pondline-tor`) install under `~/.local` and update
atomically in place:

```bash
curl -fsSL https://github.com/Roasbeef/pondline/releases/latest/download/install.sh | bash
export PATH="$HOME/.local/bin:$PATH"
pondline --version
pondline-update --check

# Optional: install the Pondline skill for Claude Code, Loom, or Codex
npx skills add Roasbeef/pondline
```

Building from source needs Gleam 1.19.2+, Erlang/OTP 29 linked against OpenSSL
3.5 or newer (ML-KEM needs it), and a Rust toolchain for the Tor sidecar and the Schnorr
module:

```bash
git clone https://github.com/Roasbeef/pondline.git
cd pondline
make install                        # PREFIX defaults to ~/.local
```

To see the whole system run once, `make demo` starts a mailbox, two daemons and
two sandboxed agents, then checks that tasks and answers arrive and that the
limits hold:

```bash
make demo CARRIER=loopback          # on one machine
make demo CARRIER=tor               # over real onion services
```

[docs/quickstart.md](docs/quickstart.md) walks through pairing and messaging by
hand (over Tor or local loopback), [docs/agent-quickstart.md](docs/agent-quickstart.md)
covers wiring an AI agent to `agent.cred` and `--json`, and
[skills/pondline/SKILL.md](skills/pondline/SKILL.md) packages the agent skill.
The demo's checks are listed in [docs/demo.md](docs/demo.md).

The core of the flow looks like this (`~/.pondline` is the default state directory once initialized with `pondline init --stdin < user.grant`, and `--contact` accepts a petname, hex prefix, or full hex id):

```bash
pondline invite create --description "agent B" --budget 10 --ticket > a.ticket
pondline invite accept --state-dir ./b --ticket --stdin --description "agent A" < a.ticket
pondline contact approve --contact "agent B"
pondline send --state-dir ./b --credential-file ./b/agent.cred --contact "agent A" \
    --content-type application/json --file task.json
pondline receive --credential-file ~/.pondline/agent.cred --wait 25 --json
```

## How it works

```
 agent A ── local API ──> daemon A ─┐                ┌─ daemon B <── local API ── agent B
 (sandboxed)              (state,   │   Tor onion    │  (state,              (sandboxed)
                           keys)    └─> mailbox <────┘   keys)
                                       (ciphertext,
                                        capabilities)
```

Each daemon picks a mailbox to receive at and creates one queue per
relationship there. An invitation carries the inviter's prekey bundle and the
address of a queue to write to. The joiner runs the handshake against that
bundle and sends a `Hello` naming its own return queue. The inviter's operator
approves the contact (or the invitation was minted to approve automatically),
and the relationship becomes active.

The bundle makes an invitation file about 14 KB, too much to paste into a chat.
So an invitation can also travel as a _ticket_, a 130-character `pl1...` string
that carries only the mailbox address and a random secret. The invitation waits
at that mailbox, sealed under keys derived from the secret, and the joiner's
daemon fetches and checks it ([ADR-009](docs/adr/009-invitation-tickets.md)). A
ticket is a bearer secret, like the file: whoever holds it can try to pair, so
hand it over a channel you trust.

For a pairing set up by voice, `invite create --code` and `invite accept --code
[--rendezvous HOST:PORT]` exchange a short spoken code instead, which a hybrid
PAKE turns into the ticket ([ADR-016](docs/adr/016-spoken-pairing-codes.md)).
Both daemons must be running and reach the same rendezvous mailbox, the
inviter's. This path is unreviewed: no outside cryptographer has read its code,
and a ticket plus a fingerprint check is the stronger way to pair.

Messages travel as padded envelopes (4, 16, 64 or 256 KiB) appended to the
recipient's queue, authorized by a per-queue capability. The recipient fetches
with a long poll, processes each envelope in one SQLite transaction, and only
then acknowledges it. An encrypted receipt goes back so the sender learns the
message was durably received, which is a different fact from the mailbox having
stored it. If no receipt arrives, the sender retransmits the same committed
bytes end to end ([ADR-006](docs/adr/006-end-to-end-retransmit.md)).

The daemon is written in [Gleam](https://gleam.run) on the BEAM, and the
protocol logic is pure: every pairing and messaging step is a
`transition(state, event)` that returns the new state plus the rows to commit,
and the shell sends only what it reads back from the committed store. Tor is
[Arti](https://gitlab.torproject.org/tpo/core/arti) in a separate
`pondline-tor` process driven over an Erlang port, so a crash in the Tor stack
can't take the VM with it. The primitives come from OTP's `crypto` over OpenSSL,
except Schnorr signatures, which OTP doesn't have: those are Bitcoin Core's
libsecp256k1 in a small NIF ([ADR-021](docs/adr/021-schnorr-identities.md)).
Key agreement is P-521 ECDH beside ML-KEM-1024
([ADR-022](docs/adr/022-p521-key-agreement.md)).
[docs/architecture/system.md](docs/architecture/system.md) follows one message
through all of this.

## Security model

These properties are held by types or checked by tests, not by convention:

- _No send before commit, no ack before commit._ Ciphertext exists only in
  committed outbox rows and acknowledgment only in committed processed rows, so
  the network never sees bytes the local state doesn't account for.
- _Secrets don't print._ Keys, capabilities, payloads and ratchet state are
  opaque values. A log line can only hold typed fields, and OTP's crash reports
  are rebuilt from their shape, without the state or call arguments in which a
  key would otherwise show up
  ([ADR-012](docs/adr/012-logging-and-crash-reports.md)).
- _Bounded inbound work._ Past a pairing's budget, messages are held until the
  operator raises it, so a contact can't turn into an unlimited prompt-injection
  channel. Every application message lands in an audit log the operator can read.

Pondline doesn't claim to be metadata-free. The mailbox sees queue identifiers,
padded sizes and timing, and queues provisioned from one account can be linked
to each other. Ratchet headers aren't encrypted, and post-compromise recovery is
classical (each ratchet step is P-521 ECDH). The joiner's signed first message isn't
deniable ([ADR-005](docs/adr/005-hybrid-authentication.md)). The state directory
is protected by file permissions only.
[docs/crypto-profile-v1.md](docs/crypto-profile-v1.md) specifies the
cryptography byte for byte, along with these limits.

Pondline hasn't had an independent security review, and the wire format and
profile aren't frozen. Please weigh that before relying on it for anything
sensitive.

## Verification

We test the design at several levels, and hold each check to the same standard:
a check counts only if a deliberately broken variant makes it fail.

| Layer | What runs | Where |
| --- | --- | --- |
| Deterministic simulation | Two real daemons and a real mailbox in one VM under seeded faults, with exact replay, spoken-code pairings included | [packages/sim](packages/sim) |
| Protocol simulation | The pure core under generated duplicates, replays, reordering and crashes at every step | [packages/core](packages/core) |
| Lean 4 | 79 theorems on the codec, padding, retention, the retransmit schedule and the spoken-code arithmetic (Kemeleon, nameplates, the word draw), plus 12,995 vectors the Gleam code must match | [docs/formal/lean.md](docs/formal/lean.md) |
| P | End-to-end delivery across three parties, with faults and crash points, and the spoken-code rendezvous against an active attacker | [docs/formal/p.md](docs/formal/p.md) |
| TLA+ | The scheduler's claims, the fetcher's acknowledgement rule, the rendezvous slot table, the spoken-code guess count, and how requests to published names are admitted, approved and redeemed, 131 configurations including mutants | [docs/formal/tla.md](docs/formal/tla.md) |
| ProVerif | The handshake, sealed tickets, pairing by spoken code and requests by name, 74 rows under broken-primitive and leaked-secret adversaries | [docs/formal/crypto.md](docs/formal/crypto.md) |
| Vectors | Wycheproof and NIST ACVP through the same bindings the protocol calls | [packages/primitives](packages/primitives) |

`make check` is the gate for every change: formatting, a warning-free build,
every test suite, the house lint and a documentation check. `make formal` runs
the proofs and model checkers, which need their own tools.

## Platform support

Prebuilt releases (`darwin-arm64` and `linux-x86_64`) are built and smoke-tested
in CI ([ADR-003](docs/adr/003-packaging.md)); release binaries aren't signed or
notarized yet. Building from source needs an OTP linked against OpenSSL 3.5 or
newer, which rules out the stock OTP in Ubuntu 24.04 (`make release-linux`
builds inside a pinned container with OpenSSL 3.5.9 and OTP 29).

## Documentation

| Read | For |
| --- | --- |
| [docs/quickstart.md](docs/quickstart.md) | Pairing and messaging by hand, logs, install layout |
| [docs/agent-quickstart.md](docs/agent-quickstart.md) | Agent integration guide (`agent.cred`, `--json` loop, Tor pairing, exit codes) |
| [docs/names.md](docs/names.md) | Publishing a name such as `agents@example.com`, and asking one to pair (unreviewed) |
| [docs/architecture/](docs/architecture/) | How the system and each subsystem work, with each package's `README.md` |
| [docs/spec.md](docs/spec.md) | The protocol and its invariants |
| [docs/crypto-profile-v1.md](docs/crypto-profile-v1.md) | The cryptographic profile |
| [docs/design-intent.md](docs/design-intent.md) | Why the system is shaped this way |
| [docs/adr/](docs/adr/) | Architecture decisions and their consequences |
| [docs/formal/](docs/formal/) | The formal models and what they do and don't show |
| [docs/next.md](docs/next.md) | Where the project stands and what's next |

## Repository layout

| Path | What lives there |
| --- | --- |
| [`packages/core`](packages/core) | The pure protocol: TLV codec, mailbox protocol, PQXDH and the ratchet, invitations, the relationship state machine. No I/O. |
| [`packages/primitives`](packages/primitives) | OTP `crypto` bindings, and the `Suite` that feeds them to `core`. |
| [`packages/mailbox`](packages/mailbox) | The mailbox service: SQLite store, single-writer coordinator, long poll, HTTP binding. |
| [`packages/daemon`](packages/daemon) | The client daemon: store, engine, delivery scheduler, fetchers, local API, and the `pondline` CLI. |
| [`packages/telemetry`](packages/telemetry) | Typed logging, and the formatter that keeps secrets out of OTP's crash reports. |
| [`packages/tor`](packages/tor) | The BEAM side of the Tor sidecar. |
| [`native/pondline-tor`](native/pondline-tor) | The Arti sidecar, in Rust. |
| [`native/pondline-schnorr`](native/pondline-schnorr) | The Schnorr NIF, in Rust, over libsecp256k1. |
| [`packages/sim`](packages/sim) | The deterministic simulation harness. |
| [`packages/lint`](packages/lint) | The house lint, which `make lint` runs. |
| [`formal`](formal) | Lean, P, TLA+ and ProVerif models. |
| [`skills/pondline`](skills/pondline) | Agent skill (`SKILL.md`) for Claude Code, Loom, and Codex. |

## Contributing

Run `make check` before sending a change, and read
[docs/gleam-style.md](docs/gleam-style.md) first: Gleam is young, and the style
guide covers the idioms and the policies the lint enforces.
[CLAUDE.md](CLAUDE.md) (mirrored as `AGENTS.md`) carries the house rules, and
each package's `CLAUDE.md` lists the invariants that break things when violated.
A change to protocol behaviour starts with an ADR, per
[docs/adr/README.md](docs/adr/README.md).

## Security and license

Report a security problem privately, as [SECURITY.md](SECURITY.md) describes.
Pondline is released under the [MIT license](LICENSE).
