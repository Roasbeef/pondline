# Formal checks

Each check lives in `formal/<tool>/` with a `check.sh` that exits non-zero if
a proof fails or a property does not behave as stated. `make formal` runs them
all. They need tools `make check` does not, so they are not part of that gate.

| Document | Tool | What it covers | Run time |
| --- | --- | --- | --- |
| [`lean.md`](lean.md) | Lean 4 | TLV canonicality, the room log specification (one spelling per entry, attribution, agreement on a head hash), padding, retention offers, the retransmit schedule, and the spoken-code arithmetic (Kemeleon's round trip and totality, nameplate spelling, word-index slicing, PAKE framing, Elligator 2's reduced output), tied to the Gleam code by conformance vectors that `core`'s tests replay | about 12 seconds cold |
| [`lean-vcv.md`](lean-vcv.md) | Lean 4, VCVio, Mathlib | Game-based security: a room's hybrid signature (P-521 Schnorr and ML-DSA-65) is unforgeable if either half is, as a bound on advantage; built over the room specification from `formal/lean` | about 15 seconds warm, a few minutes and a 5 GB download cold |
| [`p.md`](p.md) | P | End-to-end delivery across two daemons and a mailbox, with faults and crash points; the spoken-code rendezvous lifecycle against an active attacker (guess budget, first claim, slot isolation and expiry, the failure count and its cap) | about 20 minutes, and about 3 for the mutants |
| [`tla.md`](tla.md) | TLA+, PlusCal, TLC | The scheduler's per-run claims and `Held` pacing, the fetcher's acknowledgement rule, the rendezvous slot table, the spoken-code guess count under crashes, deadlines and concurrent runs, and named intro endpoints: the named party's receive, approve and redeem steps, and the intro mailbox's admissions, under crashes and a clock that moves both ways | about 23 minutes with four workers |
| [`crypto.md`](crypto.md) | ProVerif | The pairing handshake, the sealed ticket, pairing by spoken code (CPaceOQUAKE and the ticket hand-off), and the sealed request to a published name, under broken-primitive and leaked-secret adversaries; also the Wycheproof and ACVP vectors run through `primitives` | about 24 minutes |

The P and TLA+ models of the spoken-code rendezvous found that the failure
count as first built let a guess go uncounted (ADR-016, addendum of
2026-11-28). Both keep that count as recall cases that must fail, and check
the reserve and refund design the daemon now runs. Every model is judged the same way: its checker must pass on the design, and
each property must fail on a broken variant, so a property that cannot fail
does not count. All of these results hold within each document's stated model
and bounds, which that document lists. They do not prove the implementation
correct as a whole.
