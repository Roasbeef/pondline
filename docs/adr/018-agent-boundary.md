# ADR-018 — An agent holds a grant that names its contacts, and what it sends is limited or held for approval

**Status**: proposed (design; not implemented) · **Date**: 2026-12-24 · **Spec ref**: §7.2, §8.5, §9.1, §9.2, §9.3, §11.3

## Decision

The daemon enforces what a local agent may do with a relationship. Nothing
here changes the wire format, the crypto profile or the mailbox protocol; a
peer cannot tell whether the other side runs any of it.

### Agent grants

An operator mints a named **agent grant**: 32 random bytes written to a 0600
file, never printed. The store keeps the grant's identifier, its name, the
SHA-256 of its secret, its contacts (a list, or all of them), its
operations, an optional expiry and whether it was revoked.

- The operations a grant may carry are today's `Agent` scope: `contacts`,
  `send`, `receive`, `acknowledge`, `status` and `health`, plus a new
  `whoami` that answers the grant's own name and limits. An operator
  operation can never be granted.
- A contact outside the grant answers `not_found`, exactly as an unknown one
  does, for every operation. `contacts` lists only the grant's contacts, and
  an unfiltered `receive` reads only theirs. `acknowledge` and `status`
  resolve the message to its contact first and apply the same rule.
- `health` under a grant limited to some contacts omits `outbox_pending` and
  `incidents`, which count every contact's traffic.
- Every request already carries its credential, so revocation and expiry
  bind on the next request. A `receive` that is waiting checks its grant
  again before it answers.
- Idempotency keys (ADR-011) are scoped to the relationship *and* the grant.
  With a shared scope one agent could learn from a refusal that another had
  used a key.
- The audit log records which grant, or the operator, made each send.

`agent.cred` becomes a grant named `default` over all contacts, and can be
revoked. `operator.cred` is unchanged. There is still one agent principal
per daemon: grants are narrower keys to it, not identities, and no peer sees
them.

### The outbound policy

Each contact has an outbound policy, set only by the operator:

- an **allowance**: at most so many application messages and so many bytes
  (payload plus content type) in a sliding window;
- an optional list of permitted content types, matched exactly;
- a **mode**, `Direct` or `Approve`.

The rule is a pure function in `core` from the policy, the usage inside the
window, the request and the time to one of *admit*, *hold* or *refuse*, with
a typed reason. The engine reads the usage, asks the rule, and commits the
charge in the same transaction as the send or the held row. A check in the
local API would race: two connections could both read the last free slot.

- An idempotent retry is answered from its key before the policy is
  consulted, so it is never charged and never refused by a limit the first
  call passed.
- A held send is charged when it is submitted. Release does not charge
  again, and rejection does not refund, so an agent cannot use rejections to
  put unlimited text in front of the operator.
- Receipts and control messages are not charged. Refusing one would break
  delivery (ADR-006) without limiting what the agent says.
- The operator's own sends bypass the policy and are audited as the
  operator's.
- Usage recorded later than the clock now reads still counts. A clock that
  steps back must not free an allowance.

### Holding a send for approval

In `Approve` mode an admitted send is stored as a **pending send**: its
message identifier, contact, grant, content type, payload, reply target and
submission time. `send` answers with that identifier, as it does today.

**A pending send is never sealed.** The relationship is not touched until
the operator approves. Sealing advances the ratchet and fixes the message's
lifetime, so sealing early would leave a gap in the chain for every
rejection and let a slow approval spend the message's retention.

This needs one change in `core`: `seal_message` mints the message identifier
as it encrypts, and it must instead accept one minted at submission. The
envelope identifier is still drawn when sealing.

- **Approve** seals the send, writes its outbox row and audit entry, and
  removes the pending row in one transaction. A crash leaves the send
  pending or committed, never both. Approving it again answers the same
  identifier and sends nothing.
- **Reject** and **expire** remove the pending row and keep an audit entry
  with the plaintext and what became of it. No ciphertext ever exists.
- `status` gains `awaiting_approval`, `rejected` and `approval_expired`.
- Closing the contact rejects its pending sends. Changing the policy does
  not affect sends already pending: loosening it releases nothing.
- The pending list is bounded per contact, and a send past the bound is
  refused.

### Inbound refill

A contact's inbound budget may carry a **refill**: at the end of each period
the budget returns to a fixed number of messages, and held messages are
released oldest first as far as it reaches. Unused messages do not carry
over. `raise_budget` keeps working and adds to the current period only.

A refill resets `used` and `granted` together. Raising `granted` each period
would walk a long-lived contact into `max_budget_messages`. It is a pure
transition on the injected clock, applied before an arrival is counted and
from the engine's periodic work, so held messages are released without
waiting for new traffic. Without a refill the budget behaves as it does now.

### Defaults

| Contact | Mode | Allowance |
| --- | --- | --- |
| Paired from a published name's intro request (ADR-017) | `Approve` | the default below |
| Paired from a file, ticket or spoken code | `Direct` | the default below |
| Existing at the upgrade | `Direct` | unlimited, and shown as unlimited |

The numbers go in `core/limits`. They are starting guesses, not measured:

| Limit | Value | Reason |
| --- | --- | --- |
| Default allowance | 200 messages and 4 MiB in 24 hours | Leaves room for a working exchange and is far below an unattended bulk copy |
| Pending sends per contact | 64 | At most 4 MiB of payload, and about as long a list as a person will read |
| Approval expiry | 24 hours | The invitation window, so one daily check covers both |
| Grants per daemon | 64 | Every authentication compares against each one |

### The MCP adapter

`pondline mcp --credential-file FILE` is an MCP server on standard input and
output over the same local API socket. Its tools are the grant's operations
and nothing else. It calls `whoami` at start and refuses to run with the
operator credential. Received payloads are returned as data fields marked as
untrusted peer content, never as instructions or tool descriptions.

It holds no state and no protocol logic (§9.2). A message still reaches an
agent only when its host asks: the daemon starts no program and calls no
address because a message arrived (§9.3).

### Operator commands

Names are provisional until the commands are built:

```text
pondline agent create --name N [--contact C]... [--expires-in D] --out FILE
pondline agent list
pondline agent revoke --name N
pondline contact policy --contact C [--mode direct|approve] [--messages N]
                        [--bytes N] [--window D] [--content-type T]...
pondline contact budget --contact C --refill N --every D
pondline outbox list|show|approve|reject
```

`outbox show` escapes control characters, as `messages` does. What the
operator approves must be what is sent, so approval names one message and
there is no command to approve everything pending.

## Why

A pairing's inbound side is bounded: a message budget, a held queue, and a
rule that a message is only a request. Its outbound side is not.
`relationship.send` checks that the contact is active and that the content
type and payload fit. Any holder of `agent.cred` can therefore send any
amount to any active contact, 64 KiB at a time. The audit log records it
after the send has committed.

The design review of 2026-10-31 put the main risk there: text from a peer
steers the local agent into sending data out, over an encrypted, Tor-routed
channel that no data-loss tool can read. ADR-017 raises the stakes, because
a published name lets people the operator has never met ask to pair.

**What this does not do.** It bounds and exposes a leak; it does not prevent
one. An agent within its allowance can send a secret in a permitted content
type, and can signal through timing. The content-type list catches mistakes,
since the agent chooses the label. `Approve` is the only strong control, and
only as strong as the operator's reading. All of it assumes the agent cannot
read the state directory: an agent that can read `operator.cred` has already
left the sandbox (§9.3).

**Alternatives.**

- *Leave it to the agent host.* The host is what an injected prompt
  controls, or runs beside. The daemon sits outside the sandbox and sees
  every send.
- *Inspect payloads for secrets.* Pattern matching misses anything encoded
  and would invite trust it has not earned.
- *Seal at submission and hold the ciphertext.* It reuses the outbox, but
  each rejection leaves a skipped key at the peer, and lifetimes run while
  the operator sleeps.
- *One daemon per agent.* This works today and remains the stronger
  isolation. It costs a Tor client and a mailbox grant for each agent, and
  does nothing about what the agent sends.
- *Signed, delegable tokens such as macaroons.* The daemon that mints a
  grant is the only one that checks it, so a row in its store is simpler and
  can be revoked at once.
- *A fixed window instead of a sliding one.* An agent could spend two
  allowances back to back across the boundary.

## Consequences

- **Status.** Nothing here is implemented or tested. The claims about
  today's behaviour were read from the code at `0bd4466`.
- `sent_messages.state` has a `CHECK` list and `send_keys` a primary key
  that both change, so the daemon's migration rebuilds two tables. Shipped
  migrations stay as they are (ADR-007). Remembered keys move to the
  `default` grant.
- The refill changes the stored relationship, so the snapshot codec takes a
  new version and must still read the old one.
- The simulation's rule that `Ready` deliveries equal the budget's `used`
  holds only within one refill period and has to be restated.
- Pending payloads and rejected audit entries are plaintext at rest in the
  state directory, protected like the audit log, by file permissions only.
- An agent that treats every `send` as sent must learn the new states. The
  skill and the agent quick start change with the code.
- Usage rows are bounded by the allowance and pruned as the window moves.
  Pending sends are bounded by their limit and expiry.
- Spec amendments, when this is built: §7.2 (the new states), §8.5 (the
  idempotency key's scope), §9.1 (grants), §9.2 (the commands), §9.3 (the
  outbound policy) and §11.3 (the limits).
- **Build order**, each its own change: the outbound allowance, approval,
  grants, the refill, then the adapter. The swarm rarely sends a message
  today (`docs/next.md`), so its pairing prefix comes first; otherwise a
  green run says nothing about send limits.
- **Tests that must be able to fail.** Concurrent and retried sends across a
  crash never exceed the allowance. No outbox row exists for an unapproved
  send. A grant for one contact cannot see, read, acknowledge or send for
  another. Each needs a mutant that breaks it.
- Revisit if the default allowance proves wrong in use, if operators approve
  without reading, or if a daemon comes to host more than one principal.

## Open questions

- **Which MCP revisions the adapter speaks.** The 2026-07-28 revision
  [removes the `initialize` handshake](https://modelcontextprotocol.io/specification/2026-07-28/changelog),
  and hosts written for earlier ones still send it. Check the target hosts
  when the adapter is built.
- **Telling the operator that something is waiting.** `health` and `outbox
  list` show it. Whether the daemon should also raise a desktop notification
  is left until approval has been used.
