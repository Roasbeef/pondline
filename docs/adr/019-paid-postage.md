# ADR-019 — A Lightning payment admits one intro request or leases mailbox capacity, and nothing else

**Status**: proposed (design; not implemented) · **Date**: 2026-12-24 · **Spec ref**: §3.2, §6.1, §6.2, §11.2, §11.3, Appendix A.1

ADR-017's section "Postage is an interface" asks for this record before any
paid method is built. Paid postage is optional on both sides: a mailbox or a
daemon needs a Lightning node only if its operator turns this on.

## Decision

Two things can be bought, both from the mailbox operator:

1. **One place in an intro queue**, for one exact request.
2. **A capacity lease**: a provisioning grant with an expiry.

Ordinary messages are never paid for one by one. A receiver's mailbox is
funded by whoever holds its grant, so a peer that replies pays nothing.

The protocol code comes from [Stoa](https://github.com/Roasbeef/stoa):
`bolt11`, `macaroon` and `l402` for the values, and its planned `stoa`
package for the client's payment states. Pondline supplies the node, the
database and the wire form.

### The binding is Pondline's own, and MPP is not offered

A credential travels in the mailbox protocol's TLV body, as raw macaroon
bytes and a 32-byte preimage. There is no HTTP 402 and no `Authorization`
header, and the mailbox still answers every protocol outcome with `200`. This
is **L402's token and proof in Pondline's binding**. It is not bLIP-26's HTTP
protocol, and a generic L402 client cannot use it.

MPP is left out of this version. Its core draft requires TLS, which an onion
service is not, and Stoa's `mpp` package does not exist yet. An offer of a
kind the requester doesn't know is skipped, so MPP can be added later.

The channel is a v3 onion service, which encrypts and authenticates to the
address the name record gave. Stoa today accepts only `VerifiedTls`. It needs
a second statement for an onion channel, made only by code that dialled or
hosts that address. The hop from the sidecar to the mailbox is loopback on
one host and is in the clear, as it is for capabilities today.

### Paying for an intro request

```text
Requester Q                         Intro mailbox M               M's node
GetIntroKey ----------------------->
  <---- offers: proof of work and/or L402 { network, price, challenge, difficulty }
IntroAppend(request, no valid postage) ->
  <---- BadAdmission: only the postage is missing
IntroInvoice(queue, SHA-256(request), work) ->
                                    check work and room
                                    ask for an invoice ---------->
                                    mint the token, store its record
  <---- IntroChallenge(token, invoice)
check both, reserve the money, commit
pay the invoice over Lightning, commit the preimage
IntroAppend(request, L402 { token, preimage }) ->
                                    judge and store in one transaction
  <---- Appended
```

**The offer** is kind 2: a version byte, a network byte, the price in
millisatoshis (8 bytes), and the challenge (32) and difficulty (1) for asking
for an invoice. That is 43 bytes of the 128 that `max_intro_offer_bytes`
allows. The mailbox operator sets the price for each queue. There is no
default price, and an unset price means no offer.

**`IntroInvoice` is a new operation, and it costs work.** Each one makes the
node store an invoice, so it can't be free (ADR-017). The work is ADR-017's
hashcash under its own label, `Pondline_IntroInvoicePow_v1`, so that it never
counts as an admission. It binds the queue and the request's digest. The
mailbox checks the work and that the queue has room *before* it asks the
node.

- The difficulty starts at 20 bits and rises by one each time the number of
  live unpaid challenges doubles past 64, up to `max_intro_pow_bits`. The
  mailbox accepts the current step or the one below, so an honest requester
  isn't refused because the step moved.
- At `max_unpaid_challenges` the answer is `Unavailable`.
- The node is called from the request's own process, with a deadline and a
  bound on concurrent calls. The coordinator, which holds the write lock,
  never waits for it.

**What a token binds.** The mailbox mints it with Stoa from the invoice its
node just made. The stored record's resource is the queue identifier and the
request's full digest, and its use policy is `SingleUse`. The token therefore
admits those exact bytes to that queue and is worthless for anything else. A
mailbox accepts it whatever the queue's price has become since, so a price
change strands nobody who has paid.

**Judging makes no network call.** A valid token and a preimage that hashes
to its payment hash are the proof. The checks keep ADR-017's order, and the
credential is still judged last. The use, the admission row and the envelope
are written in one transaction. A retry is answered from the envelope, the
tombstone or the admission row, before the credential is looked at. The
node may be down at this point.

**How long a payment is remembered.** The token expires
`intro_credential_seconds` after it is minted, which is longer than any
request's deadline. Its record and its use are deleted only after that, and
the deletion raises ADR-017's time floor in the same transaction. A clock set
back therefore cannot revive a spent token. A record whose invoice expired
unpaid can go sooner, once a background task has asked the node and the node
says it can no longer be paid. If the node can't say, the record stays.

**Credentials are secrets from the decoder on.** Kind 2 is now a known kind,
so its body is no longer dropped. It decodes straight into a `Secret`.

### Paid places are kept apart from proof-of-work places

Adding a paid method beside proof of work fixes nothing on its own: a sender
who fills the queue with cheap proofs also shuts out those who would pay.
When a queue offers L402, proof of work may take at most 20 of its 60 places
an hour and 64 of its 256 pending places. Paid requests may use any place. The
totals don't change, so payment still can't buy past ADR-017's limits.

Shutting out paying strangers then means buying the other 40 places every
hour, 960 payments a day. The operator chooses what that costs through the
price. A queue that offers only proof of work keeps all its places for it.

The room check now depends on the kind of admission. The daemon's first
append, which is meant to fail, must therefore carry the kind it intends to
use, or it would be told about the wrong pool.

### A payment that finds no place

The mailbox asks for no invoice while the paid places are full, but they can
fill while a payment is in flight. The append is then `QuotaExceeded`. The
credential is **not spent**, and the daemon presents it again until the
request's deadline. If no place opens by then, the fee is lost. There are no
refunds, as ADR-017 decided. The CLI says so before the first payment.

### The daemon's side: what may be spent, and exactly once

**Nothing is spent by default.** The operator turns L402 on and sets a
maximum for one request, a maximum for a rolling 24 hours that includes
routing fees, and a maximum routing fee. The operator also orders the
methods. If the first has no place, the daemon tries the next. All of this
is operator scope: no agent credential, and no grant under ADR-018, can cause
or raise a payment.

Before paying, the invoice must pass Stoa's rules: a valid signature, the
offer's network and exact price, the token's payment hash, an expiry with
time to spare, and a bounded CLTV delay.

**One request, one payment.** The commits come in this order:

1. The challenge and a reservation of the price plus the maximum fee.
2. *Then* the call to the node.
3. The preimage, before it is first sent to the mailbox.

A crash after step 1 looks the payment up by its hash. "Unknown" and "in
flight" keep the reservation and never lead to a second invoice. Only a node
that says the payment has failed for good releases the money and allows
another try, at most `max_intro_payments` times. A mailbox that refuses a
paid credential does not cause another payment. The operator sees a paid,
refused request with its amount.

This replaces one rule in `daemon/intro_sender`, which keeps an admission
only in memory. That is right for a proof and wrong for a payment.

### Capacity leases

A lease is an ordinary provisioning grant that was paid for and expires.
After the purchase nothing in the protocol is new: `CreateQueue`,
`CreateIntroQueue` and `OpenRendezvous` take the same capability.

| Operation | Authority | Purpose |
| --- | --- | --- |
| `GetTerms` | none | The plans for sale: identifier, queues, bytes per queue, days, network, price. Also a work challenge. |
| `CapacityInvoice` | work | A challenge for one plan and the SHA-256 of a provisioning capability that the buyer chose. |
| `RedeemCapacity` | L402 credential and that capability | Create the lease, or extend it. |

- **The token binds the plan's exact terms and the capability's hash.** A
  stolen credential can only pay for the buyer's own lease.
- **Redeeming is exactly once.** One transaction records the use, writes the
  lease and stores the resulting expiry. A repeat returns that stored expiry
  and does not extend again.
- **A renewal** is the same purchase for an existing lease. It extends from
  the later of now and the current expiry.
- **A sponsor gives capacity away as a `plg1` token** (ADR-015). A vendor can
  buy a one-queue lease and hand it to a customer, who then needs no wallet.
- A leased grant's allowance counts live queues, not every queue it ever
  made. Deleting one gives its place back.

**When a lease ends**, `Append`, `PutBlob` and creating anything are refused
with `QuotaExceeded`, which senders already retry. `Fetch`, `Ack`, `GetBlob`
and `DeleteQueue` work for a grace period of `message_retention_seconds`, the
longest that anything stored can live. Renewal in that time restores
everything. After it, the queues are deleted, **and contacts on them must
pair again**, because a relationship can't move to another mailbox. The
daemon warns from seven days before the end. It renews by itself only if the
operator set a budget for that.

Grants made by `pondline-mailbox grant` do not expire and are unchanged.

### The Lightning node

Both programs reach a node through a small typed interface in a new package,
`lightning`. The mailbox's half makes an invoice and looks one up. The
daemon's half pays an invoice and looks a payment up. Neither half has the
other's functions.

The first adapter is LND's REST API on loopback, over TLS pinned to the
node's own certificate. It was chosen because its calls fit
(`/v1/invoices`, `/v2/router/send`, `/v2/router/track`, read at
v0.22.0-beta) and because LND refuses to pay one payment hash twice while the
first attempt is in flight or has succeeded.

- Each program gets its own LND macaroon, limited to the calls it makes. It
  is read from a 0600 file and never from an argument.
- **The daemon's limits don't bind a stolen macaroon.** One that can pay can
  spend what the node holds. Operators should use a node or account that
  holds only what they are willing to lose, and the setup guide must say so.

### Every invoice is blinded

An ordinary invoice is signed by the node that will be paid, so it would tie
the mailbox's onion address to that node. **A mailbox therefore sells only
through blinded BOLT 11 invoices** (bLIP-39). They are signed with a throwaway
key and carry encrypted paths that start at another node, called the
introduction node.

- **There is no fallback to an ordinary invoice.** If the node finds no
  blinded path, `IntroInvoice` and `CapacityInvoice` answer `Unavailable`. The
  adapter always sets `is_blinded` on LND's `/v1/invoices`.
- **The mailbox checks each invoice before it sends it.** It must have at
  least one blinded path, no route hint and no named payee. No introduction
  node may be the mailbox's own node, and the signing key must not be that
  node's key either. Otherwise the invoice is discarded and logged as a fault.
- **At least two real hops come before the mailbox's node**
  (`min_blinded_hops`). LND's default is one, which makes the introduction
  node a direct channel peer of the node being hidden. The adapter sets this
  for each invoice and doesn't depend on `lnd.conf`.
- **The daemon refuses an invoice that isn't blinded**, before any money is
  reserved. A mailbox that leaks its own node by mistake is then noticed.
- **The payee key proves nothing**, because it is made for one invoice. The
  onion channel says who sent the invoice, and the daemon's Stoa policy must
  say that it relies on that alone.

The payer's node must support paying to blinded paths. The daemon checks
that when L402 is turned on, and not at the first payment.

### BOLT 12 is the successor, and waits for LND to pay offers

LND 0.22 can receive payments to a BOLT 12 offer but, by its own release
notes, has no BOLT 12 payer. So the first version uses blinded BOLT 11
invoices, which LND can both make and pay. BOLT 12 is then added as kind 3,
beside L402, because it removes the most awkward part of the design:

```text
once     M's node creates one blinded offer; M serves it with its terms
Q        asks M whether there is room, then pays the offer from its own node,
         with SHA-256(label || queue || request digest) as the payer note
M        hears of the settled payment from its node, and records the hash
         and the note
Q        IntroAppend(request, { payment hash, preimage })
```

- **No invoice is made through the mailbox.** `IntroInvoice`, its work, the
  token and the unpaid records all go. LND stores nothing when it answers an
  invoice request.
- **The payer note takes the token's place** in binding the payment to one
  request. LND reports at most 64 bytes of a note, exactly the length of a
  SHA-256 in hex. This is not L402, which is defined on BOLT 11 and a macaroon.
- **Judging still makes no network call.** A background task follows the
  node's settled invoices into the database. An append that arrives before its
  payment is recorded is refused without being spent, and is sent again.
- **Everything else stays**: the two pools, blinded paths of at least
  `min_blinded_hops`, single use, the daemon's budget, and the lease rules. A
  renewal fits it well, since the offer doesn't change.
- **It doesn't end flooding.** LND 0.22 answers ten invoice requests a second
  for the whole node, and one peer can use them all. The queue can also fill
  between Q's question and its payment, as it can now.
- LND derives BOLT 12 preimages from its node key, so the mailbox's macaroon
  must never carry `signer:generate`.

A blinded offer is unlikely to fit the 128 bytes of `max_intro_offer_bytes`,
so kind 3 will carry the price and the offer's hash, and the offer itself will
be fetched separately. **No limit in ADR-017 has to change for this.** It is
built when a released LND can pay an offer. A daemon on another node that
already can, such as Core Lightning, could come sooner, as a second adapter.

### Limits

These are starting values for `core/limits`. None is measured.

| Name | Value | Why |
| --- | --- | --- |
| `max_free_intro_appends_per_hour` | 20 | A third of the hourly places, when a queue also offers L402 |
| `max_free_pending_intro_requests` | 64 | A quarter of the pending places, likewise |
| `intro_invoice_pow_bits` | 20 | About a third of a second at ADR-017's measured three million hashes a second |
| `max_unpaid_challenges` | 10,000 | For the whole mailbox. At 28 bits and ten minutes each, holding it full takes about 4.5 billion hashes a second, which one modern GPU may reach (an estimate) |
| `postage_invoice_seconds` | 600 | Time for a person or a slow route, and it bounds how long an unpaid record lives |
| `intro_credential_seconds` | 90,000 | The 24-hour invitation window and an hour of clock difference |
| `capacity_credential_seconds` | 2,592,000 | Thirty days, so a payment stuck on its route for two weeks can still be redeemed |
| `max_intro_payments` | 3 | Attempts for one request, each only after the last failed for good |
| `min_blinded_hops` | 2 | Real hops before the mailbox's node. One would name a channel peer; each more costs fees and reliability |
| `max_postage_invoice_bytes` | 7,089 | Stoa's own limit on invoice text; a test must keep the two equal |

ADR-017 asked for its sizes to be checked. A macaroon is at most 4,096 bytes
in Stoa, so an L402 admission is under 4.2 KB, inside the 16,384 of
`max_intro_admission_bytes`. Neither limit has to change.

## Why

ADR-017's mailbox work found that proof of work prices nothing: about 80
seconds of one laptop core takes a name's whole hourly rate, and no
difficulty in the allowed range fixes it. It named a price in money as the
remedy. Separately, every mailbox account today is made by hand by an
operator, and nothing funds the storage.

**Alternatives.**

- *Standard L402 over HTTP headers.* Existing clients could then pay. But
  the client here is always a Pondline daemon, and it would put a second
  credential path beside the TLV body. Stoa also refuses headers without TLS.
- *MPP's charge method.* Its single-use rules fit an intro request better
  than L402's reusable token does. It needs TLS, two moving drafts and code
  that isn't written. Stoa's `SingleUse` gives the same property today.
- *Hold invoices settled by the mailbox.* The mailbox would accept the
  payment, reserve the place, and only then settle, so nobody pays for a full
  queue. This is not the design ADR-017 rejected, where the named party held
  the payment for a day. It adds a state in which the node and the database
  can disagree, for a case the two-pool rule should make rare. It is the
  first thing to try if lost fees turn out to matter.
- *A payment for each message.* Every send would wait for a payment and leave
  a payment record. A lease has neither cost.
- *BOLT 12 from the start.* It is the better fit, and no daemon with LND could
  pay. "BOLT 12 is the successor", above, says what waits and for what.
- *Ecash or other blinded tokens.* They are the real answer to payer privacy
  and add a mint, new cryptography and another party to trust. They would be
  another kind of offer.
- *Ordinary invoices from a separate node.* This needs no change to Stoa's
  parser. It leaves the operator's privacy to a warning in a guide, and one
  mistake can't be taken back.
- *An embedded Lightning node.* It would remove a dependency and make
  Pondline responsible for channel state, whose loss is loss of money.

## Security and privacy

**The mailbox can take the money and not deliver.** It can refuse a paid
append or delete a lease, and a preimage proves payment, not storage. The
loss is bounded by the operator's maximum. This is the trust §2.3 already
gives a mailbox, now with a price on it.

**Blinded invoices don't name the mailbox's node, but they narrow it down.**
Anyone who does the work can collect invoices. Each one shows its introduction
nodes, and the mailbox's node is a few hops from all of them. A
node with one or two channels has few possible paths, so many invoices, or
probing payments, may be enough to guess it. The introduction node and the
hops after it also carry the payment. An operator whose safety depends on the
onion's location should run a separate node that is itself only on Tor, or not
sell postage.

**What a payment says about the payer.** Blinding hides who is paid, not who
pays. ADR-017 left payer privacy open, and it is
**accepted here and not solved**:

- The mailbox sees that a request was paid, when, and the payment hash. It
  does not learn the payer's node from the payment, but a payer close to the
  mailbox's node is easier to guess.
- Every node on a payment's route sees the same payment hash, so two of them
  can link it, and can match its time to the append. A custodial wallet sees
  everything.
- Two intro requests from one daemon share no token, and the invoice's
  description is a fixed text that names neither the queue nor the name.
- A lease links its queues to each other and to its payments. Grants already
  link their queues today.

An operator who can't accept this leaves L402 off and uses proof of work.

**Postage is not identity or permission.** Whoever holds the preimage and the
token can use them, and the named party still decides (ADR-017).

**Asking for invoices can still be flooded.** The rising difficulty stops a
laptop, but probably not someone with a GPU. While that lasts, nobody can
start a new payment at that mailbox. Credentials already paid for still work,
and proof-of-work places are unaffected.

## Consequences

- **Status.** Nothing here is implemented or tested. The claims about the
  postage interface were read from the named endpoints branch at `0550c15`,
  and those about Stoa from its `main` at `ad37291`.
- **Stoa comes first.** `bolt11` must read bLIP-39's `b` field. It refuses
  these invoices today, because they have no payment secret. Its type should
  hold either a payment secret with route hints or blinded paths, never both
  or neither. Stoa also needs an onion channel, a token and preimage form
  that isn't a header, and the `stoa` package's spending policy and payment
  states, none of which exist. Its ADRs must accept them. Its `l402` design is
  itself still a proposal.
- ADR-017 needs an addendum when this is accepted: the two pools, kind 2, and
  that a known kind's body is kept as a `Secret`.
- Spec amendments: §3.2 (leases expire), §6.1 (the onion channel for
  credentials), §6.2 (four operations), §11.2 (what payment reveals), §11.3
  (the limits) and Appendix A.1.
- The mailbox needs a migration for prices, token records, uses and leases,
  and for a queue's grant, which `queues` does not store today. The daemon
  needs one for its payments and budget.
- The mailbox now holds token root keys. A copy of its database doesn't let
  anyone forge a paid credential without a preimage from the node.
- Revisit if fees are lost to full queues in practice, or if MPP gets a
  Lightning method that is stable off TLS. **Build kind 3 when a
  released LND can pay a BOLT 12 offer.** Whether kind 2 is then retired is
  decided at that point.

**Build order**, each its own change:

1. The changes to Stoa above, blinded invoices first. bLIP-39's own example is
   the first test vector.
2. The profile of the binding in the spec, with the new codecs in `core`.
3. The `lightning` package and its LND adapter. First, a spike on regtest that
   shows OTP's `ssl` can pin LND's certificate, what the narrowest macaroons
   are, what LND answers after a lost send, and that one LND node can pay
   another's blinded invoice before its paths expire.
4. The mailbox's side of intro postage, with the two pools.
5. The daemon's side, with its budget. *Exit:* a stranger pays and is
   delivered end to end on regtest, and `make check` still needs no node.
6. Capacity leases.
7. BOLT 12, once LND can pay an offer. Stoa has no BOLT 12 code yet.

**Tests that must be able to fail.** A crash at any commit never pays twice or
loses a preimage. Concurrent requests never exceed the budget. One token never
admits two requests or extends a lease twice, across a clock set back. Cheap
proofs never take a paid place. An invoice that names the mailbox's node is
never sent. No credential, preimage or node macaroon
reaches a log. Each needs a mutant that breaks it. The payment and redemption
order should also get a TLA+ model, as intro admission did.

## Open questions

- **Who sets a queue's price.** The mailbox operator does here, and keeps the
  fee. A named party that wants a dearer or cheaper queue has to ask. Letting
  the queue's owner choose within the operator's range is a small addition.
- **The share kept for proof of work.** A third is a guess. An operator who
  wants no free requests can offer L402 alone.
- **Offering L402 by default.** Once built, should `pondline-mailbox serve`
  suggest a price when a node is configured, or stay silent?
