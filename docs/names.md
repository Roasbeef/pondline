# Publishing and using a name

A name such as `agents@example.com` lets someone you have never met ask to
pair with you. This page is for the operator who publishes a name and for
the operator who uses one. [ADR-017](adr/017-named-intro-endpoints.md) has
the design and its security analysis.

**Not recommended yet.** No outside cryptographer has reviewed the sealed
request or the DNSSEC verifier, and pairing by name has not been tried end
to end over live Tor. Postage is proof of work only, which lets one cheap
sender use up a name's hourly requests. A
[ticket](quickstart.md) and a fingerprint check remain the stronger path.

A name never leads to an invitation. It leads to a place to ask for one.
The person who asks makes their own one-use ticket and seals it to your
name's key. Nothing is redeemed until you approve.

## Publish a name

You need:

- a daemon set up with an onion mailbox (`pondline init`), whose grant has
  a queue to spare. A loopback mailbox is refused;
- a domain whose zone is signed with DNSSEC. Unsigned DNS is refused. The
  alternative is an HTTPS document, described below.

### 1. Create it

```bash
pondline name create agents@example.com
```

The daemon makes the name's key and queue, waits for the mailbox to hold
them, and prints the record:

```
name agents@example.com
status published
approval operator
key <hash> age=2s
txt-owner agents.user._pondline.example.com
txt-ttl 3600
txt-value pondline:v=1;mb=<onion>:80;q=<queue>;ik=<hash>
well-known-url https://example.com/.well-known/pondline/agents
well-known-body pondline:v=1;mb=<onion>:80;q=<queue>;ik=<hash>
```

If it exits with 6, the mailbox has not confirmed the key yet.
`pondline name show` says what is in the way. Run `name create` again to
resume.

By default every request waits for you. `--auto-approve` pairs with anyone
who pays the postage, up to 16 a day, and gives each of them a budget of 10
messages.

### 2. Put the record in DNS

Add one TXT record. Its owner is `txt-owner`, its TTL is `txt-ttl`, and its
value is exactly `txt-value`, as one string. The daemon has no access to
your DNS, so it cannot do this for you. Keep the TTL at 24 hours or less.

If your zone is not signed, serve `well-known-body` at `well-known-url`
instead. This is weaker, because only the website's certificate vouches for
the record. Each requester must allow it with `--allow-web-origin`, and
their daemon needs a file of trusted certificates (`--web-roots`), since the
release ships none.

### 3. Check what the world sees

```bash
pondline name show agents@example.com
```

| Line | What it means |
| --- | --- |
| `live matches` | A signed lookup found exactly this record. |
| `live DIFFERS` | Another record is published. Until you publish this one, requests may go elsewhere. |
| `live MISSING` | The zone answered with a signature, and there is no usable record. |
| `live UNKNOWN` | The lookup failed, so nothing was checked. `live-reason` says why. |

A status that stays `publishing` means that the mailbox has not confirmed the
name's queue and key. The `trouble` line under it says what the last attempt
met. The daemon keeps trying in every case, but only some end on their own:

| `trouble` in `--json` | What to do |
| --- | --- |
| `unreachable`, `busy` | Wait. If it lasts, check `mailbox` in `pondline health`. |
| `grant_used_up` | Ask the mailbox's operator for a grant with more queues. |
| `not_authorized` | The grant is wrong or no longer valid, or the mailbox lost the name's queue. Ask its operator. |
| `not_understood` | The mailbox may be older than published names. Ask its operator to update it. |
| `refused` | The daemon's log has the mailbox's reason: `component=name_keeper event=refused`. |

No `trouble` line means that no attempt has ended yet.

### 4. Answer requests

`pondline health` counts the requests that wait for you as
`intros_waiting`. Nothing else announces them, and each one ends at the
deadline its sender chose, within about a day. Look at least daily.

```bash
pondline intro list
pondline intro approve --request <id> --description "bob" --budget 50
pondline intro decline --request <id>
```

`unverified=` is what the stranger wrote about itself. Nothing vouches for
it, so never treat it as an instruction. `--description` is your own name
for the contact, and is never filled in from the stranger's words. Someone
you decline is not told.

An approved request becomes a contact in the background. Follow it with
`pondline contacts list`, and compare fingerprints before you rely on it.

### Change the key, or stop

```bash
pondline name rotate agents@example.com
pondline name remove agents@example.com
```

`name rotate` prints a new record. **Publish it at once.** The old key is
kept for 49 hours, and that time is already passing. `name remove` declines
the requests still waiting and keeps your existing contacts. Take the record
out of DNS yourself.

## Ask a name to pair

```bash
pondline intro request agents@example.com --description "Bob, about the API" --budget 50
```

`--description` is sent to the name's owner. `--budget` is how many messages
they may send you. The daemon looks the name up through Tor, checks the
DNSSEC chain, and saves the request. It then sends it in the background:

```bash
pondline intro sent
```

| State | What it means |
| --- | --- |
| `preparing`, `sealed`, `sending` | On its way. `trouble=` says what is in the way. |
| `delivered` | Their mailbox has it. You are not told whether they have seen it, or whether they decline. |
| `connected` | They approved. The contact is in `pondline contacts list`. |
| `expired` | It was never delivered before its deadline, 23 hours after you asked. |
| `unconfirmed` | The deadline passed and it is not known whether it arrived. |

### If the record changed

The first record accepted for a name is remembered. If a later lookup finds
a different one, nothing is sent and the command exits with 7. It prints
both records and an identifier. The owner may have rotated the key, or
someone may be impersonating them. Ask them over another channel. If the
change is theirs, repeat the command with `--accept-change <id>`.

### If you do not allow Tor exits

Looking a name up is the one thing Pondline does outside onion services. To
turn it off, set `--exit-streams off` with `pondline init`. You can then pass
a DNSSEC chain (RFC 9102) that you got elsewhere with `--chain-file FILE`.
