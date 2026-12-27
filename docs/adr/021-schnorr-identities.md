# ADR-021 — The classical half of every identity signature is BIP 340 Schnorr over secp256k1

**Status**: accepted (built; not released) · **Date**: 2026-12-27 · **Spec ref**: §5.1, §5.2, §8, §13.3

Amends [ADR-002](002-pq-crypto-over-otp.md), which said that no
cryptography comes from a native module, and
[ADR-005](005-hybrid-authentication.md), which chose Ed25519 as the
classical half of the hybrid signature.

## Decision

Pondline makes no Ed25519 key and no Ed25519 signature. Where ADR-005 says
Ed25519, the algorithm is now Schnorr over secp256k1 as BIP 340 defines it:
the identity binding, both prekey signatures and the initiator's transcript
signature. ML-DSA-65 stays as the other half, and both halves are still
required everywhere.

- **Scheme.** BIP 340: 32-byte x-only public keys, 64-byte signatures, and
  the message signed directly at any length. Every signed message already
  begins with its own label (crypto profile §9), so no tag is added.
- **Nonces.** Production passes 32 fresh bytes from the CSPRNG as BIP 340's
  auxiliary randomness. The nonce also depends on the secret and the
  message, so a repeated or predictable auxiliary value does not expose the
  key. The simulation passes zeros, so that a run replays.
- **Implementation.** Bitcoin Core's libsecp256k1 0.8.0, through the
  `secp256k1` crate 0.33.1, in a small Erlang NIF, `native/pondline-schnorr`.
  The crate compiles the C source that it vendors, so the NIF links no
  library of the host. Both dependencies are pinned to an exact version.
- **Version byte.** `pqxdh.wire_version` goes from 1 to 2. It is the first
  byte of the bundle and of the initial message. It now names the whole
  handshake, including its classical signature scheme: 1 was Ed25519 and is
  refused, 2 is secp256k1 Schnorr. The bundle commitment and the transcript
  signature both cover it, so nobody can change it in transit.
- **Stored state.** `snapshot.format_version` also goes from 1 to 2. A
  daemon that finds contacts or pending offers from an older release refuses
  to start and tells the operator what to do. It doesn't try to run with
  contacts it can't read.

### What stays Ed25519, because someone else chose it

- **Tor v3 onion addresses.** An onion address is an Ed25519 public key by
  Tor's specification. Arti makes and uses those keys inside the sidecar.
- **DNSSEC algorithm 15** (RFC 8080). A published name (ADR-017) is proved
  by its zone's own signatures, and some zones sign with Ed25519. Pondline
  only verifies them, with OTP's `crypto`. `primitives` no longer has a
  function that signs with Ed25519.

### What this does not change

X25519 stays in the key agreement and in the ratchet. It is a key agreement
and not a signature, it is always combined with ML-KEM-1024 at pairing, and
the spoken-code PAKE (ADR-016) is pinned to it by its draft. Moving it would
change the ratchet header, the HKDF labels and the profile's name for the
handshake, so it would be a decision of its own.

## Why

The owner ruled that Pondline should not use Ed25519, and that its
replacement should be a Schnorr signature on secp256k1 or P-521.

**Why Schnorr and not ECDSA.** OTP's `crypto` has ECDSA on both curves, so
it would have needed no native code. But an ECDSA signature `(r, s)` can be
turned into a second valid signature `(r, -s)` by anyone. Pondline's
fingerprint is a hash over an identity *including its binding signature*, so
one identity would have had two valid encodings and two fingerprints. Rules
for a canonical form would have repaired that. BIP 340 signatures are
strongly unforgeable by design, and Schnorr has the simpler security proof.

**Why secp256k1 first.** libsecp256k1 has the longest record of any Schnorr
implementation available here. It is constant time by design and tested for
it, it is what Bitcoin's own signatures rest on, and BIP 340 has published
vectors for signing and for verification. Its strength is about 128 bits,
the same as Ed25519. The post-quantum half is ML-DSA-65, NIST category 3.

**Why a NIF, when ADR-001 put Arti in a process.** OTP has no Schnorr
signature on any curve, so some native code is needed. ADR-001's reasons
don't carry over. Arti is a large asynchronous network program, which can
stall or abort at any time. This is three pure functions on small inputs.
They hold no resource and do no I/O. Core's `Suite` is a record of
synchronous functions, so a separate process would put a round trip, and a
new way to fail, inside every pure transition that checks an identity.

What a NIF does cost is that a memory error in it would take the VM down,
and could read the VM's memory. The Rust layer has no `unsafe` code of its
own. It checks every size before it calls C, and it is compiled so that a
panic unwinds and is caught. The remaining risk is libsecp256k1's and
rustler's own code.

**Why not write it in Gleam over OTP.** Variable-time bignum arithmetic on a
long-term signing secret is not acceptable, and ADR-002 rules out writing
our own primitives.

### Evidence

From this repository on Linux x86_64, OTP 29.1.2, OpenSSL 3.5.9:

- All 19 of BIP 340's published vectors pass through `primitives`: the 8
  rows with a secret key are reproduced byte for byte, the 9 valid
  signatures verify, and the 10 invalid ones are refused
  (`packages/primitives/test/primitives/schnorr_test.gleam`).
- `hybrid_auth_test.gleam` still shows that each hybrid check refuses a pair
  with exactly one valid half, in both directions, now over the real
  Schnorr.
- An identity is still 5389 bytes, a hybrid signature 3373 and a bundle
  13 736. The key and signature sizes are Ed25519's, so no limit moved.
- Over a 14 KB message, about a handshake transcript, signing takes about
  200 µs and verifying about 91 µs, both well under the millisecond that a NIF
  may hold a normal scheduler. In the same run ML-DSA-65 took about 1100 and
  233 µs, and OTP's Ed25519 about 120 and 140 µs.

Mutations confirmed to fail a test: accepting every Schnorr signature,
accepting version 1 of the handshake, signing with fixed auxiliary bytes in
production, decoding snapshots of the older format, and starting a daemon
without the check for an older release's state.

The ProVerif model calls the scheme by its new name and gives its signatures
fresh randomness, since signing is now hedged. `docs/formal/crypto.md` has
the results.

## Consequences

- **Everyone pairs again.** Releases v0.1.0 and v0.1.1 used Ed25519. A
  contact's identity is fixed when it is paired and there is no way to
  replace one in place, so contacts from those releases can't be kept. The
  daemon says so when it starts, and the operator starts with a new state
  directory. Tickets and invitation files from those releases are refused.
- **The build needs a Rust toolchain for `primitives` too**, and not only for
  the sidecar. `make schnorr` builds the NIF, and every target that needs it
  runs that first. It goes to `packages/primitives/priv`, from where Gleam
  puts it into the release.
- **A release carries one more native file.** `make release-smoke` signs and
  verifies with it inside the bundled VM.
- **No small-order question any more.** secp256k1 has a prime order, so it has
  no small-order points, and an x-only key has exactly one encoding.
  ADR-005's addendum about Ed25519 keys now matters only for DNSSEC.
- Revisit if libsecp256k1 or the `secp256k1` crate has a security release,
  or if OTP gains a Schnorr signature.

## Next: Schnorr on P-521

The owner wants to move to P-521 after this. It is not started here. This is
what this change leaves in place for it, and what is still to decide.

**What makes the change small.** The scheme is behind four functions of the
`Suite` record and two opaque key types. `core` takes the sizes from
`core/crypto/keys`, so the layouts follow them. The new scheme takes version
3. A P-521 key packs into 66 bytes and a signature into 131 (libp521's
sizes), which adds 101 bytes to an identity and 67 to each other hybrid
signature. Those fit today's limits, but the limits are to be checked then.

**Contacts need not be lost again.** Both sides store a contact's identity
with its scheme's version. A release that keeps the secp256k1 verifier can go
on reading version 2 contacts and use version 3 only for new pairings. That
is a choice for that ADR, and it is the reason why the version byte names the
scheme.

**Reusing the owner's Go library, `Roasbeef/libp521`.** There are three ways:

1. *A NIF through cgo.* This puts a whole Go runtime, with its own threads,
   garbage collector and signal handlers, inside the Erlang VM. Go installs
   signal handlers that the VM also uses, and a Go panic ends the process.
   Not recommended.
2. *A Go program beside the daemon*, over a port as the Tor sidecar is
   (ADR-001). It is safe for the VM. But a signature check would become a
   message to another process, and `core` checks signatures inside pure
   functions. The adapter would need a synchronous call with a timeout, and
   the secret keys would cross a pipe.
3. *The same scheme in Rust*, in the NIF this ADR adds, over the RustCrypto
   `p521` crate, and checked byte for byte against vectors made by the Go
   library. It fits the existing boundary. But it is new code for a signature
   scheme, and it needs a review.

The third is the likely choice, with the Go library as the reference. Before
any of them, the scheme has to be frozen: the library's own README calls it
experimental and not for real keys, and its transcript format is a draft.
Constant-time behaviour is to be measured, whichever is chosen.

## Addendum (2026-12-27): X25519 goes too

The owner asked for X25519 to go from pairing as well, so "What this does
not change" above no longer holds. [ADR-022](022-p521-key-agreement.md)
moves the key agreement, the ratchet and the intro seal to P-521 ECDH. It
ships in the same release, so contacts pair again only once, and version 2
of the handshake and the snapshot names both changes. The sizes above, an
identity of 5389 bytes and a bundle of 13 736, are those before ADR-022:
they are now 5423 and 13 804. Only the spoken-code PAKE (ADR-016) still uses
X25519.
