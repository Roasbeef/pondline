# ADR-022 — Pairwise key agreement is P-521 ECDH, beside ML-KEM-1024

**Status**: accepted (built; not released) · **Date**: 2026-12-27 · **Spec ref**: §5.1, §5.2, §8

Amends [ADR-005](005-hybrid-authentication.md), which kept X25519 as the
key agreement, [ADR-017](017-named-intro-endpoints.md), whose intro key and
seal use X25519, and [ADR-021](021-schnorr-identities.md), which said that
X25519 stays.

## Decision

Pondline's pairwise key agreement is ECDH over NIST P-521 (SP 800-56A, the
x coordinate of the shared point), and no longer X25519. ML-KEM-1024 stays
beside it in every place it was. It covers:

- the agreement key of every identity, the signed prekey and the joiner's
  ephemeral key, so DH1, DH2 and DH3 of the handshake;
- every Double Ratchet key, so every DH ratchet step;
- the intro key of a published name and the ephemeral key of an intro
  request (crypto profile §13).

The details:

- **Implementation.** OTP's `crypto` (`secp521r1`) over OpenSSL, as every
  other primitive except Schnorr. No native code is added.
- **Encoding.** A public key is packed into 66 bytes as libp521 and the
  encrypted rooms (ADR-020, still in review) pack theirs:
  the parity of y in the top bit, six zero bits, then the 521 bits of x,
  big-endian. A secret key is the 66-byte scalar. The shared secret is the
  66-byte x coordinate. `primitives_ffi` translates to and from SEC1, which
  is what OTP speaks, so nothing above it sees another form.
- **One encoding per key.** A key with a spare bit set is refused, and
  OpenSSL refuses an x at or above the field prime, so every point has one
  packed form.
- **Points off the curve.** P-521 has a prime order, so it has no
  small-order points, but not every x is on the curve. `core` checks the
  size of a key alone. The agreement refuses an x that is not on the curve,
  and that is the one use a public key has. The Wycheproof twist points are
  refused through `primitives` (`wycheproof_ecdh_p521_test.gleam`).
- **Labels.** The handshake's HKDF `info` becomes
  `Pondline_PQXDH_P-521_SHA-256_ML-KEM-1024_v1`.
- **Versions.** `pqxdh.wire_version` stays 2 and `snapshot.format_version`
  stays 2. Both were raised by ADR-021 and neither has been released, so
  version 2 now means secp256k1 Schnorr *and* P-521. The ratchet state goes
  from version 1 to 2, because its layout changed. The intro key document
  and the intro request keep version 1: no release has ever made one.

### What still uses X25519

Only the spoken-code PAKE (ADR-016). Its configuration,
`cpaceoquake-x25519-mlbuaskem1024` of `draft-vos-cfrg-pqpake-03`, names
X25519. That is what its published vectors and its Kemeleon encodings are
for. Its keys live only for the one exchange, and the exchange holds unless
both X25519 and ML-KEM-1024 fall. Moving it would be a different PAKE
configuration, with no published vectors, so it is left as it is.

## Why

The owner asked for X25519 to go from pairing too, after Ed25519.

**Why P-521 and not secp256k1.** Both curves are in OTP's `crypto`, so
neither needs native code.

- The encrypted rooms already agree on P-521 (ADR-020), so Pondline uses
  one curve for every key agreement.
- The owner wants the signatures on P-521 next (ADR-021, "Next"). Then an
  identity would use one curve for all its classical keys.
- Its strength, about 2^256 classically, is close to ML-KEM-1024's category
  5, which it sits beside. secp256k1's is about 2^128, the same as X25519's.

**What it costs.**

- *Bytes.* Each public key grows from 32 to 66 bytes. That adds 34 bytes
  to an identity (5389 to 5423), 68 to a bundle (13 736 to 13 804) and 68
  to an initial message's fixed part (10 395 to 10 463). A ratchet header
  goes from 40 to 74 bytes, so every message carries 34 bytes more. The
  intro key goes from 1601 to 1635 bytes and the request from 2169 to 2203.
  No limit had to move, and the padded initial frame is still 16 KiB.
- *Time.* On this machine one agreement or key generation takes about
  1.7 ms with the release builder's OpenSSL as it was built, against
  0.04 ms for X25519. OpenSSL has a faster constant-time P-521 for 64-bit
  compilers that it does not build unless asked. With
  `enable-ec_nistp_64_gcc_128` the same OpenSSL 3.5.9 takes 0.28 ms
  (`openssl speed ecdhp521`), so this change turns it on in
  `docker/release-builder.Dockerfile`. A pairing does about ten P-521
  operations, and a ratchet step two or three. The macOS release uses
  Homebrew's OpenSSL, which was not measured here.

**Why the packed form and not SEC1's 67 bytes.** It is libp521's and the
rooms' form, so one key format serves the whole project. It is a byte
shorter, and the rules above give each point one encoding.

**A negated key agrees alike.** Since the secret is x alone, a key and its
negation, which differ only in the parity bit, give the same secret. So the
protocols must authenticate the keys they used, and not only the secret.
They do. The handshake's transcript signature covers EK and both
identities, and the SPK is signed. A ratchet header is part of the AEAD's
associated data, so a header whose key has its parity flipped is refused
(`a_header_key_with_its_parity_flipped_is_refused_test`). The intro seal
puts E into its key schedule and its associated data.

### Evidence

From this repository on Linux x86_64, OTP 29.1.2, OpenSSL 3.5.9:

- Wycheproof `ecdh_secp521r1_ecpoint_test.json` at the commit the other
  vectors come from: 163 cases agree, the one compressed case included,
  and the 11 compressed points off the curve are refused. The 530 cases of
  one category, doubling edge cases, are cut to 60, so 191 cases are held.
  RFC 5903 §8.3's two keys and shared secret match, and the packed parity of
  two keys matches values that pyca/cryptography computed.
- The intro seal vectors are made again by `scripts/vectors/intro_seal.py`,
  now with pyca/cryptography's P-521. Two new refusals flip the parity bit
  and a spare bit of the ephemeral key.
- The handshake's known answer is computed again with Python's `hmac` for
  66-byte agreements.
- Mutations that fail a test: the wrong parity in the packed key, a spare
  bit accepted, E left out of the intro seal's schedule, the old HKDF
  label, and a version 1 ratchet state accepted.
- The ProVerif models treat a key agreement as a symbol, so changing the
  curve changes no generated clause. Only the names of the curve and the
  label changed in them.

## Consequences

- **Contacts pair again, once.** This ships in the release that brings
  ADR-021, which already makes every contact pair again, so nobody pairs
  twice. A daemon that finds the state of v0.1.x refuses to start, as
  ADR-021 says.
- **Names published by a build from `main` before this change must be
  made again.** Their intro key has the old length. Requesters refuse that
  document, and the daemon cannot read the key it stored.
- **Every message is 34 bytes longer**, and each key agreement is slower,
  as measured above.
- **There is still no post-quantum ratchet.** Each step after the handshake
  is classical P-521, as it was classical X25519 before.
- Revisit if OTP or OpenSSL changes how it treats P-521 points, or if the
  owner wants the spoken-code PAKE on P-521 too, which would need a PAKE
  configuration with vectors.
