#!/usr/bin/env python3
"""The DNSSEC chain that release-smoke.sh expects a release to refuse.

    python3 -I scripts/smoke/untrusted_chain.py \
      > scripts/smoke/untrusted.chain

The chain is correct in every way but one: its root is not the real root.
Anyone can make a chain like this, so a release that accepts it would let
anyone forge any name. `untrusted_chain_test.gleam` in core checks both
halves of that. The chain verifies against its own root, and against the
release's anchors it fails only because of the root.

This script shares no code with Pondline. The Ed25519 keys come from fixed
labels, so running it again gives the same file. They are public, fake
keys and protect nothing.

The signatures are valid from 2026-01-01 to 2056-01-01, so that the chain
does not start failing because of its dates. RFC 4034 compares dates
modulo 2^32, and so a window must be shorter than 68 years.

The output is the records' raw bytes in RFC 9102's order, without its
two-byte lifetime. That is what `--chain-file` reads, so the smoke test
needs no tool to decode it.
"""

import base64
import hashlib
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

INCEPTION = 1767225600
EXPIRATION = 2713910400
TTL = 3600

TXT, DS, RRSIG, DNSKEY = 16, 43, 46, 48
ED25519, SHA256 = 15, 2
KEY_FLAGS = 257

ZONES = [".", "com.", "example.com."]
OWNER = "smoke.user._pondline.example.com."


def wire_name(name):
    labels = [label for label in name.split(".") if label]
    return b"".join(bytes([len(l)]) + l.encode() for l in labels) + b"\0"


def onion():
    """A v3 onion address with a real checksum, over a fake key."""
    key = hashlib.sha256(b"pondline smoke onion").digest()
    check = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    label = base64.b32encode(key + check + b"\x03").decode().lower()
    return label + ".onion"


def secret(zone):
    seed = hashlib.sha256(b"pondline smoke zone " + zone.encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def dnskey(zone):
    public = secret(zone).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return struct.pack("!HBB", KEY_FLAGS, 3, ED25519) + public


def key_tag(rdata):
    """RFC 4034, appendix B."""
    total = sum(b if i & 1 else b << 8 for i, b in enumerate(rdata))
    return (total + (total >> 16)) & 0xFFFF


def ds(zone):
    rdata = dnskey(zone)
    digest = hashlib.sha256(wire_name(zone) + rdata).digest()
    return struct.pack("!HBB", key_tag(rdata), ED25519, SHA256) + digest


def record(owner, rtype, rdata):
    return (wire_name(owner)
            + struct.pack("!HHIH", rtype, 1, TTL, len(rdata)) + rdata)


def signed(signer, owner, rtype, rdata):
    """One record and its RRSIG (RFC 4034, section 3.1.8.1)."""
    labels = len([label for label in owner.split(".") if label])
    fields = struct.pack(
        "!HBBIIIH", rtype, ED25519, labels, TTL, EXPIRATION, INCEPTION,
        key_tag(dnskey(signer))) + wire_name(signer)
    covered = record(owner, rtype, rdata)
    signature = secret(signer).sign(fields + covered)
    return covered + record(owner, RRSIG, fields + signature)


def chain():
    line = "pondline:v=1;mb=%s:9000;q=%s;ik=%s" % (
        onion(),
        hashlib.sha256(b"pondline smoke queue").digest()[:16].hex(),
        hashlib.sha256(b"pondline smoke intro key").hexdigest(),
    )
    text = bytes([len(line)]) + line.encode()

    parts = [signed(ZONES[-1], OWNER, TXT, text)]
    for parent, zone in reversed(list(zip(ZONES, ZONES[1:]))):
        parts.append(signed(zone, zone, DNSKEY, dnskey(zone)))
        parts.append(signed(parent, zone, DS, ds(zone)))
    parts.append(signed(".", ".", DNSKEY, dnskey(".")))
    return b"".join(parts)


if __name__ == "__main__":
    sys.stdout.buffer.write(chain())
