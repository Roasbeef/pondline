#!/usr/bin/env python3
"""Capture an RFC 9102 authentication chain from a live recursive resolver.

Usage:
    capture_chain.py --resolver 1.1.1.1 --out FILE --txt NAME
    capture_chain.py --resolver 1.1.1.1 --out FILE --zone ZONE

The first form captures the TXT RRset at NAME, then, zone by zone up to the
root, each zone's DNSKEY RRset and the DS RRset its parent signs for it, with
every covering RRSIG. The second form starts at ZONE's DNSKEY RRset and has
no leaf; it exists because no Ed25519-signed zone with a TXT record could be
found, and the verifier's `zone_keys` entry point authenticates a zone's keys
with no leaf.

This is the same procedure ADR-017 gives the daemon: DNS over TCP (RFC 7766)
with the DO bit set, one query per RRset, the answer section only. The output
is the AuthenticationChain of RFC 9102 section 2.3 (a bag of uncompressed
wire-format RRs, hex encoded), preceded by `#` header lines that record where
and when it was taken and the signature validity window, so that a test can
pin a clock inside it. The script needs only the Python standard library.
"""

import argparse
import datetime
import random
import socket
import struct
import sys

TYPE_DS, TYPE_RRSIG, TYPE_DNSKEY, TYPE_TXT = 43, 46, 48, 16
TYPE_CNAME, TYPE_DNAME = 5, 39
TYPE_NAMES = {1: "A", 16: "TXT", 43: "DS", 46: "RRSIG", 48: "DNSKEY"}


def encode_name(name):
    out = b""
    for label in [x for x in name.rstrip(".").split(".") if x]:
        raw = label.encode("ascii")
        assert 1 <= len(raw) <= 63
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def read_name(msg, pos):
    """Reads a possibly compressed name; returns (uncompressed wire, next)."""
    out, jumped, end = b"", False, 0
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | msg[pos + 1]
            if not jumped:
                end = pos + 2
            jumped, pos = True, pointer
        elif length == 0:
            out += b"\x00"
            return out, (end if jumped else pos + 1)
        else:
            out += msg[pos : pos + 1 + length]
            pos += 1 + length


def name_text(wire):
    labels, pos = [], 0
    while wire[pos]:
        labels.append(wire[pos + 1 : pos + 1 + wire[pos]].decode("ascii"))
        pos += 1 + wire[pos]
    return ".".join(labels).lower() + "." if labels else "."


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        piece = sock.recv(count - len(data))
        if not piece:
            raise IOError("connection closed")
        data += piece
    return data


def query(resolver, name, rtype):
    """One TCP query with DO set; returns the answer section's RRs."""
    ident = random.randrange(65536)
    header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack(">HH", rtype, 1)
    opt = b"\x00" + struct.pack(">HHIH", 41, 4096, 0x8000, 0)
    msg = header + question + opt
    with socket.create_connection((resolver, 53), timeout=10) as sock:
        sock.sendall(struct.pack(">H", len(msg)) + msg)
        size = struct.unpack(">H", recv_exact(sock, 2))[0]
        reply = recv_exact(sock, size)
    rid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", reply[:12])
    assert rid == ident and flags & 0x8000
    if flags & 0x0F != 0:
        raise SystemExit(f"rcode {flags & 0x0F} for {name} {rtype}")
    pos = 12
    for _ in range(qd):
        _, pos = read_name(reply, pos)
        pos += 4
    records = []
    for _ in range(an):
        owner, pos = read_name(reply, pos)
        t, c, ttl, rdlen = struct.unpack(">HHIH", reply[pos : pos + 10])
        pos += 10
        rdata = reply[pos : pos + rdlen]
        pos += rdlen
        records.append((owner, t, c, ttl, rdata))
    return records


def rr_wire(record):
    owner, t, c, ttl, rdata = record
    return owner + struct.pack(">HHIH", t, c, ttl, len(rdata)) + rdata


def rrsig_fields(rdata):
    covered, alg, labels, ottl, exp, inc, tag = struct.unpack(">HBBIIIH", rdata[:18])
    signer, _ = read_name(rdata, 18)
    return covered, alg, exp, inc, tag, signer


def fetch_set(resolver, name, rtype):
    """The RRset at NAME of RTYPE and its RRSIGs, or an exit."""
    target = encode_name(name).lower()
    answer = query(resolver, name, rtype)
    for owner, t, c, ttl, rdata in answer:
        if owner.lower() == target and t in (TYPE_CNAME, TYPE_DNAME):
            raise SystemExit(f"{name} is an alias; the verifier refuses aliases")
    keep = [r for r in answer if r[0].lower() == target and r[1] == rtype]
    sigs = [
        r
        for r in answer
        if r[0].lower() == target
        and r[1] == TYPE_RRSIG
        and struct.unpack(">H", r[4][:2])[0] == rtype
    ]
    if not keep or not sigs:
        raise SystemExit(f"no signed {TYPE_NAMES.get(rtype, rtype)} RRset at {name}")
    return keep, sigs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--resolver", required=True)
    ap.add_argument("--out", required=True)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--txt")
    group.add_argument("--zone")
    args = ap.parse_args()

    records, windows, algorithms = [], [], []

    def take(rrs, sigs):
        records.extend(rrs)
        records.extend(sigs)
        for sig in sigs:
            _, alg, exp, inc, _, _ = rrsig_fields(sig[4])
            windows.append((inc, exp))
            algorithms.append(alg)

    if args.txt:
        rrs, sigs = fetch_set(args.resolver, args.txt, TYPE_TXT)
        take(rrs, sigs)
        zone = name_text(rrsig_fields(sigs[0][4])[5])
    else:
        zone = args.zone.lower().rstrip(".") + "."
        zone = "." if zone == "." else zone

    zones = 0
    while True:
        zones += 1
        rrs, sigs = fetch_set(args.resolver, zone, TYPE_DNSKEY)
        take(rrs, sigs)
        if zone == ".":
            break
        rrs, sigs = fetch_set(args.resolver, zone, TYPE_DS)
        take(rrs, sigs)
        zone = name_text(rrsig_fields(sigs[0][4])[5])

    chain = b"".join(rr_wire(r) for r in records)
    now = datetime.datetime.now(datetime.timezone.utc)
    start = max(w[0] for w in windows)
    stop = min(w[1] for w in windows)

    def stamp(value):
        when = datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
        return f"{value} ({when:%Y-%m-%dT%H:%M:%SZ})"

    target = f"TXT {args.txt}" if args.txt else f"DNSKEY zone {args.zone}"
    lines = [
        "# Pondline DNSSEC fixture: an RFC 9102 AuthenticationChain, hex encoded.",
        f"# target: {target}",
        f"# resolver: {args.resolver} over TCP, DO bit set (RFC 7766)",
        f"# captured_unix: {int(now.timestamp())}",
        f"# captured: {now:%Y-%m-%dT%H:%M:%SZ}",
        f"# zones: {zones}",
        f"# bytes: {len(chain)}",
        f"# rrsig_algorithms: {sorted(set(algorithms))}",
        f"# latest_inception: {stamp(start)}",
        f"# earliest_expiration: {stamp(stop)}",
        "# command: capture_chain.py " + " ".join(sys.argv[1:]),
    ]
    hexed = chain.hex()
    body = [hexed[i : i + 96] for i in range(0, len(hexed), 96)]
    with open(args.out, "w") as handle:
        handle.write("\n".join(lines + body) + "\n")
    print(f"{args.out}: {len(chain)} bytes, {zones} zones, algorithms {sorted(set(algorithms))}")
    print(f"  window {stamp(start)} .. {stamp(stop)}")


main()
