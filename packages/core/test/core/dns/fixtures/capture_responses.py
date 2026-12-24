#!/usr/bin/env python3
"""Record the DNS exchanges that build an RFC 9102 chain, as raw messages.

Usage:
    capture_responses.py --resolver 1.1.1.1 --out FILE --txt NAME
    capture_responses.py --resolver 1.1.1.1 --out FILE --zone ZONE

`core/dnssec`'s `capture_chain.py` records the finished chain, uncompressed.
The resolver client needs the step before that: the responses exactly as a
real resolver sent them, compression included. This script asks the
questions the client asks, in the same order and with the same bytes, over
one TCP connection (RFC 7766), and writes every query and response message
without its two-byte length prefix.

With --zone the first question is the zone's DNSKEY RRset and no TXT RRset
is asked for, for the Ed25519 zone that has none. Transaction ids count up
from 0x0101 so that a test can replay them. That would be a poor choice for
a client whose answers could be spoofed off-path; here it is only a
recording.

The output is text. Lines that start with `#` say where and when it was
taken and the window in which every recorded signature is valid. Each
exchange is then three lines: `@ TYPE NAME`, `> ` and the query in hex, and
`< ` and the response in hex. Standard library only.
"""

import argparse
import datetime
import socket
import struct

TYPES = {"TXT": 16, "DS": 43, "RRSIG": 46, "DNSKEY": 48}
MAX_MESSAGE = 16384


def encode_name(name):
    out = b""
    for label in [x for x in name.rstrip(".").split(".") if x]:
        out += bytes([len(label)]) + label.encode("ascii")
    return out + b"\x00"


def read_name(msg, pos):
    """Reads a possibly compressed name; returns (text, next offset)."""
    labels, end, hops = [], None, 0
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:
            hops += 1
            assert hops < 128
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
        elif length == 0:
            text = ".".join(labels).lower() + "."
            return text, (pos + 1 if end is None else end)
        else:
            labels.append(msg[pos + 1 : pos + 1 + length].decode("ascii"))
            pos += 1 + length


def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        piece = sock.recv(count - len(data))
        if not piece:
            raise SystemExit("the resolver closed the connection")
        data += piece
    return data


def query_bytes(name, rtype, ident):
    """RD set, one question, and an OPT record: DO set, size MAX_MESSAGE."""
    header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    question = encode_name(name) + struct.pack(">HH", rtype, 1)
    opt = b"\x00" + struct.pack(">HHIH", 41, MAX_MESSAGE, 0x8000, 0)
    return header + question + opt


def signatures(reply, covered):
    """(signer, inception, expiration) of every RRSIG over `covered`."""
    _, flags, questions, answers, _, _ = struct.unpack(">HHHHHH", reply[:12])
    assert flags & 0x8000 and flags & 0x020F == 0, hex(flags)
    pos, found = 12, []
    for _ in range(questions):
        _, pos = read_name(reply, pos)
        pos += 4
    for _ in range(answers):
        _, pos = read_name(reply, pos)
        rtype, _, _, length = struct.unpack(">HHIH", reply[pos : pos + 10])
        pos += 10
        if rtype == TYPES["RRSIG"]:
            kind = struct.unpack(">H", reply[pos : pos + 2])[0]
            if kind == covered:
                expiration, inception = struct.unpack(">II", reply[pos + 8 : pos + 16])
                signer, _ = read_name(reply, pos + 18)
                found.append((signer, inception, expiration))
        pos += length
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--resolver", required=True)
    ap.add_argument("--out", required=True)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--txt")
    group.add_argument("--zone")
    args = ap.parse_args()

    exchanges, windows = [], []
    started = datetime.datetime.now(datetime.timezone.utc)
    sock = socket.create_connection((args.resolver, 53), timeout=10)

    def ask(kind, name):
        ident = 0x0101 + len(exchanges)
        message = query_bytes(name, TYPES[kind], ident)
        sock.sendall(struct.pack(">H", len(message)) + message)
        size = struct.unpack(">H", recv_exact(sock, 2))[0]
        reply = recv_exact(sock, size)
        assert struct.unpack(">H", reply[:2])[0] == ident
        found = signatures(reply, TYPES[kind])
        if not found:
            raise SystemExit(f"no signed {kind} RRset at {name}")
        windows.extend((start, stop) for _, start, stop in found)
        exchanges.append((kind, name, message, reply))
        return found[0][0]

    zone = ask("TXT", args.txt) if args.txt else args.zone.lower().rstrip(".") + "."
    while True:
        ask("DNSKEY", zone)
        if zone == ".":
            break
        zone = ask("DS", zone)
    sock.close()

    latest = max(start for start, _ in windows)
    earliest = min(stop for _, stop in windows)
    assert latest <= int(started.timestamp()) <= earliest
    target = f"TXT {args.txt}" if args.txt else f"DNSKEY {args.zone}"
    lines = [
        "# Pondline DNS fixture: the raw messages of one chain, hex encoded.",
        f"# target: {target}",
        f"# resolver: {args.resolver} over one TCP connection, DO set (RFC 7766)",
        f"# captured_unix: {int(started.timestamp())}",
        f"# captured: {started:%Y-%m-%dT%H:%M:%SZ}",
        f"# latest_inception: {latest}",
        f"# earliest_expiration: {earliest}",
    ]
    for kind, name, message, reply in exchanges:
        lines += [f"@ {kind} {name}", f"> {message.hex()}", f"< {reply.hex()}"]
    with open(args.out, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    total = sum(len(reply) for _, _, _, reply in exchanges)
    print(f"{args.out}: {len(exchanges)} exchanges, {total} response bytes")


main()
