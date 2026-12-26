#!/usr/bin/env python3
"""Trim two Wycheproof files for the DNSSEC verifier's primitives.

Usage: trim_dnssec.py <wycheproof checkout> <out dir>

Produces `wycheproof_ecdsa_p256_sha256.json` (from the P1363 file, whose
signatures are the raw `r || s` that DNSSEC uses, RFC 6605 section 4) and
`wycheproof_rsa_2048_sha256.json` (RSASSA-PKCS1-v1_5, RFC 5702), in the
flat shape `trim.py` writes: one `tests` list, each case carrying its
group's key as hex (`pk` is `x || y`; `n` and `e` are big-endian with no
leading zero, the form a DNSKEY holds, RFC 3110). Provenance is recorded as
in `trim.py`. Every upstream case is kept; nothing is sampled.
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path


def provenance(repo: Path, rel: str) -> dict:
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    return {
        "repository": "https://github.com/C2SP/wycheproof",
        "commit": head,
        "path": rel,
        "sha256": hashlib.sha256((repo / rel).read_bytes()).hexdigest(),
    }


def strip_zeros(hexed: str) -> str:
    raw = bytes.fromhex(hexed).lstrip(b"\x00")
    return raw.hex()


def flat(repo: Path, rel: str, key) -> dict:
    data = json.loads((repo / rel).read_text())
    tests = []
    for group in data["testGroups"]:
        carried = key(group)
        for test in group["tests"]:
            row = dict(carried)
            row.update(test)
            tests.append(row)
    return {
        "source": provenance(repo, rel),
        "algorithm": data["algorithm"],
        "upstreamNumberOfTests": data["numberOfTests"],
        "tests": tests,
    }


def main() -> None:
    repo, out = Path(sys.argv[1]), Path(sys.argv[2])
    ecdsa = flat(
        repo,
        "testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json",
        lambda g: {"pk": g["publicKey"]["uncompressed"][2:]},
    )
    rsa = flat(
        repo,
        "testvectors_v1/rsa_signature_2048_sha256_test.json",
        lambda g: {
            "n": strip_zeros(g["publicKey"]["modulus"]),
            "e": strip_zeros(g["publicKey"]["publicExponent"]),
        },
    )
    (out / "wycheproof_ecdsa_p256_sha256.json").write_text(json.dumps(ecdsa, indent=1) + "\n")
    (out / "wycheproof_rsa_2048_sha256.json").write_text(json.dumps(rsa, indent=1) + "\n")


main()
