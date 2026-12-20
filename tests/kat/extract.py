#!/usr/bin/env python3
"""Rebuild mlkem768.txt and mldsa65.txt from NIST's ACVP-Server test vectors.

    python3 tests/kat/extract.py            # downloads the pinned files
    python3 tests/kat/extract.py DIR        # or reads <name>/internalProjection.json from DIR

Only ML-KEM-768 and ML-DSA-65 are kept, and (for ML-DSA) only the external
"pure" interface, which is what pqc uses. Each record is a block of key=value
lines (hex, lower case), separated by a blank line.
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"  # usnistgov/ACVP-Server, 2026-12-01
BASE = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{COMMIT}/gen-val/json-files"
OUT = Path(__file__).parent


def load(name):
    if len(sys.argv) > 1:
        return json.loads((Path(sys.argv[1]) / name / "internalProjection.json").read_text())
    with urllib.request.urlopen(f"{BASE}/{name}/internalProjection.json") as r:
        return json.load(r)


def h(s):
    return s.lower()


def sha256_hex(hexstr):
    return hashlib.sha256(bytes.fromhex(hexstr)).hexdigest()


def write(path, header, records):
    with open(path, "w") as f:
        f.write("".join(f"# {line}\n" for line in header) + "\n")
        f.write("\n".join("\n".join(f"{k}={v}" for k, v in r.items()) + "\n" for r in records))
    print(path.name, len(records), "records", path.stat().st_size // 1024, "KiB")


def mlkem():
    recs = []
    kg = load("ML-KEM-keyGen-FIPS203")
    for g in kg["testGroups"]:
        if g["parameterSet"] == "ML-KEM-768":
            for t in g["tests"]:
                # dk is long; its SHA-256 is enough to pin it
                recs.append(dict(type="keygen", tc=t["tcId"], d=h(t["d"]), z=h(t["z"]),
                                 ek=h(t["ek"]), dk_sha256=sha256_hex(t["dk"])))
    ed = load("ML-KEM-encapDecap-FIPS203")
    for g in ed["testGroups"]:
        if g["parameterSet"] != "ML-KEM-768":
            continue
        for t in g["tests"]:
            fn = g["function"]
            if fn == "encapsulation":
                recs.append(dict(type="encap", tc=t["tcId"], ek=h(t["ek"]), m=h(t["m"]),
                                 c=h(t["c"]), k=h(t["k"])))
            elif fn == "decapsulation":
                recs.append(dict(type="decap", tc=t["tcId"], dk=h(t["dk"]), c=h(t["c"]),
                                 k=h(t["k"]), reason=t["reason"].replace("\n", " ")))
            elif fn == "encapsulationKeyCheck":
                recs.append(dict(type="ekcheck", tc=t["tcId"], ek=h(t["ek"]),
                                 ok=int(t["testPassed"]), reason=t["reason"].replace("\n", " ")))
    write(OUT / "mlkem768.txt",
          ["ML-KEM-768 known-answer tests: NIST ACVP-Server (FIPS 203)",
           f"https://github.com/usnistgov/ACVP-Server/tree/{COMMIT}/gen-val/json-files",
           "keygen: seed d|z -> encapsulation key ek (and SHA-256 of the expanded dk)",
           "encap: ek and message m -> ciphertext c and shared secret k",
           "decap: expanded dk and ciphertext c -> shared secret k (includes implicit rejection)",
           "ekcheck: ok=1 if ek is a valid encapsulation key"], recs)


def mldsa():
    recs = []
    kg = load("ML-DSA-keyGen-FIPS204")
    for g in kg["testGroups"]:
        if g["parameterSet"] == "ML-DSA-65":
            for t in g["tests"]:
                recs.append(dict(type="keygen", tc=t["tcId"], seed=h(t["seed"]), pk=h(t["pk"]),
                                 sk_sha256=sha256_hex(t["sk"])))
    sv = load("ML-DSA-sigVer-FIPS204")
    for g in sv["testGroups"]:
        if (g["parameterSet"], g["signatureInterface"], g["preHash"], g["externalMu"]) == \
                ("ML-DSA-65", "external", "pure", False):
            for t in g["tests"]:
                recs.append(dict(type="sigver", tc=t["tcId"], pk=h(t["pk"]), msg=h(t["message"]),
                                 ctx=h(t["context"]), sig=h(t["signature"]),
                                 ok=int(t["testPassed"]), reason=t["reason"]))
    sg = load("ML-DSA-sigGen-FIPS204")
    for g in sg["testGroups"]:
        if (g["parameterSet"], g["signatureInterface"], g["preHash"], g["externalMu"],
                g["deterministic"]) == ("ML-DSA-65", "external", "pure", False, True):
            for t in g["tests"][:8]:
                recs.append(dict(type="siggen", tc=t["tcId"], sk=h(t["sk"]), pk=h(t["pk"]),
                                 msg=h(t["message"]), ctx=h(t["context"]), sig=h(t["signature"])))
    write(OUT / "mldsa65.txt",
          ["ML-DSA-65 known-answer tests: NIST ACVP-Server (FIPS 204), external pure interface",
           f"https://github.com/usnistgov/ACVP-Server/tree/{COMMIT}/gen-val/json-files",
           "keygen: seed -> public key pk (and SHA-256 of the expanded sk)",
           "sigver: does sig verify for pk, msg and ctx? ok=1 if it should",
           "siggen: deterministic signature of msg with ctx under the expanded key sk"], recs)


mlkem()
mldsa()
