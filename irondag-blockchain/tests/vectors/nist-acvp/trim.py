"""Trim NIST ACVP vector files to the parameter sets IronDAG uses.

Usage: python trim.py <dir with the six internalProjection.json files> <out dir>

The input files are saved as <Algorithm>-<mode>-<FIPS>.json, for example
ML-DSA-sigGen-FIPS204.json. See README.md for the source commit.
"""

import hashlib
import json
import os
import sys

SRC, OUT = sys.argv[1], sys.argv[2]

# Size caps, so the repo carries about 1.5 MB instead of 3.4 MB: the first
# SIGGEN_PER_GROUP cases of each signing group, and for verification the first
# case of each (group, reason) pair, so every failure kind is still checked.
SIGGEN_PER_GROUP = 5


def first_per_reason(tests):
    seen = set()
    for t in tests:
        if t["reason"] not in seen:
            seen.add(t["reason"])
            yield t


def load(name):
    with open(os.path.join(SRC, name + ".json"), encoding="utf-8") as f:
        return json.load(f)["testGroups"]


def sha256(hex_str):
    return hashlib.sha256(bytes.fromhex(hex_str)).hexdigest()


def groups(name, param_set):
    # Pre-hash groups (HashML-DSA, HashSLH-DSA) are left out: IronDAG signs pure.
    for g in load(name):
        if g["parameterSet"] == param_set and g.get("preHash") != "preHash":
            yield g


def ml_dsa_interface(g):
    if g["signatureInterface"] == "external":
        return "external"
    return "mu" if g["externalMu"] else "internal"


def ml_dsa(ps):
    keygen = [
        {"tcId": t["tcId"], "seed": t["seed"], "pk": t["pk"], "skSha256": sha256(t["sk"])}
        for g in groups("ML-DSA-keyGen-FIPS204", ps)
        for t in g["tests"]
    ]
    siggen = []
    for g in groups("ML-DSA-sigGen-FIPS204", ps):
        iface = ml_dsa_interface(g)
        for t in g["tests"][:SIGGEN_PER_GROUP]:
            siggen.append({
                "tcId": t["tcId"],
                "interface": iface,
                "deterministic": g["deterministic"],
                "sk": t["sk"],
                "message": t.get("mu") if iface == "mu" else t["message"],
                "context": t.get("context") or "",
                "rnd": t.get("rnd") or "",
                "signatureSha256": sha256(t["signature"]),
            })
    sigver = []
    for g in groups("ML-DSA-sigVer-FIPS204", ps):
        iface = ml_dsa_interface(g)
        for t in first_per_reason(g["tests"]):
            sigver.append({
                "tcId": t["tcId"],
                "interface": iface,
                "pk": t["pk"],
                "message": t.get("mu") if iface == "mu" else t["message"],
                "context": t.get("context") or "",
                "signature": t["signature"],
                "valid": t["testPassed"],
                "reason": t["reason"],
            })
    return {"keyGen": keygen, "sigGen": siggen, "sigVer": sigver}


def slh_dsa():
    ps = "SLH-DSA-SHA2-192s"
    keygen = [
        {k: t[k] for k in ("tcId", "skSeed", "skPrf", "pkSeed", "sk", "pk")}
        for g in groups("SLH-DSA-keyGen-FIPS205", ps)
        for t in g["tests"]
    ]
    siggen = []
    for g in groups("SLH-DSA-sigGen-FIPS205", ps):
        for t in g["tests"]:
            siggen.append({
                "tcId": t["tcId"],
                "interface": g["signatureInterface"],
                "deterministic": g["deterministic"],
                "sk": t["sk"],
                "message": t["message"],
                "context": t.get("context") or "",
                "additionalRandomness": t.get("additionalRandomness") or "",
                "signatureSha256": sha256(t["signature"]),
            })
    sigver = []
    for g in groups("SLH-DSA-sigVer-FIPS205", ps):
        for t in first_per_reason(g["tests"]):
            sigver.append({
                "tcId": t["tcId"],
                "interface": g["signatureInterface"],
                "pk": t["pk"],
                "message": t["message"],
                "context": t.get("context") or "",
                "signature": t["signature"],
                "valid": t["testPassed"],
                "reason": t["reason"],
            })
    return {"keyGen": keygen, "sigGen": siggen, "sigVer": sigver}


for name, data in (
    ("ml-dsa-65.json", ml_dsa("ML-DSA-65")),
    ("ml-dsa-87.json", ml_dsa("ML-DSA-87")),
    ("slh-dsa-sha2-192s.json", slh_dsa()),
):
    with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="\n") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    print(name, {k: len(v) for k, v in data.items()})
