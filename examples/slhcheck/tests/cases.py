"""Shared public inputs and expected verdicts for the native and OpenSSL runners."""
import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

TESTS = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Case:
    name: str
    valid: bool
    pk: bytes
    message: bytes
    context: bytes
    signature: bytes
    interface: str = "pure"
    hash_alg: str = ""

    @classmethod
    def from_record(cls, name: str, valid: bool, record: dict, interface: str = "pure") -> "Case":
        return cls(name, valid, bytes.fromhex(record["pk"]), bytes.fromhex(record["message"]),
                   bytes.fromhex(record.get("context", "")), bytes.fromhex(record["signature"]),
                   interface, record.get("hashAlg", ""))


def acvp() -> Iterator[Case]:
    def groups(filename: str, digest: str) -> list:
        raw = (TESTS / "vectors" / filename).read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"{filename}: retained ACVP subset SHA-256 mismatch. "
                             "Restore the pinned groups 19, 20 and 31 (see tests/vectors/PROVENANCE.md).")
        return json.loads(raw)["testGroups"]

    expected = groups("expectedResults.json", "2c71211e8e68a389ed233129de23c9bef2eff90c1621738d4e194fb053a0f0e2")
    prompts = groups("prompt.json", "6a9c2c41355085b1087e3a01d507fba508ef5af0baf5f42460be043373fde3a5")
    verdicts = {(g["tgId"], t["tcId"]): t["testPassed"]
                for g in expected for t in g["tests"]}
    for group in prompts:
        mode = group.get("preHash", group["signatureInterface"])
        for t in group["tests"]:
            group_id, case_id = group["tgId"], t["tcId"]
            yield Case.from_record(f"ACVP-{group_id}-{case_id}", verdicts[group_id, case_id], t, mode)


def digest_cases() -> tuple[Case, Case]:
    rows = json.loads((TESTS / "reference/digest-signatures.json").read_bytes())
    fields = ("pk", "message", "context", "signature")
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not all(isinstance(row.get(field), str) for field in fields)
        for row in rows
    ):
        raise ValueError("Expected digest signature records with hexadecimal pk, message, context and signature fields")
    by_context = {bytes.fromhex(row["context"]): row for row in rows}
    full = bytes(range(255))
    if len(rows) != 2 or by_context.keys() != {b"", full}:
        raise ValueError("Expected digest signatures for the empty context and bytes 0 through 254")
    return (Case.from_record("digest-ctx0", True, by_context[b""]),
            Case.from_record("digest-ctx255", True, by_context[full]))


def flip(data: bytes, offset: int) -> bytes:
    altered = bytearray(data)
    altered[offset] ^= 1
    return bytes(altered)


def supplemental_cases(empty: Case, full: Case) -> Iterator[Case]:
    yield empty
    yield full
    # Signature layout of FIPS 205 Figure 17 with the Table 2 parameters. Each XMSS layer
    # holds a WOTS+ signature and its auth path (Figure 11).
    regions = {"R": 0, "FORS-secret": 16, "FORS-path": 32}
    first_layer = 16 + 14 * (1 + 12) * 16
    for layer in range(7):
        start = first_layer + layer * (35 + 9) * 16
        regions[f"WOTS-{layer}"] = start
        regions[f"auth-{layer}"] = start + 35 * 16
    for name, pos in regions.items():
        yield replace(empty, name=name, valid=False, signature=flip(empty.signature, pos))
    yield replace(empty, name="PK.seed", valid=False, pk=flip(empty.pk, 0))
    yield replace(empty, name="PK.root", valid=False, pk=flip(empty.pk, 16))
    yield replace(empty, name="digest-bit", valid=False, message=flip(empty.message, 31))
    yield replace(full, name="context-bit", valid=False, context=flip(full.context, 254))
    yield replace(empty, name="short", valid=False, signature=empty.signature[:-1])
    yield replace(empty, name="long", valid=False, signature=empty.signature + b"\x00")
