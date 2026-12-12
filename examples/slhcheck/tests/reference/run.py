"""Verify the NIST corpus and derived cases using only the OpenSSL provider."""
import hashlib
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

if not __package__:  # Also support python3 tests/reference/run.py.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.cases import Case, acvp, digest_cases, supplemental_cases

# NIST CSOR hashAlgorithm arcs for FIPS 205 Algorithm 25.
HASHES = {
    "SHA2-256": (1, "sha256"), "SHA2-384": (2, "sha384"), "SHA2-512": (3, "sha512"),
    "SHA2-224": (4, "sha224"), "SHA2-512/224": (5, "sha512_224"),
    "SHA2-512/256": (6, "sha512_256"), "SHA3-224": (7, "sha3_224"),
    "SHA3-256": (8, "sha3_256"), "SHA3-384": (9, "sha3_384"),
    "SHA3-512": (10, "sha3_512"), "SHAKE-128": (11, "shake_128"),
    "SHAKE-256": (12, "shake_256"),
}


def verify(case: Case, tmp: Path) -> bool:
    # DER SubjectPublicKeyInfo, id-slh-dsa-sha2-128s (2.16.840.1.101.3.4.3.20).
    (tmp / "key").write_bytes(bytes.fromhex("3030300b0609608648016503040314032100") + case.pk)
    (tmp / "sig").write_bytes(case.signature)
    args = ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
            "-inkey", "key", "-sigfile", "sig", "-in", "message"]
    msg = case.message
    if case.interface == "pure":
        if case.context:
            args += ["-pkeyopt", "hexcontext-string:" + case.context.hex()]
    elif case.interface in {"internal", "preHash"}:
        args += ["-pkeyopt", "message-encoding:0"]
        if case.interface == "preHash":
            arc, algo = HASHES[case.hash_alg]
            if algo == "shake_128":
                digest = hashlib.shake_128(msg).digest(32)
            elif algo == "shake_256":
                digest = hashlib.shake_256(msg).digest(64)
            else:
                digest = hashlib.new(algo, msg).digest()
            oid = bytes.fromhex("06096086480165030402") + bytes([arc])
            msg = bytes([1, len(case.context)]) + case.context + oid + digest
    else:
        raise ValueError(case.interface)
    (tmp / "message").write_bytes(msg)
    run = subprocess.run(args, cwd=tmp, capture_output=True, text=True, check=False)
    if run.returncode == 0 and run.stdout.strip() == "Signature Verified Successfully":
        return True
    if run.returncode == 1 and run.stdout.strip() == "Signature Verification Failure":
        return False
    raise RuntimeError(f"{case.name}: openssl exit {run.returncode}: {run.stdout}{run.stderr}")


def main() -> None:
    cases = [*acvp(), *supplemental_cases(*digest_cases())]
    print(subprocess.check_output(["openssl", "version"], text=True).strip())
    counts: Counter[tuple[str, bool]] = Counter()
    failures = []
    with tempfile.TemporaryDirectory() as work:
        for c in cases:
            actual = verify(c, Path(work))
            if actual != c.valid:
                failures.append(f"{c.name}: expected {c.valid}, got {actual}")
            counts[(c.interface if c.name.startswith("ACVP-") else "derived", c.valid)] += 1
    if failures:
        sys.exit("\n".join(failures))
    for (mode, valid), count in sorted(counts.items()):
        print(f"{mode} expected {'accept' if valid else 'reject'}: {count} matched")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(str(exc))
