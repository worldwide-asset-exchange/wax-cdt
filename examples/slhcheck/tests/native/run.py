"""Compile the native verifier and pass all applicable inputs through its public API."""
import subprocess
import sys
import tempfile
from pathlib import Path

if not __package__:  # Also support python3 tests/native/run.py.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tests.cases import TESTS, Case, acvp, digest_cases, supplemental_cases


def root_cases(case: Case):
    root = case.pk[16:]
    yield "root-control", True, root, case
    for bit in range(128):
        changed = bytearray(root)
        changed[bit // 8] ^= 1 << (bit % 8)
        yield f"root-bit-{bit}", False, changed, case

    # Opposite changes of 128 each give XOR differences of 128, summing to 0 mod 256.
    changed = bytearray(root)
    changed[next(i for i, b in enumerate(root) if b < 128)] += 128
    changed[next(i for i, b in enumerate(root) if b >= 128)] -= 128
    yield "root-compensating", False, changed, case


def main() -> None:
    pure = [case for case in acvp() if case.interface == "pure"]
    empty, full = digest_cases()
    cases = [(c.name, c.valid, b"", c) for c in [*pure, *supplemental_cases(empty, full)]]
    with tempfile.TemporaryDirectory() as work:
        exe = Path(work) / "slh-test"
        subprocess.run(["g++", "-std=c++17", "-O2", "-fsanitize=address,undefined",
                        "-fno-sanitize-recover=all", "-Wall", "-Wextra", "-I",
                        str(TESTS.parent / "include"), str(TESTS / "native/test_verify.cpp"),
                        "-lcrypto", "-o", str(exe)], check=True)
        rows = [" ".join([name, str(int(valid)), *(b.hex() or "-" for b in
                          (c.pk, c.message, c.context, c.signature, root))])
                for name, valid, root, c in [*cases, *root_cases(empty)]]
        result = subprocess.run([exe], input="\n".join(rows), text=True, check=False)
        if result.returncode:
            sys.exit(result.returncode)


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(str(exc))
