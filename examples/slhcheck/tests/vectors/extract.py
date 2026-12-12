"""Extract the pinned NIST ACVP groups and check or write the retained files."""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

SOURCE = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
          "c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/")
DIGESTS = {
    "prompt.json": "42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad",
    "expectedResults.json": "f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, help="directory with both upstream files")
    parser.add_argument("--output-dir", type=Path, help="write the subset here instead of comparing")
    args = parser.parse_args()
    documents = {}
    for name, digest in DIGESTS.items():
        if args.source_dir:
            raw = (args.source_dir / name).read_bytes()
        else:
            with urlopen(SOURCE + name, timeout=90) as response:
                raw = response.read()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise SystemExit(f"{name}: upstream SHA-256 mismatch")
        documents[name] = json.loads(raw)

    ids = {g["tgId"] for g in documents["prompt.json"]["testGroups"]
           if g["parameterSet"] == "SLH-DSA-SHA2-128s"}
    for name, doc in documents.items():
        doc["testGroups"] = [g for g in doc["testGroups"] if g["tgId"] in ids]
        subset = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(subset)
        elif subset != Path(__file__).with_name(name).read_bytes():
            raise SystemExit(f"{name}: retained subset differs")
        print(f"{name} {hashlib.sha256(subset).hexdigest()}")


if __name__ == "__main__":
    main()
