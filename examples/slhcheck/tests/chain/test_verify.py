import json
import time

import pytest

from ..cases import Case, digest_cases, flip
from .node import ChainError


@pytest.fixture(scope="module")
def vector() -> Case:
    empty, _ = digest_cases()
    return empty


def test_verify_digest(node, vector, pytestconfig) -> None:
    assert len(vector.message) == 32
    args = {"pk": vector.pk.hex(), "digest": vector.message.hex(), "sig": vector.signature.hex()}

    def push(fields: dict) -> dict:
        node.put("/tmp/input.json", json.dumps(fields))
        return node.cleos("push", "action", "slhcheck", "verify", "/tmp/input.json",
                          "-p", "slhcheck@active", "-j")

    result = push(args)
    processed = result["processed"]
    assert processed["receipt"]["status"] == "executed"
    # Read the producer's receipt once the transaction appears in the block.
    deadline = time.monotonic() + 30
    while node.cleos("get", "info")["head_block_num"] < processed["block_num"]:
        if time.monotonic() >= deadline:
            pytest.fail(f"Block {processed['block_num']} did not arrive")
        time.sleep(0.25)
    block = node.cleos("get", "block", str(processed["block_num"]))
    tx_id = result["transaction_id"]
    receipt = next((t for t in block["transactions"] if
                    (t["trx"]["id"] if isinstance(t["trx"], dict) else t["trx"]) == tx_id), None)
    assert receipt is not None, f"Transaction {tx_id} missing from block {processed['block_num']}"
    assert receipt["status"] == "executed"
    if pytestconfig.getoption("--report-billed-cpu"):
        cpu = receipt["cpu_usage_us"]
        print(f"Receipt {result['transaction_id']}, block {block['block_num']}: "
              f"{cpu} us billed, {cpu / 1500:.2f}% of the 150000 us limit")

    for field in ("pk", "digest", "sig"):
        changed = flip(bytes.fromhex(args[field]), -1)
        with pytest.raises(ChainError, match="invalid signature"):
            push({**args, field: changed.hex()})


KEY_ERROR = "public key must be 32 bytes"
SIG_ERROR = "signature must be 7856 bytes"
SIZE_ERROR = "action data must be 7923 bytes"


@pytest.mark.parametrize(("shape", "message"), [
    ("empty", KEY_ERROR),
    ("key-31", KEY_ERROR),
    ("signature-7855", SIG_ERROR),
    ("key-length-exceeds-input", KEY_ERROR),
    ("signature-length-exceeds-input", SIG_ERROR),
    ("overlong-key-length", KEY_ERROR),
    ("overlong-signature-length", SIG_ERROR),
    ("one-byte-short", SIZE_ERROR),
    ("one-byte-long", SIZE_ERROR),
    ("canonical", None),
])
def test_action_data(node, vector, shape, message):
    key, digest, sig = vector.pk, vector.message, vector.signature
    # Canonical varuint32 encodings of 32 and 7856.
    prefix = b"\x20" + key + digest
    suffix = b"\xb0\x3d" + sig
    canonical = prefix + suffix
    data = {
        "empty": b"",
        "key-31": b"\x1f" + key[:-1] + digest + suffix,
        "signature-7855": prefix + b"\xaf\x3d" + sig[:-1],
        "key-length-exceeds-input": b"\x21" + key,
        "signature-length-exceeds-input": prefix + b"\xb1\x3d" + sig,
        "overlong-key-length": b"\xa0\x00" + canonical[1:],
        "overlong-signature-length": prefix + b"\xb0\xbd\x00" + sig,
        "one-byte-short": canonical[:-1],
        "one-byte-long": canonical + b"\x00",
        "canonical": canonical,
    }[shape]
    action = {"account": "slhcheck", "name": "verify", "data": data.hex(),
              "authorization": [{"actor": "slhcheck", "permission": "active"}]}
    node.put("/tmp/transaction.json", json.dumps({"actions": [action]}))

    def push_raw():
        # A distinct expiration keeps the canonical action separate from the ABI test transaction.
        return node.cleos("push", "transaction", "/tmp/transaction.json", "-x", "90")

    if message:
        with pytest.raises(ChainError, match=message):
            push_raw()
    else:
        assert push_raw()["processed"]["receipt"]["status"] == "executed"
