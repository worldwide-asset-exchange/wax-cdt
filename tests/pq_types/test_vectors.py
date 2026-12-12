"""Wire conformance for public_key and signature on native CDT and a local chain."""
import hashlib
import struct

import pytest

from .node import ContractAssertion

SHORT = "datastream attempted to read past the end"
BAD_INDEX = "invalid variant index"
UPDATED = ("native", "candidate")
ALL = (*UPDATED, "previous")


def key_order(left, right, sign):
    return struct.pack("<b?", sign, sign == 0) + left + right


def pq_ordering():
    # Unsigned lexicographic order, including differences inside a common prefix.
    for name, tag in [("SL", b"\x03"), ("ML", b"\x04")]:
        high = tag + b"\x80" + bytes(31)
        low = tag + b"\x7f" + bytes(31)
        yield f"{name}-leading", low, high, -1
        yield f"{name}-leading-reverse", high, low, 1
        yield f"{name}-equal", high, high, 0
        prefix = bytes(range(0x80, 0xa0))
        for index in (16, 31, 9):
            low = tag + prefix[:index] + b"\x7f" + prefix[index + 1:]
            high = tag + prefix[:index] + b"\x80" + prefix[index + 1:]
            yield f"{name}-byte-{index}", low, high, -1
            yield f"{name}-byte-{index}-reverse", high, low, 1
        low = tag + bytes(31) + b"\xff"
        high = tag + b"\x01" + bytes(31)
        yield f"{name}-first-before-last", low, high, -1
        yield f"{name}-first-before-last-reverse", high, low, 1
        yield f"{name}-pattern-equal", tag + prefix, tag + prefix, 0
    yield "SL-before-ML", b"\x03\x80" + bytes(31), b"\x04\x80" + bytes(31), -1
    yield "ML-after-SL", b"\x04" + bytes(32), b"\x03\xff" + bytes(31), 1


def legacy_key(tag, lead, presence=0, rpid=b""):
    ecc = bytes([tag, 2, lead]) + bytes(31)
    return ecc if tag < 2 else ecc + bytes([presence, len(rpid)]) + rpid


def frame_data(tag, consumed, remainder, canonical, buffer):
    # checks.hpp reads these expectations before it opens the object stream.
    header = struct.pack("<BHB", tag, consumed, len(remainder))
    return header + remainder + struct.pack("<H", len(canonical)) + canonical + buffer


def cases(label, action, data, targets, error=None):
    for target in targets:
        yield pytest.param(target, action, data, error, id=f"{target}-{label}")


def frames(label, action, tag, wire, size, targets, following=None, short_error=SHORT):
    assert len(wire) == size
    shapes = [
        ("exact", wire, size, b"", None),
        ("truncated", wire[:-1], 0, b"", short_error),
        ("surplus", wire + b"\xa5", size, b"\xa5", None),
    ]
    if following is not None:
        shapes.extend([
            ("following-object", wire + following, size, following, None),
            ("non-minimal-index", bytes([tag | 0x80, 0]) + wire[1:], size + 1, b"", None),
        ])
    for shape, buffer, consumed, remainder, error in shapes:
        data = frame_data(tag, consumed, remainder, wire, buffer)
        yield from cases(f"{label}-{shape}", action, data, targets, error)


def pq_cases():
    # Synthetic serialization fields. A signature contains the full public key and signature.
    # An ML public_key object contains only the 32-byte commitment.
    sl_key = hashlib.shake_256(b"SL public key").digest(32)
    ml_key = hashlib.shake_256(b"ML public key").digest(1952)
    pq = [
        ("SL", 3, sl_key, sl_key, hashlib.shake_256(b"SL signature").digest(7856), 7889),
        ("ML", 4, hashlib.sha256(ml_key).digest(), ml_key, hashlib.shake_256(b"ML signature").digest(3309), 5262),
    ]
    signatures = []
    for name, tag, key_payload, embedded, signature, sig_size in pq:
        index = bytes([tag])
        key = index + key_payload
        sig = index + embedded + signature
        signatures.append(sig)
        yield from cases(f"dispatch-{name}", "roundtrip", key + sig, ("candidate",))
        for label, action, wire, size, following in [
            ("PUB", "keyframe", key, 33, legacy_key(0, 128)),
            ("SIG", "sigframe", sig, sig_size, b"\x01" + bytes(range(65))),
        ]:
            yield from frames(f"{name}-{label}", action, tag, wire, size, UPDATED, following)
            yield from cases(f"{name}-{label}-unsupported", action,
                             frame_data(tag, size, b"", wire, wire), ("previous",), BAD_INDEX)
        yield from cases(f"{name}-signature-same", "sigequal", b"\x01" + sig + sig, UPDATED)
        for label, offset in [
            ("embedded-key-start", 1), ("embedded-key-end", len(embedded)),
            ("signature-start", 1 + len(embedded)), ("last", sig_size - 1),
        ]:
            other = bytearray(sig)
            other[offset] ^= 1
            yield from cases(f"{name}-signature-{label}", "sigequal", b"\x00" + sig + other, UPDATED)
    yield from cases("signature-different-tags", "sigequal", b"\x00" + b"".join(signatures), UPDATED)
    for label, left, right, sign in pq_ordering():
        yield from cases(f"order-{label}", "keyorder", key_order(left, right, sign), UPDATED)
    yield from cases("wa-before-sl", "keyorder", key_order(legacy_key(2, 127), b"\x03" + sl_key, -1), UPDATED)
    for action in ("keyframe", "sigframe"):
        yield from cases("unknown-" + action, action, frame_data(5, 0, b"", b"", b"\x05"), ALL, BAD_INDEX)


def released_cases():
    # CDT 4.1 compares ECC bytes as signed chars, then WA presence and relying party ID.
    for tag in range(3):
        high = legacy_key(tag, 128)
        yield from cases(f"legacy-{tag}-signed", "keyorder", key_order(high, legacy_key(tag, 127), -1), ALL)
        yield from cases(f"legacy-{tag}-equal", "keyorder", key_order(high, high, 0), ALL)
    for tag in (0, 1):
        yield from cases(f"legacy-tag-{tag}", "keyorder",
                         key_order(legacy_key(tag, 127), legacy_key(tag + 1, 128), -1), ALL)
    yield from cases("wa-presence", "keyorder",
                     key_order(legacy_key(2, 0, 1, b"z"), legacy_key(2, 0, 2, b"a"), -1), ALL)
    yield from cases("wa-rpid", "keyorder",
                     key_order(legacy_key(2, 0, 1, b"aa"), legacy_key(2, 0, 1, b"z"), -1), ALL)

    compact = bytes([31]) + bytes(range(1, 65))
    auth = bytes(range(37))
    client = b'{"type":"webauthn.get"}'

    def wa_signature(auth_data, client_json):
        return (b"\x02" + compact + bytes([len(auth_data)]) + auth_data
                + bytes([len(client_json)]) + client_json)

    wa = wa_signature(auth, client)
    signatures = [b"\x00" + compact, b"\x01" + compact, wa]
    for tag, name in enumerate(("K1", "R1", "WA")):
        key = legacy_key(tag, 128)
        sig = signatures[tag]
        # A truncated WA key has no rpid length prefix. The varuint reader calls get().
        yield from frames(f"{name}-PUB", "keyframe", tag, key, (34, 34, 36)[tag], ALL,
                          short_error="get" if tag == 2 else SHORT)
        yield from frames(f"{name}-SIG", "sigframe", tag, sig, (66, 66, 128)[tag], ALL)
        yield from cases(f"dispatch-{name}", "roundtrip", key + sig, ("candidate", "previous"))
        yield from cases(f"{name}-signature-same", "sigequal", b"\x01" + sig + sig, ALL)
        changed = bytearray(sig)
        changed[65] ^= 1  # Last compact signature byte, before either WA field.
        yield from cases(f"{name}-signature-compact", "sigequal", b"\x00" + sig + changed, ALL)
    yield from cases("legacy-signature-tags", "sigequal", b"\x00" + signatures[0] + signatures[1], ALL)
    for label, other in [("auth-data", wa_signature(auth[:-1] + b"\xff", client)),
                         ("client-json", wa_signature(auth, b'{"type":"webauthn.GET"}'))]:
        yield from cases(f"WA-signature-{label}", "sigequal", b"\x00" + wa + other, ALL)


@pytest.mark.parametrize("target,action,data,error", [*pq_cases(), *released_cases()])
def test_wire_case(node, target, action, data, error):
    if target == "native":
        node.execute("sh", "-c", 'exec /tmp/native-tests "$1" "$(cat)" "$2"',
                     "sh", action, error or "accept", stdin=data.hex())
    elif error:
        with pytest.raises(ContractAssertion) as failure:
            node.push(target, action, data)
        assert str(failure.value) == error
    else:
        result = node.push(target, action, data)
        assert result["processed"]["receipt"]["status"] == "executed"
