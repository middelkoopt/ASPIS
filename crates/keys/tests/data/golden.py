# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Computes the golden slots, sealed (ADR 0086, rule 6), and the file of a root
key with an emergency key (ADR 0098, rule 3), apart from the library, and
compares them with golden.txt beside this file. It also opens each sealed slot,
and computes the slots in the open that earlier test builds wrote, which are
kept to be refused.

It shares no code with aspis-keys, aspis-seal, aspis-crypto or the IDL's
runtime. It encodes the records from their declarations in
interfaces/aspis/keys/record/v1.idl, derives the authority from ADR 0070's
text, and has a ChaCha20-Poly1305 of its own, from RFC 8439. The seal is written
from its description in crates/seal/src/slot.rs. The keys are its inputs:
aspis-x509's test keys, the first vector of X-Wing's draft, and the slot key of
tests/common/model.rs.

    python3 -I crates/keys/tests/data/golden.py
"""

import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
CRATES = HERE.parents[2]
MASK = 0xFFFFFFFF


def block(key, counter, nonce):
    """ChaCha20's block function (RFC 8439, section 2.3)."""
    start = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    start += struct.unpack("<8I", key) + (counter,) + struct.unpack("<3I", nonce)
    s = list(start)
    rows = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15))
    slants = ((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))
    for _ in range(10):
        for a, b, c, d in rows + slants:
            for x, y, z, turn in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
                s[x] = (s[x] + s[y]) & MASK
                s[z] ^= s[x]
                s[z] = (s[z] << turn | s[z] >> (32 - turn)) & MASK
    return struct.pack("<16I", *((a + b) & MASK for a, b in zip(s, start)))


def seal(key, nonce, data, plain):
    """AEAD_CHACHA20_POLY1305 (RFC 8439, section 2.8)."""
    stream = b"".join(block(key, 1 + i, nonce) for i in range(len(plain) // 64 + 1))
    sealed = bytes(a ^ b for a, b in zip(plain, stream))
    once = block(key, 0, nonce)[:32]
    r = int.from_bytes(once[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    pad = lambda octets: octets + bytes(-len(octets) % 16)
    text = pad(data) + pad(sealed) + struct.pack("<QQ", len(data), len(sealed))
    sum_ = 0
    for i in range(0, len(text), 16):
        sum_ = (sum_ + int.from_bytes(text[i : i + 16] + b"\1", "little")) * r % ((1 << 130) - 5)
    tag = (sum_ + int.from_bytes(once[16:], "little")) & ((1 << 128) - 1)
    return sealed + tag.to_bytes(16, "little")


def unseal(key, nonce, data, sealed):
    """The same the other way, or None if the tag is wrong."""
    stream = b"".join(block(key, 1 + i, nonce) for i in range(len(sealed) // 64 + 1))
    plain = bytes(a ^ b for a, b in zip(sealed[:-16], stream))
    return plain if seal(key, nonce, data, plain) == sealed else None


def long(octets):
    return struct.pack(">I", len(octets)) + octets


def tail(fields):
    parts = [struct.pack(">I", len(fields))]
    parts += [struct.pack(">H", tag) + long(value) for tag, value in fields]
    return b"".join(parts)


def authority(public):
    """A node's authority (ADR 0070, rules 7 and 8)."""
    oid = bytes.fromhex("06082b06010505070629")
    text = b"".join(map(long, (b"aspis.authority/1", b"node", oid, public)))
    octets = bytearray(hashlib.sha3_256(text).digest()[:16])
    octets[6] = octets[6] & 0x0F | 0x80
    octets[8] = octets[8] & 0x3F | 0x80
    return bytes(octets)


SLOT_KEY = bytes(0x21 + 3 * i for i in range(32))


def sha3(*parts):
    return hashlib.sha3_256(b"".join(parts)).digest()


def sealed_slot(iv, body, emergency):
    """The record sealed_slot. The emergency key is its fifth field."""
    fields = [(5, long(emergency))] if emergency else []
    return struct.pack(">HB", 1, 1) + iv + long(body) + tail(fields)


def seal_slot(contents, emergency):
    open_part = sha3(sealed_slot(bytes(32), b"", emergency))
    iv = sha3(b"aspis-seal/1 slot iv\0", SLOT_KEY, open_part, contents)
    key = sha3(b"aspis-seal/1 slot body key\0", SLOT_KEY, iv)
    body = seal(key, bytes(12), b"aspis-seal/1 slot\0" + open_part, contents)
    return sealed_slot(iv, body, emergency)


def open_slot(octets):
    """What a sealed slot has inside, or None if it doesn't open."""
    iv, (length,) = octets[3:35], struct.unpack(">I", octets[35:39])
    body, rest = octets[39 : 39 + length], octets[39 + length :]
    emergency = rest[14:]
    if sealed_slot(iv, body, emergency) != octets:
        return None
    open_part = sha3(sealed_slot(bytes(32), b"", emergency))
    key = sha3(b"aspis-seal/1 slot body key\0", SLOT_KEY, iv)
    return unseal(key, bytes(12), b"aspis-seal/1 slot\0" + open_part, body)


def main():
    keys = json.loads((CRATES / "x509/tests/data/keys.json").read_text())["keys"]
    keys = {k["name"]: [bytes.fromhex(k[half]) for half in ("private", "public")] for k in keys}
    vector = json.loads((CRATES / "crypto/tests/data/xwing-11.json").read_text())["tests"][0]
    secret, emergency = bytes.fromhex(vector["sk"]), bytes.fromhex(vector["pk"])

    private, public = keys["genesis"]
    own = authority(public)
    object_id = lambda sequence, class_: (
        own + struct.pack(">QBH", sequence, 1, class_) + bytes([9] * 5)
    )
    # After the version: the genesis key and its algorithm.
    pair = struct.pack(">H", 1) + own + long(private) + long(public)
    first = pair + struct.pack(">IIQBIB", 0, 1, 0, 0, 0, 0)
    slot = pair + struct.pack(">I", 8)
    for row in range(8):
        slot += bytes([row]) + bytes(0x40 + 0x10 * row + i for i in range(32))
    slot += struct.pack(">IQBI", 0x01020304, 0x1112131415161718, 1, 16)
    for n in range(16):
        slot += bytes.fromhex("010101010101810181010101010101") + bytes([n])
    # An earlier slot was lost.
    slot += bytes([1])
    signs = [
        long(b"ASPIS-TEST-SERIAL-20"),
        long(bytes([0x77] * 16)),
        object_id(0x10001, 0x0005),
        long(b"realm.test"),
    ]
    realm = long(b"realm.test")
    # The next operational key is in row 2.
    following = bytes([2])

    def inside(start, *values):
        """genesis_record, whose optional fields begin with the eleventh."""
        return struct.pack(">H", 1) + start + tail(list(enumerate(values, 11)))

    def in_the_open(start, *values):
        """The same as it was, with the method 0 for no seal in third place."""
        return struct.pack(">HB", 1, 0) + start + tail(list(enumerate(values, 12)))

    slots = {
        "slot-first": (inside(first), b""),
        "slot-full": (inside(slot, *signs), b""),
        "slot-emergency": (inside(slot, *signs, realm), emergency),
        "slot-next": (inside(slot, *signs, realm, following), emergency),
    }
    held = realm + long(emergency)
    records = [(name, seal_slot(*parts)) for name, parts in slots.items()]
    records += [
        ("open-slot-first", in_the_open(first)),
        ("open-slot-full", in_the_open(slot, *signs)),
        ("open-slot-emergency", in_the_open(slot, *signs, held)),
        ("open-slot-next", in_the_open(slot, *signs, held, following)),
    ]

    private, public = keys["root"]
    nonce = bytes([0xB0] * 12)
    head = struct.pack(">HHBI", 1, 1, 1, 1) + object_id(0x30000, 0x0002) + long(public) + nonce
    recovery = bytes(0xC0 + i for i in range(32))
    wrapped = seal(recovery, nonce, head + long(b"") + tail([]), private + secret)
    file = head + long(wrapped) + tail([])

    lines = (HERE / "golden.txt").read_text().splitlines()
    golden = dict(line.split(" ") for line in lines if not line.startswith("#"))
    wrong = 0
    for name, octets in records + [("root-file", file)]:
        same = bytes.fromhex(golden[name]) == octets
        wrong += not same
        print(f"{'ok  ' if same else 'FAIL'} {name}: {len(octets)} octets")
    for name, (contents, _) in slots.items():
        opens = open_slot(bytes.fromhex(golden[name])) == contents
        wrong += not opens
        print(f"{'ok  ' if opens else 'FAIL'} {name} opens: {len(contents)} octets inside")
    return min(wrong, 1)


sys.exit(main())
