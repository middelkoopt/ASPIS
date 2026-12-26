# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

"""Computes the golden values of the record by which a founding node hands over
its secrets (C35), apart from the library. They are in
the_record_is_what_another_program_computes in
crates/ceremony/tests/hand_over.rs.

It shares no code with aspis-ceremony or aspis-crypto. It has the associated
data and the key from the module's description, and ChaCha20-Poly1305 from RFC
8439. X-Wing's ciphertext and shared secret are its inputs, one "name hex" on a
line, since aspis-crypto's own tests hold X-Wing to its draft's vectors. All of
the inputs are of TEST keys.

    INPUTS=FILE cargo test -p aspis-ceremony --test hand_over -- \\
        --ignored write_the_inputs
    python3 -I crates/ceremony/tests/data/hand-over-golden.py FILE

FILE is an absolute path, best under build/.
"""

import hashlib
import pathlib
import struct
import sys

ABOUT = b"aspis.ceremony.hand-over/1 about"
KEY = b"aspis.ceremony.hand-over/1 key"


def sha3(octets: bytes) -> bytes:
    return hashlib.sha3_256(octets).digest()


# ---- RFC 8439 --------------------------------------------------------------


def block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Section 2.3."""
    start = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    start += [*struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce)]
    x = list(start)

    def turn(value: int, by: int) -> int:
        return (value << by | value >> (32 - by)) & 0xFFFFFFFF

    def quarter(a: int, b: int, c: int, d: int) -> None:
        for one, two, three, by in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            x[one] = (x[one] + x[two]) & 0xFFFFFFFF
            x[three] = turn(x[three] ^ x[one], by)

    for _ in range(10):
        for n in range(4):
            quarter(n, n + 4, n + 8, n + 12)
        for n in range(4):
            quarter(n, (n + 1) % 4 + 4, (n + 2) % 4 + 8, (n + 3) % 4 + 12)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(x, start)))


def poly1305(key: bytes, message: bytes) -> bytes:
    """Section 2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    total = 0
    for at in range(0, len(message), 16):
        part = message[at : at + 16] + b"\x01"
        total = (total + int.from_bytes(part, "little")) * r % ((1 << 130) - 5)
    total += int.from_bytes(key[16:32], "little")
    return (total & ((1 << 128) - 1)).to_bytes(16, "little")


def seal(key: bytes, nonce: bytes, about: bytes, plain: bytes) -> bytes:
    """Section 2.8: the ciphertext, and then its tag."""
    stream = b"".join(block(key, n + 1, nonce) for n in range(len(plain) // 64 + 1))
    out = bytes(a ^ b for a, b in zip(plain, stream))

    def padded(octets: bytes) -> bytes:
        return octets + bytes(-len(octets) % 16)

    message = padded(about) + padded(out) + struct.pack("<2Q", len(about), len(out))
    return out + poly1305(block(key, 0, nonce)[:32], message)


def check() -> None:
    """The example of section 2.8.2."""
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    about = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
    plain += b"for the future, sunscreen would be it."
    assert seal(key, nonce, about, plain)[-16:].hex() == "1ae10b594f09e26a7e902ecbd0600691"


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: hand-over-golden.py INPUTS")
        return 2
    check()
    lines = pathlib.Path(sys.argv[1]).read_text("utf-8").splitlines()
    m = {name: bytes.fromhex(octets) for name, octets in map(str.split, lines)}
    about = ABOUT + m["realm"] + m["node"] + sha3(m["file"]) + sha3(m["public_key"])
    key = sha3(KEY + m["shared"] + sha3(about))
    body = seal(key, bytes(12), about, m["recovery_key"] + m["code"])
    record = (1).to_bytes(2, "big") + m["realm"] + m["node"] + m["ciphertext"] + body
    print(f"body   {body.hex()}")
    print(f"record {len(record)} octets, {sha3(record).hex()}")
    print(f"key    {sha3(m['public_key'])[:16].hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
