# SPDX-License-Identifier: GPL-3.0-only
"""Recover the SolarSec DOCX using its known ZIP signature (standard library only).

Usage: python solarsec-solve.py path/to/flag.docx.enced [--out restored.docx]

Driver RVA 0x9130 encrypts each little-endian uint32 using:
    state = state * 0x41c64e6d + 0x114514       (mod 2**32)
    cipher = (rol32(plain, 13) ^ state) + 0xc001babe (mod 2**32)
The first plaintext word, b'PK\x03\x04', reveals the first state.
The last 26 bytes contain two uint64 values, the original uint32 size,
and b'LOCKED'. The modular-arithmetic key wrapper is unnecessary here.
"""

import argparse
import io
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zipfile

MASK = 0xFFFFFFFF
A = 0x41C64E6D
B = 0x114514
C = 0xC001BABE


def rol32(value, count):
    return ((value << count) | (value >> (32 - count))) & MASK


def recover(data):
    if len(data) < 30 or data[-6:] != b"LOCKED":
        raise ValueError("Missing LOCKED trailer")
    original_size = struct.unpack_from("<I", data, len(data) - 10)[0]
    padded_size = (original_size + 15) & ~15
    if original_size < 4 or padded_size + 26 != len(data):
        raise ValueError("Invalid trailer size")

    cipher0 = struct.unpack_from("<I", data)[0]
    state1 = ((cipher0 - C) & MASK) ^ rol32(0x04034B50, 13)
    state0 = ((state1 - B) * pow(A, -1, 1 << 32)) & MASK
    state = state0
    plaintext = bytearray()
    for offset in range(0, padded_size, 4):
        state = (state * A + B) & MASK
        cipher = struct.unpack_from("<I", data, offset)[0]
        value = ((cipher - C) & MASK) ^ state
        plain = rol32(value, 19)  # rotate right by 13
        plaintext.extend(struct.pack("<I", plain))
        if ((rol32(plain, 13) ^ state) + C) & MASK != cipher:
            raise ValueError("Encryption round-trip mismatch")

    result = bytes(plaintext[:original_size])
    with zipfile.ZipFile(io.BytesIO(result)) as archive:
        bad_member = archive.testzip()
        if bad_member is not None:
            raise ValueError("ZIP CRC mismatch: " + bad_member)
        root = ET.fromstring(archive.read("word/document.xml"))
        text = "".join(
            node.text or ""
            for node in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t")
        )
    flags = re.findall(r"flag\{[^}]+\}", text)
    return result, state0, state1, flags


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("flag.docx"))
    args = parser.parse_args()
    result, state0, state1, flags = recover(args.input.read_bytes())
    args.out.write_bytes(result)
    print(f"Initial seed: 0x{state0:08x}; first state: 0x{state1:08x}")
    print(f"Restored {len(result)} bytes; all ZIP CRCs passed: {args.out}")
    print(f"Flag matches: {len(flags)} (redacted)")


if __name__ == "__main__":
    main()
