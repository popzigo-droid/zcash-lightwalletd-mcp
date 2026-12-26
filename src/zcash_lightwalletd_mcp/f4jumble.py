"""ZIP-316 F4Jumble permutation and CompactSize TLV helpers.

Implements the unkeyed 4-round Feistel network specified in Zcash ZIP-316:
- Input length M in [48, 4_194_368] bytes.
- l_L = min(64, len(M) // 2), l_R = len(M) - l_L.
- Round function H_i uses BLAKE2b(digest_size=l_L, person=b"UA_F4Jumble_H" + [i, 0, 0]).
- Round function G_i uses BLAKE2b(digest_size=chunk_len, person=b"UA_F4Jumble_G" + [i] + le16(j))
  in 64-byte chunks across l_R bytes.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Tuple

MIN_LEN = 48
MAX_LEN = 4_194_368
MAX_BLOCK = 64

_PERS_H_PREFIX = b"UA_F4Jumble_H"
_PERS_G_PREFIX = b"UA_F4Jumble_G"


def _xor_into(target: bytearray, mask: bytes) -> None:
    for idx in range(len(target)):
        target[idx] ^= mask[idx]


def _h_round(i: int, right: bytes, l_l: int) -> bytes:
    person = _PERS_H_PREFIX + bytes([i, 0, 0])
    return hashlib.blake2b(right, digest_size=l_l, person=person).digest()


def _g_round(i: int, left: bytes, l_r: int) -> bytes:
    # For l_r <= 64, a single BLAKE2b call suffices; for larger inputs split into 64-byte chunks.
    out = bytearray()
    num_blocks = (l_r + MAX_BLOCK - 1) // MAX_BLOCK
    for j in range(num_blocks):
        chunk_len = min(MAX_BLOCK, l_r - j * MAX_BLOCK)
        person = _PERS_G_PREFIX + bytes([i]) + struct.pack("<H", j)
        out.extend(hashlib.blake2b(left, digest_size=chunk_len, person=person).digest())
    return bytes(out)


def f4jumble(message: bytes) -> bytes:
    """Apply the forward ZIP-316 F4Jumble permutation."""
    length = len(message)
    if not (MIN_LEN <= length <= MAX_LEN):
        raise ValueError(f"F4Jumble length {length} outside ZIP-316 bounds [{MIN_LEN}, {MAX_LEN}].")
    l_l = min(MAX_BLOCK, length // 2)
    l_r = length - l_l
    a = bytearray(message[:l_l])
    b = bytearray(message[l_l:])

    _xor_into(b, _g_round(0, bytes(a), l_r))
    _xor_into(a, _h_round(0, bytes(b), l_l))
    _xor_into(b, _g_round(1, bytes(a), l_r))
    _xor_into(a, _h_round(1, bytes(b), l_l))

    return bytes(a + b)


def f4jumble_inv(jumbled: bytes) -> bytes:
    """Apply the inverse ZIP-316 F4Jumble permutation."""
    length = len(jumbled)
    if not (MIN_LEN <= length <= MAX_LEN):
        raise ValueError(f"F4Jumble length {length} outside ZIP-316 bounds [{MIN_LEN}, {MAX_LEN}].")
    l_l = min(MAX_BLOCK, length // 2)
    l_r = length - l_l
    c = bytearray(jumbled[:l_l])
    d = bytearray(jumbled[l_l:])

    _xor_into(c, _h_round(1, bytes(d), l_l))
    _xor_into(d, _g_round(1, bytes(c), l_r))
    _xor_into(c, _h_round(0, bytes(d), l_l))
    _xor_into(d, _g_round(0, bytes(c), l_r))

    return bytes(c + d)


def encode_compact_size(value: int) -> bytes:
    """Encode a non-negative integer using Bitcoin/Zcash CompactSize."""
    if value < 0:
        raise ValueError("CompactSize cannot encode negative values.")
    if value < 0xFD:
        return struct.pack("<B", value)
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def decode_compact_size(buf: bytes, offset: int) -> Tuple[int, int]:
    """Decode canonical CompactSize at offset; returns (value, new_offset)."""
    if offset >= len(buf):
        raise ValueError("Truncated CompactSize.")
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        if offset + 2 > len(buf):
            raise ValueError("Truncated CompactSize (uint16).")
        val = struct.unpack_from("<H", buf, offset)[0]
        if val < 0xFD:
            raise ValueError("Non-canonical CompactSize (uint16).")
        return val, offset + 2
    if first == 0xFE:
        if offset + 4 > len(buf):
            raise ValueError("Truncated CompactSize (uint32).")
        val = struct.unpack_from("<I", buf, offset)[0]
        if val <= 0xFFFF:
            raise ValueError("Non-canonical CompactSize (uint32).")
        return val, offset + 4
    if offset + 8 > len(buf):
        raise ValueError("Truncated CompactSize (uint64).")
    val = struct.unpack_from("<Q", buf, offset)[0]
    if val <= 0xFFFFFFFF:
        raise ValueError("Non-canonical CompactSize (uint64).")
    return val, offset + 8
