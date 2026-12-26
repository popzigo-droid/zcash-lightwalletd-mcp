"""Pure-Python BIP-173 (Bech32), BIP-350 (Bech32m), and Base58Check codecs."""

from __future__ import annotations

import hashlib
from typing import Tuple

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CHARSET_MAP = {c: i for i, c in enumerate(CHARSET)}

BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {c: i for i, c in enumerate(BASE58_ALPHABET)}


class EncodingError(ValueError):
    """Raised on malformed Bech32, Bech32m, or Base58Check data."""


def _bech32_polymod(values: list[int]) -> int:
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp: str, data: list[int], spec: str) -> list[int]:
    const = BECH32M_CONST if spec == "bech32m" else BECH32_CONST
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: list[int], spec: str = "bech32") -> str:
    """Encode HRP + 5-bit data words into Bech32 or Bech32m."""
    if not hrp or any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise EncodingError("Invalid HRP.")
    hrp_lower = hrp.lower()
    if any(not (0 <= d < 32) for d in data):
        raise EncodingError("Data words must be 5-bit integers (0..31).")
    if spec not in {"bech32", "bech32m"}:
        raise EncodingError(f"Unsupported spec: {spec}")
    combined = data + _bech32_create_checksum(hrp_lower, data, spec)
    return f"{hrp_lower}1{''.join(CHARSET[d] for d in combined)}"


def bech32_decode(value: str, *, max_length: int = 1024) -> Tuple[str, list[int], str]:
    """Decode a Bech32 or Bech32m string, returning (hrp, data_5bit, spec)."""
    if not isinstance(value, str) or not value:
        raise EncodingError("Empty Bech32 string.")
    if len(value) > max_length:
        raise EncodingError(f"Bech32 string exceeds maximum length ({max_length}).")
    if any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise EncodingError("Bech32 string contains invalid ASCII characters.")
    if value.lower() != value and value.upper() != value:
        raise EncodingError("Mixed-case Bech32 string is forbidden.")
    lower = value.lower()
    pos = lower.rfind("1")
    if pos < 1 or pos + 7 > len(lower):
        raise EncodingError("Invalid separator position or missing checksum.")
    hrp = lower[:pos]
    data_part = lower[pos + 1 :]
    data: list[int] = []
    for ch in data_part:
        if ch not in CHARSET_MAP:
            raise EncodingError(f"Invalid Bech32 character '{ch}'.")
        data.append(CHARSET_MAP[ch])
    chk = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if chk == BECH32_CONST:
        spec = "bech32"
    elif chk == BECH32M_CONST:
        spec = "bech32m"
    else:
        raise EncodingError("Invalid Bech32/Bech32m checksum.")
    return hrp, data[:-6], spec


def convertbits(
    data: list[int] | bytes,
    frombits: int,
    tobits: int,
    pad: bool = True,
) -> list[int]:
    """General power-of-2 base conversion per BIP-173."""
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise EncodingError("Input value out of range for convertbits.")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise EncodingError("Invalid non-zero padding bits.")
    return ret


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def base58check_encode(payload: bytes) -> str:
    """Encode raw bytes with a 4-byte double-SHA256 checksum in Base58."""
    full = payload + _double_sha256(payload)[:4]
    num = int.from_bytes(full, "big")
    encoded = []
    while num > 0:
        num, rem = divmod(num, 58)
        encoded.append(BASE58_ALPHABET[rem])
    leading_zeros = 0
    for b in full:
        if b == 0:
            leading_zeros += 1
        else:
            break
    return "1" * leading_zeros + "".join(reversed(encoded))


def base58check_decode(value: str, *, max_length: int = 128) -> bytes:
    """Decode and checksum-verify a Base58Check string."""
    if not isinstance(value, str) or not value:
        raise EncodingError("Empty Base58Check string.")
    if len(value) > max_length:
        raise EncodingError(f"Base58Check string exceeds maximum length ({max_length}).")
    num = 0
    for ch in value:
        if ch not in BASE58_MAP:
            raise EncodingError(f"Invalid Base58 character '{ch}'.")
        num = num * 58 + BASE58_MAP[ch]
    leading_ones = len(value) - len(value.lstrip("1"))
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    decoded = b"\x00" * leading_ones + raw
    if len(decoded) < 5:
        raise EncodingError("Base58Check payload too short.")
    payload, checksum = decoded[:-4], decoded[-4:]
    expected = _double_sha256(payload)[:4]
    if checksum != expected:
        raise EncodingError("Invalid Base58Check checksum.")
    return payload
