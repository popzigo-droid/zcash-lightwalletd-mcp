"""Zcash address format validator (ZIP-316 Unified, Sapling, Transparent).

Read-only validation only: no private keys, seeds, or viewing keys are handled.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Optional

from .bech32 import (
    EncodingError,
    base58check_decode,
    base58check_encode,
    bech32_decode,
    bech32_encode,
    convertbits,
)
from .f4jumble import decode_compact_size, encode_compact_size, f4jumble, f4jumble_inv

# Transparent Base58Check 2-byte prefixes
PREFIX_MAINNET_P2PKH = b"\x1c\xb8"  # t1
PREFIX_MAINNET_P2SH = b"\x1c\xbd"  # t3
PREFIX_TESTNET_P2PKH = b"\x1d\x25"  # tm
PREFIX_TESTNET_P2SH = b"\x1c\xba"  # t2

# Unified Address receiver typecodes (ZIP-316)
TYPECODE_P2PKH = 0x00
TYPECODE_P2SH = 0x01
TYPECODE_SAPLING = 0x02
TYPECODE_ORCHARD = 0x03

RECEIVER_META = {
    TYPECODE_P2PKH: ("p2pkh", 20, False),
    TYPECODE_P2SH: ("p2sh", 20, False),
    TYPECODE_SAPLING: ("sapling", 43, True),
    TYPECODE_ORCHARD: ("orchard", 43, True),
}

UNIFIED_HRPS = {
    "u": "mainnet",
    "utest": "testnet",
    "uregtest": "regtest",
}

SAPLING_HRPS = {
    "zs": "mainnet",
    "ztestsapling": "testnet",
    "zregtestsapling": "regtest",
}

TRANSPARENT_PREFIXES = {
    PREFIX_MAINNET_P2PKH: ("transparent_p2pkh", "mainnet"),
    PREFIX_MAINNET_P2SH: ("transparent_p2sh", "mainnet"),
    PREFIX_TESTNET_P2PKH: ("transparent_p2pkh", "testnet"),
    PREFIX_TESTNET_P2SH: ("transparent_p2sh", "testnet"),
}


@dataclass
class ReceiverInfo:
    typecode: int
    name: str
    length_bytes: int
    is_shielded: bool


@dataclass
class AddressValidationResult:
    address: str
    valid: bool
    address_type: str = "unknown"
    network: str = "unknown"
    encoding: str = "unknown"
    checksum_valid: bool = False
    is_shielded: bool = False
    preferred_receiver: Optional[str] = None
    receivers: list[ReceiverInfo] = field(default_factory=list)
    privacy_recommendation: str = ""
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _validate_unified_payload(hrp: str, data_5bit: list[int]) -> tuple[list[ReceiverInfo], list[str]]:
    errors: list[str] = []
    receivers: list[ReceiverInfo] = []
    raw_jumbled = bytes(convertbits(data_5bit, 5, 8, pad=False))
    if len(raw_jumbled) < 48:
        return [], [f"Unified Address decoded length {len(raw_jumbled)} is below ZIP-316 minimum (48 bytes)."]
    un_jumbled = f4jumble_inv(raw_jumbled)
    if len(un_jumbled) < 16:
        return [], ["Unified Address missing 16-byte HRP padding."]

    expected_padding = hrp.encode("ascii").ljust(16, b"\x00")
    actual_padding = un_jumbled[-16:]
    if actual_padding != expected_padding:
        return [], ["Invalid ZIP-316 HRP padding (address corrupted or wrong network HRP)."]

    tlv = un_jumbled[:-16]
    offset = 0
    prev_typecode: Optional[int] = None
    seen_transparent = 0
    seen_shielded = 0

    while offset < len(tlv):
        try:
            typecode, offset = decode_compact_size(tlv, offset)
            rec_len, offset = decode_compact_size(tlv, offset)
        except ValueError as exc:
            errors.append(f"Malformed ZIP-316 TLV header: {exc}")
            break
        if offset + rec_len > len(tlv):
            errors.append("Truncated ZIP-316 receiver payload.")
            break
        offset += rec_len

        if prev_typecode is not None:
            if typecode == prev_typecode:
                errors.append(f"Duplicate ZIP-316 receiver typecode 0x{typecode:02x}.")
            elif typecode < prev_typecode:
                errors.append(
                    f"ZIP-316 receivers must be sorted ascending by typecode (0x{typecode:02x} after 0x{prev_typecode:02x})."
                )
        prev_typecode = typecode

        if typecode in RECEIVER_META:
            name, expected_len, is_shielded = RECEIVER_META[typecode]
            if rec_len != expected_len:
                errors.append(
                    f"Receiver '{name}' (0x{typecode:02x}) must be {expected_len} bytes, got {rec_len}."
                )
            if is_shielded:
                seen_shielded += 1
            else:
                seen_transparent += 1
            receivers.append(
                ReceiverInfo(
                    typecode=typecode,
                    name=name,
                    length_bytes=rec_len,
                    is_shielded=is_shielded,
                )
            )
        else:
            # Forward-compatible unknown receiver typecode preserved in ZIP-316.
            receivers.append(
                ReceiverInfo(
                    typecode=typecode,
                    name=f"unknown_0x{typecode:02x}",
                    length_bytes=rec_len,
                    is_shielded=False,
                )
            )

    if not receivers:
        errors.append("Unified Address contains zero receivers.")
    if seen_transparent > 1:
        errors.append("Unified Address must not contain both P2PKH and P2SH receivers.")
    if seen_shielded == 0 and seen_transparent > 0:
        errors.append("ZIP-316 forbids transparent-only Unified Addresses (must include a shielded receiver).")

    return receivers, errors


def _pick_preferred_receiver(receivers: list[ReceiverInfo]) -> Optional[str]:
    names = {r.name for r in receivers}
    for candidate in ("orchard", "sapling", "p2sh", "p2pkh"):
        if candidate in names:
            return candidate
    return receivers[0].name if receivers else None


def validate_zcash_address(
    address: str,
    expected_network: Optional[str] = None,
) -> AddressValidationResult:
    """Validate a Zcash mainnet/testnet/regtest address (read-only)."""
    if not isinstance(address, str) or not address.strip():
        return AddressValidationResult(
            address=str(address),
            valid=False,
            errors=["Address must be a non-empty string."],
        )
    addr = address.strip()
    if any(ch.isspace() for ch in addr):
        return AddressValidationResult(
            address=addr,
            valid=False,
            errors=["Address must not contain whitespace."],
        )

    lower = addr.lower()
    expected = expected_network.strip().lower() if expected_network else None
    if expected and expected not in {"mainnet", "testnet", "regtest"}:
        return AddressValidationResult(
            address=addr,
            valid=False,
            errors=[f"Unsupported expected_network '{expected_network}' (use mainnet, testnet, or regtest)."],
        )

    # Reject deprecated legacy Sprout addresses explicitly.
    if addr.startswith("zc") or addr.startswith("zt"):
        if not lower.startswith("ztestsapling1"):
            return AddressValidationResult(
                address=addr,
                valid=False,
                address_type="legacy_sprout_deprecated",
                network="mainnet" if addr.startswith("zc") else "testnet",
                encoding="base58check",
                errors=["Legacy Sprout addresses (zc/zt) are deprecated and rejected by this validator."],
            )

    # Bech32 / Bech32m candidates: Unified Addresses and Sapling addresses.
    if any(lower.startswith(f"{hrp}1") for hrp in (*UNIFIED_HRPS.keys(), *SAPLING_HRPS.keys())):
        try:
            hrp, data_5bit, spec = bech32_decode(addr, max_length=1024)
        except EncodingError as exc:
            return AddressValidationResult(
                address=addr,
                valid=False,
                encoding="bech32/bech32m",
                errors=[str(exc)],
            )

        if hrp in UNIFIED_HRPS:
            network = UNIFIED_HRPS[hrp]
            errors: list[str] = []
            if spec != "bech32m":
                errors.append(f"Unified Address must use Bech32m encoding, got {spec}.")
            receivers, tlv_errors = _validate_unified_payload(hrp, data_5bit)
            errors.extend(tlv_errors)
            if expected and network != expected:
                errors.append(f"Network mismatch: expected {expected}, address is {network}.")
            preferred = _pick_preferred_receiver(receivers)
            is_shielded = any(r.is_shielded for r in receivers)
            rec_note = (
                "Unified Address supports shielded value pools; wallets will prefer Orchard > Sapling."
                if is_shielded
                else "No supported shielded receiver detected."
            )
            return AddressValidationResult(
                address=addr,
                valid=len(errors) == 0,
                address_type="unified",
                network=network,
                encoding=spec,
                checksum_valid=True,
                is_shielded=is_shielded,
                preferred_receiver=preferred,
                receivers=receivers,
                privacy_recommendation=rec_note,
                errors=errors,
            )

        if hrp in SAPLING_HRPS:
            network = SAPLING_HRPS[hrp]
            errors = []
            if spec != "bech32":
                errors.append(f"Sapling address must use Bech32 encoding, got {spec}.")
            try:
                raw = bytes(convertbits(data_5bit, 5, 8, pad=False))
                if len(raw) != 43:
                    errors.append(f"Sapling address payload must be 43 bytes, got {len(raw)}.")
            except EncodingError as exc:
                errors.append(str(exc))
            if expected and network != expected:
                errors.append(f"Network mismatch: expected {expected}, address is {network}.")
            return AddressValidationResult(
                address=addr,
                valid=len(errors) == 0,
                address_type="sapling",
                network=network,
                encoding=spec,
                checksum_valid=True,
                is_shielded=True,
                preferred_receiver="sapling",
                receivers=[ReceiverInfo(TYPECODE_SAPLING, "sapling", 43, True)] if len(errors) == 0 else [],
                privacy_recommendation="Standalone Sapling shielded address. Consider migrating to a ZIP-316 Unified Address for Orchard support.",
                errors=errors,
            )

    # Transparent Base58Check addresses (t1, t3, tm, t2).
    if addr[:2] in {"t1", "t3", "tm", "t2"}:
        try:
            payload = base58check_decode(addr, max_length=64)
        except EncodingError as exc:
            return AddressValidationResult(
                address=addr,
                valid=False,
                encoding="base58check",
                errors=[str(exc)],
            )
        if len(payload) != 22:
            return AddressValidationResult(
                address=addr,
                valid=False,
                encoding="base58check",
                checksum_valid=True,
                errors=[f"Transparent address payload must be 22 bytes (2-byte prefix + 20-byte hash), got {len(payload)}."],
            )
        prefix = payload[:2]
        if prefix not in TRANSPARENT_PREFIXES:
            return AddressValidationResult(
                address=addr,
                valid=False,
                encoding="base58check",
                checksum_valid=True,
                errors=[f"Unknown transparent version prefix 0x{prefix.hex()}."],
            )
        addr_type, network = TRANSPARENT_PREFIXES[prefix]
        errors = []
        if expected and network != expected:
            errors.append(f"Network mismatch: expected {expected}, address is {network}.")
        return AddressValidationResult(
            address=addr,
            valid=len(errors) == 0,
            address_type=addr_type,
            network=network,
            encoding="base58check",
            checksum_valid=True,
            is_shielded=False,
            preferred_receiver="p2pkh" if addr_type == "transparent_p2pkh" else "p2sh",
            receivers=[],
            privacy_recommendation="Transparent address exposes sender, recipient, and amount publicly on-chain. Prefer a Unified Address (u1...) or Sapling (zs1...) for privacy.",
            errors=errors,
        )

    return AddressValidationResult(
        address=addr,
        valid=False,
        errors=["Unrecognized Zcash address prefix. Expected u1/utest1/uregtest1, zs1/ztestsapling1, or t1/t3/tm/t2."],
    )


def encode_transparent_address(hash20: bytes, *, addr_type: str = "p2pkh", network: str = "mainnet") -> str:
    """Encode a 20-byte public hash into a transparent Zcash address (utility/testing)."""
    if len(hash20) != 20:
        raise ValueError("Transparent hash must be exactly 20 bytes.")
    table = {
        ("p2pkh", "mainnet"): PREFIX_MAINNET_P2PKH,
        ("p2sh", "mainnet"): PREFIX_MAINNET_P2SH,
        ("p2pkh", "testnet"): PREFIX_TESTNET_P2PKH,
        ("p2sh", "testnet"): PREFIX_TESTNET_P2SH,
    }
    prefix = table.get((addr_type, network))
    if prefix is None:
        raise ValueError(f"Unsupported transparent address type/network: {addr_type}/{network}")
    return base58check_encode(prefix + hash20)


def encode_sapling_address(payload43: bytes, *, network: str = "mainnet") -> str:
    """Encode a 43-byte Sapling payment address (utility/testing)."""
    if len(payload43) != 43:
        raise ValueError("Sapling payload must be exactly 43 bytes.")
    hrp_map = {"mainnet": "zs", "testnet": "ztestsapling", "regtest": "zregtestsapling"}
    hrp = hrp_map.get(network)
    if hrp is None:
        raise ValueError(f"Unsupported network: {network}")
    return bech32_encode(hrp, convertbits(payload43, 8, 5, pad=True), spec="bech32")


def encode_unified_address(receivers: list[tuple[int, bytes]], *, network: str = "mainnet") -> str:
    """Encode sorted ZIP-316 receivers into a Unified Address (utility/testing)."""
    hrp_map = {"mainnet": "u", "testnet": "utest", "regtest": "uregtest"}
    hrp = hrp_map.get(network)
    if hrp is None:
        raise ValueError(f"Unsupported network: {network}")
    ordered = sorted(receivers, key=lambda pair: pair[0])
    tlv = bytearray()
    for typecode, data in ordered:
        tlv.extend(encode_compact_size(typecode))
        tlv.extend(encode_compact_size(len(data)))
        tlv.extend(data)
    padding = hrp.encode("ascii").ljust(16, b"\x00")
    jumbled = f4jumble(bytes(tlv) + padding)
    return bech32_encode(hrp, convertbits(jumbled, 8, 5, pad=True), spec="bech32m")
