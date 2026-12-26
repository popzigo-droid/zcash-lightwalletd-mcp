"""Strict ZIP-321 Zcash Payment Request URI generator, parser, and validator.

Spec compliance highlights:
- Uses exact Decimal arithmetic (no IEEE-754 float precision bugs).
- Enforces amount <= 21,000,000 ZEC and <= 8 fractional digits (1 zatoshi).
- Enforces unpadded RFC 4648 Base64URL memo encoding (<= 512 decoded bytes).
- Rejects memos attached to transparent-only addresses.
- Supports multi-recipient paramindex (e.g., address.1, amount.1, memo.1) with
  no leading zeros and up to 4 digits.
- Rejects unknown required parameters prefixed with 'req-'.
- Preserves unknown optional parameters in ignored_params for transparency.
"""

from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Optional
from urllib.parse import quote, unquote

from .addresses import validate_zcash_address

MAX_ZEC_AMOUNT = Decimal("21000000")
MAX_MEMO_BYTES = 512
MAX_URI_LENGTH = 8192

_AMOUNT_RE = re.compile(r"^\d+(?:\.\d{1,8})?$")
_INDEX_RE = re.compile(r"^[1-9]\d{0,3}$")
_BASE64URL_UNPADDED_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_PARAM_KEY_RE = re.compile(r"^([a-zA-Z0-9-]+)(?:\.([0-9]+))?$")

KNOWN_BASE_PARAMS = frozenset({"address", "amount", "memo", "label", "message"})


@dataclass
class Zip321Payment:
    index: Optional[int]
    address: str
    address_type: str
    network: str
    is_shielded: bool
    amount_zec: Optional[str] = None
    amount_zatoshis: Optional[int] = None
    memo_base64url: Optional[str] = None
    memo_length_bytes: Optional[int] = None
    memo_utf8_preview: Optional[str] = None
    label: Optional[str] = None
    message: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Zip321ParseResult:
    valid: bool
    uri: str
    payments: list[Zip321Payment] = field(default_factory=list)
    total_amount_zec: str = "0"
    total_amount_zatoshis: int = 0
    ignored_params: list[str] = field(default_factory=list)
    privacy_warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _format_decimal_zec(val: Decimal) -> str:
    if val != val.normalize() or "E" in str(val) or "e" in str(val):
        text = format(val, "f")
    else:
        text = str(val)
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def _parse_amount_strict(raw: str) -> tuple[Optional[Decimal], Optional[int], Optional[str]]:
    if not isinstance(raw, str) or not raw:
        return None, None, "Amount must be a non-empty decimal string."
    if not _AMOUNT_RE.fullmatch(raw):
        return (
            None,
            None,
            f"Invalid ZIP-321 amount '{raw}': must match digits with optional decimal point and at most 8 fractional digits (no commas, signs, or exponents).",
        )
    try:
        dec = Decimal(raw)
    except InvalidOperation:
        return None, None, f"Unable to parse decimal amount '{raw}'."
    if dec < 0:
        return None, None, "Amount must not be negative."
    if dec > MAX_ZEC_AMOUNT:
        return None, None, f"Amount {raw} exceeds maximum ZEC supply limit (21000000)."
    zatoshis = int(dec * Decimal("100000000"))
    return dec, zatoshis, None


def encode_memo_base64url(memo: str | bytes) -> str:
    """Encode a UTF-8 string or raw bytes as unpadded Base64URL (<= 512 bytes)."""
    raw = memo.encode("utf-8") if isinstance(memo, str) else bytes(memo)
    if len(raw) > MAX_MEMO_BYTES:
        raise ValueError(f"Memo exceeds maximum ZIP-321 size ({len(raw)} > {MAX_MEMO_BYTES} bytes).")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_memo_base64url(encoded: str) -> tuple[Optional[bytes], Optional[str]]:
    """Decode strict unpadded RFC 4648 Base64URL memo (<= 512 bytes)."""
    if not isinstance(encoded, str):
        return None, "Memo must be a string."
    if "=" in encoded:
        return None, "ZIP-321 memo must use unpadded Base64URL ('=' padding is forbidden)."
    if "+" in encoded or "/" in encoded:
        return None, "ZIP-321 memo must use URL-safe Base64URL ('-' and '_', not '+' or '/')."
    if not _BASE64URL_UNPADDED_RE.fullmatch(encoded):
        return None, "ZIP-321 memo contains invalid Base64URL characters."
    if len(encoded) % 4 == 1:
        return None, "ZIP-321 memo has invalid Base64URL length."
    padded = encoded + "=" * ((4 - len(encoded) % 4) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except Exception as exc:
        return None, f"Invalid Base64URL memo encoding: {exc}"
    if len(raw) > MAX_MEMO_BYTES:
        return None, f"Decoded memo exceeds {MAX_MEMO_BYTES} bytes (got {len(raw)})."
    return raw, None


def _strict_percent_decode(raw: str) -> str:
    # ZIP-321 uses RFC 3986 percent-encoding (not '+' for space).
    decoded = unquote(raw, encoding="utf-8", errors="strict")
    return decoded


def parse_zip321_uri(
    uri: str,
    *,
    expected_network: Optional[str] = None,
) -> Zip321ParseResult:
    """Strictly parse and validate a ZIP-321 Zcash payment request URI."""
    if not isinstance(uri, str) or not uri.strip():
        return Zip321ParseResult(valid=False, uri=str(uri), errors=["URI must be a non-empty string."])
    trimmed = uri.strip()
    if len(trimmed) > MAX_URI_LENGTH:
        return Zip321ParseResult(
            valid=False,
            uri=trimmed[:120] + "...",
            errors=[f"URI exceeds maximum length ({MAX_URI_LENGTH} characters)."],
        )
    if "#" in trimmed:
        return Zip321ParseResult(valid=False, uri=trimmed, errors=["URI fragments ('#') are forbidden in ZIP-321."])
    if not trimmed[:6].lower() == "zcash:":
        return Zip321ParseResult(valid=False, uri=trimmed, errors=["URI scheme must be 'zcash:'."])
    rest = trimmed[6:]
    if rest.startswith("//"):
        return Zip321ParseResult(
            valid=False,
            uri=trimmed,
            errors=["Authority prefix 'zcash://' is invalid in ZIP-321; use 'zcash:<address>...' or 'zcash:?...'."],
        )

    if "?" in rest:
        path_addr, query_str = rest.split("?", 1)
    else:
        path_addr, query_str = rest, ""

    errors: list[str] = []
    ignored_params: list[str] = []
    privacy_warnings: list[str] = []
    buckets: dict[int, dict[str, str]] = {}

    if path_addr:
        buckets[0] = {"address": path_addr}

    if query_str:
        pairs = query_str.split("&")
        for pair in pairs:
            if pair == "":
                continue
            if "=" not in pair:
                errors.append(f"Malformed query parameter missing '=': '{pair}'.")
                continue
            raw_key, raw_val = pair.split("=", 1)
            if not raw_key:
                errors.append("Empty parameter name in query string.")
                continue

            match = _PARAM_KEY_RE.fullmatch(raw_key)
            if not match:
                errors.append(f"Invalid parameter name format: '{raw_key}'.")
                continue
            base_name = match.group(1)
            idx_str = match.group(2)

            if idx_str is not None:
                if not _INDEX_RE.fullmatch(idx_str):
                    errors.append(
                        f"Invalid parameter index '.{idx_str}' on '{raw_key}' (must be 1..9999 without leading zeros)."
                    )
                    continue
                bucket_idx = int(idx_str)
            else:
                bucket_idx = 0

            if base_name.startswith("req-"):
                errors.append(f"Unsupported required parameter '{raw_key}' (ZIP-321 mandates rejection).")
                continue

            if base_name not in KNOWN_BASE_PARAMS:
                ignored_params.append(raw_key)
                continue

            bucket = buckets.setdefault(bucket_idx, {})
            if base_name in bucket:
                errors.append(f"Duplicate parameter '{base_name}' for payment index {bucket_idx}.")
                continue
            bucket[base_name] = raw_val

    if not buckets:
        errors.append("ZIP-321 URI contains no payment entries.")
        return Zip321ParseResult(valid=False, uri=trimmed, ignored_params=ignored_params, errors=errors)

    payments: list[Zip321Payment] = []
    total_dec = Decimal("0")
    total_zats = 0

    for idx in sorted(buckets.keys()):
        b = buckets[idx]
        addr_raw = b.get("address")
        if not addr_raw:
            errors.append(f"Payment index {idx} is missing a required 'address' parameter.")
            continue
        addr_res = validate_zcash_address(addr_raw, expected_network=expected_network)
        if not addr_res.valid:
            errors.append(f"Payment index {idx} invalid address: {'; '.join(addr_res.errors)}")

        amount_zec_str: Optional[str] = None
        amount_zats: Optional[int] = None
        if "amount" in b:
            dec, zats, err = _parse_amount_strict(b["amount"])
            if err:
                errors.append(f"Payment index {idx}: {err}")
            elif dec is not None and zats is not None:
                amount_zec_str = _format_decimal_zec(dec)
                amount_zats = zats
                total_dec += dec
                total_zats += zats

        memo_b64: Optional[str] = None
        memo_len: Optional[int] = None
        memo_preview: Optional[str] = None
        if "memo" in b:
            memo_b64 = b["memo"]
            memo_bytes, m_err = decode_memo_base64url(memo_b64)
            if m_err:
                errors.append(f"Payment index {idx}: {m_err}")
            elif memo_bytes is not None:
                memo_len = len(memo_bytes)
                try:
                    memo_preview = memo_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    memo_preview = f"<binary:{memo_bytes.hex()[:48]}>"
                privacy_warnings.append(
                    f"Payment index {idx} includes a memo visible in plaintext inside the URI/QR code before broadcast."
                )
            if addr_res.valid and not addr_res.is_shielded:
                errors.append(
                    f"Payment index {idx}: ZIP-321 forbids 'memo' on transparent address '{addr_raw}'."
                )

        label_val: Optional[str] = None
        if "label" in b:
            try:
                label_val = _strict_percent_decode(b["label"])
            except UnicodeDecodeError:
                errors.append(f"Payment index {idx}: invalid UTF-8 percent-encoding in 'label'.")

        msg_val: Optional[str] = None
        if "message" in b:
            try:
                msg_val = _strict_percent_decode(b["message"])
            except UnicodeDecodeError:
                errors.append(f"Payment index {idx}: invalid UTF-8 percent-encoding in 'message'.")

        if addr_res.valid and not addr_res.is_shielded:
            privacy_warnings.append(
                f"Payment index {idx} targets a transparent address; transaction graph and amount will be public."
            )

        payments.append(
            Zip321Payment(
                index=None if idx == 0 else idx,
                address=addr_raw,
                address_type=addr_res.address_type,
                network=addr_res.network,
                is_shielded=addr_res.is_shielded,
                amount_zec=amount_zec_str,
                amount_zatoshis=amount_zats,
                memo_base64url=memo_b64,
                memo_length_bytes=memo_len,
                memo_utf8_preview=memo_preview,
                label=label_val,
                message=msg_val,
            )
        )

    if total_dec > MAX_ZEC_AMOUNT:
        errors.append("Sum of all payment amounts exceeds 21,000,000 ZEC.")

    return Zip321ParseResult(
        valid=len(errors) == 0,
        uri=trimmed,
        payments=payments,
        total_amount_zec=_format_decimal_zec(total_dec),
        total_amount_zatoshis=total_zats,
        ignored_params=ignored_params,
        privacy_warnings=privacy_warnings,
        errors=errors,
    )


def generate_zip321_uri(
    payments: list[dict[str, Any]],
    *,
    expected_network: Optional[str] = None,
) -> dict[str, Any]:
    """Generate a validated ZIP-321 payment request URI for one or more recipients."""
    if not isinstance(payments, list) or not payments:
        raise ValueError("payments must be a non-empty list.")

    if len(payments) == 1:
        entry = payments[0]
        addr = str(entry.get("address", "")).strip()
        addr_res = validate_zcash_address(addr, expected_network=expected_network)
        if not addr_res.valid:
            raise ValueError(f"Invalid recipient address: {'; '.join(addr_res.errors)}")
        query_parts = _encode_payment_params(entry, addr_res.is_shielded, suffix="")
        uri = f"zcash:{addr}" + (f"?{'&'.join(query_parts)}" if query_parts else "")
    else:
        query_parts = []
        for idx, entry in enumerate(payments):
            suffix = "" if idx == 0 else f".{idx}"
            addr = str(entry.get("address", "")).strip()
            addr_res = validate_zcash_address(addr, expected_network=expected_network)
            if not addr_res.valid:
                raise ValueError(f"Invalid recipient address at index {idx}: {'; '.join(addr_res.errors)}")
            query_parts.append(f"address{suffix}={addr}")
            query_parts.extend(_encode_payment_params(entry, addr_res.is_shielded, suffix=suffix))
        uri = f"zcash:?{'&'.join(query_parts)}"

    parsed = parse_zip321_uri(uri, expected_network=expected_network)
    if not parsed.valid:
        raise ValueError(f"Generated URI failed self-validation: {'; '.join(parsed.errors)}")
    return parsed.to_dict()


def _encode_payment_params(entry: dict[str, Any], is_shielded: bool, suffix: str) -> list[str]:
    parts: list[str] = []
    if entry.get("amount") is not None and str(entry.get("amount")).strip() != "":
        raw_amount = str(entry["amount"]).strip()
        dec, _, err = _parse_amount_strict(raw_amount)
        if err or dec is None:
            raise ValueError(err or "Invalid amount.")
        parts.append(f"amount{suffix}={_format_decimal_zec(dec)}")

    if entry.get("memo") is not None and str(entry.get("memo")) != "":
        if not is_shielded:
            raise ValueError("ZIP-321 forbids attaching a memo to a transparent address.")
        memo_encoded = encode_memo_base64url(str(entry["memo"]))
        parts.append(f"memo{suffix}={memo_encoded}")

    if entry.get("label") is not None and str(entry.get("label")) != "":
        parts.append(f"label{suffix}={quote(str(entry['label']), safe='')}")

    if entry.get("message") is not None and str(entry.get("message")) != "":
        parts.append(f"message{suffix}={quote(str(entry['message']), safe='')}")

    return parts
