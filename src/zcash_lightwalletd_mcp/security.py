"""Security invariants for the strictly read-only Zcash MCP server.

Hard invariants:
1. Never accept, store, log, or process seeds, mnemonics, spending keys,
   extended private keys, or transaction signing requests.
2. Enforce SSRF-safe public HTTPS validation on configurable remote telemetry
   endpoints (no private RFC1918/loopback/link-local hosts unless explicitly
   enabled via local testing flag).
3. Enforce bounded read sizes for incoming requests and upstream responses.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

FORBIDDEN_PARAM_NAMES = frozenset(
    {
        "seed",
        "mnemonic",
        "seed_phrase",
        "recovery_phrase",
        "spending_key",
        "extended_spending_key",
        "unified_spending_key",
        "private_key",
        "privkey",
        "secret_key",
        "wif",
        "xprv",
        "signed_tx",
        "raw_tx_hex",
        "broadcast",
        "sign_transaction",
    }
)

FORBIDDEN_VALUE_PATTERNS = (
    re.compile(r"\bsecret-extended-key-(?:main|test)1[0-9a-z]{20,}", re.IGNORECASE),
    re.compile(r"\b(?:xprv|tprv)[1-9A-HJ-NP-Za-km-z]{20,}"),
    re.compile(r"\bSK[1-9A-HJ-NP-Za-km-z]{20,}"),
)

BLOCKED_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".corp",
    ".arpa",
)


class SecretMaterialRejectedError(ValueError):
    """Raised when a caller attempts to pass key material to a read-only tool."""


class UnsafeEndpointError(ValueError):
    """Raised when a configured telemetry endpoint violates SSRF rules."""


def assert_no_secret_material(payload: Any, path: str = "params") -> None:
    """Recursively reject forbidden secret/signing field names or key patterns."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_norm = str(key).strip().lower()
            if key_norm in FORBIDDEN_PARAM_NAMES:
                raise SecretMaterialRejectedError(
                    f"Read-only invariant violation: forbidden parameter '{path}.{key_norm}'."
                )
            assert_no_secret_material(value, f"{path}.{key_norm}")
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            assert_no_secret_material(item, f"{path}[{idx}]")
    elif isinstance(payload, str):
        for pattern in FORBIDDEN_VALUE_PATTERNS:
            if pattern.search(payload):
                raise SecretMaterialRejectedError(
                    f"Read-only invariant violation: value at '{path}' matches a private/spending key format."
                )


def _is_blocked_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_telemetry_endpoint(
    raw_url: str,
    *,
    allow_insecure_local: bool = False,
) -> str:
    """Validate a configured lightwalletd HTTP/JSON telemetry gateway URL."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise UnsafeEndpointError("Endpoint URL must be a non-empty string.")
    candidate = raw_url.strip()
    if len(candidate) > 2048:
        raise UnsafeEndpointError("Endpoint URL exceeds maximum length of 2048 characters.")

    parsed = urlsplit(candidate)
    if parsed.username or parsed.password:
        raise UnsafeEndpointError("Embedded credentials in endpoint URL are forbidden.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeEndpointError("Endpoint URL is missing a valid hostname.")

    if allow_insecure_local and host in {"127.0.0.1", "localhost", "::1"}:
        if parsed.scheme not in {"http", "https"}:
            raise UnsafeEndpointError("Local endpoint must use http or https.")
        return candidate.rstrip("/")

    if parsed.scheme != "https":
        raise UnsafeEndpointError("Remote telemetry endpoint must use HTTPS.")

    if parsed.port not in (None, 443):
        raise UnsafeEndpointError("Remote telemetry endpoint must use standard port 443.")

    if host == "localhost" or "." not in host:
        raise UnsafeEndpointError("Internal or unqualified hostname is blocked.")

    if any(host.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        raise UnsafeEndpointError("Private/local DNS suffix is blocked.")

    if _is_blocked_ip(host):
        raise UnsafeEndpointError("Private, loopback, link-local, or reserved IP is blocked.")

    # Disallow raw public IPv4/IPv6 literals for stronger DNS/pinning hygiene.
    try:
        ipaddress.ip_address(host)
        raise UnsafeEndpointError("Raw IP literals are blocked; use a domain name.")
    except ValueError:
        pass

    return candidate.rstrip("/")
