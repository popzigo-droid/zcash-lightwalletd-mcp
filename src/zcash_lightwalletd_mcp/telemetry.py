"""Read-only lightwalletd / block-height and shielded pool telemetry client.

Modes:
- offline_mock (default): deterministic snapshot strictly labeled as simulated
  offline test data (no network access required).
- live_http_json: queries a configured HTTPS read-only JSON proxy gateway
  over lightwalletd gRPC (SSRF-checked, timeout-bounded, read-only GET).

Note: Native HTTP/2 protobuf gRPC streaming requires optional external packages
(grpcio/protobuf), which are intentionally omitted from the zero-dependency core.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from decimal import Decimal
from typing import Any, Callable, Optional

from .security import validate_telemetry_endpoint

MAX_RESPONSE_BYTES = 262_144
DEFAULT_TIMEOUT_SEC = 6.0

# Deterministic offline fixture (explicitly tagged as offline_mock in every output).
OFFLINE_SNAPSHOT = {
    "network": "mainnet",
    "chain_name": "main",
    "lightd_version": "v0.4.18-mock",
    "vendor": "ReadOnlyOfflineSnapshot",
    "branch_id": "c8e71055",
    "consensus_branch": "NU6",
    "block_height": 2_845_120,
    "estimated_height": 2_845_120,
    "sapling_activation_height": 419_200,
    "orchard_activation_height": 1_687_104,
    "pools_zec": {
        "sprout": "26890.12345678",
        "sapling": "1482310.50000000",
        "orchard": "2195420.75000000",
        "transparent": "12310450.25000000",
    },
    "recent_block_hash": "00000000004f8c2a1e9b7d6c5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a65",
    "timestamp_utc": "2026-12-26T00:00:00Z",
}


HttpFetcher = Callable[[str, float], dict[str, Any]]


def _default_http_get_json(url: str, timeout: float) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Accept": "application/json",
            "User-Agent": "zcash-lightwalletd-mcp/1.0 (read-only)",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - SSRF validated upstream
        status = getattr(resp, "status", 200)
        if status != 200:
            raise RuntimeError(f"Telemetry endpoint returned HTTP {status}.")
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError(f"Telemetry response exceeded {MAX_RESPONSE_BYTES} bytes.")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise RuntimeError("Telemetry endpoint must return a JSON object.")
        return data


def _compute_pool_summary(pools_zec: dict[str, str]) -> dict[str, Any]:
    sprout = Decimal(str(pools_zec.get("sprout", "0")))
    sapling = Decimal(str(pools_zec.get("sapling", "0")))
    orchard = Decimal(str(pools_zec.get("orchard", "0")))
    transparent = Decimal(str(pools_zec.get("transparent", "0")))

    shielded_total = sprout + sapling + orchard
    circulating = shielded_total + transparent
    ratio_pct = (
        (shielded_total / circulating * Decimal("100")).quantize(Decimal("0.01"))
        if circulating > 0
        else Decimal("0.00")
    )
    return {
        "sprout_zec": str(sprout),
        "sapling_zec": str(sapling),
        "orchard_zec": str(orchard),
        "transparent_zec": str(transparent),
        "shielded_total_zec": str(shielded_total),
        "total_zec": str(circulating),
        "shielded_ratio_percent": str(ratio_pct),
    }


class LightwalletdReadOnlyClient:
    """Strictly read-only telemetry client supporting offline mock and HTTPS JSON bridge."""

    def __init__(
        self,
        *,
        endpoint: Optional[str] = None,
        allow_insecure_local: bool = False,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        fetcher: Optional[HttpFetcher] = None,
    ) -> None:
        self._timeout_sec = timeout_sec
        self._fetcher = fetcher or _default_http_get_json
        if endpoint:
            self._endpoint: Optional[str] = validate_telemetry_endpoint(
                endpoint,
                allow_insecure_local=allow_insecure_local,
            )
            self._mode = "live_http_json"
        else:
            self._endpoint = None
            self._mode = "offline_mock"

    @property
    def mode(self) -> str:
        return self._mode

    def _provenance(self) -> dict[str, Any]:
        if self._mode == "offline_mock":
            return {
                "mode": "offline_mock",
                "is_live_chain_data": False,
                "data_provenance": "deterministic_snapshot_for_testing",
                "endpoint": None,
            }
        return {
            "mode": "live_http_json",
            "is_live_chain_data": True,
            "data_provenance": "remote_read_only_https_gateway",
            "endpoint": self._endpoint,
        }

    def get_lightd_info(self) -> dict[str, Any]:
        if self._mode == "offline_mock":
            snap = OFFLINE_SNAPSHOT
            return {
                **self._provenance(),
                "chain_name": snap["chain_name"],
                "version": snap["lightd_version"],
                "vendor": snap["vendor"],
                "branch_id": snap["branch_id"],
                "consensus_branch": snap["consensus_branch"],
                "block_height": snap["block_height"],
                "estimated_height": snap["estimated_height"],
                "sapling_activation_height": snap["sapling_activation_height"],
                "orchard_activation_height": snap["orchard_activation_height"],
                "read_only": True,
            }
        data = self._fetcher(f"{self._endpoint}/v1/lightd/info", self._timeout_sec)
        return {**self._provenance(), **data, "read_only": True}

    def get_block_height(self) -> dict[str, Any]:
        if self._mode == "offline_mock":
            snap = OFFLINE_SNAPSHOT
            return {
                **self._provenance(),
                "network": snap["network"],
                "block_height": snap["block_height"],
                "estimated_height": snap["estimated_height"],
                "sync_lag_blocks": max(0, snap["estimated_height"] - snap["block_height"]),
                "tip_hash": snap["recent_block_hash"],
                "snapshot_timestamp_utc": snap["timestamp_utc"],
            }
        data = self._fetcher(f"{self._endpoint}/v1/lightd/height", self._timeout_sec)
        height = int(data.get("block_height", 0))
        est = int(data.get("estimated_height", height))
        return {
            **self._provenance(),
            "network": str(data.get("network", "mainnet")),
            "block_height": height,
            "estimated_height": est,
            "sync_lag_blocks": max(0, est - height),
            "tip_hash": data.get("tip_hash"),
        }

    def get_shielded_pool_telemetry(self) -> dict[str, Any]:
        if self._mode == "offline_mock":
            snap = OFFLINE_SNAPSHOT
            summary = _compute_pool_summary(snap["pools_zec"])
            return {
                **self._provenance(),
                "network": snap["network"],
                "block_height": snap["block_height"],
                "pools": summary,
                "snapshot_timestamp_utc": snap["timestamp_utc"],
            }
        data = self._fetcher(f"{self._endpoint}/v1/lightd/pools", self._timeout_sec)
        pools = data.get("pools_zec")
        if not isinstance(pools, dict):
            raise RuntimeError("Upstream telemetry missing 'pools_zec' object.")
        return {
            **self._provenance(),
            "network": str(data.get("network", "mainnet")),
            "block_height": int(data.get("block_height", 0)),
            "pools": _compute_pool_summary(pools),
        }
