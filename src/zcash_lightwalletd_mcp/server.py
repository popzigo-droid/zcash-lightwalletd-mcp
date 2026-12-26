"""JSON-RPC 2.0 MCP Server (stdio transport) for read-only Zcash tooling."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Optional

from . import __version__
from .addresses import validate_zcash_address
from .security import SecretMaterialRejectedError, assert_no_secret_material
from .telemetry import LightwalletdReadOnlyClient
from .zip321 import generate_zip321_uri, parse_zip321_uri

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "zcash-lightwalletd-mcp"

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "zcash_validate_address",
        "description": "Validate a Zcash address (ZIP-316 Unified u1/utest1, Sapling zs1/ztestsapling1, Transparent t1/t3/tm/t2) with Bech32/Bech32m/F4Jumble/Base58Check verification. Strictly read-only.",
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "required": ["address"],
            "additionalProperties": False,
            "properties": {
                "address": {"type": "string", "description": "Zcash address string to validate."},
                "expected_network": {
                    "type": "string",
                    "enum": ["mainnet", "testnet", "regtest"],
                    "description": "Optional expected network check.",
                },
            },
        },
    },
    {
        "name": "zcash_parse_zip321_uri",
        "description": "Parse and strictly validate a ZIP-321 payment request URI (single or multi-recipient, Decimal ZEC precision, unpadded Base64URL memo, req-* rejection).",
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "required": ["uri"],
            "additionalProperties": False,
            "properties": {
                "uri": {"type": "string", "description": "ZIP-321 URI starting with 'zcash:'."},
                "expected_network": {
                    "type": "string",
                    "enum": ["mainnet", "testnet", "regtest"],
                },
            },
        },
    },
    {
        "name": "zcash_build_zip321_uri",
        "description": "Build and self-validate a ZIP-321 payment request URI from recipient descriptors using exact Decimal amounts and unpadded Base64URL memos.",
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "required": ["payments"],
            "additionalProperties": False,
            "properties": {
                "payments": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "required": ["address"],
                        "additionalProperties": False,
                        "properties": {
                            "address": {"type": "string"},
                            "amount": {"type": "string", "description": "Decimal ZEC string (max 8 decimals, <= 21000000)."},
                            "memo": {"type": "string", "description": "UTF-8 memo (<= 512 bytes); shielded recipients only."},
                            "label": {"type": "string"},
                            "message": {"type": "string"},
                        },
                    },
                },
                "expected_network": {
                    "type": "string",
                    "enum": ["mainnet", "testnet", "regtest"],
                },
            },
        },
    },
    {
        "name": "zcash_get_lightd_info",
        "description": "Return read-only lightwalletd server metadata, consensus branch, and chain height (offline_mock or configured HTTPS JSON bridge).",
        "annotations": {**READ_ONLY_ANNOTATIONS, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
    },
    {
        "name": "zcash_get_block_height",
        "description": "Return read-only latest synced block height, estimated height, and tip hash.",
        "annotations": {**READ_ONLY_ANNOTATIONS, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
    },
    {
        "name": "zcash_get_shielded_pool_telemetry",
        "description": "Return exact Decimal value-pool balances (Sprout, Sapling, Orchard, Transparent) and shielded ratio percentage.",
        "annotations": {**READ_ONLY_ANNOTATIONS, "openWorldHint": True},
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, indent=2, sort_keys=False),
            }
        ],
        "structuredContent": payload,
        "isError": is_error,
    }


class ZcashMcpServer:
    """Stateless, strictly read-only MCP JSON-RPC 2.0 request handler."""

    def __init__(self, telemetry_client: Optional[LightwalletdReadOnlyClient] = None) -> None:
        self.telemetry = telemetry_client or LightwalletdReadOnlyClient()

    def handle_message(self, message: dict[str, Any]) -> Optional[dict[str, Any]]:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")

        method = message.get("method")
        req_id = message.get("id")
        is_notification = "id" not in message

        if not isinstance(method, str) or not method:
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

        params = message.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected JSON object")

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": __version__,
                    },
                    "instructions": (
                        "Strictly read-only Zcash privacy utility MCP server. "
                        "Never supply seeds, mnemonics, spending keys, or private keys."
                    ),
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            try:
                assert_no_secret_material(params, "params")
            except SecretMaterialRejectedError as exc:
                return _jsonrpc_error(req_id, -32602, str(exc))

            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(req_id, -32602, "Missing tool name in tools/call.")
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Tool arguments must be an object.")

            res = self._dispatch_tool(tool_name, arguments)
            if is_notification:
                return None
            if res is None:
                return _jsonrpc_error(req_id, -32601, f"Unknown tool: {tool_name}")
            return {"jsonrpc": "2.0", "id": req_id, "result": res}

        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> Optional[dict[str, Any]]:
        try:
            if name == "zcash_validate_address":
                address = args.get("address")
                if not isinstance(address, str):
                    return _tool_result({"error": "Parameter 'address' must be a string."}, is_error=True)
                result = validate_zcash_address(address, expected_network=args.get("expected_network"))
                return _tool_result(result.to_dict(), is_error=False)

            if name == "zcash_parse_zip321_uri":
                uri = args.get("uri")
                if not isinstance(uri, str):
                    return _tool_result({"error": "Parameter 'uri' must be a string."}, is_error=True)
                result = parse_zip321_uri(uri, expected_network=args.get("expected_network"))
                return _tool_result(result.to_dict(), is_error=False)

            if name == "zcash_build_zip321_uri":
                payments = args.get("payments")
                if not isinstance(payments, list):
                    return _tool_result({"error": "Parameter 'payments' must be an array."}, is_error=True)
                built = generate_zip321_uri(payments, expected_network=args.get("expected_network"))
                return _tool_result(built, is_error=False)

            if name == "zcash_get_lightd_info":
                return _tool_result(self.telemetry.get_lightd_info(), is_error=False)

            if name == "zcash_get_block_height":
                return _tool_result(self.telemetry.get_block_height(), is_error=False)

            if name == "zcash_get_shielded_pool_telemetry":
                return _tool_result(self.telemetry.get_shielded_pool_telemetry(), is_error=False)

        except Exception as exc:
            return _tool_result({"error": str(exc)}, is_error=True)

        return None


def serve_stdio(server: ZcashMcpServer) -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP loop over stdin/stdout."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc.msg}")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = server.handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description="Strictly read-only privacy MCP server for Zcash.",
    )
    parser.add_argument(
        "--endpoint",
        default=None,
        help="Optional read-only HTTPS JSON telemetry gateway URL (defaults to deterministic offline_mock mode).",
    )
    parser.add_argument(
        "--allow-insecure-local",
        action="store_true",
        help="Allow http://localhost or http://127.0.0.1 for local bridge testing only.",
    )
    args = parser.parse_args(argv)
    client = LightwalletdReadOnlyClient(
        endpoint=args.endpoint,
        allow_insecure_local=args.allow_insecure_local,
    )
    return serve_stdio(ZcashMcpServer(client))


if __name__ == "__main__":
    raise SystemExit(main())
