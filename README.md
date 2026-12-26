# `zcash-lightwalletd-mcp`

> **Strictly read-only privacy MCP server for the Zcash ecosystem** (zero runtime dependencies, pure Python 3.10+ stdlib, MIT License).

Enables AI coding assistants and privacy-conscious agents to validate Zcash addresses, generate/parse strict **ZIP-321 Payment Request URIs**, and inspect read-only **`lightwalletd` / shielded pool telemetry** — **without ever touching seeds, spending keys, or transaction signing**.

## Features

1. **ZIP-316 Unified / Sapling / Transparent Address Validator (`zcash_validate_address`)**
   - Unified Addresses (`u1...`, `utest1...`, `uregtest1...`): full **Bech32m** checksum verification, **ZIP-316 F4Jumble** inversion (`BLAKE2b`), 16-byte HRP padding check, CompactSize TLV receiver decoding (`0x00` P2PKH, `0x01` P2SH, `0x02` Sapling, `0x03` Orchard), ascending-order & duplicate rejection, and transparent-only UA rejection.
   - Sapling (`zs1...`, `ztestsapling1...`, `zregtestsapling1...`): **Bech32** checksum + exact 43-byte payload check.
   - Transparent (`t1...`, `t3...`, `tm...`, `t2...`): **Base58Check** double-SHA256 checksum + 2-byte version prefix check (`0x1CB8`, `0x1CBD`, `0x1D25`, `0x1CBA`).
   - Explicitly rejects deprecated legacy Sprout (`zc...` / `zt...`) addresses.

2. **ZIP-321 Payment Request URI Generator & Strict Parser (`zcash_parse_zip321_uri`, `zcash_build_zip321_uri`)**
   - Exact `Decimal` precision (no IEEE-754 float rounding); enforces `<= 8` fractional digits and `<= 21,000,000 ZEC`.
   - Multi-recipient `paramindex` support (`.1` .. `.9999`, rejecting leading zeros such as `.01`).
   - Unpadded RFC 4648 **Base64URL** memo encoding/decoding (`<= 512` decoded bytes; rejects `=`, `+`, `/`).
   - Rejects memos attached to transparent addresses per ZIP-321 privacy rules.
   - Rejects unknown required parameters prefixed with `req-` and records unknown optional parameters transparently.
   - Surfaces explicit privacy warnings when a URI exposes a plaintext memo or targets a transparent pool.

3. **Read-Only `lightwalletd` Telemetry (`zcash_get_lightd_info`, `zcash_get_block_height`, `zcash_get_shielded_pool_telemetry`)**
   - **`offline_mock` mode (default):** deterministic offline snapshot clearly labeled `is_live_chain_data: false` for CI, agent prototyping, and reproducible testing.
   - **`live_http_json` mode:** queries any SSRF-validated HTTPS read-only JSON gateway sitting in front of `lightwalletd` gRPC (`--endpoint https://...`).
   - Computes exact `Decimal` shielded total and shielded ratio percentages across Sprout, Sapling, Orchard, and Transparent pools.

4. **Security-First MCP Server (`stdio`, JSON-RPC 2.0)**
   - Implements `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`.
   - Marks every tool with `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`.
   - Actively blocks forbidden parameter names and spending/private key patterns (`secret-extended-key-main1...`, `xprv...`, `seed`, `mnemonic`, etc.).

## Architecture & Honesty Note

Pure Python stdlib ships without an HTTP/2 protobuf gRPC client. Accordingly, v1.0.0 uses zero external dependencies and exposes a clean pluggable HTTPS JSON telemetry adapter (`live_http_json`) alongside the deterministic `offline_mock` mode. Native `lightwalletd` gRPC (`tonic` / `grpcio` sidecar) support is scoped as Milestone 2 in our Zcash Community Grants roadmap.

## Quickstart

```bash
# Run the full test suite (zero pip installs required)
PYTHONPATH=src python -m unittest discover -s tests -v

# Start the MCP server on stdio (offline_mock mode)
PYTHONPATH=src python -m zcash_lightwalletd_mcp

# Start against a live read-only HTTPS JSON telemetry gateway
PYTHONPATH=src python -m zcash_lightwalletd_mcp --endpoint https://your-readonly-bridge.example.org
```

## Example MCP Client Configuration

```json
{
  "mcpServers": {
    "zcash-lightwalletd-mcp": {
      "command": "python",
      "args": ["-m", "zcash_lightwalletd_mcp"],
      "env": {
        "PYTHONPATH": "/path/to/zcash-lightwalletd-mcp/src"
      }
    }
  }
}
```

## License

MIT — see [LICENSE](LICENSE).
