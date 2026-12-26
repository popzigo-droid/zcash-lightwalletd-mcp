# Security Policy — `zcash-lightwalletd-mcp`

## Strictly Read-Only Security Invariant

This MCP server is **read-only by design**:

- **Zero seed / mnemonic handling:** It never generates, imports, stores, logs, or accepts BIP-39 mnemonics or seed phrases.
- **Zero spending / private key handling:** Tool requests containing forbidden field names (`seed`, `mnemonic`, `spending_key`, `unified_spending_key`, `private_key`, `wif`, `xprv`, etc.) or matching known spending/private key prefixes (`secret-extended-key-main1...`, `xprv...`, `SK...`) are immediately rejected with JSON-RPC error `-32602`.
- **Zero transaction signing or broadcasting:** There is no wallet state, no prover, and no `sendrawtransaction` / `SendTransaction` tool.
- **SSRF protection on telemetry endpoints:** Remote telemetry URLs must use HTTPS on port 443, contain no embedded credentials, and resolve away from private, loopback, link-local, or reserved IP ranges (`.local`, `.internal`, `.lan`, `127.0.0.1`, `10.x.x.x`, `169.254.x.x`, `192.168.x.x`, etc.).
- **Exact decimal math:** All ZEC and zatoshi calculations use Python `Decimal` rather than floating point.
- **Privacy warning surfacing:** When a ZIP-321 URI targets a transparent address or includes a plaintext memo, warnings are explicitly returned in the tool response so AI agents can inform the user before any wallet action.

## Disclaimer

This software provides deterministic validation, URI formatting, and read-only telemetry helpers. It is not a wallet, not a security audit certification, and not financial or legal advice.
