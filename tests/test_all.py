"""Comprehensive unit & integration test suite for zcash-lightwalletd-mcp."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import unittest
from decimal import Decimal
from pathlib import Path

SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from zcash_lightwalletd_mcp.addresses import (
    TYPECODE_ORCHARD,
    TYPECODE_P2PKH,
    TYPECODE_P2SH,
    TYPECODE_SAPLING,
    encode_sapling_address,
    encode_transparent_address,
    encode_unified_address,
    validate_zcash_address,
)
from zcash_lightwalletd_mcp.bech32 import (
    EncodingError,
    base58check_decode,
    base58check_encode,
    bech32_decode,
    bech32_encode,
    convertbits,
)
from zcash_lightwalletd_mcp.f4jumble import (
    decode_compact_size,
    encode_compact_size,
    f4jumble,
    f4jumble_inv,
)
from zcash_lightwalletd_mcp.security import (
    SecretMaterialRejectedError,
    UnsafeEndpointError,
    assert_no_secret_material,
    validate_telemetry_endpoint,
)
from zcash_lightwalletd_mcp.server import ZcashMcpServer
from zcash_lightwalletd_mcp.telemetry import LightwalletdReadOnlyClient
from zcash_lightwalletd_mcp.zip321 import (
    decode_memo_base64url,
    encode_memo_base64url,
    generate_zip321_uri,
    parse_zip321_uri,
)


def _sample_ua(network: str = "mainnet", *, include_p2pkh: bool = True, include_sapling: bool = True) -> str:
    receivers = []
    if include_p2pkh:
        receivers.append((TYPECODE_P2PKH, bytes(range(20))))
    if include_sapling:
        receivers.append((TYPECODE_SAPLING, bytes([0x22] * 43)))
    receivers.append((TYPECODE_ORCHARD, bytes([0x33] * 43)))
    return encode_unified_address(receivers, network=network)


class TestBech32AndBase58(unittest.TestCase):
    def test_bech32_roundtrip(self) -> None:
        raw = bytes([0x11] * 43)
        encoded = bech32_encode("zs", convertbits(raw, 8, 5, pad=True), spec="bech32")
        hrp, data, spec = bech32_decode(encoded)
        self.assertEqual(hrp, "zs")
        self.assertEqual(spec, "bech32")
        self.assertEqual(bytes(convertbits(data, 5, 8, pad=False)), raw)

    def test_bech32m_roundtrip(self) -> None:
        raw = bytes(range(48))
        encoded = bech32_encode("u", convertbits(raw, 8, 5, pad=True), spec="bech32m")
        hrp, data, spec = bech32_decode(encoded)
        self.assertEqual(hrp, "u")
        self.assertEqual(spec, "bech32m")
        self.assertEqual(bytes(convertbits(data, 5, 8, pad=False)), raw)

    def test_bech32_rejects_mixed_case(self) -> None:
        encoded = bech32_encode("zs", convertbits(bytes([0x05] * 43), 8, 5, pad=True), spec="bech32")
        mixed = encoded[:4].upper() + encoded[4:]
        with self.assertRaises(EncodingError):
            bech32_decode(mixed)

    def test_bech32_detects_checksum_tamper(self) -> None:
        encoded = bech32_encode("zs", convertbits(bytes([0x05] * 43), 8, 5, pad=True), spec="bech32")
        tampered = encoded[:-1] + ("q" if encoded[-1] != "q" else "p")
        with self.assertRaises(EncodingError):
            bech32_decode(tampered)

    def test_base58check_roundtrip_and_tamper(self) -> None:
        payload = b"\x1c\xb8" + bytes(range(20))
        b58 = base58check_encode(payload)
        self.assertTrue(b58.startswith("t1"))
        self.assertEqual(base58check_decode(b58), payload)
        bad = b58[:-1] + ("2" if b58[-1] != "2" else "3")
        with self.assertRaises(EncodingError):
            base58check_decode(bad)

    def test_base58check_rejects_invalid_chars(self) -> None:
        with self.assertRaises(EncodingError):
            base58check_decode("t1invalid0OIl")


class TestF4JumbleAndCompactSize(unittest.TestCase):
    def test_f4jumble_roundtrip_various_lengths(self) -> None:
        for length in (48, 64, 128, 256):
            msg = bytes((i * 37 + 13) % 256 for i in range(length))
            jumbled = f4jumble(msg)
            self.assertNotEqual(jumbled, msg)
            self.assertEqual(f4jumble_inv(jumbled), msg)

    def test_f4jumble_single_bit_avalanche(self) -> None:
        msg = bytes(range(128))
        j1 = f4jumble(msg)
        flipped = bytearray(msg)
        flipped[10] ^= 0x01
        j2 = f4jumble(bytes(flipped))
        diff_bytes = sum(1 for a, b in zip(j1, j2) if a != b)
        self.assertGreater(diff_bytes, 100)

    def test_f4jumble_rejects_too_short(self) -> None:
        with self.assertRaises(ValueError):
            f4jumble(b"short" * 5)

    def test_compact_size_canonical_roundtrip(self) -> None:
        for val in (0, 1, 252, 253, 65535, 65536, 1_000_000):
            encoded = encode_compact_size(val)
            decoded, offset = decode_compact_size(encoded, 0)
            self.assertEqual(decoded, val)
            self.assertEqual(offset, len(encoded))

    def test_compact_size_rejects_non_canonical(self) -> None:
        with self.assertRaises(ValueError):
            decode_compact_size(b"\xfd\x05\x00", 0)


class TestAddressValidation(unittest.TestCase):
    def test_valid_transparent_mainnet_p2pkh_t1(self) -> None:
        addr = encode_transparent_address(bytes([0xAB] * 20), addr_type="p2pkh", network="mainnet")
        res = validate_zcash_address(addr, expected_network="mainnet")
        self.assertTrue(res.valid)
        self.assertEqual(res.address_type, "transparent_p2pkh")
        self.assertEqual(res.network, "mainnet")
        self.assertFalse(res.is_shielded)
        self.assertTrue(res.checksum_valid)

    def test_valid_transparent_mainnet_p2sh_t3(self) -> None:
        addr = encode_transparent_address(bytes([0xCD] * 20), addr_type="p2sh", network="mainnet")
        res = validate_zcash_address(addr)
        self.assertTrue(res.valid)
        self.assertEqual(res.address_type, "transparent_p2sh")
        self.assertTrue(addr.startswith("t3"))

    def test_valid_transparent_testnet_tm_and_t2(self) -> None:
        tm = encode_transparent_address(bytes([0x12] * 20), addr_type="p2pkh", network="testnet")
        t2 = encode_transparent_address(bytes([0x34] * 20), addr_type="p2sh", network="testnet")
        self.assertTrue(tm.startswith("tm"))
        self.assertTrue(t2.startswith("t2"))
        self.assertTrue(validate_zcash_address(tm, expected_network="testnet").valid)
        self.assertTrue(validate_zcash_address(t2, expected_network="testnet").valid)

    def test_valid_sapling_mainnet_and_testnet(self) -> None:
        main = encode_sapling_address(bytes([0x44] * 43), network="mainnet")
        test = encode_sapling_address(bytes([0x55] * 43), network="testnet")
        r_main = validate_zcash_address(main, expected_network="mainnet")
        r_test = validate_zcash_address(test, expected_network="testnet")
        self.assertTrue(r_main.valid and r_main.is_shielded and r_main.encoding == "bech32")
        self.assertTrue(r_test.valid and r_test.is_shielded and r_test.network == "testnet")

    def test_valid_unified_mainnet_u1_with_orchard_sapling_p2pkh(self) -> None:
        ua = _sample_ua("mainnet")
        self.assertTrue(ua.startswith("u1"))
        res = validate_zcash_address(ua, expected_network="mainnet")
        self.assertTrue(res.valid, msg=str(res.errors))
        self.assertEqual(res.address_type, "unified")
        self.assertEqual(res.encoding, "bech32m")
        self.assertTrue(res.is_shielded)
        self.assertEqual(res.preferred_receiver, "orchard")
        self.assertEqual([r.name for r in res.receivers], ["p2pkh", "sapling", "orchard"])

    def test_valid_unified_testnet_utest1(self) -> None:
        ua = _sample_ua("testnet", include_p2pkh=False, include_sapling=False)
        self.assertTrue(ua.startswith("utest1"))
        res = validate_zcash_address(ua, expected_network="testnet")
        self.assertTrue(res.valid, msg=str(res.errors))
        self.assertEqual(res.preferred_receiver, "orchard")

    def test_unified_rejects_wrong_bech32_spec(self) -> None:
        ua = _sample_ua("mainnet")
        hrp, data, _ = bech32_decode(ua)
        wrong_spec = bech32_encode(hrp, data, spec="bech32")
        res = validate_zcash_address(wrong_spec)
        self.assertFalse(res.valid)
        self.assertTrue(any("Bech32m" in e for e in res.errors))

    def test_unified_rejects_transparent_only_ua(self) -> None:
        tlv = encode_compact_size(TYPECODE_P2PKH) + encode_compact_size(20) + bytes([0x11] * 20)
        # Pad TLV so total with 16B HRP padding >= 48B (use invalid second transparent receiver too).
        tlv2 = tlv + encode_compact_size(TYPECODE_P2SH) + encode_compact_size(20) + bytes([0x22] * 20)
        jumbled = f4jumble(tlv2 + b"u".ljust(16, b"\x00"))
        addr = bech32_encode("u", convertbits(jumbled, 8, 5, pad=True), spec="bech32m")
        res = validate_zcash_address(addr)
        self.assertFalse(res.valid)
        self.assertTrue(any("transparent-only" in e for e in res.errors))

    def test_unified_rejects_unsorted_receivers(self) -> None:
        tlv = (
            encode_compact_size(TYPECODE_ORCHARD) + encode_compact_size(43) + bytes([0x33] * 43)
            + encode_compact_size(TYPECODE_SAPLING) + encode_compact_size(43) + bytes([0x22] * 43)
        )
        jumbled = f4jumble(tlv + b"u".ljust(16, b"\x00"))
        addr = bech32_encode("u", convertbits(jumbled, 8, 5, pad=True), spec="bech32m")
        res = validate_zcash_address(addr)
        self.assertFalse(res.valid)
        self.assertTrue(any("sorted ascending" in e for e in res.errors))

    def test_network_mismatch_and_legacy_sprout_rejected(self) -> None:
        ua = _sample_ua("mainnet")
        self.assertFalse(validate_zcash_address(ua, expected_network="testnet").valid)
        sprout = validate_zcash_address("zcFakeLegacySproutAddressExample123456789")
        self.assertFalse(sprout.valid)
        self.assertEqual(sprout.address_type, "legacy_sprout_deprecated")

    def test_sapling_wrong_length_rejected(self) -> None:
        short = bech32_encode("zs", convertbits(bytes([0x01] * 20), 8, 5, pad=True), spec="bech32")
        res = validate_zcash_address(short)
        self.assertFalse(res.valid)
        self.assertTrue(any("43 bytes" in e for e in res.errors))


class TestZip321(unittest.TestCase):
    def test_single_recipient_roundtrip_with_memo_and_decimal(self) -> None:
        ua = _sample_ua("mainnet")
        built = generate_zip321_uri(
            [
                {
                    "address": ua,
                    "amount": "1.23456789",
                    "memo": "Invoice #2026-42 — Thank you!",
                    "label": "Open Source Grant",
                    "message": "Read-only demo URI",
                }
            ]
        )
        self.assertTrue(built["valid"])
        self.assertEqual(built["total_amount_zec"], "1.23456789")
        self.assertEqual(built["total_amount_zatoshis"], 123_456_789)
        self.assertEqual(built["payments"][0]["memo_utf8_preview"], "Invoice #2026-42 — Thank you!")
        self.assertTrue(built["privacy_warnings"])

        reparsed = parse_zip321_uri(built["uri"])
        self.assertTrue(reparsed.valid)
        self.assertEqual(reparsed.total_amount_zatoshis, 123_456_789)

    def test_multi_recipient_roundtrip(self) -> None:
        ua1 = _sample_ua("mainnet", include_p2pkh=True)
        sap = encode_sapling_address(bytes([0x66] * 43), network="mainnet")
        t1 = encode_transparent_address(bytes([0x77] * 20), addr_type="p2pkh", network="mainnet")
        built = generate_zip321_uri(
            [
                {"address": ua1, "amount": "0.10000000", "memo": "Pool A"},
                {"address": sap, "amount": "0.20000000", "memo": "Pool B"},
                {"address": t1, "amount": "0.30000000", "label": "Transparent tip"},
            ]
        )
        self.assertTrue(built["valid"])
        # Exact Decimal arithmetic: 0.1 + 0.2 + 0.3 == 0.6 (not 0.6000000000000001)
        self.assertEqual(built["total_amount_zec"], "0.6")
        self.assertEqual(built["total_amount_zatoshis"], 60_000_000)
        self.assertEqual(len(built["payments"]), 3)
        self.assertIsNone(built["payments"][0]["index"])
        self.assertEqual(built["payments"][1]["index"], 1)
        self.assertEqual(built["payments"][2]["index"], 2)

    def test_non_sequential_paramindex_allowed(self) -> None:
        ua1 = _sample_ua("mainnet")
        ua2 = encode_sapling_address(bytes([0x88] * 43), network="mainnet")
        uri = f"zcash:{ua1}?amount=1&address.5={ua2}&amount.5=2.5"
        res = parse_zip321_uri(uri)
        self.assertTrue(res.valid, msg=str(res.errors))
        self.assertEqual(res.total_amount_zec, "3.5")
        self.assertEqual(res.payments[1].index, 5)

    def test_leading_zero_paramindex_rejected(self) -> None:
        ua1 = _sample_ua("mainnet")
        res = parse_zip321_uri(f"zcash:{ua1}?amount.01=1")
        self.assertFalse(res.valid)
        self.assertTrue(any("leading zeros" in e for e in res.errors))

    def test_invalid_amounts_rejected(self) -> None:
        ua = _sample_ua("mainnet")
        for bad_amt in ("-1", "1.123456789", "21000000.00000001", "1e-5", "1,000", "1.", ".5"):
            res = parse_zip321_uri(f"zcash:{ua}?amount={bad_amt}")
            self.assertFalse(res.valid, msg=f"Should reject amount={bad_amt}")

    def test_memo_padding_and_non_urlsafe_rejected(self) -> None:
        padded = base64.urlsafe_b64encode(b"a").decode("ascii")  # ends with ==
        self.assertIsNotNone(decode_memo_base64url(padded)[1])
        self.assertIsNotNone(decode_memo_base64url("ab+c")[1])
        self.assertIsNotNone(decode_memo_base64url("ab/c")[1])

    def test_memo_max_512_bytes_enforced(self) -> None:
        exact_512 = encode_memo_base64url(b"x" * 512)
        raw, err = decode_memo_base64url(exact_512)
        self.assertIsNone(err)
        self.assertEqual(len(raw or b""), 512)
        with self.assertRaises(ValueError):
            encode_memo_base64url(b"x" * 513)

    def test_memo_on_transparent_address_rejected(self) -> None:
        t1 = encode_transparent_address(bytes([0x19] * 20), addr_type="p2pkh", network="mainnet")
        memo_b64 = encode_memo_base64url("secret?")
        res = parse_zip321_uri(f"zcash:{t1}?amount=0.5&memo={memo_b64}")
        self.assertFalse(res.valid)
        self.assertTrue(any("forbids 'memo'" in e for e in res.errors))

    def test_unknown_req_param_rejected_optional_ignored(self) -> None:
        ua = _sample_ua("mainnet")
        bad = parse_zip321_uri(f"zcash:{ua}?amount=1&req-future=1")
        self.assertFalse(bad.valid)
        self.assertTrue(any("Unsupported required parameter" in e for e in bad.errors))

        ok = parse_zip321_uri(f"zcash:{ua}?amount=1&x-vendor-note=hello")
        self.assertTrue(ok.valid)
        self.assertEqual(ok.ignored_params, ["x-vendor-note"])

    def test_duplicate_param_and_authority_prefix_rejected(self) -> None:
        ua = _sample_ua("mainnet")
        self.assertFalse(parse_zip321_uri(f"zcash://{ua}?amount=1").valid)
        self.assertFalse(parse_zip321_uri(f"zcash:{ua}?address={ua}&amount=1").valid)
        self.assertFalse(parse_zip321_uri(f"zcash:{ua}?amount=1&amount=2").valid)


class TestSecurityAndTelemetry(unittest.TestCase):
    def test_secret_material_invariant_rejects_keys(self) -> None:
        with self.assertRaises(SecretMaterialRejectedError):
            assert_no_secret_material({"mnemonic": "abandon ability able"})
        with self.assertRaises(SecretMaterialRejectedError):
            assert_no_secret_material({"spending_key": "placeholder"})
        with self.assertRaises(SecretMaterialRejectedError):
            assert_no_secret_material({"address": "secret-extended-key-main1qqqqqqqqqqqqqqqqqqqqqqqqqqqq"})

    def test_ssrf_endpoint_guard_blocks_unsafe_urls(self) -> None:
        for bad in (
            "http://example.org",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://localhost",
            "https://bridge.internal",
            "https://user:pass@example.org",
            "https://example.org:8443",
        ):
            with self.assertRaises(UnsafeEndpointError, msg=f"Should block {bad}"):
                validate_telemetry_endpoint(bad)
        self.assertEqual(
            validate_telemetry_endpoint("https://telemetry.example.org/"),
            "https://telemetry.example.org",
        )

    def test_telemetry_offline_mock_exact_decimals(self) -> None:
        client = LightwalletdReadOnlyClient()
        self.assertEqual(client.mode, "offline_mock")
        info = client.get_lightd_info()
        self.assertFalse(info["is_live_chain_data"])
        self.assertTrue(info["read_only"])

        height = client.get_block_height()
        self.assertEqual(height["sync_lag_blocks"], 0)

        pools = client.get_shielded_pool_telemetry()
        p = pools["pools"]
        self.assertEqual(
            Decimal(p["sprout_zec"]) + Decimal(p["sapling_zec"]) + Decimal(p["orchard_zec"]),
            Decimal(p["shielded_total_zec"]),
        )
        self.assertEqual(
            Decimal(p["shielded_total_zec"]) + Decimal(p["transparent_zec"]),
            Decimal(p["total_zec"]),
        )

    def test_telemetry_live_http_json_injected_transport(self) -> None:
        def fake_fetcher(url: str, timeout: float) -> dict:
            self.assertTrue(url.startswith("https://telemetry.example.org/v1/lightd/"))
            if url.endswith("/pools"):
                return {
                    "network": "mainnet",
                    "block_height": 3_000_000,
                    "pools_zec": {
                        "sprout": "10",
                        "sapling": "20",
                        "orchard": "70",
                        "transparent": "100",
                    },
                }
            return {"block_height": 3_000_000, "estimated_height": 3_000_002, "network": "mainnet"}

        client = LightwalletdReadOnlyClient(endpoint="https://telemetry.example.org", fetcher=fake_fetcher)
        h = client.get_block_height()
        self.assertTrue(h["is_live_chain_data"])
        self.assertEqual(h["sync_lag_blocks"], 2)
        p = client.get_shielded_pool_telemetry()
        self.assertEqual(p["pools"]["shielded_ratio_percent"], "50.00")


class TestMcpServerAndStdio(unittest.TestCase):
    def test_mcp_jsonrpc_lifecycle_and_all_tools(self) -> None:
        server = ZcashMcpServer()
        init = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "zcash-lightwalletd-mcp")
        self.assertIsNone(server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"], {})

        tools_resp = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tools = tools_resp["result"]["tools"]
        self.assertEqual(len(tools), 6)
        self.assertTrue(all(t["annotations"]["readOnlyHint"] is True for t in tools))

        ua = _sample_ua("mainnet")
        val_call = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "zcash_validate_address", "arguments": {"address": ua}},
            }
        )
        self.assertTrue(val_call["result"]["structuredContent"]["valid"])

        build_call = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "zcash_build_zip321_uri",
                    "arguments": {"payments": [{"address": ua, "amount": "0.5", "memo": "hi"}]},
                },
            }
        )
        uri = build_call["result"]["structuredContent"]["uri"]
        parse_call = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "zcash_parse_zip321_uri", "arguments": {"uri": uri}},
            }
        )
        self.assertTrue(parse_call["result"]["structuredContent"]["valid"])

        for tool_name in (
            "zcash_get_lightd_info",
            "zcash_get_block_height",
            "zcash_get_shielded_pool_telemetry",
        ):
            r = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": {}},
                }
            )
            self.assertFalse(r["result"]["isError"])

    def test_mcp_rejects_secret_param_and_unknown_method(self) -> None:
        server = ZcashMcpServer()
        bad = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "zcash_validate_address", "arguments": {"mnemonic": "test words"}},
            }
        )
        self.assertEqual(bad["error"]["code"], -32602)

        unknown = server.handle_message({"jsonrpc": "2.0", "id": 11, "method": "wallet/signTransaction"})
        self.assertEqual(unknown["error"]["code"], -32601)

    def test_stdio_subprocess_roundtrip(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = SRC_DIR
        payload = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                "not-valid-json",
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "zcash_lightwalletd_mcp"],
            input=payload,
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
            check=True,
        )
        lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(lines[1]["error"]["code"], -32700)
        self.assertEqual(len(lines[2]["result"]["tools"]), 6)


if __name__ == "__main__":
    unittest.main()
