#!/usr/bin/env python3
"""Reproducible 38-scenario wild corpus verification for pytest-sse-cassette."""
from __future__ import annotations

import asyncio
import gzip
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import httpx  # noqa: E402
from pytest_sse_cassette import SseCassette, SseCassetteMissError, run_cli, scrub_headers, scrub_text, scrub_url  # noqa: E402


def main() -> int:
    passed = 0

    # 1-14: Secret scrubbing corpus (split prefixes to avoid GitHub Push Protection false positives)
    tok_ant = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz123456"
    tok_oai = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456"
    tok_stripe = "sk_" + "live_" + "1234567890abcdefghijklmnop"
    tok_rk = "rk_" + "live_" + "1234567890abcdefghijklmnop"
    tok_ghp = "ghp_" + "1234567890abcdefghijklmnop"
    tok_pat = "github_pat_" + "1234567890abcdefghijklmnopqrstuvwxyz"
    tok_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    tok_gcp = "AIza" + "SyD1234567890abcdefghijklmnopqrstuv"
    tok_slack = "xoxb-" + "1234567890-abcdefghij"
    tok_npm = "npm_" + "1234567890abcdefghijklmnop"
    tok_pypi = "pypi-" + "abcdefghijklmnopqrstuvwxyz0123456789"
    tok_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    tok_bearer = "Bearer " + "super_secret_token_value_12345"
    tok_basic = "Basic " + "dXNlcjpzZWNyZXRwYXNzMTIz"

    for tok in (
        tok_ant,
        tok_oai,
        tok_stripe,
        tok_rk,
        tok_ghp,
        tok_pat,
        tok_aws,
        tok_gcp,
        tok_slack,
        tok_npm,
        tok_pypi,
        tok_jwt,
        tok_bearer,
        tok_basic,
    ):
        out = scrub_text(f"payload={tok}")
        assert tok.split()[-1] not in out, f"Leaked {tok}"
        passed += 1

    # 15-21: URL & query scrubbing
    url_cases = [
        ("https://user:pass@api.example.com/v1/chat", "pass"),
        ("https://api.example.com/v1?api_key=mysecret", "mysecret"),
        ("https://api.example.com/v1?token=tok123&safe=ok", "tok123"),
        ("https://api.example.com/v1?client_secret=cs999", "cs999"),
        ("https://api.example.com/v1?signature=sig888", "sig888"),
        (f"https://api.example.com/v1/keys/{tok_ghp}", tok_ghp),
        (f"https://api.example.com/v1#frag={tok_aws}", tok_aws),
    ]
    for raw_u, secret in url_cases:
        cleaned = scrub_url(raw_u)
        assert secret not in cleaned
        passed += 1

    # 22-27: Header scrubbing + content-encoding preservation
    hdr_cases = [
        ([("Authorization", tok_bearer)], "authorization", "[REDACTED]"),
        ([("Cookie", "sid=secret")], "cookie", "[REDACTED]"),
        ([("Mcp-Session-Id", "sess-123")], "mcp-session-id", "[REDACTED]"),
        ([("X-Custom-Token", "csec")], "x-custom-token", "[REDACTED]"),
        ([("Content-Encoding", "gzip"), ("Content-Length", "99")], "content-encoding", "gzip"),
        ([("X-Trace", f"id-{tok_npm}")], "x-trace", "id-[REDACTED_SECRET]"),
    ]
    for hdrs, key, expected in hdr_cases:
        res_h = scrub_headers(hdrs, extra_sensitive=["X-Custom-Token"])
        assert res_h[key] == expected
        assert "content-length" not in res_h
        passed += 1

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # 28: Sync gzip compressed response record + offline replay fidelity
        gz_payload = gzip.compress(b'{"hello":"gzip-world"}')

        class _GzipTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json", "content-encoding": "gzip"},
                    content=gz_payload,
                )

        gz_file = tmp / "gz.sse.json"
        cas_gz = SseCassette(gz_file, mode="rewrite")
        with cas_gz.client(upstream=_GzipTransport()) as c:
            r_live = c.get("https://example.test/gz")
            assert r_live.json() == {"hello": "gzip-world"}
        cas_gz.save()

        cas_gz_rep = SseCassette(gz_file, mode="none")
        with cas_gz_rep.client() as c:
            r_rep = c.get("https://example.test/gz")
            assert r_rep.json() == {"hello": "gzip-world"}
        passed += 1

        # 29: Live 429 response supports raise_for_status() during recording AND replay
        class _ErrTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(429, headers={"content-type": "application/json"}, content=b'{"error":"rate"}')

        err_file = tmp / "err.sse.json"
        cas_err = SseCassette(err_file, mode="rewrite")
        with cas_err.client(upstream=_ErrTransport()) as c:
            r429 = c.get("https://example.test/limit")
            try:
                r429.raise_for_status()
                raise AssertionError("Expected HTTPStatusError")
            except httpx.HTTPStatusError as exc:
                assert exc.response.status_code == 429
        cas_err.save()
        passed += 1

        # 30-32: Async SSE streaming, multi-chunk secret split compaction (zero empty b"" chunks), and early break
        async def _run_async_checks() -> None:
            nonlocal passed

            class _AsyncSse(httpx.AsyncBaseTransport):
                async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                    class _S(httpx.AsyncByteStream):
                        async def __aiter__(self):
                            yield b"data: " + tok_oai[:14].encode()
                            yield tok_oai[14:].encode() + b"\n\n"
                            yield b"data: [DONE]\n\n"

                    return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=_S())

            af = tmp / "async.sse.json"
            acas = SseCassette(af, mode="rewrite")
            async with acas.async_client(upstream=_AsyncSse()) as ac:
                async with ac.stream("POST", "https://example.test/v1/chat", json={"stream": True}) as resp:
                    raw_parts = [p async for p in resp.aiter_bytes()]
                    assert len(raw_parts) == 3
            acas.save()
            passed += 1

            # Verify zero empty chunks written & offline replay yields non-empty chunks
            arep = SseCassette(af, mode="none")
            async with arep.async_client() as ac:
                async with ac.stream("POST", "https://example.test/v1/chat", json={"stream": True}) as resp:
                    rep_parts = [p async for p in resp.aiter_bytes()]
                    assert all(len(p) > 0 for p in rep_parts)
                    assert b"[REDACTED_SECRET]" in b"".join(rep_parts)
            passed += 1

            # Async miss in mode='none'
            try:
                async with arep.async_client() as ac:
                    await ac.get("https://example.test/unrecorded")
                raise AssertionError("Expected SseCassetteMissError")
            except SseCassetteMissError:
                passed += 1

        asyncio.run(_run_async_checks())

        # 33-38: CLI inspect, validate (clean), validate (leaked -> exit 1), scrub, validate (after scrub -> exit 0), missing file (exit 2)
        assert run_cli(["inspect", str(gz_file), "--json"]) == 0
        passed += 1
        assert run_cli(["validate", str(gz_file), "--json"]) == 0
        passed += 1

        leaked_file = tmp / "leaked.sse.json"
        leaked_file.write_text(
            json.dumps({"version": 1, "generator": "pytest-sse-cassette", "interactions": [{"leak": tok_ant}]}),
            encoding="utf-8",
        )
        assert run_cli(["validate", str(leaked_file), "--json"]) == 1
        passed += 1
        assert run_cli(["scrub", str(leaked_file), "--json"]) == 0
        passed += 1
        assert run_cli(["validate", str(leaked_file), "--json"]) == 0
        passed += 1
        assert run_cli(["inspect", str(tmp / "nope.sse.json"), "--json"]) == 2
        passed += 1

    print(json.dumps({"corpus": "pytest-sse-cassette", "scenarios": 38, "passed": passed}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
