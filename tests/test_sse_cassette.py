from __future__ import annotations

import asyncio
import pathlib
from typing import AsyncIterator

import httpx
import pytest

from pytest_sse_cassette import SseCassette, SseCassetteMissError


class _MockStreamingMcpTransport(httpx.AsyncBaseTransport):
    def __init__(self) -> None:
        self.calls = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1

        class _InfiniteAfterDoneStream(httpx.AsyncByteStream):
            def __init__(self) -> None:
                self.closed = False

            async def __aiter__(self) -> AsyncIterator[bytes]:
                yield b'event: message\ndata: {"token":"sk-proj-secretkey01234567890123456789"}\n\n'
                yield b'event: message\ndata: {"delta":"Hello MCP"}\n\n'
                yield b"event: message\ndata: [DONE]\n\n"
                # Notice: like real fastmcp Streamable-HTTP keepalive SSE, server stays open until client breaks!
                while not self.closed:
                    await asyncio.sleep(0.05)

            async def aclose(self) -> None:
                self.closed = True

        return httpx.Response(
            status_code=200,
            headers={
                "content-type": "text/event-stream",
                "mcp-session-id": "secret-session-999",
            },
            stream=_InfiniteAfterDoneStream(),
        )


def test_async_sse_early_break_does_not_hang_and_scrubs_secrets(tmp_path: pathlib.Path) -> None:
    # Regression proof for kevin1024/vcrpy#989: streaming SSE server that stays open until client breaks on [DONE]
    cassette_file = tmp_path / "mcp_stream.json"
    upstream = _MockStreamingMcpTransport()

    async def _record_and_replay() -> None:
        c_rec = SseCassette(cassette_file, mode="rewrite")
        async with c_rec.async_client(upstream=upstream) as client:
            collected: list[str] = []
            async with client.stream(
                "POST",
                "https://mcp.example.com/sse?api_key=querysecret123",
                headers={"Authorization": "Bearer sk-ant-api03-supersecrettoken1234567890"},
                json={"jsonrpc": "2.0", "method": "tools/call", "id": 1},
            ) as resp:
                async for line in resp.aiter_lines():
                    collected.append(line)
                    if "[DONE]" in line:
                        break
            assert any("Hello MCP" in s for s in collected)
        c_rec.save()
        assert upstream.calls == 1

        raw_json = cassette_file.read_text(encoding="utf-8")
        assert "querysecret123" not in raw_json
        assert "sk-ant-api03-" not in raw_json
        assert "sk-proj-secretkey" not in raw_json
        assert "secret-session-999" not in raw_json
        assert "[REDACTED]" in raw_json

        # Offline strict CI replay (`mode="none"`): zero upstream calls!
        c_rep = SseCassette(cassette_file, mode="none")
        async with c_rep.async_client() as offline_client:
            replayed: list[str] = []
            async with offline_client.stream(
                "POST",
                "https://mcp.example.com/sse?api_key=ci_dummy",
                json={"jsonrpc": "2.0", "method": "tools/call", "id": 1},
            ) as resp2:
                async for line in resp2.aiter_lines():
                    replayed.append(line)
            assert any("Hello MCP" in s for s in replayed)

            with pytest.raises(SseCassetteMissError):
                await offline_client.get("https://mcp.example.com/unrecorded")

    asyncio.run(_record_and_replay())


@pytest.mark.sse_cassette(mode="rewrite")
def test_pytest_fixture_integration(sse_cassette: SseCassette) -> None:
    def _handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True, "url": str(req.url)})

    try:
        with sse_cassette.client(upstream=httpx.MockTransport(_handler)) as client:
            r = client.get("https://api.example.com/ping?token=hide_me")
            assert r.json()["ok"] is True
        sse_cassette.save()
        assert sse_cassette.path.exists()
        assert "hide_me" not in sse_cassette.path.read_text(encoding="utf-8")
    finally:
        if sse_cassette.path.exists():
            sse_cassette.path.unlink()
        if sse_cassette.path.parent.exists() and not any(sse_cassette.path.parent.iterdir()):
            sse_cassette.path.parent.rmdir()


def test_split_utf8_multibyte_and_split_secret_across_chunks_and_direct_transport_replay(tmp_path: pathlib.Path) -> None:
    cassette_file = tmp_path / "split_utf8.json"
    emoji_bytes = "🚀".encode("utf-8")  # 4-byte UTF-8 sequence

    class _SplitStream(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            # Split both a 4-byte emoji AND an OpenAI secret across chunk boundaries!
            yield b"data: hi " + emoji_bytes[:2] + b""
            yield emoji_bytes[2:] + b" sk-proj-splitsecret"
            yield b"0123456789abcdef0123456789\n\n"

        async def aclose(self) -> None:
            return None

    class _SplitTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=_SplitStream())

    async def _run() -> None:
        c = SseCassette(cassette_file, mode="rewrite")
        async with c.async_client(upstream=_SplitTransport()) as client:
            async with client.stream(
                "GET",
                "http://localhost:8000/v1/sk-proj-pathsecret01234567890123456789#frag=ghp_1234567890abcdefghijklmnop",
            ) as resp:
                text = "".join([chunk async for chunk in resp.aiter_text()])
                assert "🚀" in text
        c.save()

        raw = cassette_file.read_text(encoding="utf-8")
        assert "splitsecret" not in raw
        assert "pathsecret" not in raw
        assert "ghp_1234567890" not in raw
        assert "base64" not in raw  # incremental UTF-8 decoder prevented base64 fallback!

        # Direct transport replay must attach request so raise_for_status() succeeds
        c2 = SseCassette(cassette_file, mode="none")
        transport = c2.async_transport()
        req = httpx.Request(
            "GET",
            "http://localhost:8000/v1/sk-proj-pathsecret01234567890123456789#frag=ghp_1234567890abcdefghijklmnop",
        )
        replayed = await transport.handle_async_request(req)
        replayed.raise_for_status()
        await replayed.aread()
        assert "🚀" in replayed.text
        await transport.aclose()

    asyncio.run(_run())


@pytest.mark.sse_cassette(mode="rewrite", match_body=False, redact_headers=["x-custom-secret"])
def test_marker_kwargs_forwarded(sse_cassette: SseCassette) -> None:
    assert sse_cassette.match_body is False
    assert "x-custom-secret" in sse_cassette.redact_headers
