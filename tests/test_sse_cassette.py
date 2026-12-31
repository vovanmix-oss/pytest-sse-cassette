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
