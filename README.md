# pytest-sse-cassette

Deterministic `httpx` sync & async **Server-Sent Events (SSE), MCP Streamable-HTTP, and JSON/NDJSON VCR cassette recorder, OPSEC secret sanitizer, and `pytest` plugin** — solving [`kevin1024/vcrpy#989`](https://github.com/kevin1024/vcrpy/issues/989) where `vcrpy` and `pytest-recording` hang indefinitely on streaming SSE endpoints.

## Why `pytest-sse-cassette`?

- **Zero `httpcore` Monkey-Patch Hangs**: Intercepts cleanly at `httpx.AsyncBaseTransport` and `httpx.BaseTransport` using incremental `AsyncByteStream` / `SyncByteStream` chunk teeing so lazy SSE iteration and early `break` / `aclose()` after `[DONE]` never deadlock.
- **Automatic Pre-Disk OPSEC Redaction**: Scrubs `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Anthropic-Api-Key`, `Mcp-Session-Id`, URL query secrets (`api_key`, `token`, `key`, `secret`, `sig`), and inline credentials (`sk-ant-...`, `sk-proj-...`, `ghp_...`, `AKIA...`, JWTs) before persisting JSON cassettes.
- **First-Class `pytest` Fixture & Marker**: Use `sse_cassette.async_client(...)` or `@pytest.mark.sse_cassette` with `--sse-record-mode=auto|none|rewrite`.

## Quick Start

```python
import pytest

@pytest.mark.anyio
async def test_streaming_llm(sse_cassette):
    async with sse_cassette.async_client() as client:
        async with client.stream("POST", "https://api.example.com/v1/stream", json={"stream": True}) as resp:
            chunks = [chunk async for chunk in resp.aiter_text()]
            assert len(chunks) > 0
```

## License

MIT
