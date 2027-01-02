from __future__ import annotations

import asyncio
import base64
import codecs
import hashlib
import json
import os
import pathlib
import time
from typing import Any, AsyncIterator, Iterator, cast

import httpx

from .redact import scrub_headers, scrub_text, scrub_url


class SseCassetteMissError(RuntimeError):
    pass


def _is_textual(content_type: str) -> bool:
    ct = content_type.lower()
    return any(tok in ct for tok in ("text/", "json", "xml", "javascript", "urlencoded"))


def _compute_signature(method: str, clean_url: str, clean_body: str | None, match_body: bool) -> str:
    h = hashlib.sha256()
    h.update(f"{method.upper()} {clean_url}".encode("utf-8"))
    if match_body and clean_body:
        h.update(b"\n")
        h.update(clean_body.encode("utf-8"))
    return h.hexdigest()[:24]


def _scrub_chunks_across_boundaries(chunks: list[dict[str, Any]]) -> None:
    # Scrub contiguous runs of utf8 chunks so secrets split across 2, 3, or N TCP chunks cannot leak
    n = len(chunks)
    i = 0
    while i < n:
        if chunks[i].get("encoding") != "utf8":
            i += 1
            continue
        j = i
        while j < n and chunks[j].get("encoding") == "utf8":
            j += 1
        if j - i >= 2:
            combined = "".join(str(chunks[k]["data"]) for k in range(i, j))
            scrubbed = scrub_text(combined)
            if scrubbed != combined:
                total_delay = round(sum(float(chunks[k].get("delayMs", 0.0)) for k in range(i, j)), 2)
                chunks[i : j] = [{"delayMs": total_delay, "encoding": "utf8", "data": scrubbed}]
                n = len(chunks)
                i += 1
                continue
        i = j


class _ReplayAsyncStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[dict[str, Any]], replay_timing: bool = False) -> None:
        self._chunks = chunks
        self._timing = replay_timing
        self._closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for c in self._chunks:
            if self._closed:
                break
            delay_ms = float(c.get("delayMs", 0))
            if self._timing and delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000.0)
            if c.get("encoding") == "base64":
                yield base64.b64decode(c["data"])
            else:
                yield str(c["data"]).encode("utf-8")

    async def aclose(self) -> None:
        self._closed = True


class _ReplaySyncStream(httpx.SyncByteStream):
    def __init__(self, chunks: list[dict[str, Any]], replay_timing: bool = False) -> None:
        self._chunks = chunks
        self._timing = replay_timing
        self._closed = False

    def __iter__(self) -> Iterator[bytes]:
        for c in self._chunks:
            if self._closed:
                break
            delay_ms = float(c.get("delayMs", 0))
            if self._timing and delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
            if c.get("encoding") == "base64":
                yield base64.b64decode(c["data"])
            else:
                yield str(c["data"]).encode("utf-8")

    def close(self) -> None:
        self._closed = True


class _RecordingAsyncStream(httpx.AsyncByteStream):
    def __init__(
        self,
        raw_stream: httpx.AsyncByteStream,
        textual: bool,
        on_complete: Any,
    ) -> None:
        self._raw = raw_stream
        self._textual = textual
        self._on_complete = on_complete
        self._chunks: list[dict[str, Any]] = []
        self._decoder = codecs.getincrementaldecoder("utf-8")("strict") if textual else None
        self._finalized = False

    def _record_part(self, part: bytes, delay_ms: float) -> None:
        if self._decoder is not None:
            try:
                decoded = self._decoder.decode(part, final=False)
                if decoded:
                    self._chunks.append({"delayMs": delay_ms, "encoding": "utf8", "data": scrub_text(decoded)})
                return
            except UnicodeDecodeError:
                self._decoder = None
        self._chunks.append({"delayMs": delay_ms, "encoding": "base64", "data": base64.b64encode(part).decode("ascii")})

    def _finalize(self) -> None:
        if not self._finalized:
            self._finalized = True
            if self._decoder is not None:
                try:
                    tail = self._decoder.decode(b"", final=True)
                    if tail:
                        self._chunks.append({"delayMs": 0.0, "encoding": "utf8", "data": scrub_text(tail)})
                except UnicodeDecodeError:
                    pass
            _scrub_chunks_across_boundaries(self._chunks)
            self._on_complete(self._chunks)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        last_t = time.monotonic()
        try:
            async for part in self._raw:
                now_t = time.monotonic()
                delay_ms = round(max(0.0, (now_t - last_t) * 1000.0), 2)
                last_t = now_t
                if part:
                    self._record_part(part, delay_ms)
                    yield part
        finally:
            self._finalize()

    async def aclose(self) -> None:
        try:
            await self._raw.aclose()
        finally:
            self._finalize()


class _RecordingSyncStream(httpx.SyncByteStream):
    def __init__(
        self,
        raw_stream: httpx.SyncByteStream,
        textual: bool,
        on_complete: Any,
    ) -> None:
        self._raw = raw_stream
        self._textual = textual
        self._on_complete = on_complete
        self._chunks: list[dict[str, Any]] = []
        self._decoder = codecs.getincrementaldecoder("utf-8")("strict") if textual else None
        self._finalized = False

    def _record_part(self, part: bytes, delay_ms: float) -> None:
        if self._decoder is not None:
            try:
                decoded = self._decoder.decode(part, final=False)
                if decoded:
                    self._chunks.append({"delayMs": delay_ms, "encoding": "utf8", "data": scrub_text(decoded)})
                return
            except UnicodeDecodeError:
                self._decoder = None
        self._chunks.append({"delayMs": delay_ms, "encoding": "base64", "data": base64.b64encode(part).decode("ascii")})

    def _finalize(self) -> None:
        if not self._finalized:
            self._finalized = True
            if self._decoder is not None:
                try:
                    tail = self._decoder.decode(b"", final=True)
                    if tail:
                        self._chunks.append({"delayMs": 0.0, "encoding": "utf8", "data": scrub_text(tail)})
                except UnicodeDecodeError:
                    pass
            _scrub_chunks_across_boundaries(self._chunks)
            self._on_complete(self._chunks)

    def __iter__(self) -> Iterator[bytes]:
        last_t = time.monotonic()
        try:
            for part in self._raw:
                now_t = time.monotonic()
                delay_ms = round(max(0.0, (now_t - last_t) * 1000.0), 2)
                last_t = now_t
                if part:
                    self._record_part(part, delay_ms)
                    yield part
        finally:
            self._finalize()

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            self._finalize()


class SseCassette:
    """Manages recording, secret scrubbing, and offline replay of sync/async httpx streams."""

    def __init__(
        self,
        path: str | pathlib.Path,
        *,
        mode: str = "auto",  # 'auto' | 'none' | 'rewrite' | 'all'
        match_body: bool = True,
        replay_timing: bool = False,
        redact_headers: list[str] | None = None,
    ) -> None:
        if mode not in ("auto", "none", "rewrite", "all"):
            raise ValueError(f"Unsupported record mode {mode!r}")
        self.path = pathlib.Path(path)
        self.mode = mode
        self.match_body = match_body
        self.replay_timing = replay_timing
        self.redact_headers = redact_headers or []
        self.interactions: list[dict[str, Any]] = []
        self._consumed: set[int] = set()
        self.dirty = False
        self._loaded = False

    def load(self) -> None:
        if self._loaded:
            return
        if self.mode != "rewrite" and self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.interactions = list(data.get("interactions", []))
        else:
            self.interactions = []
        self._loaded = True

    def save(self) -> None:
        if not self.dirty:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc = {
            "version": 1,
            "generator": "pytest-sse-cassette",
            "interactions": self.interactions,
        }
        tmp_path = self.path.with_name(f"{self.path.name}.{os.getpid()}.{time.time_ns()}.tmp")
        tmp_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp_path, self.path)
        self.dirty = False

    def find_match(self, signature: str) -> dict[str, Any] | None:
        self.load()
        if self.mode in ("rewrite", "all"):
            return None
        for idx, item in enumerate(self.interactions):
            if idx not in self._consumed and item.get("signature") == signature:
                self._consumed.add(idx)
                return item
        return None

    def append_interaction(self, entry: dict[str, Any]) -> None:
        self.load()
        self.interactions.append(entry)
        self._consumed.add(len(self.interactions) - 1)
        self.dirty = True

    def async_transport(self, upstream: httpx.AsyncBaseTransport | None = None) -> AsyncSseCassetteTransport:
        return AsyncSseCassetteTransport(self, upstream=upstream)

    def sync_transport(self, upstream: httpx.BaseTransport | None = None) -> SyncSseCassetteTransport:
        return SyncSseCassetteTransport(self, upstream=upstream)

    def async_client(
        self,
        upstream: httpx.AsyncBaseTransport | None = None,
        **client_kwargs: Any,
    ) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.async_transport(upstream), **client_kwargs)

    def client(
        self,
        upstream: httpx.BaseTransport | None = None,
        **client_kwargs: Any,
    ) -> httpx.Client:
        return httpx.Client(transport=self.sync_transport(upstream), **client_kwargs)


class AsyncSseCassetteTransport(httpx.AsyncBaseTransport):
    def __init__(
        self,
        cassette: SseCassette,
        upstream: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.cassette = cassette
        self._upstream = upstream

    def _get_upstream(self) -> httpx.AsyncBaseTransport:
        if self._upstream is None:
            self._upstream = httpx.AsyncHTTPTransport()
        return self._upstream

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body_bytes = await request.aread()
        clean_url = scrub_url(str(request.url))
        clean_req_headers = scrub_headers(request.headers.items(), self.cassette.redact_headers)
        clean_body = scrub_text(body_bytes.decode("utf-8", errors="replace")) if body_bytes else None
        sig = _compute_signature(request.method, clean_url, clean_body, self.cassette.match_body)

        hit = self.cassette.find_match(sig)
        if hit is not None:
            resp = hit["response"]
            return httpx.Response(
                status_code=int(resp["status"]),
                headers=list(resp.get("headers", {}).items()),
                stream=_ReplayAsyncStream(resp.get("chunks", []), replay_timing=self.cassette.replay_timing),
                request=request,
            )

        if self.cassette.mode == "none":
            raise SseCassetteMissError(
                f"Cassette miss in mode='none' for {request.method} {clean_url} (cassette={self.cassette.path})"
            )

        live_resp = await self._get_upstream().handle_async_request(request)
        ct = live_resp.headers.get("content-type", "")
        ce = live_resp.headers.get("content-encoding", "").strip().lower()
        textual = _is_textual(ct) and ce in ("", "identity")
        clean_resp_headers = scrub_headers(live_resp.headers.items(), self.cassette.redact_headers)

        def _commit(chunks: list[dict[str, Any]]) -> None:
            self.cassette.append_interaction(
                {
                    "signature": sig,
                    "request": {
                        "method": request.method,
                        "url": clean_url,
                        "headers": clean_req_headers,
                        **({"body": clean_body} if clean_body is not None else {}),
                    },
                    "response": {
                        "status": live_resp.status_code,
                        "headers": clean_resp_headers,
                        "isStream": "event-stream" in ct.lower() or len(chunks) > 1,
                        "chunks": chunks,
                    },
                }
            )

        wrapped_stream = _RecordingAsyncStream(cast(httpx.AsyncByteStream, live_resp.stream), textual, _commit)
        return httpx.Response(
            status_code=live_resp.status_code,
            headers=live_resp.headers,
            stream=wrapped_stream,
            extensions=live_resp.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        if self._upstream is not None:
            await self._upstream.aclose()
        self.cassette.save()


class SyncSseCassetteTransport(httpx.BaseTransport):
    def __init__(
        self,
        cassette: SseCassette,
        upstream: httpx.BaseTransport | None = None,
    ) -> None:
        self.cassette = cassette
        self._upstream = upstream

    def _get_upstream(self) -> httpx.BaseTransport:
        if self._upstream is None:
            self._upstream = httpx.HTTPTransport()
        return self._upstream

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body_bytes = request.read()
        clean_url = scrub_url(str(request.url))
        clean_req_headers = scrub_headers(request.headers.items(), self.cassette.redact_headers)
        clean_body = scrub_text(body_bytes.decode("utf-8", errors="replace")) if body_bytes else None
        sig = _compute_signature(request.method, clean_url, clean_body, self.cassette.match_body)

        hit = self.cassette.find_match(sig)
        if hit is not None:
            resp = hit["response"]
            return httpx.Response(
                status_code=int(resp["status"]),
                headers=list(resp.get("headers", {}).items()),
                stream=_ReplaySyncStream(resp.get("chunks", []), replay_timing=self.cassette.replay_timing),
                request=request,
            )

        if self.cassette.mode == "none":
            raise SseCassetteMissError(
                f"Cassette miss in mode='none' for {request.method} {clean_url} (cassette={self.cassette.path})"
            )

        live_resp = self._get_upstream().handle_request(request)
        ct = live_resp.headers.get("content-type", "")
        ce = live_resp.headers.get("content-encoding", "").strip().lower()
        textual = _is_textual(ct) and ce in ("", "identity")
        clean_resp_headers = scrub_headers(live_resp.headers.items(), self.cassette.redact_headers)

        def _commit(chunks: list[dict[str, Any]]) -> None:
            self.cassette.append_interaction(
                {
                    "signature": sig,
                    "request": {
                        "method": request.method,
                        "url": clean_url,
                        "headers": clean_req_headers,
                        **({"body": clean_body} if clean_body is not None else {}),
                    },
                    "response": {
                        "status": live_resp.status_code,
                        "headers": clean_resp_headers,
                        "isStream": "event-stream" in ct.lower() or len(chunks) > 1,
                        "chunks": chunks,
                    },
                }
            )

        wrapped_stream = _RecordingSyncStream(cast(httpx.SyncByteStream, live_resp.stream), textual, _commit)
        return httpx.Response(
            status_code=live_resp.status_code,
            headers=live_resp.headers,
            stream=wrapped_stream,
            extensions=live_resp.extensions,
            request=request,
        )

    def close(self) -> None:
        if self._upstream is not None:
            self._upstream.close()
        self.cassette.save()
