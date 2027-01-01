from __future__ import annotations

import http.server
import pathlib
import threading
import time

import httpx

from pytest_sse_cassette import SseCassette, SseCassetteMissError, scrub_url


def test_secret_split_across_four_tcp_chunks_is_scrubbed(tmp_path: pathlib.Path) -> None:
    secret = "sk-ant-oat01-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    parts = [secret[i : i + 12].encode("utf-8") for i in range(0, len(secret), 12)]
    assert len(parts) >= 4

    class _ChunkedStream(httpx.SyncByteStream):
        def __iter__(self):
            yield b'data: {"k":"'
            for p in parts:
                yield p
            yield b'"}\n\n'

    class _Upstream(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=_ChunkedStream())

    cfile = tmp_path / "split4.sse.json"
    cas = SseCassette(cfile, mode="rewrite")
    with cas.client(upstream=_Upstream()) as client:
        with client.stream("GET", "https://api.example.test/sse") as resp:
            _ = "".join(resp.iter_text())
    cas.save()

    disk = cfile.read_text(encoding="utf-8")
    assert secret not in disk
    assert "[REDACTED_SECRET]" in disk


def test_real_loopback_http_sse_record_and_offline_replay(tmp_path: pathlib.Path) -> None:
    gkey = "AIzaSyD1234567890abcdef1234567890abcde1"

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Mcp-Session-Id", "live-secret-session")
            self.end_headers()
            self.wfile.write(f'data: {{"token":"hi","leak":"{gkey}"}}\n\n'.encode("utf-8"))
            self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

        def log_message(self, *_args: object) -> None:
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    cfile = tmp_path / "loopback.sse.json"
    url = f"http://127.0.0.1:{port}/stream?api_key=topsecret"
    try:
        cas = SseCassette(cfile, mode="rewrite")
        with cas.client() as client:
            with client.stream("GET", url, headers={"Authorization": "Bearer super-secret-token"}) as resp:
                live_text = "".join(resp.iter_text())
        cas.save()
        assert "[DONE]" in live_text
    finally:
        srv.shutdown()
        srv.server_close()

    # Verify zero secrets leaked to disk
    disk = cfile.read_text(encoding="utf-8")
    assert gkey not in disk
    assert "topsecret" not in disk
    assert "super-secret-token" not in disk
    assert "live-secret-session" not in disk

    # Replay 100% offline with dead server
    cas_replay = SseCassette(cfile, mode="none")
    with cas_replay.client() as client:
        with client.stream("GET", url) as resp:
            replayed = "".join(resp.iter_text())
    assert "[REDACTED_SECRET]" in replayed
    assert "[DONE]" in replayed

    # Unrecorded URL raises SseCassetteMissError
    try:
        with cas_replay.client() as client:
            client.get(f"http://127.0.0.1:{port}/missing")
        assert False, "expected SseCassetteMissError"
    except SseCassetteMissError:
        pass
