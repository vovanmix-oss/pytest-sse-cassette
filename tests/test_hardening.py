from __future__ import annotations

import asyncio
import gzip
import json
import pathlib
import subprocess
import sys

import httpx
import pytest
from hypothesis import given, settings, strategies as st

from pytest_sse_cassette import SseCassette, SseCassetteMissError, run_cli, scrub_headers, scrub_text, scrub_url


def test_gzip_compressed_replay_and_live_raise_for_status(tmp_path: pathlib.Path) -> None:
    gz_body = gzip.compress(b'{"ok":true,"msg":"compressed"}')

    class _Upstream(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/err":
                return httpx.Response(503, headers={"content-type": "text/plain"}, content=b"unavailable")
            return httpx.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                content=gz_body,
            )

    cpath = tmp_path / "gzip.sse.json"
    cas = SseCassette(cpath, mode="rewrite")
    with cas.client(upstream=_Upstream()) as client:
        r = client.get("https://api.example.test/gz")
        assert r.json() == {"ok": True, "msg": "compressed"}
        r_err = client.get("https://api.example.test/err")
        with pytest.raises(httpx.HTTPStatusError):
            r_err.raise_for_status()
    cas.save()

    rep = SseCassette(cpath, mode="none")
    with rep.client() as client:
        r2 = client.get("https://api.example.test/gz")
        assert r2.json() == {"ok": True, "msg": "compressed"}
        r2_err = client.get("https://api.example.test/err")
        with pytest.raises(httpx.HTTPStatusError):
            r2_err.raise_for_status()


def test_async_early_break_binary_stream_and_replay_timing(tmp_path: pathlib.Path) -> None:
    async def _go() -> None:
        class _AsyncUp(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                if request.url.path == "/bin":
                    return httpx.Response(200, headers={"content-type": "application/octet-stream"}, content=b"\xff\xfe\x00\x01")

                class _InfSse(httpx.AsyncByteStream):
                    async def __aiter__(self):
                        yield b"data: first\n\n"
                        yield b"data: [DONE]\n\n"
                        yield b"data: after-done\n\n"

                return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=_InfSse())

        cpath = tmp_path / "async_stream.sse.json"
        cas = SseCassette(cpath, mode="all", match_body=False, redact_headers=["x-secret"])
        async with cas.async_client(upstream=_AsyncUp()) as ac:
            rb = await ac.get("https://api.example.test/bin", headers={"x-secret": "top"})
            assert rb.content == b"\xff\xfe\x00\x01"
            seen: list[str] = []
            async with ac.stream("POST", "https://api.example.test/sse", content=b'{"q":1}') as resp:
                async for line in resp.aiter_lines():
                    if line:
                        seen.append(line)
                    if "[DONE]" in line:
                        break
            assert any("[DONE]" in x for x in seen)
        cas.save()

        rep = SseCassette(cpath, mode="auto", match_body=False, replay_timing=True)
        async with rep.async_client() as ac:
            rb2 = await ac.get("https://api.example.test/bin")
            assert rb2.content == b"\xff\xfe\x00\x01"
            async with ac.stream("POST", "https://api.example.test/sse", content=b'{"q":999}') as resp2:
                text2 = await resp2.aread()
                assert b"[DONE]" in text2

    asyncio.run(_go())


def test_invalid_mode_and_cli_commands(tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match="Unsupported record mode"):
        SseCassette(tmp_path / "x.json", mode="invalid")

    tok = "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz123456"
    f1 = tmp_path / "c1.sse.json"
    f2 = tmp_path / "c2.sse.json"
    f1.write_text(
        json.dumps({"version": 1, "generator": "pytest-sse-cassette", "interactions": [{"response": {"isStream": True, "chunks": [{"data": tok}]}}]}),
        encoding="utf-8",
    )
    f2.write_text(json.dumps({"version": 1, "generator": "pytest-sse-cassette", "interactions": []}), encoding="utf-8")

    assert run_cli(["inspect", str(f1), str(f2)]) == 0
    assert "LEAK_DETECTED" in capsys.readouterr().out
    assert run_cli(["validate", str(f1), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["secretLeakDetected"] is True

    assert run_cli(["scrub", str(f1)]) == 0
    capsys.readouterr()
    assert run_cli(["validate", str(f1), str(f2), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    bad_json = tmp_path / "bad.sse.json"
    bad_json.write_text('{"version": 2}', encoding="utf-8")
    assert run_cli(["validate", str(bad_json), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["exitCode"] == 2
    assert run_cli(["scrub", str(tmp_path / "missing.json")]) == 2

    # Subprocess python -m pytest_sse_cassette.cli verification
    cp = subprocess.run(
        [sys.executable, "-m", "pytest_sse_cassette.cli", "inspect", str(f2), "--json"],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[1] / "src")},
    )
    assert cp.returncode == 0
    assert json.loads(cp.stdout)["valid"] is True


@pytest.mark.sse_cassette("custom_marker.sse.json", mode="rewrite", match_body=False, replay_timing=False, redact_headers=["x-extra"])
def test_pytest_fixture_and_marker_options(sse_cassette: SseCassette) -> None:
    assert sse_cassette.path.name == "custom_marker.sse.json"
    assert sse_cassette.mode == "rewrite"
    assert sse_cassette.match_body is False
    assert "x-extra" in sse_cassette.redact_headers


@settings(max_examples=100, deadline=None)
@given(
    split1=st.integers(min_value=1, max_value=15),
    split2=st.integers(min_value=16, max_value=32),
    prefix=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789 ", min_size=0, max_size=12),
)
def test_hypothesis_arbitrary_3way_chunk_splits_never_leak_secrets(
    split1: int, split2: int, prefix: str
) -> None:
    secret = "sk-proj-" + "abcdefghijklmnopqrstuvwxyz0123456789"
    full = f"data: {prefix}={secret}\n\n".encode("utf-8")
    p1, p2, p3 = full[:split1], full[split1:split2], full[split2:]

    class _SplitStream(httpx.SyncByteStream):
        def __iter__(self):
            for part in (p1, p2, p3):
                if part:
                    yield part

    class _Up(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=_SplitStream())

    p = pathlib.Path("/tmp") / f"hyp-{split1}-{split2}.sse.json"
    if True:
        try:
            cas = SseCassette(p, mode="rewrite")
            with cas.client(upstream=_Up()) as c:
                with c.stream("GET", "https://example.test/sse") as r:
                    _ = r.read()
            cas.save()
            saved = p.read_text(encoding="utf-8")
            assert secret not in saved
            assert "[REDACTED_SECRET]" in saved
            doc = json.loads(saved)
            assert all(ch["data"] != "" for ch in doc["interactions"][0]["response"]["chunks"])
        finally:
            p.unlink(missing_ok=True)
    assert "REDACTED:REDACTED@" in scrub_url("https://u:p@example.com/a")
    assert scrub_headers([("Transfer-Encoding", "chunked")]) == {}
