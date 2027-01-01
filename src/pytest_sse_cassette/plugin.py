from __future__ import annotations

import pathlib
import re
from typing import Iterator

import pytest

from .cassette import SseCassette


def _slugify(nodeid: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "__", nodeid).strip("_")


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("sse-cassette", "Deterministic HTTP & SSE VCR cassettes for httpx")
    group.addoption(
        "--sse-record-mode",
        action="store",
        dest="sse_record_mode",
        default="auto",
        choices=["auto", "none", "rewrite", "all"],
        help="SSE cassette record mode: auto, none (strict CI), rewrite, or all.",
    )
    group.addoption(
        "--sse-cassette-dir",
        action="store",
        dest="sse_cassette_dir",
        default="cassettes",
        help="Directory for storing .sse.json cassette files.",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "sse_cassette(name=None, mode=None): configure cassette filename or record mode for test.",
    )


@pytest.fixture
def sse_cassette(request: pytest.FixtureRequest) -> Iterator[SseCassette]:
    marker = request.node.get_closest_marker("sse_cassette")
    mode = str(request.config.getoption("sse_record_mode") or "auto")
    base_dir = pathlib.Path(str(request.config.getoption("sse_cassette_dir") or "cassettes"))
    if not base_dir.is_absolute():
        base_dir = pathlib.Path(request.node.path).parent / base_dir

    filename = f"{_slugify(request.node.name)}.sse.json"
    match_body = True
    replay_timing = False
    redact_headers: list[str] | None = None
    if marker:
        if marker.args and isinstance(marker.args[0], str):
            filename = marker.args[0]
        if "name" in marker.kwargs and isinstance(marker.kwargs["name"], str):
            filename = marker.kwargs["name"]
        if "mode" in marker.kwargs and isinstance(marker.kwargs["mode"], str):
            mode = marker.kwargs["mode"]
        if "match_body" in marker.kwargs:
            match_body = bool(marker.kwargs["match_body"])
        if "replay_timing" in marker.kwargs:
            replay_timing = bool(marker.kwargs["replay_timing"])
        if "redact_headers" in marker.kwargs and marker.kwargs["redact_headers"] is not None:
            redact_headers = [str(h) for h in marker.kwargs["redact_headers"]]

    cassette = SseCassette(
        base_dir / filename,
        mode=mode,
        match_body=match_body,
        replay_timing=replay_timing,
        redact_headers=redact_headers,
    )
    yield cassette
    cassette.save()
