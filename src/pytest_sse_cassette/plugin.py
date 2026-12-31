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
    if marker:
        if marker.args and isinstance(marker.args[0], str):
            filename = marker.args[0]
        if "name" in marker.kwargs and isinstance(marker.kwargs["name"], str):
            filename = marker.kwargs["name"]
        if "mode" in marker.kwargs and isinstance(marker.kwargs["mode"], str):
            mode = marker.kwargs["mode"]

    cassette = SseCassette(base_dir / filename, mode=mode)
    yield cassette
    cassette.save()
