from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

from .redact import scrub_text


def _emit_error(msg: str, json_mode: bool, code: int = 2) -> int:
    if json_mode:
        sys.stdout.write(json.dumps({"error": msg, "exitCode": code}, indent=2) + "\n")
    else:
        sys.stderr.write(f"pytest-sse-cassette error: {msg}\n")
    return code


def _inspect_cassette(path: pathlib.Path) -> dict[str, Any]:
    raw_text = path.read_text(encoding="utf-8")
    doc = json.loads(raw_text)
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("interactions"), list):
        raise ValueError("Invalid cassette schema: expected version=1 and interactions list")
    interactions = doc["interactions"]
    leaked = scrub_text(raw_text) != raw_text
    stream_count = sum(1 for it in interactions if isinstance(it, dict) and it.get("response", {}).get("isStream"))
    total_chunks = sum(
        len(it.get("response", {}).get("chunks", []))
        for it in interactions
        if isinstance(it, dict) and isinstance(it.get("response", {}).get("chunks"), list)
    )
    return {
        "file": path.as_posix(),
        "valid": not leaked,
        "secretLeakDetected": leaked,
        "interactions": len(interactions),
        "streamInteractions": stream_count,
        "totalChunks": total_chunks,
    }


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pytest-sse-cassette",
        description="Inspect, validate, and scrub httpx SSE VCR cassette files.",
    )
    parser.add_argument("command", choices=["inspect", "validate", "scrub"], help="Subcommand")
    parser.add_argument("paths", nargs="+", help="Cassette file path(s)")
    parser.add_argument("--json", action="store_true", help="Emit deterministic JSON output on stdout")
    args = parser.parse_args(argv)

    if args.command == "scrub":
        scrubbed_files: list[str] = []
        for p_str in args.paths:
            p = pathlib.Path(p_str)
            if not p.is_file():
                return _emit_error(f"file not found: {p_str}", args.json, 2)
            try:
                orig = p.read_text(encoding="utf-8")
                cleaned = scrub_text(orig)
                if cleaned != orig:
                    p.write_text(cleaned, encoding="utf-8")
                scrubbed_files.append(p.as_posix())
            except (OSError, UnicodeDecodeError) as exc:
                return _emit_error(str(exc), args.json, 2)
        if args.json:
            sys.stdout.write(json.dumps({"scrubbed": scrubbed_files, "count": len(scrubbed_files)}, indent=2) + "\n")
        else:
            sys.stdout.write(f"Scrubbed {len(scrubbed_files)} cassette file(s)\n")
        return 0

    reports: list[dict[str, Any]] = []
    has_leak = False
    for p_str in args.paths:
        p = pathlib.Path(p_str)
        if not p.is_file():
            return _emit_error(f"file not found: {p_str}", args.json, 2)
        try:
            rep = _inspect_cassette(p)
        except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            return _emit_error(f"{p_str}: {exc}", args.json, 2)
        if rep["secretLeakDetected"]:
            has_leak = True
        reports.append(rep)

    if args.json:
        payload = reports[0] if len(reports) == 1 else {"files": reports, "valid": not has_leak}
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        for r in reports:
            status = "LEAK_DETECTED" if r["secretLeakDetected"] else "OK"
            sys.stdout.write(
                f"{r['file']}: {status} ({r['interactions']} interactions, {r['streamInteractions']} streams, {r['totalChunks']} chunks)\n"
            )

    if args.command == "validate" and has_leak:
        return 1
    return 0


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
