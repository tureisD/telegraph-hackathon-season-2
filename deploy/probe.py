"""Stdlib health and readiness probe for the deployed provider container.

Examples::

    python -m deploy.probe --path /healthz
    python -m deploy.probe --path /readyz

Exit codes: 0 = the selected check passed, 1 = it returned a not-ready or
unexpected response, 2 = the service could not be reached.  The probe never
prints a response body; readiness reasons are reduced to short codes.
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.request
from collections.abc import Sequence
from typing import Any


def _safe_reason(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = re.sub(r"[^a-z0-9_-]", "_", value.lower())[:64].strip("_")
    return cleaned or None


def _fetch(url: str, timeout: float) -> tuple[int | None, bytes, str | None]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.status, response.read(8192), None
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(8192)
        except Exception:  # noqa: BLE001 - the status is still useful
            body = b""
        return exc.code, body, None
    except (OSError, ValueError):
        return None, b"", "unreachable"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check the container's liveness or readiness endpoint."
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8000",
        help="service base URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument(
        "--path",
        choices=("/healthz", "/readyz"),
        default="/healthz",
        help="endpoint to check (default: /healthz)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="request timeout in seconds (default: 3)",
    )
    args = parser.parse_args(argv)

    target = args.url.rstrip("/") + args.path
    status, body, error = _fetch(target, args.timeout)
    if error is not None:
        print(f"{args.path}: unreachable")
        return 2

    payload: dict[str, Any] | None = None
    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        decoded = None
    if isinstance(decoded, dict):
        payload = decoded

    if args.path == "/healthz":
        ok = (
            status == 200
            and payload is not None
            and payload.get("status") == "ok"
        )
        print(f"/healthz: HTTP {status} status={_status_label(payload)}")
        return 0 if ok else 1

    reasons: list[str] = []
    if payload is not None and isinstance(payload.get("reasons"), list):
        reasons = [
            reason
            for reason in (_safe_reason(item) for item in payload["reasons"][:8])
            if reason is not None
        ]
    ready = (
        status == 200
        and payload is not None
        and payload.get("status") == "ready"
    )
    print(
        f"/readyz: HTTP {status} status={_status_label(payload)} "
        f"reasons={','.join(reasons) if reasons else 'none'}"
    )
    return 0 if ready else 1


def _status_label(payload: dict[str, Any] | None) -> str:
    if payload is None:
        return "unparseable"
    value = payload.get("status")
    return value if isinstance(value, str) else "missing"


if __name__ == "__main__":
    raise SystemExit(main())
