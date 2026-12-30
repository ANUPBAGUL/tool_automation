"""Ephemeral localhost uvicorn runner for offline integration and Playwright tests."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx
import uvicorn
from fastapi import FastAPI

from tests.mock_app.app import create_mock_app


@contextmanager
def running_mock_server(
    app: FastAPI | None = None, *, startup_timeout: float = 5.0
) -> Iterator[str]:
    """Run the mock FastAPI app on an ephemeral ``127.0.0.1`` port and yield its base URL."""
    target_app = app if app is not None else create_mock_app()

    # Bind once and pass the live socket to uvicorn to avoid TOCTOU port races.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = int(sock.getsockname()[1])

    config = uvicorn.Config(
        app=target_app,
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread_error: list[BaseException] = []

    def _run() -> None:
        try:
            server.run(sockets=[sock])
        except BaseException as exc:  # noqa: BLE001 - captured & re-raised on main thread
            thread_error.append(exc)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + startup_timeout
    try:
        ready = False
        with httpx.Client(trust_env=False, timeout=0.5) as probe:
            while time.monotonic() < deadline:
                if thread_error:
                    raise RuntimeError(f"Mock server crashed during startup: {thread_error[0]}")
                if not thread.is_alive():
                    raise RuntimeError("Mock server thread exited before becoming ready")
                try:
                    resp = probe.get(f"{base_url}/health")
                    if resp.status_code == 200:
                        ready = True
                        break
                except httpx.HTTPError:
                    time.sleep(0.05)
        if not ready:
            raise RuntimeError(
                f"Mock server failed to start at {base_url} within {startup_timeout}s"
            )
        yield base_url
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        if thread.is_alive():
            server.force_exit = True
            thread.join(timeout=2.0)
        sock.close()
        if thread.is_alive():
            raise RuntimeError(f"Mock server thread at {base_url} failed to shut down cleanly")
