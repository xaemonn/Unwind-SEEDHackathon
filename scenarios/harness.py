"""Process plumbing shared by the demos and drills: free ports, child processes, waiting for readiness."""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import anyio
import httpx

from blast_radius.control_client import ControlClient

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def process(args: list[str], env: dict[str, str], log_path: Path) -> Iterator[subprocess.Popen[bytes]]:
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(args, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            stop(proc)


def stop(proc: subprocess.Popen[bytes]) -> None:
    """Stop a child and everything it started. On Windows a venv's python.exe is a launcher that runs the real
    interpreter as its own child, so terminating only the launcher would leave the server running and its files locked."""
    if proc.poll() is None and sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False)
    else:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def remove(path: Path, timeout: float = 5) -> None:
    """Delete a file, waiting briefly for a process that is shutting down to let go of it."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            path.unlink(missing_ok=True)
            return
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)


async def wait_ready(control: ControlClient, gateway: subprocess.Popen[bytes], log_path: Path, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if gateway.poll() is not None:
            raise RuntimeError(f"gateway exited early; see {log_path}")
        try:
            if (await control.health())["ok"]:
                return
        except (httpx.HTTPError, RuntimeError):
            pass
        await anyio.sleep(0.25)
    raise TimeoutError(f"gateway not ready after {timeout}s; see {log_path}")
