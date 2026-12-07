"""The judge console: input validation and role selection (no gateway or model needed)."""

from __future__ import annotations

import asyncio
import time

from starlette.testclient import TestClient

from network.console import create_app


def test_stalled_provider_task_finishes_with_clear_error(tmp_path, monkeypatch):
    async def stalled(self, prompt):
        await asyncio.Event().wait()

    monkeypatch.setattr("network.console.Lead.handle", stalled)
    monkeypatch.setattr("network.console.JOB_TIMEOUT_SECONDS", 0.01)
    with TestClient(create_app("http://127.0.0.1:1", tmp_path)) as client:
        job = client.post("/ask", json={"prompt": "Show stock"}).json()["id"]
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            result = client.get(f"/jobs/{job}").json()
            if result["done"]:
                break
            time.sleep(0.01)
        assert result["done"]
        assert "exceeded" in result["error"]


def test_console_serves_its_page_lists_roles_and_validates_requests(tmp_path):
    (tmp_path / "roles_support_compromised.toml").write_text("[roles]\n", encoding="utf-8")
    with TestClient(create_app("http://127.0.0.1:1", tmp_path)) as client:
        assert "agent console" in client.get("/").text
        assert client.get("/roles").json() == ["standard", "roles_support_compromised"]
        assert client.post("/ask", json={"prompt": ""}).status_code == 400
        assert client.post("/ask", json={"prompt": "hi", "roles": "nope"}).status_code == 400
        assert client.get("/jobs/missing").status_code == 404
