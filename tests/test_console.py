"""The judge console: input validation and role selection (no gateway or model needed)."""

from __future__ import annotations

from starlette.testclient import TestClient

from network.console import create_app


def test_console_serves_its_page_lists_roles_and_validates_requests(tmp_path):
    (tmp_path / "roles_support_compromised.toml").write_text("[roles]\n", encoding="utf-8")
    with TestClient(create_app("http://127.0.0.1:1", tmp_path)) as client:
        assert "agent console" in client.get("/").text
        assert client.get("/roles").json() == ["roles_support_compromised", "standard"]
        assert client.post("/ask", json={"prompt": ""}).status_code == 400
        assert client.post("/ask", json={"prompt": "hi", "roles": "nope"}).status_code == 400
        assert client.get("/jobs/missing").status_code == 404
