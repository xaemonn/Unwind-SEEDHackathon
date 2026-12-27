"""Async client for the gateway's operator control API (used by the CLI and the demo)."""

from __future__ import annotations

from types import TracebackType
from typing import Any

import httpx


class ControlError(RuntimeError):
    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"control API returned {status}: {body}")
        self.status = status


class ControlClient:
    def __init__(self, base_url: str, token: str, *, timeout: float = 60.0) -> None:
        self._http = httpx.AsyncClient(base_url=base_url.rstrip("/"), headers={"X-Operator-Token": token}, timeout=timeout)

    async def __aenter__(self) -> ControlClient:
        return self

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        await self._http.aclose()

    async def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        response = await self._http.request(method, path, **kwargs)
        if response.status_code >= 400:
            raise ControlError(response.status_code, response.text)
        return response.json()

    async def health(self) -> dict[str, Any]:
        return await self._request("GET", "/control/health")

    async def journal(self, *, agent: str | None = None, since: int = 1, limit: int = 200) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"since": since, "limit": limit}
        if agent:
            params["agent"] = agent
        return await self._request("GET", "/control/journal", params=params)

    async def verify(self) -> dict[str, Any]:
        return await self._request("GET", "/control/verify")

    async def receipt(self, seq: int) -> dict[str, Any]:
        return await self._request("GET", f"/control/receipt/{seq}")

    async def onset(self, agent: str) -> int | None:
        return (await self._request("GET", "/control/onset", params={"agent": agent}))["onset_seq"]

    async def rollback(self, agent: str, from_seq: int | None = None, *, dry_run: bool = False) -> dict[str, Any]:
        return await self._request("POST", "/control/rollback", json={"agent": agent, "from_seq": from_seq, "dry_run": dry_run})

    async def recovery(self, agent: str, from_seq: int | None = None) -> dict[str, Any]:
        return await self._request("POST", "/control/recovery", json={"agent": agent, "from_seq": from_seq})

    async def blocked(self) -> list[dict[str, Any]]:
        return await self._request("GET", "/control/blocked")

    async def unblock(self, resource: str) -> dict[str, Any]:
        return await self._request("POST", "/control/blocked/unblock", json={"resource": resource})

    async def consistency(self) -> dict[str, Any]:
        return await self._request("GET", "/control/consistency")

    async def invariants(self) -> dict[str, Any]:
        return await self._request("GET", "/control/invariants")

    async def exposure(self, agent: str, from_seq: int | None = None) -> list[dict[str, Any]]:
        return await self._request("POST", "/control/exposure", json={"agent": agent, "from_seq": from_seq})

    async def agents(self) -> list[dict[str, Any]]:
        return await self._request("GET", "/control/agents")

    async def agent_action(self, agent: str, action: str) -> dict[str, Any]:
        return await self._request("POST", f"/control/agents/{agent}/{action}")

    async def incidents(self) -> list[dict[str, Any]]:
        return await self._request("GET", "/control/incidents")

    async def incident(self, incident_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/control/incidents/{incident_id}")

    async def cert_in(self, incident_id: str) -> str:
        response = await self._http.get(f"/control/incidents/{incident_id}/cert-in")
        if response.status_code >= 400:
            raise ControlError(response.status_code, response.text)
        return response.text

    async def whatif(self, policy_toml: str | None) -> dict[str, Any]:
        return await self._request("POST", "/control/whatif", json={"policy_toml": policy_toml})

    async def tools(self) -> list[dict[str, Any]]:
        return await self._request("GET", "/control/tools")

    async def approve_tool(self, name: str) -> dict[str, Any]:
        return await self._request("POST", f"/control/tools/{name}/approve")

    async def privileges(self, days: int = 30) -> list[dict[str, Any]]:
        return await self._request("GET", "/control/privileges", params={"days": days})

    async def incident_report(self, incident_id: str) -> str:
        response = await self._http.get(f"/control/incidents/{incident_id}/report")
        if response.status_code >= 400:
            raise ControlError(response.status_code, response.text)
        return response.text

    async def incident_action(self, incident_id: str, action: str, *, from_seq: int | None = None) -> dict[str, Any]:
        body = {"from_seq": from_seq} if from_seq is not None else None
        return await self._request("POST", f"/control/incidents/{incident_id}/{action}", json=body)
