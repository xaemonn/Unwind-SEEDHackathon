"""The gateway process: an MCP endpoint for agents and a control API for operators.

    agents    ->  POST /mcp            (Authorization: Bearer <agent key>)
    operators ->  /control/...         (X-Operator-Token: <BR_OPERATOR_TOKEN>)

Run: python -m unwind.server --upstream-url http://127.0.0.1:8701/mcp
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import io
import json
import logging
import tempfile
import time
import tomllib
import zipfile
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import mcp.types as types
import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import Receive, Scope, Send

from unwind.compliance import cert_in_draft, deadline, privilege_review, trust_scores
from unwind import OUT_OF_BAND
from unwind.config import Settings
from unwind.envfile import load_env_file
from unwind.core import GatewayCore
from unwind.identity import AgentRegistry
from unwind.incident_report import render as render_report
from unwind.incidents import AgentMode, IncidentError, IncidentManager
from unwind.integrity import IntegrityWatcher
from unwind.journal import Journal, JournalSigner, key_fingerprint, public_path, verify_journal
from unwind.llm_proxy import LlmConfig, LlmProxy
from unwind.reviewer import Reviewer
from unwind.manifest import ManifestSet
from unwind.monitor import Monitor
from unwind.policy import Policy
from unwind.quorum import Quorum
from unwind.repair import Repairer
from unwind.rollback import RollbackEngine
from unwind.toolpin import ToolPins
from unwind.whatif import replay as whatif_replay
from unwind.upstream import ReconnectingUpstream

log = logging.getLogger("unwind")

DASHBOARD = Path(__file__).with_name("static") / "dashboard.html"
HOME = Path(__file__).with_name("static") / "home.html"
UPSTREAM_CONNECT_ATTEMPTS = 20
UPSTREAM_RETRY_SECONDS = 0.5


class _AgentMcpEndpoint:
    """ASGI app: rejects requests without a known agent key before MCP ever sees them."""

    def __init__(self, registry: AgentRegistry, session_manager: StreamableHTTPSessionManager) -> None:
        self._registry = registry
        self._sessions = session_manager

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self._registry.authenticate(Headers(scope=scope).get("authorization")) is None:
            await JSONResponse({"error": "unknown or missing agent key"}, status_code=401)(scope, receive, send)
            return
        await self._sessions.handle_request(scope, receive, send)


@asynccontextmanager
async def _connect_upstream_with_retry(url: str, token: str | None) -> AsyncIterator[ReconnectingUpstream]:
    """The store may still be starting; retry briefly rather than failing the whole gateway."""
    headers = {"Authorization": f"Bearer {token}"} if token else None
    upstream = ReconnectingUpstream(url, headers)
    try:
        for _ in range(UPSTREAM_CONNECT_ATTEMPTS):
            try:
                await upstream.connect()
                break
            except ConnectionError:  # refused, DNS, handshake...
                await asyncio.sleep(UPSTREAM_RETRY_SECONDS)
        else:
            raise RuntimeError(f"could not connect to upstream MCP server at {url}")
        yield upstream
    finally:
        await upstream.aclose()


def create_app(settings: Settings) -> Starlette:
    registry = AgentRegistry.from_toml(settings.agents_path)
    manifests = ManifestSet.from_toml(settings.manifests_path)
    policy = Policy.from_toml(settings.policy_path)
    llm_config = LlmConfig.from_toml(settings.llm_path) if settings.llm_path.exists() else None
    journal = Journal(settings.journal_path, JournalSigner.load_or_create(settings.signing_key_path))
    quorum = Quorum(journal, policy.response.confirm_quorum, policy.response.operators)
    services: dict[str, Any] = {}  # filled in by the lifespan once the upstream is connected
    prompt_lock = asyncio.Lock()

    def core() -> GatewayCore:
        return services["core"]

    def engine() -> RollbackEngine:
        return services["engine"]

    def incidents() -> IncidentManager:
        return services["incidents"]

    # ------------------------------------------------------------------ MCP endpoint for agents
    mcp_server: Server = Server("unwind-gateway")

    def calling_agent() -> str:
        request = mcp_server.request_context.request
        headers = getattr(request, "headers", None)
        identity = registry.authenticate(headers.get("authorization") if headers else None)
        if identity is None:  # the ASGI layer already checked; this guards against misrouting
            raise PermissionError("unknown or missing agent key")
        return identity.id

    @mcp_server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return await core().list_tools(calling_agent())

    @mcp_server.call_tool(validate_input=False)  # the upstream validates its own inputs
    async def call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        # Optional: agents that tag their work with a task id get task-level rollback boundaries.
        headers = getattr(mcp_server.request_context.request, "headers", None)
        task = headers.get("x-task-id") if headers else None
        outcome = await core().call_tool(calling_agent(), name, arguments or {}, meta={"task": task} if task else None)
        return outcome.result.raw

    session_manager = StreamableHTTPSessionManager(app=mcp_server, stateless=True, json_response=True)

    # ------------------------------------------------------------------ control API for operators
    Handler = Callable[[Request], Awaitable[Response]]

    def operator_only(handler: Handler) -> Handler:
        async def wrapped(request: Request) -> Response:
            if not settings.operator_token and not quorum.tokens:
                return JSONResponse({"error": "control API disabled: set BR_OPERATOR_TOKEN"}, status_code=503)
            presented = request.headers.get("x-operator-token", "")
            request.state.operator = quorum.identify(presented)
            if request.state.operator is None and not (settings.operator_token and hmac.compare_digest(
                presented.encode(), settings.operator_token.encode()
            )):
                return JSONResponse({"error": "bad operator token"}, status_code=401)
            try:
                return await handler(request)
            except (_BadRequest, ValueError) as exc:  # ValueError covers malformed JSON and bad int params
                return JSONResponse({"error": str(exc)}, status_code=400)
        return wrapped

    async def target_params(request: Request) -> tuple[str, int]:
        body = await request.json() if request.method == "POST" else dict(request.query_params)
        if not isinstance(body, dict):
            raise _BadRequest("expected a JSON object")
        agent = body.get("agent")
        if not isinstance(agent, str) or registry.get(agent) is None:
            raise _BadRequest(f"unknown agent {agent!r}")
        raw_from = body.get("from_seq")
        if raw_from is None:
            onset = engine().suggest_onset(agent)
            raw_from = onset if onset is not None else 1
        try:
            from_seq = int(raw_from)
        except (TypeError, ValueError):
            raise _BadRequest("from_seq must be an integer") from None
        if from_seq < 1:
            raise _BadRequest("from_seq must be >= 1")
        return agent, from_seq

    async def tour_js(_: Request) -> Response:
        return Response((HOME.parent / "tour.js").read_text(encoding="utf-8"), media_type="application/javascript",
                        headers={"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"})

    async def home(_: Request) -> Response:
        return HTMLResponse(HOME.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    async def dashboard(_: Request) -> Response:
        # The page itself is public; everything it shows comes from the control API, which needs the token.
        return HTMLResponse(DASHBOARD.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    async def health(_: Request) -> Response:
        seq, head = journal.head()
        return JSONResponse({"ok": "core" in services, "journal_head_seq": seq, "journal_head_hash": head})

    async def public_key(_: Request) -> Response:
        return PlainTextResponse(public_path(settings.signing_key_path).read_text())

    @operator_only
    async def list_journal(request: Request) -> Response:
        q = request.query_params
        entries = journal.entries(
            agent=q.get("agent") or None,
            since_seq=int(q.get("since", 1)),
            limit=min(int(q.get("limit", 200)), 5000),
        )
        return JSONResponse([e.to_dict() for e in entries])

    @operator_only
    async def verify(_: Request) -> Response:
        return JSONResponse(verify_journal(settings.journal_path, journal.public_key).to_dict())

    @operator_only
    async def receipt(request: Request) -> Response:
        return JSONResponse(journal.receipt(int(request.path_params["seq"])))

    @operator_only
    async def onset(request: Request) -> Response:
        agent = request.query_params.get("agent", "")
        if registry.get(agent) is None:
            raise _BadRequest(f"unknown agent {agent!r}")
        return JSONResponse({"agent": agent, "onset_seq": engine().suggest_onset(agent)})

    @operator_only
    async def rollback(request: Request) -> Response:
        agent, from_seq = await target_params(request)
        body = await request.json()
        if not body.get("dry_run", False):
            if quorum.required:
                raise _BadRequest("quorum policy requires manual rollback through an incident confirm")
            incidents().timers.cancel(agent, from_seq, reason="operator rollback")
        report = await engine().rollback(agent, from_seq, dry_run=bool(body.get("dry_run", False)))
        return JSONResponse(report.to_dict())

    @operator_only
    async def recovery(request: Request) -> Response:
        agent, from_seq = await target_params(request)
        return JSONResponse((await engine().verify_recovery(agent, from_seq)).to_dict())

    @operator_only
    async def list_blocked(_: Request) -> Response:
        return JSONResponse([{"resource": r, **info} for r, info in sorted(core().blocked.items())])

    @operator_only
    async def unblock(request: Request) -> Response:
        body = await request.json()
        resource = body.get("resource") if isinstance(body, dict) else None
        if not isinstance(resource, str) or core().unblock_source(resource) is None:
            raise _BadRequest(f"{resource!r} is not quarantined")
        return JSONResponse({"resource": resource, "unblocked": True})

    @operator_only
    async def consistency(_: Request) -> Response:
        return JSONResponse((await engine().consistency()).to_dict())

    @operator_only
    async def invariants(_: Request) -> Response:
        report = await engine().check_invariants()
        if report is None:
            raise _BadRequest("business rules cannot be checked (no rules file, or the store lacks business_rows)")
        return JSONResponse(report)

    @operator_only
    async def exposure(request: Request) -> Response:
        agent, from_seq = await target_params(request)
        return JSONResponse([vars(x) for x in engine().exposure(agent, from_seq)])

    @operator_only
    async def list_agents(_: Request) -> Response:
        states = incidents().agents()
        scores = trust_scores([e.to_dict() for e in journal.entries()])
        return JSONResponse([{"agent": a.id, "role": a.role, "trust": scores.get(a.id, {"score": 100, "clean": 0, "signals": 0,
                                                                                   "incidents": 0}),
                              **states.get(a.id, {"mode": "active", "incident": None, "exposed": False})}
                             for a in registry.all()])

    @operator_only
    async def list_incidents(_: Request) -> Response:
        # cert_in_due: CERT-In's 6-hour reporting deadline, counted from when the incident was noticed.
        return JSONResponse([{**i.to_dict(), "cert_in_due": deadline(i.to_dict()), "approvals": quorum.progress(i.id)}
                             for i in incidents().incidents.values()])

    @operator_only
    async def get_incident(request: Request) -> Response:
        return _incident_json(lambda: incidents().get(request.path_params["incident_id"]))

    @operator_only
    async def cert_in(request: Request) -> Response:
        try:
            incident = incidents().get(request.path_params["incident_id"]).to_dict()
        except IncidentError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        seqs = {s["target_seq"] for s in (incident["rollback"] or {}).get("steps", [])}
        entries = {s: e.to_dict() for s in seqs if (e := journal.get(s)) is not None}
        text = cert_in_draft(incident, entries, head=journal.head(), key_fingerprint=key_fingerprint(journal.public_key),
                             org=settings.org)
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @operator_only
    async def bundle(request: Request) -> Response:
        """Everything needed to check one incident offline, without trusting this gateway's screens."""
        iid = request.path_params["incident_id"]
        try:
            incident = incidents().get(iid).to_dict()
        except IncidentError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        report_md, draft = await incident_report(request), await cert_in(request)
        with tempfile.TemporaryDirectory() as tmp:
            journal.backup(Path(tmp) / "journal.db")
            journal_bytes = (Path(tmp) / "journal.db").read_bytes()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("report.md", report_md.body)
            z.writestr("cert-in-draft.md", draft.body)
            z.writestr("incident.json", json.dumps(incident, indent=2, default=str))
            z.writestr("journal.db", journal_bytes)
            z.writestr("public_key.pem", public_path(settings.signing_key_path).read_bytes())
            z.writestr("VERIFY.txt", (
                f"Evidence for {iid}. Contains the full journal, including customer records agents read: handle it as private.\n\n"
                "Check every entry's hash and signature:\n"
                "  python -m unwind.cli verify-journal --journal journal.db --public-key public_key.pem\n\n"
                f"Key fingerprint: {key_fingerprint(journal.public_key)}\n"
                "Compare the fingerprint with one obtained another way: a forged bundle could carry its own key.\n"))
        return Response(out.getvalue(), media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{iid}-evidence.zip"'})

    @operator_only
    async def whatif(request: Request) -> Response:
        body = await request.json()
        text = body.get("policy_toml") if isinstance(body, dict) else None
        try:
            candidate = Policy.from_dict(tomllib.loads(text)) if isinstance(text, str) else policy
        except (tomllib.TOMLDecodeError, ValueError) as exc:
            raise _BadRequest(f"candidate policy is invalid: {exc}") from None
        actual = {}
        for i in incidents().incidents.values():
            if i.agent not in actual and i.agent != OUT_OF_BAND:  # direct DB edits have no agent calls to replay
                strong = [s.entry_seq or s.seq or 0 for s in i.signals if s.severity >= policy.response.contain_at]
                actual[i.agent] = (i.id, _call_before(min(strong) if strong else i.opened_seq, i.agent))
        result = await whatif_replay(candidate, journal.entries(kinds=["tool_call"]), manifests, core().upstream, actual)
        return JSONResponse(result)

    def _call_before(seq: int, agent: str) -> int:
        """The agent's tool call a signal belongs to (signals are journaled just before or after their call)."""
        calls = [e.seq for e in journal.entries(agent=agent, kinds=["tool_call"])]
        after = [c for c in calls if c >= seq]
        return after[0] if after else (calls[-1] if calls else seq)

    @operator_only
    async def list_tool_pins(_: Request) -> Response:
        pins = core().pins
        if pins is None:
            return JSONResponse([])
        await core().check_tools()
        return JSONResponse([{"tool": name, "hash": pins.hashes.get(name, "")[:16], "held": name in pins.held,
                              "reason": pins.held[name].reason if name in pins.held else None}
                             for name in sorted(set(pins.hashes) | set(pins.held))])

    @operator_only
    async def approve_tool(request: Request) -> Response:
        name = request.path_params["name"]
        pins = core().pins
        current = {t.name: t for t in await core().upstream.list_tools()}
        if pins is None or not pins.approve(name, current.get(name)):
            raise _BadRequest(f"tool {name!r} is not held")
        incidents().tool_approved(name)
        return JSONResponse({"tool": name, "approved": True})

    @operator_only
    async def privileges(request: Request) -> Response:
        days = int(request.query_params.get("days", 30))
        grants = {a.id: policy.for_agent(a.id).tools for a in registry.all()}
        entries = [e.to_dict() for e in journal.entries(kinds=["tool_call", "control"])]
        return JSONResponse(privilege_review(grants, entries, now=time.time(), days=days))

    @operator_only
    async def incident_report(request: Request) -> Response:
        try:
            incident = incidents().get(request.path_params["incident_id"]).to_dict()
        except IncidentError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        since = max(1, min([incident["onset_seq"] or incident["opened_seq"], *[s["seq"] for s in incident["signals"]]]) - 1)
        entries = [e.to_dict() for e in journal.entries(since_seq=since)]
        text = render_report(incident, entries, head=journal.head(), key_fingerprint=key_fingerprint(journal.public_key),
                             journal_path=str(settings.journal_path), public_key_path=str(public_path(settings.signing_key_path)))
        return PlainTextResponse(text, media_type="text/markdown; charset=utf-8")

    @operator_only
    async def incident_action(request: Request) -> Response:
        incident_id, action = request.path_params["incident_id"], request.path_params["action"]
        try:
            if action == "confirm":
                body = await request.json() if await request.body() else {}
                from_seq = body.get("from_seq") if isinstance(body, dict) else None
                if from_seq is not None and (not isinstance(from_seq, int) or from_seq < 1):
                    raise _BadRequest("from_seq must be a positive integer")
                current = incidents().get(incident_id)
                if quorum.required and high_impact(current):
                    plan = await incidents().plan(incident_id, from_seq=from_seq)
                    approval = quorum.approve(request.state.operator, incident_id, "confirm", plan)
                    if not approval["ready"]:
                        return JSONResponse({**current.to_dict(), "approvals": approval}, status_code=202)
                incident = await incidents().confirm(incident_id, from_seq=from_seq)
            elif action == "plan":  # a dry run of confirm: same onset rule, nothing changes
                body = await request.json() if await request.body() else {}
                from_seq = body.get("from_seq") if isinstance(body, dict) else None
                if from_seq is not None and (not isinstance(from_seq, int) or from_seq < 1):
                    raise _BadRequest("from_seq must be a positive integer")
                return JSONResponse(await incidents().plan(incident_id, from_seq=from_seq))
            elif action == "release":
                current = incidents().get(incident_id)
                if quorum.required and high_impact(current):
                    plan = await incidents().plan(incident_id)
                    approval = quorum.approve(request.state.operator, incident_id, "release", plan)
                    if not approval["ready"]:
                        return JSONResponse({**current.to_dict(), "approvals": approval}, status_code=202)
                incident = await incidents().release(incident_id)
            else:
                raise _BadRequest(f"unknown action {action!r}; use plan, confirm or release")
        except IncidentError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        return JSONResponse(incident.to_dict())

    @operator_only
    async def scorecard(_: Request) -> Response:
        path = settings.var_dir / "scorecard.json"
        return JSONResponse(json.loads(path.read_text(encoding="utf-8")) if path.exists()
                            else {"faults": [], "running": False})

    @operator_only
    async def prompt(request: Request) -> Response:
        from network.run import ask
        body = await request.json()
        text = body.get("prompt", "") if isinstance(body, dict) else ""
        if not isinstance(text, str) or not 1 <= len(text.strip()) <= 2000:
            raise _BadRequest("prompt must contain 1 to 2000 characters")
        if prompt_lock.locked():
            return JSONResponse({"error": "A dashboard task is already running."}, status_code=429)
        async with prompt_lock:
            try:
                result = await asyncio.wait_for(ask(f"http://127.0.0.1:{settings.port}", text.strip()), 120)
            except TimeoutError:
                return JSONResponse({"error": "Task exceeded 120 seconds; check provider availability."}, status_code=504)
            return JSONResponse({"answer": result.answer, "error": result.error, "task_id": result.task_id})

    def high_impact(incident: Any) -> bool:
        return any(s.severity.name == "CRITICAL" for s in incident.signals) or any(
            e.effect == "external" for e in journal.entries(agent=incident.agent, since_seq=incident.onset_seq or 1))

    @operator_only
    async def agent_action(request: Request) -> Response:
        agent, action = request.path_params["agent"], request.path_params["action"]
        if registry.get(agent) is None:
            raise _BadRequest(f"unknown agent {agent!r}")
        try:
            if action == "freeze":
                incidents().freeze(agent)
            elif action == "shadow":
                incidents().shadow(agent, by=request.state.operator or "operator")
            elif action == "reinstate":
                recent = [i for i in incidents().incidents.values() if i.agent == agent]
                if quorum.required and recent and high_impact(recent[-1]):
                    incident = recent[-1]
                    plan = {"agent": agent, "status": incident.status.value, "mode": incidents().mode(agent).value,
                            "rollback": incident.rollback, "held": incident.to_dict()["held_calls"],
                            "epoch": max((e.seq for e in journal.entries(kinds=["control"])
                                          if e.meta.get("subject") == agent
                                          and e.meta.get("action") in ("frozen", "reinstated")), default=0)}
                    approval = quorum.approve(request.state.operator, incident.id, "reinstate", plan)
                    if not approval["ready"]:
                        return JSONResponse({**incidents().agents()[agent], "approvals": approval}, status_code=202)
                incidents().reinstate(agent)
            else:
                raise _BadRequest(f"unknown action {action!r}; use freeze, shadow or reinstate")
        except IncidentError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        return JSONResponse(incidents().agents().get(agent, {"mode": "active"}))

    def _incident_json(get: Callable[[], Any]) -> Response:
        try:
            return JSONResponse(get().to_dict())
        except IncidentError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)

    # ------------------------------------------------------------------ model endpoint for agents
    def _agent_or_401(request: Request) -> str | JSONResponse:
        identity = registry.authenticate(request.headers.get("authorization"))
        if identity is None:
            return JSONResponse({"error": {"message": "unknown or missing agent key"}}, status_code=401)
        return identity.id

    async def chat_completions(request: Request) -> Response:
        agent = _agent_or_401(request)
        if isinstance(agent, JSONResponse):
            return agent
        proxy: LlmProxy | None = services.get("llm")
        if proxy is None:
            return JSONResponse({"error": {"message": "no model providers configured"}}, status_code=503)
        if "incidents" in services and incidents().mode(agent) is AgentMode.FROZEN:
            return JSONResponse({"error": {"message": f"{agent} is frozen by an operator"}}, status_code=403)
        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({"error": {"message": "body must be JSON"}}, status_code=400)
        if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
            return JSONResponse({"error": {"message": "expected an object with a 'messages' list"}}, status_code=400)
        status, data = await proxy.complete(agent, body, task=request.headers.get("x-task-id"))
        return JSONResponse(data, status_code=status)

    async def list_models(request: Request) -> Response:
        agent = _agent_or_401(request)
        if isinstance(agent, JSONResponse):
            return agent
        routes = sorted(llm_config.routes) if llm_config else []
        return JSONResponse({"object": "list", "data": [{"id": r, "object": "model", "owned_by": "unwind"} for r in routes]})

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        try:
            async with _connect_upstream_with_retry(settings.upstream_url, settings.upstream_token) as upstream:
                core_ = GatewayCore(journal, manifests, upstream)
                engine_ = RollbackEngine(core_)
                manager = IncidentManager(core_, engine_, Monitor(policy, upstream), policy)
                watch_task: asyncio.Task[None] | None = None
                timer_task: asyncio.Task[None] | None = None
                manager.restore()
                if settings.guard:
                    core_.guard = manager
                    watcher = IntegrityWatcher(core_, engine_, restore=policy.integrity.restore,
                                               interval=policy.integrity.interval_seconds, on_detect=manager.record_out_of_band)
                    core_.observer = watcher
                    core_.pins = ToolPins(journal, policy, on_change=manager.record_tool_change)
                    core_.pins.pin(await upstream.list_tools())
                    await watcher.baseline()
                    watch_task = asyncio.create_task(watcher.run())
                    timer_task = asyncio.create_task(manager.timers.run())
                else:
                    log.warning("guard is OFF: no detection or containment, receipts and manual rollback only")
                services.update(core=core_, engine=engine_, incidents=manager)
                if llm_config is not None:
                    services["llm"] = LlmProxy(llm_config, journal)
                    manager.repairer = Repairer(core_, engine_, services["llm"])
                    if policy.ai_review is not None:
                        manager.reviewer = Reviewer(services["llm"], policy.ai_review)
                try:
                    async with session_manager.run():
                        log.warning("gateway ready on http://%s:%s/mcp -> %s", settings.host, settings.port, settings.upstream_url)
                        yield
                finally:
                    if watch_task is not None:
                        watch_task.cancel()
                    if timer_task is not None:
                        timer_task.cancel()
                    if "llm" in services:
                        await services["llm"].aclose()
        finally:
            journal.close()

    return Starlette(
        routes=[
            Route("/mcp", endpoint=_AgentMcpEndpoint(registry, session_manager), methods=["GET", "POST", "DELETE"]),
            Route("/", home),
            Route("/tour.js", tour_js),
            Mount("/static", StaticFiles(directory=str(HOME.parent)), name="static"),
            Route("/dashboard", dashboard),
            Route("/control/health", health),
            Route("/control/public-key", public_key),
            Route("/control/journal", list_journal),
            Route("/control/verify", verify),
            Route("/control/receipt/{seq}", receipt),
            Route("/control/onset", onset),
            Route("/control/rollback", rollback, methods=["POST"]),
            Route("/control/recovery", recovery, methods=["POST"]),
            Route("/control/exposure", exposure, methods=["POST"]),
            Route("/control/consistency", consistency),
            Route("/control/invariants", invariants),
            Route("/control/blocked", list_blocked),
            Route("/control/blocked/unblock", unblock, methods=["POST"]),
            Route("/v1/chat/completions", chat_completions, methods=["POST"]),
            Route("/v1/models", list_models),
            Route("/control/agents", list_agents),
            Route("/control/scorecard", scorecard),
            Route("/control/prompt", prompt, methods=["POST"]),
            Route("/control/agents/{agent}/{action}", agent_action, methods=["POST"]),
            Route("/control/incidents", list_incidents),
            Route("/control/incidents/{incident_id}", get_incident),
            Route("/control/incidents/{incident_id}/report", incident_report, methods=["GET"]),
            Route("/control/incidents/{incident_id}/cert-in", cert_in, methods=["GET"]),
            Route("/control/incidents/{incident_id}/bundle", bundle, methods=["GET"]),
            Route("/control/privileges", privileges),
            Route("/control/tools", list_tool_pins),
            Route("/control/tools/{name}/approve", approve_tool, methods=["POST"]),
            Route("/control/whatif", whatif, methods=["POST"]),
            Route("/control/incidents/{incident_id}/{action}", incident_action, methods=["POST"]),
        ],
        lifespan=lifespan,
    )


class _BadRequest(ValueError):
    pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Unwind gateway.")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--upstream-url")
    parser.add_argument("--var-dir", type=Path)
    parser.add_argument("--no-guard", action="store_true", help="receipts and manual rollback only (v0 behaviour)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    loaded = load_env_file(".env")  # provider keys; only names are ever logged
    if loaded:
        log.warning("loaded %s from .env", ", ".join(loaded))
    settings = Settings.load(host=args.host, port=args.port, upstream_url=args.upstream_url, var_dir=args.var_dir,
                             guard=False if args.no_guard else None)
    if not settings.operator_token:
        log.warning("BR_OPERATOR_TOKEN is not set: the control API (rollback, journal) is disabled")
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="warning")


if __name__ == "__main__":
    main()
