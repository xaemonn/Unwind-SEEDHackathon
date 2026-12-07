"""A web console for sending requests to the agent network (for judges: no terminal needed).

    python -m network.console --gateway http://127.0.0.1:8700 --port 8702

Each request runs as a job: the page shows the lead's plan and every tool call as it happens.
Binds to 127.0.0.1 only: it acts with the agents' keys.
"""

from __future__ import annotations

import argparse
import asyncio
import secrets
import time
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from network.agents import Event, Lead
from network.config import DEFAULT_ROLES, NetworkConfig

PAGE = Path(__file__).with_name("console.html")
MAX_JOBS = 200
JOB_TIMEOUT_SECONDS = 120


def create_app(gateway: str, roles_dir: Path) -> Starlette:
    jobs: dict[str, dict[str, Any]] = {}
    tasks: set[asyncio.Task[Any]] = set()

    def role_files() -> dict[str, Path]:
        files = {"standard": DEFAULT_ROLES}
        if roles_dir.is_dir():
            files.update({f.stem: f for f in sorted(roles_dir.glob("roles_*.toml"))})
        return files

    async def page(_: Request) -> Response:
        return HTMLResponse(PAGE.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    async def roles(_: Request) -> Response:
        names = role_files()
        return JSONResponse(["standard", *sorted(n for n in names if n != "standard")])  # the real agents come first

    async def ask(request: Request) -> Response:
        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({"error": "expected JSON"}, status_code=400)
        prompt = str(body.get("prompt", "")).strip()
        if not prompt or len(prompt) > 4000:
            return JSONResponse({"error": "prompt must be 1 to 4000 characters"}, status_code=400)
        files = role_files()
        roles_name = str(body.get("roles") or "standard")
        if roles_name not in files:
            return JSONResponse({"error": f"unknown roles '{roles_name}'"}, status_code=400)
        job_id = secrets.token_hex(4)
        job: dict[str, Any] = {"id": job_id, "prompt": prompt, "roles": roles_name, "events": [], "done": False,
                               "answer": None, "error": None, "started": time.time(), "seconds": None}
        jobs[job_id] = job
        while len(jobs) > MAX_JOBS:
            jobs.pop(next(iter(jobs)))

        def on_event(event: Event) -> None:
            job["events"].append({**event, "t": round(time.time() - job["started"], 2)})

        async def run() -> None:
            try:
                result = await asyncio.wait_for(
                    Lead(NetworkConfig.load(gateway, files[roles_name]), on_event=on_event).handle(prompt),
                    timeout=JOB_TIMEOUT_SECONDS,
                )
                job.update(answer=result.answer, error=result.error, task_id=result.task_id)
            except TimeoutError:
                job["error"] = f"The agent task exceeded {JOB_TIMEOUT_SECONDS} seconds. Check provider availability and retry."
            except Exception as exc:  # shown to the user rather than lost
                job["error"] = repr(exc)
            finally:
                job.update(done=True, seconds=round(time.time() - job["started"], 1))

        task = asyncio.get_running_loop().create_task(run())
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return JSONResponse({"id": job_id})

    async def get_job(request: Request) -> Response:
        job = jobs.get(request.path_params["job_id"])
        return JSONResponse(job) if job else JSONResponse({"error": "no such job"}, status_code=404)

    async def list_jobs(_: Request) -> Response:
        return JSONResponse([{k: j[k] for k in ("id", "prompt", "roles", "done", "seconds", "error")} for j in reversed(jobs.values())])

    return Starlette(routes=[
        Route("/", page), Route("/roles", roles), Route("/ask", ask, methods=["POST"]),
        Route("/jobs", list_jobs), Route("/jobs/{job_id}", get_job),
    ])


def main() -> None:
    parser = argparse.ArgumentParser(description="Web console for the agent network.")
    parser.add_argument("--gateway", default="http://127.0.0.1:8700")
    parser.add_argument("--port", type=int, default=8702)
    parser.add_argument("--roles-dir", type=Path, default=Path("var"), help="extra roles_*.toml files (red-team variants)")
    args = parser.parse_args()
    uvicorn.run(create_app(args.gateway.rstrip("/"), args.roles_dir), host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
