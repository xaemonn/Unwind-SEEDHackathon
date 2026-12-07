"""Bounded judge instances selected by an opaque X-Session header."""
from __future__ import annotations

import asyncio
import hashlib
import re
from collections import OrderedDict
from contextlib import suppress
from contextvars import ContextVar

from starlette.datastructures import Headers
from starlette.responses import JSONResponse

CURRENT = ContextVar("judge_system", default=None)


class SystemProxy:
    def __init__(self, default):
        self.default = default

    def __getattr__(self, name):
        return getattr(CURRENT.get() or self.default, name)


class SessionPool:
    def __init__(self, initial, capacity=4):
        self.initial = initial
        self.capacity = capacity
        self.instances = OrderedDict({"default": initial})
        self.busy = {"default": 0}
        self.lock = asyncio.Lock()

    async def acquire(self, name):
        async with self.lock:
            if name not in self.instances:
                if len(self.instances) >= self.capacity:
                    for instance in self.instances.values():
                        # An unreachable job stays pinned until reset or service recovery.
                        with suppress(Exception):
                            await instance.refresh_jobs()
                    victim = next((key for key, instance in self.instances.items()
                                   if not self.busy[key] and not instance.lock.locked()
                                   and not instance.attack_lock.locked() and not instance.running_jobs), None)
                    if victim is None:
                        raise RuntimeError("All four judge sessions are busy. Try again shortly.")
                    await self.instances.pop(victim).stop()
                    del self.busy[victim]
                digest = hashlib.sha256(name.encode()).hexdigest()[:24]
                instance = type(self.initial)(self.initial.var_dir / "sessions" / digest)
                await instance.start()
                self.instances[name] = instance
                self.busy[name] = 0
            self.instances.move_to_end(name)
            self.busy[name] += 1
            return self.instances[name]

    async def release(self, name):
        async with self.lock:
            self.busy[name] -= 1

    async def close(self):
        for instance in self.instances.values():
            await instance.stop()


class SessionMiddleware:
    def __init__(self, app, pool):
        self.app, self.pool = app, pool

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        name = Headers(scope=scope).get("x-session", "default")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
            return await JSONResponse({"error": "X-Session must contain 1–64 letters, digits, underscores or hyphens."},
                                      status_code=400)(scope, receive, send)
        try:
            instance = await self.pool.acquire(name)
        except RuntimeError as exc:
            return await JSONResponse({"error": str(exc)}, status_code=503)(scope, receive, send)
        token = CURRENT.set(instance)
        try:
            await self.app(scope, receive, send)
        finally:
            CURRENT.reset(token)
            await self.pool.release(name)
