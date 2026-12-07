"""Journaled HMAC approvals bound to an incident, action and recovery plan."""
from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any

from unwind import GATEWAY_AGENT
from unwind.journal import KIND_CONTROL, Journal, canonical_json


class Quorum:
    def __init__(self, journal: Journal, required: int, operators: tuple[str, ...]) -> None:
        self.journal, self.required = journal, required
        self.tokens = {name: os.environ.get(f"BR_OPERATOR_{name.upper()}_TOKEN", "") for name in operators}
        if required and (any(not token for token in self.tokens.values())
                         or len(set(self.tokens.values())) != len(self.tokens)):
            raise ValueError("quorum operators need distinct, nonempty BR_OPERATOR_<NAME>_TOKEN values")

    def identify(self, token: str) -> str | None:
        return next((name for name, secret in self.tokens.items()
                     if secret and hmac.compare_digest(token.encode(), secret.encode())), None)

    def approve(self, operator: str | None, incident: str, action: str, plan: dict[str, Any]) -> dict[str, Any]:
        if operator not in self.tokens:
            raise ValueError("this action requires a configured quorum operator token")
        digest = hashlib.sha256(canonical_json({"action": action, "plan": plan}).encode()).hexdigest()
        message = canonical_json({"incident_id": incident, "plan_digest": digest}).encode()
        approved = set()
        for entry in self.journal.entries(kinds=[KIND_CONTROL]):
            meta = entry.meta
            if (meta.get("action") != "operator_approval" or meta.get("incident") != incident
                    or meta.get("plan_digest") != digest):
                continue
            name = meta.get("operator")
            if name in self.tokens:
                expected = hmac.new(self.tokens[name].encode(), message, hashlib.sha256).hexdigest()
                if hmac.compare_digest(expected, str(meta.get("signature", ""))):
                    approved.add(name)
        if operator not in approved:
            signature = hmac.new(self.tokens[operator].encode(), message, hashlib.sha256).hexdigest()
            self.journal.append(agent=GATEWAY_AGENT, kind=KIND_CONTROL, meta={
                "action": "operator_approval", "incident": incident, "operation": action,
                "operator": operator, "plan_digest": digest, "signature": signature})
            approved.add(operator)
        return {"approved": len(approved), "required": self.required, "plan_digest": digest,
                "ready": len(approved) >= self.required, "operation": action}

    def progress(self, incident: str) -> dict[str, Any] | None:
        entries = [e.meta for e in self.journal.entries(kinds=[KIND_CONTROL])
                   if e.meta.get("action") == "operator_approval" and e.meta.get("incident") == incident]
        if not entries:
            return None
        last = entries[-1]
        message = canonical_json({"incident_id": incident, "plan_digest": last["plan_digest"]}).encode()
        count = len({e["operator"] for e in entries if e["plan_digest"] == last["plan_digest"]
                     and e.get("operator") in self.tokens and hmac.compare_digest(
                         hmac.new(self.tokens[e["operator"]].encode(), message, hashlib.sha256).hexdigest(),
                         str(e.get("signature", "")))})
        return {"approved": count, "required": self.required, "operation": last["operation"]}
