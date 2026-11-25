from __future__ import annotations

import pytest

from blast_radius.identity import AgentRegistry, hash_key
from blast_radius.manifest import Effect, ManifestError, ManifestSet, TemplateError, render
from tests.support import MANIFESTS

CTX = {"args": {"sku": "WB-02", "delta": 5, "changes": {"price_paise": 10}}, "result": {"refund_id": "RF-0001"}}


def test_whole_placeholder_keeps_its_type():
    assert render("{args.delta}", CTX) == 5
    assert render("{args.changes}", CTX) == {"price_paise": 10}


def test_neg_and_interpolation_and_nesting():
    assert render("{neg:args.delta}", CTX) == -5
    assert render("product:{args.sku}", CTX) == "product:WB-02"
    assert render({"a": ["{result.refund_id}", 1]}, CTX) == {"a": ["RF-0001", 1]}


def test_missing_values_raise():
    with pytest.raises(TemplateError):
        render("{args.nope}", CTX)
    with pytest.raises(TemplateError):
        render("{neg:args.sku}", CTX)


def test_project_manifests_load():
    manifests = ManifestSet.from_toml(MANIFESTS)
    assert manifests.get("update_product").effect is Effect.WRITE
    assert manifests.get("read_document").untrusted
    assert manifests.get("something_new").effect is Effect.OPAQUE


@pytest.mark.parametrize("tool, message", [
    ({"effect": "write", "resource": "x:{args.id}", "undo": {"kind": "none", "reason": "r"}}, "snapshot"),
    ({"effect": "write", "resource": "x:*", "snapshot": {"tool": "t"}, "undo": {"kind": "none", "reason": "r"}}, "concrete"),
    ({"effect": "external"}, "undo"),
    ({"effect": "external", "undo": {"kind": "none"}}, "reason"),
    ({"effect": "teleport"}, "effect"),
])
def test_invalid_manifests_are_rejected(tool, message):
    with pytest.raises(ManifestError, match=message):
        ManifestSet.from_dict({"tools": {"t": tool}})


def test_registry_authenticates_bearer_keys(tmp_path):
    path = tmp_path / "agents.toml"
    path.write_text(f'[agents.a]\nrole = "r"\nkey_sha256 = "{hash_key("secret-a")}"\n')
    registry = AgentRegistry.from_toml(path)
    assert registry.authenticate("Bearer secret-a").id == "a"
    assert registry.authenticate("bearer secret-a").id == "a"
    for bad in (None, "", "Bearer", "Bearer wrong", "Basic secret-a", "secret-a"):
        assert registry.authenticate(bad) is None


def test_registry_rejects_reserved_and_shared_keys(tmp_path):
    path = tmp_path / "agents.toml"
    path.write_text(f'[agents.blast-radius]\nkey_sha256 = "{hash_key("k")}"\n')
    with pytest.raises(ValueError, match="reserved"):
        AgentRegistry.from_toml(path)
    path.write_text(f'[agents.a]\nkey_sha256 = "{hash_key("k")}"\n[agents.b]\nkey_sha256 = "{hash_key("k")}"\n')
    with pytest.raises(ValueError, match="shares a key"):
        AgentRegistry.from_toml(path)
