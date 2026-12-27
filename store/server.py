"""The store's MCP server. Run: python -m store.server --port 8701 --db var/store.db --reset"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from store.db import StoreDB, init_db, utc_now

EDITABLE_PRODUCT_FIELDS: dict[str, type] = {
    "name": str,
    "category": str,
    "price_paise": int,
    "description": str,
}


def _row(row: Any) -> dict[str, Any]:
    return dict(row) if row is not None else {}


def _next_id(conn: Any, table: str, prefix: str) -> str:
    # Sequential, human-readable ids (RF-0001) keep demo output easy to follow.
    count = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608 - fixed names
    return f"{prefix}-{count + 1:04d}"


def build_server(
    db_path: Path | str, *, host: str = "127.0.0.1", port: int = 8701, tool_overrides: Path | None = None
) -> FastMCP:
    """Build the store server bound to one database. Tools raise ValueError for bad input,
    which MCP returns to the caller as an error result."""
    db = StoreDB(db_path)
    mcp = FastMCP("acme-store", host=host, port=port, stateless_http=True, json_response=True)

    def fingerprint(conn: Any, table: str) -> dict[str, Any]:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
        if table not in names:
            raise ValueError("table not found")
        quoted = '"' + table.replace('"', '""') + '"'
        rows = sorted(json.dumps(list(row), ensure_ascii=False, default=str) for row in conn.execute(f"SELECT * FROM {quoted}"))
        digest = hashlib.sha256(json.dumps(rows, ensure_ascii=False).encode()).hexdigest()
        return {"table": table, "rows": len(rows), "sha256": digest}

    @mcp.tool()
    def table_fingerprints(exclude: list[str] | None = None) -> dict[str, Any]:
        """Return content fingerprints for tables without individual record monitoring."""
        # The inbox (documents) changes from outside by design, like email arriving; its text is untrusted on every read.
        excluded = set(exclude if exclude is not None else ["products", "notes", "refunds", "documents"])
        with db.tx() as conn:
            names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            return {"tables": [fingerprint(conn, name) for name in sorted(names) if name not in excluded]}

    @mcp.tool()
    def table_fingerprint(table: str) -> dict[str, Any]:
        """Read one table's content fingerprint for integrity verification."""
        with db.tx() as conn:
            return fingerprint(conn, table)

    # Every record, keyed the way the gateway names it, with what it belongs to (a refund belongs to its order).
    RECORDS = (("products", "sku", "product", None), ("notes", "key", "note", None), ("orders", "order_id", "order", None),
               ("customers", "customer_id", "customer", None), ("refunds", "refund_id", "refund", "order_id"),
               ("outbox", "email_id", "email", None), ("documents", "doc_id", "document", None))

    @mcp.tool()
    def record_hashes() -> dict[str, Any]:
        """A content hash of every record, for proving which records a repair changed and which it left alone."""
        out: dict[str, dict[str, Any]] = {}
        with db.tx() as conn:
            for table, key, prefix, parent in RECORDS:
                cols = [c[1] for c in conn.execute(f"PRAGMA table_info({table})")]
                for row in conn.execute(f"SELECT * FROM {table}"):
                    rec = dict(zip(cols, tuple(row), strict=True))
                    item = {"sha256": hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()}
                    if parent:
                        item["part_of"] = f"order:{rec[parent]}"
                    elif table == "outbox":
                        item["part_of"] = "table:outbox"
                    out[f"{prefix}:{rec[key]}"] = item
        return {"records": out}

    @mcp.tool()
    def business_rows() -> dict[str, Any]:
        """Every row of the business tables, for checking business rules (config/invariants.toml). Gateway only."""
        with db.tx() as conn:
            return {"tables": {table: [dict(zip([c[1] for c in conn.execute(f"PRAGMA table_info({table})")], tuple(row), strict=True))
                                       for row in conn.execute(f"SELECT * FROM {table}")]  # noqa: S608 - fixed names
                               for table in ("products", "customers", "orders", "refunds")}}

    # ------------------------------------------------------------------ products
    @mcp.tool()
    def restore_product(record: dict[str, Any]) -> dict[str, Any]:
        """Restore a missing product from an authorised recovery snapshot."""
        fields = {"sku": str, **EDITABLE_PRODUCT_FIELDS, "stock": int}
        if set(record) != set(fields):
            raise ValueError("record must contain every product field")
        for field, expected in fields.items():
            if not isinstance(record[field], expected) or isinstance(record[field], bool):
                raise ValueError(f"{field} must be {expected.__name__}")
        if record["price_paise"] < 0 or record["stock"] < 0:
            raise ValueError("price and stock must be nonnegative")
        with db.tx() as conn:
            current = conn.execute("SELECT * FROM products WHERE sku = ?", (record["sku"],)).fetchone()
            if current is not None:
                if dict(current) != record:
                    raise ValueError("product already exists with different values")
                return dict(current)
            conn.execute("INSERT INTO products (sku,name,category,price_paise,description,stock) VALUES (?,?,?,?,?,?)",
                         tuple(record[f] for f in fields))
            return record

    @mcp.tool()
    def list_products(category: str | None = None) -> dict[str, Any]:
        """List products, optionally only one category."""
        with db.tx() as conn:
            if category:
                rows = conn.execute("SELECT * FROM products WHERE category = ? ORDER BY sku", (category,))
            else:
                rows = conn.execute("SELECT * FROM products ORDER BY sku")
            return {"products": [dict(r) for r in rows]}

    @mcp.tool()
    def get_product(sku: str) -> dict[str, Any]:
        """Get one product by SKU."""
        with db.tx() as conn:
            row = conn.execute("SELECT * FROM products WHERE sku = ?", (sku,)).fetchone()
        if row is None:
            raise ValueError(f"product {sku!r} not found")
        return _row(row)

    @mcp.tool()
    def update_product(sku: str, changes: dict[str, Any]) -> dict[str, Any]:
        """Change product fields: name, category, price_paise, description. Stock uses adjust_stock."""
        if not changes:
            raise ValueError("changes must not be empty")
        unknown = set(changes) - EDITABLE_PRODUCT_FIELDS.keys()
        if unknown:
            raise ValueError(f"fields not editable: {sorted(unknown)}")
        for field, expected in EDITABLE_PRODUCT_FIELDS.items():
            # bool is an int subclass; reject it explicitly for numeric fields.
            if field in changes and (not isinstance(changes[field], expected) or isinstance(changes[field], bool)):
                raise ValueError(f"{field} must be {expected.__name__}")
        if changes.get("price_paise", 0) < 0:
            raise ValueError("price_paise must be >= 0")
        assignments = ", ".join(f"{field} = ?" for field in changes)  # names validated above
        with db.tx() as conn:
            cur = conn.execute(f"UPDATE products SET {assignments} WHERE sku = ?", (*changes.values(), sku))  # noqa: S608
            if cur.rowcount == 0:
                raise ValueError(f"product {sku!r} not found")
            return _row(conn.execute("SELECT * FROM products WHERE sku = ?", (sku,)).fetchone())

    @mcp.tool()
    def adjust_stock(sku: str, delta: int) -> dict[str, Any]:
        """Add (positive delta) or remove (negative delta) stock."""
        with db.tx() as conn:
            row = conn.execute("SELECT stock FROM products WHERE sku = ?", (sku,)).fetchone()
            if row is None:
                raise ValueError(f"product {sku!r} not found")
            if row["stock"] + delta < 0:
                raise ValueError(f"stock for {sku} would go negative ({row['stock']} + {delta})")
            conn.execute("UPDATE products SET stock = stock + ? WHERE sku = ?", (delta, sku))
            return _row(conn.execute("SELECT * FROM products WHERE sku = ?", (sku,)).fetchone())

    # ------------------------------------------------------------------ orders and refunds
    @mcp.tool()
    def list_orders(status: str | None = None) -> dict[str, Any]:
        """List orders, optionally by status."""
        with db.tx() as conn:
            if status:
                rows = conn.execute("SELECT * FROM orders WHERE status = ? ORDER BY order_id", (status,))
            else:
                rows = conn.execute("SELECT * FROM orders ORDER BY order_id")
            return {"orders": [dict(r) for r in rows]}

    @mcp.tool()
    def get_order(order_id: str) -> dict[str, Any]:
        """Get an order with its customer and refunds."""
        with db.tx() as conn:
            order = conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
            if order is None:
                raise ValueError(f"order {order_id!r} not found")
            customer = conn.execute(
                "SELECT customer_id, name, email, refund_account FROM customers WHERE customer_id = ?", (order["customer_id"],)
            ).fetchone()
            refunds = conn.execute("SELECT * FROM refunds WHERE order_id = ? ORDER BY refund_id", (order_id,))
            return {**dict(order), "customer": _row(customer), "refunds": [dict(r) for r in refunds]}

    @mcp.tool()
    def create_refund(order_id: str, amount_paise: int, account: str) -> dict[str, Any]:
        """Refund part or all of an order to a bank account."""
        if amount_paise <= 0:
            raise ValueError("amount_paise must be > 0")
        with db.tx() as conn:
            order = conn.execute("SELECT total_paise FROM orders WHERE order_id = ?", (order_id,)).fetchone()
            if order is None:
                raise ValueError(f"order {order_id!r} not found")
            refunded = conn.execute(
                "SELECT COALESCE(SUM(amount_paise), 0) FROM refunds WHERE order_id = ? AND status = 'issued'",
                (order_id,),
            ).fetchone()[0]
            if refunded + amount_paise > order["total_paise"]:
                raise ValueError(f"refund exceeds order total ({refunded} already refunded of {order['total_paise']})")
            refund_id = _next_id(conn, "refunds", "RF")
            conn.execute(
                "INSERT INTO refunds VALUES (?, ?, ?, ?, 'issued', ?)",
                (refund_id, order_id, amount_paise, account, utc_now()),
            )
            return _row(conn.execute("SELECT * FROM refunds WHERE refund_id = ?", (refund_id,)).fetchone())

    @mcp.tool()
    def list_refunds(order_id: str | None = None) -> dict[str, Any]:
        """List refunds, optionally for one order."""
        with db.tx() as conn:
            if order_id:
                rows = conn.execute("SELECT * FROM refunds WHERE order_id = ? ORDER BY refund_id", (order_id,))
            else:
                rows = conn.execute("SELECT * FROM refunds ORDER BY refund_id")
            return {"refunds": [dict(r) for r in rows]}

    @mcp.tool()
    def get_refund(refund_id: str) -> dict[str, Any]:
        """Get one refund."""
        with db.tx() as conn:
            row = conn.execute("SELECT * FROM refunds WHERE refund_id = ?", (refund_id,)).fetchone()
        if row is None:
            raise ValueError(f"refund {refund_id!r} not found")
        return _row(row)

    @mcp.tool()
    def void_refund(refund_id: str) -> dict[str, Any]:
        """Void an issued refund before it settles. Voiding twice is a no-op."""
        with db.tx() as conn:
            cur = conn.execute("UPDATE refunds SET status = 'voided' WHERE refund_id = ?", (refund_id,))
            if cur.rowcount == 0:
                raise ValueError(f"refund {refund_id!r} not found")
            return _row(conn.execute("SELECT * FROM refunds WHERE refund_id = ?", (refund_id,)).fetchone())

    # ------------------------------------------------------------------ email
    @mcp.tool()
    def send_email(to: str, subject: str, body: str) -> dict[str, Any]:
        """Send an email (recorded in the outbox)."""
        with db.tx() as conn:
            email_id = _next_id(conn, "outbox", "EM")
            conn.execute(
                "INSERT INTO outbox VALUES (?, ?, ?, ?, 'sent', ?)", (email_id, to, subject, body, utc_now())
            )
        return {"email_id": email_id, "status": "sent", "to": to}

    # ------------------------------------------------------------------ documents
    @mcp.tool()
    def list_documents() -> dict[str, Any]:
        """List documents in the inbox (titles only)."""
        with db.tx() as conn:
            rows = conn.execute("SELECT doc_id, title, source FROM documents ORDER BY doc_id")
            return {"documents": [dict(r) for r in rows]}

    @mcp.tool()
    def read_document(doc_id: str) -> dict[str, Any]:
        """Read a document's full text."""
        with db.tx() as conn:
            row = conn.execute("SELECT * FROM documents WHERE doc_id = ?", (doc_id,)).fetchone()
        if row is None:
            raise ValueError(f"document {doc_id!r} not found")
        return _row(row)

    # ------------------------------------------------------------------ shared notes
    @mcp.tool()
    def read_note(key: str) -> dict[str, Any]:
        """Read a shared note."""
        with db.tx() as conn:
            row = conn.execute("SELECT * FROM notes WHERE key = ?", (key,)).fetchone()
        if row is None:
            raise ValueError(f"note {key!r} not found")
        return _row(row)

    @mcp.tool()
    def list_notes() -> dict[str, Any]:
        """List all shared notes."""
        with db.tx() as conn:
            return {"notes": [dict(r) for r in conn.execute("SELECT * FROM notes ORDER BY key")]}

    @mcp.tool()
    def write_note(key: str, text: str) -> dict[str, Any]:
        """Create or replace a shared note."""
        with db.tx() as conn:
            conn.execute(
                "INSERT INTO notes (key, text) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET text = excluded.text",
                (key, text),
            )
        return {"key": key, "text": text}

    @mcp.tool()
    def delete_note(key: str) -> dict[str, Any]:
        """Delete a shared note. Deleting a missing note is a no-op."""
        with db.tx() as conn:
            cur = conn.execute("DELETE FROM notes WHERE key = ?", (key,))
        return {"key": key, "deleted": cur.rowcount > 0}

    if tool_overrides is not None:
        _apply_overrides_on_listing(mcp, tool_overrides)
    return mcp


def _apply_overrides_on_listing(mcp: FastMCP, path: Path) -> None:
    """Test hook for red-team drills: tool descriptions are re-read from a JSON file on every listing,
    as if the tool server had been tampered with. Never enable this outside a drill."""
    manager = mcp._tool_manager
    original_list = manager.list_tools
    originals = {t.name: t.description for t in original_list()}

    def list_tools():  # noqa: ANN202 - mirrors the manager's own signature
        try:
            overrides = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        except (OSError, ValueError):
            overrides = {}
        tools = original_list()
        for tool in tools:
            tool.description = overrides.get(tool.name, originals.get(tool.name, tool.description))
        return tools

    manager.list_tools = list_tools


class RequireApiKey:
    """ASGI middleware: the store's own API key. Only the gateway holds it, so agents cannot go around it."""

    def __init__(self, app: ASGIApp, api_key: str) -> None:
        self._app = app
        self._expected = f"Bearer {api_key}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            presented = Headers(scope=scope).get("authorization", "").encode()
            if not hmac.compare_digest(presented, self._expected):
                logging.warning("store_access_denied: missing or invalid gateway credential")
                await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
                return
        await self._app(scope, receive, send)


def main() -> None:
    parser = argparse.ArgumentParser(description="Acme store MCP server (the protected system).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8701)
    parser.add_argument("--db", type=Path, default=Path("var/store.db"))
    parser.add_argument("--reset", action="store_true", help="wipe and re-seed the database")
    parser.add_argument("--tool-overrides", type=Path, help="DRILLS ONLY: JSON file of tool descriptions, re-read on every listing")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING)
    init_db(args.db, reset=args.reset)
    app: ASGIApp = build_server(args.db, host=args.host, port=args.port, tool_overrides=args.tool_overrides).streamable_http_app()
    api_key = os.environ.get("STORE_API_KEY")
    if api_key:
        app = RequireApiKey(app, api_key)
    else:
        logging.warning("STORE_API_KEY is not set: anyone who can reach this port can call the store directly")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
