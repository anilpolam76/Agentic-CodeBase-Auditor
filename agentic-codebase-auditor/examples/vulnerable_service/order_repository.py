"""Sample order repository exhibiting SQL Injection (CWE-89) vs parameterized query."""

from __future__ import annotations

import sqlite3
from typing import Any


class OrderRepository:
    """Data access layer for customer order records."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def find_orders_unsafe(self, tenant_id: str, status_filter: str) -> list[Any]:
        cursor = self.conn.cursor()
        # CWE-89 SQL Injection flaw: f-string interpolation directly inside execute()
        cursor.execute(
            f"SELECT id, amount, status FROM orders WHERE tenant_id = '{tenant_id}' AND status = '{status_filter}'"
        )
        return cursor.fetchall()

    def find_orders_parameterized(self, tenant_id: str, status_filter: str) -> list[Any]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT id, amount, status FROM orders WHERE tenant_id = ? AND status = ?",
            (tenant_id, status_filter),
        )
        return cursor.fetchall()
