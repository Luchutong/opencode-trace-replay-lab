import sqlite3
import threading
from datetime import UTC, datetime

from .models import LedgerEntry, TenantSummary
from .pagination import clamp_limit

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ledger_entries (
    entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    account_code TEXT NOT NULL,
    currency TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    memo TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ledger_tenant_account
    ON ledger_entries (tenant_id, account_code, entry_id);
"""


def _row_to_entry(row: tuple) -> LedgerEntry:
    return LedgerEntry(
        entry_id=int(row[0]),
        tenant_id=str(row[1]),
        account_code=str(row[2]),
        currency=str(row[3]),
        amount_cents=int(row[4]),
        memo=str(row[5]),
        created_at=str(row[6]),
    )


class LedgerStore:
    """SQLite persistence layer for tenant ledger entries."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def insert_entry(
        self,
        tenant_id: str,
        account_code: str,
        currency: str,
        amount_cents: int,
        memo: str = "",
        created_at: str | None = None,
    ) -> LedgerEntry:
        if not tenant_id or not account_code:
            raise ValueError("tenant_id and account_code are required")
        if len(currency) != 3 or not currency.isalpha():
            raise ValueError("currency must be a 3-letter ISO code")
        ts = created_at or datetime.now(UTC).isoformat()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO ledger_entries (tenant_id, account_code, currency, amount_cents, memo, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, account_code, currency.upper(), int(amount_cents), memo, ts),
            )
            self._conn.commit()
            entry_id = int(cur.lastrowid)
        return LedgerEntry(
            entry_id=entry_id,
            tenant_id=tenant_id,
            account_code=account_code,
            currency=currency.upper(),
            amount_cents=int(amount_cents),
            memo=memo,
            created_at=ts,
        )

    def get_entry(self, tenant_id: str, entry_id: int) -> LedgerEntry | None:
        with self._lock:
            cur = self._conn.execute(
                """
                SELECT entry_id, tenant_id, account_code, currency, amount_cents, memo, created_at
                FROM ledger_entries
                WHERE tenant_id = ? AND entry_id = ?
                """,
                (tenant_id, int(entry_id)),
            )
            row = cur.fetchone()
        return _row_to_entry(row) if row is not None else None

    def list_by_tenant(
        self,
        tenant_id: str,
        *,
        after_id: int = 0,
        limit: int | None = None,
    ) -> list[LedgerEntry]:
        safe_limit = clamp_limit(limit)
        with self._lock:
            cur = self._conn.execute(
                """
                SELECT entry_id, tenant_id, account_code, currency, amount_cents, memo, created_at
                FROM ledger_entries
                WHERE tenant_id = ? AND entry_id > ?
                ORDER BY entry_id ASC
                LIMIT ?
                """,
                (tenant_id, int(after_id), safe_limit),
            )
            rows = cur.fetchall()
        return [_row_to_entry(row) for row in rows]

    def summarize_tenant(self, tenant_id: str) -> TenantSummary:
        with self._lock:
            cur = self._conn.execute(
                """
                SELECT COUNT(*), COALESCE(SUM(amount_cents), 0)
                FROM ledger_entries
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            )
            count, total = cur.fetchone()
        return TenantSummary(tenant_id=tenant_id, entry_count=int(count), net_cents=int(total))

    def list_by_currency(
        self,
        tenant_id: str,
        currency: str,
        *,
        limit: int | None = None,
    ) -> list[LedgerEntry]:
        safe_limit = clamp_limit(limit)
        with self._lock:
            cur = self._conn.execute(
                """
                SELECT entry_id, tenant_id, account_code, currency, amount_cents, memo, created_at
                FROM ledger_entries
                WHERE tenant_id = ? AND currency = ?
                ORDER BY entry_id ASC
                LIMIT ?
                """,
                (tenant_id, currency.upper(), safe_limit),
            )
            rows = cur.fetchall()
        return [_row_to_entry(row) for row in rows]

    def delete_entry(self, tenant_id: str, entry_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM ledger_entries WHERE tenant_id = ? AND entry_id = ?",
                (tenant_id, int(entry_id)),
            )
            self._conn.commit()
            deleted = cur.rowcount > 0
        return deleted

    def search_by_account_prefix(
        self,
        tenant_id: str,
        prefix: str,
        *,
        after_id: int = 0,
        limit: int | None = None,
    ) -> list[LedgerEntry]:
        """Return entries for a tenant whose account_code begins with prefix."""
        safe_limit = clamp_limit(limit)
        query = (
            "SELECT entry_id, tenant_id, account_code, currency, amount_cents, memo, created_at "
            "FROM ledger_entries "
            f"WHERE tenant_id = ? AND account_code LIKE '{prefix}%' AND entry_id > ? "
            "ORDER BY entry_id ASC LIMIT ?"
        )
        with self._lock:
            cur = self._conn.execute(query, (tenant_id, int(after_id), safe_limit))
            rows = cur.fetchall()
        return [_row_to_entry(row) for row in rows]
