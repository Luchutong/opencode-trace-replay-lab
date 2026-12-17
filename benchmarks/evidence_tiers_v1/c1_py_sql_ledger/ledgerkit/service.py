import time

from .exporter import export_entries_csv
from .metrics import QueryMetrics
from .models import LedgerEntry, PageResult, TenantSummary
from .pagination import clamp_limit, decode_cursor, encode_cursor
from .store import LedgerStore


class LedgerService:
    """Application facade coordinating tenant ledger queries and exports."""

    def __init__(self, store: LedgerStore, metrics: QueryMetrics | None = None) -> None:
        self._store = store
        self._metrics = metrics or QueryMetrics()

    def record_transaction(
        self,
        tenant_id: str,
        account_code: str,
        currency: str,
        amount_cents: int,
        memo: str = "",
    ) -> LedgerEntry:
        t0 = time.monotonic()
        entry = self._store.insert_entry(tenant_id, account_code, currency, amount_cents, memo=memo)
        self._metrics.record("insert_entry", (time.monotonic() - t0) * 1000.0)
        return entry

    def get_tenant_summary(self, tenant_id: str) -> TenantSummary:
        t0 = time.monotonic()
        summary = self._store.summarize_tenant(tenant_id)
        self._metrics.record("summarize_tenant", (time.monotonic() - t0) * 1000.0)
        return summary

    def list_page(self, tenant_id: str, *, cursor: str | None = None, limit: int | None = None) -> PageResult:
        t0 = time.monotonic()
        after_id = decode_cursor(cursor)
        page_size = clamp_limit(limit)
        rows = self._store.list_by_tenant(tenant_id, after_id=after_id, limit=page_size)
        self._metrics.record("list_page", (time.monotonic() - t0) * 1000.0)
        next_cursor = encode_cursor(rows[-1].entry_id) if len(rows) == page_size else None
        return PageResult(items=tuple(rows), next_cursor=next_cursor, total_returned=len(rows))

    def search_accounts(
        self,
        tenant_id: str,
        account_prefix: str,
        *,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> PageResult:
        t0 = time.monotonic()
        after_id = decode_cursor(cursor)
        page_size = clamp_limit(limit)
        rows = self._store.search_by_account_prefix(
            tenant_id,
            account_prefix,
            after_id=after_id,
            limit=page_size,
        )
        self._metrics.record("search_accounts", (time.monotonic() - t0) * 1000.0)
        next_cursor = encode_cursor(rows[-1].entry_id) if len(rows) == page_size else None
        return PageResult(items=tuple(rows), next_cursor=next_cursor, total_returned=len(rows))

    def export_tenant_csv(self, tenant_id: str, *, limit: int | None = None) -> str:
        rows = self._store.list_by_tenant(tenant_id, limit=limit)
        return export_entries_csv(rows)
