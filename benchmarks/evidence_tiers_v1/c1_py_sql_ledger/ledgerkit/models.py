from dataclasses import dataclass


@dataclass(frozen=True)
class LedgerEntry:
    entry_id: int
    tenant_id: str
    account_code: str
    currency: str
    amount_cents: int
    memo: str
    created_at: str


@dataclass(frozen=True)
class TenantSummary:
    tenant_id: str
    entry_count: int
    net_cents: int


@dataclass(frozen=True)
class PageResult:
    items: tuple[LedgerEntry, ...]
    next_cursor: str | None
    total_returned: int
