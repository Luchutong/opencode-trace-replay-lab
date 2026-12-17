import csv
import io
from collections.abc import Iterable

from .models import LedgerEntry

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _neutralize_cell(value: str) -> str:
    if not value:
        return value
    stripped = value.lstrip(" \t\r\n")
    if value[0] in _FORMULA_PREFIXES or (stripped and stripped[0] in _FORMULA_PREFIXES):
        return "'" + value
    return value


def export_entries_csv(entries: Iterable[LedgerEntry]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_ALL)
    writer.writerow(["entry_id", "tenant_id", "account_code", "currency", "amount_cents", "memo", "created_at"])
    for item in entries:
        writer.writerow([
            item.entry_id,
            _neutralize_cell(item.tenant_id),
            _neutralize_cell(item.account_code),
            _neutralize_cell(item.currency),
            item.amount_cents,
            _neutralize_cell(item.memo),
            _neutralize_cell(item.created_at),
        ])
    return buf.getvalue()
