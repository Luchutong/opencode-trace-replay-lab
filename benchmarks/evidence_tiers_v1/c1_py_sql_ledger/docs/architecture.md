# Ledger Architecture

`ledgerkit` separates HTTP/service handlers from SQLite storage:

- `ledgerkit/models.py`: Immutable dataclasses for ledger entries, tenant summaries, and page cursors.
- `ledgerkit/store.py`: SQLite schema initialization, entry insertion, tenant lookups, account prefix search, and aggregation queries.
- `ledgerkit/pagination.py`: Cursor encoding and page-size normalization.
- `ledgerkit/exporter.py`: RFC 4180 CSV serialization with formula-cell escaping for spreadsheet consumers.
- `ledgerkit/service.py`: Service facade combining tenant checks, query dispatch, and metrics recording.
- `ledgerkit/metrics.py`: Thread-safe in-memory query counters.
