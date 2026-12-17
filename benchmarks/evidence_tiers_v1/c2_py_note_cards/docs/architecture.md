# Notification Card Architecture

`notekit` renders structured notification records into standalone HTML snippets:

- `notekit/models.py`: Dataclasses for notification items, badges, and digest options.
- `notekit/locales.py`: Locale lookup table and fallback string formatter.
- `notekit/textfmt.py`: Plain-text whitespace normalization and excerpt truncation.
- `notekit/cards.py`: HTML fragment builders for alert banners, action cards, and digest wrappers.
- `notekit/digest.py`: Batch digest assembler combining locale headers, cards, and footer metadata.
