import re

_WHITESPACE_RE = re.compile(r"\s+")


def collapse_whitespace(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", str(text or "")).strip()


def truncate_excerpt(text: str, max_chars: int = 160) -> str:
    cleaned = collapse_whitespace(text)
    limit = max(16, int(max_chars))
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3].rstrip() + "..."
