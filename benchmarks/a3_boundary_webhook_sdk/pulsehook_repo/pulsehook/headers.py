import re
from collections.abc import Iterator, MutableMapping

_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_INVALID_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_CACHE_DIRECTIVE = re.compile(
    r"""\s*([!#$%&'*+.^_`|~0-9A-Za-z-]+)"""
    r"""(?:\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]+)))?\s*(?:,|$)"""
)


class HeaderMap(MutableMapping[str, str]):
    """Store a single value per header name and preserve its spelling."""

    def __init__(self, *args, **kwargs):
        self._entries: dict[str, tuple[str, str]] = {}
        self.update(*args, **kwargs)

    def __getitem__(self, name: str) -> str:
        return self._entries[name.lower()][1]

    def __setitem__(self, name: str, value: str) -> None:
        if not isinstance(name, str) or not _TOKEN.fullmatch(name):
            raise ValueError("Invalid header name")
        if not isinstance(value, str) or _INVALID_VALUE.search(value):
            raise ValueError("Invalid header value")
        self._entries[name.lower()] = (name, value)

    def __delitem__(self, name: str) -> None:
        del self._entries[name.lower()]

    def __iter__(self) -> Iterator[str]:
        return (name for name, _ in self._entries.values())

    def __len__(self) -> int:
        return len(self._entries)

    def copy(self) -> "HeaderMap":
        return HeaderMap(self.items())


def parse_cache_control(value: str) -> dict[str, str | None]:
    """Parse cache directives, including quoted values with commas."""
    if _INVALID_VALUE.search(value):
        raise ValueError("Invalid cache control value")
    directives: dict[str, str | None] = {}
    position = 0
    while position < len(value):
        if value[position] in " ,\t":
            position += 1
            continue
        match = _CACHE_DIRECTIVE.match(value, position)
        if match is None:
            raise ValueError("Invalid cache directive")
        name, quoted, bare = match.groups()
        if bare is not None and not _TOKEN.fullmatch(bare):
            raise ValueError("Invalid cache directive value")
        directives[name.lower()] = re.sub(r"\\(.)", r"\1", quoted) if quoted is not None else bare
        position = match.end()
    return directives


def format_forwarded_header(
    *, for_: str | None = None, by: str | None = None,
    host: str | None = None, proto: str | None = None,
) -> str:
    """Format one Forwarded header element."""
    fields = []
    for name, value in (("for", for_), ("by", by), ("host", host), ("proto", proto)):
        if value is None:
            continue
        if _INVALID_VALUE.search(value):
            raise ValueError("Invalid forwarded parameter")
        if not _TOKEN.fullmatch(value):
            escaped = value.replace("\\", "\\\\").replace('"', '\\"')
            value = f'"{escaped}"'
        fields.append(f"{name}={value}")
    return ";".join(fields)
