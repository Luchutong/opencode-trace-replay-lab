from collections.abc import Mapping

_FORBIDDEN_CHARS = ("\r", "\n", "\x00")


def _check_header_token(text: str, kind: str) -> str:
    value = str(text)
    for bad in _FORBIDDEN_CHARS:
        if bad in value:
            raise ValueError(f"invalid control character in header {kind}")
    return value


class HeaderStore:
    """Case-insensitive HTTP header container with control-character checks."""

    def __init__(self, initial: Mapping[str, str] | None = None) -> None:
        self._items: dict[str, tuple[str, str]] = {}
        if initial:
            for k, v in initial.items():
                self[k] = v

    def __setitem__(self, name: str, value: str) -> None:
        clean_name = _check_header_token(name, "name").strip()
        if not clean_name:
            raise ValueError("header name cannot be empty")
        clean_val = _check_header_token(value, "value").strip()
        self._items[clean_name.lower()] = (clean_name, clean_val)

    def get(self, name: str, default: str | None = None) -> str | None:
        entry = self._items.get(name.lower())
        return entry[1] if entry is not None else default

    def pop(self, name: str, default: str | None = None) -> str | None:
        entry = self._items.pop(name.lower(), None)
        return entry[1] if entry is not None else default

    def copy(self) -> "HeaderStore":
        clone = HeaderStore()
        clone._items = dict(self._items)
        return clone

    def as_dict(self) -> dict[str, str]:
        return {orig: val for orig, val in self._items.values()}
