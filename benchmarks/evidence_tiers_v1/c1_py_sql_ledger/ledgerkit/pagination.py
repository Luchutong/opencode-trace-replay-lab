import base64
import json

DEFAULT_LIMIT = 50
MAX_LIMIT = 200


def clamp_limit(raw_limit: int | None) -> int:
    if raw_limit is None:
        return DEFAULT_LIMIT
    if not isinstance(raw_limit, int) or raw_limit < 1:
        raise ValueError("limit must be a positive integer")
    return min(raw_limit, MAX_LIMIT)


def encode_cursor(last_entry_id: int) -> str:
    payload = json.dumps({"after": int(last_entry_id)}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        after = int(data["after"])
        if after < 0:
            raise ValueError("cursor must be non-negative")
        return after
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError("invalid pagination cursor") from exc
