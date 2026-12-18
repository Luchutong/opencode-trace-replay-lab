"""Forward bounded model requests to one fixed provider or a local test stub."""

import http.client
import http.server
import json
import re
import socket
import socketserver
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from hashlib import sha256

RECORDS = {"control": "AZURE", "variant": "CORAL"}
BASE_COLOR = "AMBER"
LAYOUTS = {"plain": "Sample status: {color}", "key-value": "sample_status={color}"}
HOST = "https://api.deepseek.com/chat/completions"
ENDPOINT = "/v1/chat/completions"


def normalize_chat_completions_url(url=None):
    """Resolve an OpenAI-compatible chat/completions URL, preserving query strings."""
    text = str(url or "").strip()
    if not text:
        return HOST
    parts = urllib.parse.urlsplit(text)
    path = parts.path.rstrip("/")
    if not path.endswith("/chat/completions"):
        path = f"{path}/chat/completions"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, parts.query, parts.fragment))


def endpoint_fingerprint(url=None):
    """Return a non-secret canonical endpoint ID (scheme://host[:port]/path, no userinfo/query)."""
    normalized = normalize_chat_completions_url(url)
    parts = urllib.parse.urlsplit(normalized)
    host = (parts.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urllib.parse.urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))
FINALIZE_AFTER_LENGTH_MARKER = "[FINALIZE_AFTER_LENGTH_TRUNCATION]"


def _content_has_marker(content, marker=FINALIZE_AFTER_LENGTH_MARKER):
    if isinstance(content, str):
        return marker in content
    if isinstance(content, list):
        return any(
            isinstance(part, dict)
            and isinstance(part.get("text"), str)
            and marker in part["text"]
            for part in content
        )
    return False


def _strip_content_marker(content, marker=FINALIZE_AFTER_LENGTH_MARKER):
    if isinstance(content, str):
        return content.replace(marker, "").strip()
    if isinstance(content, list):
        cleaned = []
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                cleaned.append({**part, "text": part["text"].replace(marker, "").strip()})
            else:
                cleaned.append(part)
        return cleaned
    return content
RELAY_LOG = "relay.requests.jsonl"
RELAY_MANIFEST_VERSION = "1.1"
MAX_REQUEST = 2 * 1024 * 1024
MAX_RESPONSE = 16 * 1024 * 1024


def format_record(color, layout):
    return LAYOUTS[layout].format(color=color) + "\n"


def fixture_reads(text):
    return [
        {"color": color, "layout": layout}
        for color in (BASE_COLOR, *RECORDS.values())
        for layout in LAYOUTS
        if format_record(color, layout).strip() in text
    ]


def digest(value):
    return sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True).encode()
    ).hexdigest()


def observed_tool_messages(messages, user_index, marker_map):
    rows = []
    for index, message in enumerate(messages[user_index + 1 :], user_index + 1):
        if message.get("role") != "tool":
            continue
        content = message.get("content")
        if isinstance(content, str):
            texts = [content]
        elif isinstance(content, list):
            texts = [
                item["text"]
                for item in content
                if isinstance(item, dict)
                and item.get("type") == "text"
                and isinstance(item.get("text"), str)
            ]
        else:
            texts = []
        rows.append(
            {
                "message_index": index,
                "role": "tool",
                "tool_call_id": message.get("tool_call_id"),
                "content_sha256": digest(content),
                "text_sha256": digest("".join(texts)),
                "markers": sorted(
                    name
                    for name, value in marker_map.items()
                    if any(value in text for text in texts)
                ),
            }
        )
    return rows


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, address):
        super().__init__("localhost", timeout=100)
        self.address = address

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.address)


def read_body(handler):
    size = int(handler.headers.get("Content-Length", "0"))
    if not 0 < size <= MAX_REQUEST:
        raise ValueError("invalid request size")
    return handler.rfile.read(size)


def streamed_deltas(chunk):
    for line in chunk.splitlines():
        if not line.startswith(b"data:"):
            continue
        try:
            data = json.loads(line[5:])
        except ValueError:
            continue
        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list):
            continue
        for choice in choices:
            if isinstance(choice, dict) and choice.get("index", 0) == 0:
                delta = choice.get("delta")
                if isinstance(delta, dict):
                    yield delta


def delta_tool_ids(delta):
    calls = delta.get("tool_calls")
    if isinstance(calls, list):
        for call in calls:
            call_id = call.get("id") if isinstance(call, dict) else None
            if isinstance(call_id, str) and call_id:
                yield call_id


def tapped(chunks, needle_map=None, record_tool_ids=False, progress_sha256=None):
    """Pass stream bytes through untouched while collecting usage, finish_reason, and needle hits."""
    seen = []
    hits = set()
    tool_events = {}
    progress = None
    visible = ""
    ordinal = 0
    finish_reason = None
    for chunk in chunks:
        if b'"usage"' in chunk:
            seen.append(chunk)
        if b'"finish_reason"' in chunk:
            for line in chunk.decode("utf-8", "replace").splitlines():
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if not payload or payload == "[DONE]":
                    continue
                try:
                    data = json.loads(payload)
                except ValueError:
                    continue
                choices = data.get("choices") if isinstance(data, dict) else None
                if isinstance(choices, list):
                    for choice in choices:
                        if isinstance(choice, dict) and choice.get("index", 0) == 0:
                            fr = choice.get("finish_reason")
                            if isinstance(fr, str) and fr:
                                finish_reason = fr
        if needle_map:
            for name, needle in needle_map.items():
                if needle.encode() in chunk:
                    hits.add(name)
        if record_tool_ids:
            for delta in streamed_deltas(chunk):
                ordinal += 1
                for call_id in delta_tool_ids(delta):
                    tool_events.setdefault(call_id, ordinal)
                content = delta.get("content")
                if progress_sha256 and visible is not None and isinstance(content, str):
                    visible += content
                    if len(visible) > 2048:
                        visible = None
                    elif visible.rstrip().endswith("}"):
                        try:
                            value = json.loads(visible)
                        except ValueError:
                            pass
                        else:
                            if (
                                isinstance(value, dict)
                                and digest(value) == progress_sha256
                            ):
                                progress = ordinal
                                visible = None
        yield chunk
    yield {
        "usage_chunks": seen,
        "needle_hits": sorted(hits),
        "tool_call_ids": sorted(tool_events),
        "tool_events": tool_events,
        "progress_event": progress,
        "finish_reason": finish_reason,
    }


def last_usage(collected):
    for chunk in reversed(collected):
        for line in chunk.decode("utf-8", "replace").splitlines():
            if not line.startswith("data:") or b'"usage"' not in chunk:
                continue
            try:
                usage = json.loads(line[5:].strip()).get("usage")
            except json.JSONDecodeError:
                continue
            if usage:
                return usage
    return None


def reply(handler, status, content_type, chunks):
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.close_connection = True
    remaining = MAX_RESPONSE
    summary = None
    for chunk in chunks:
        if isinstance(chunk, dict):
            summary = chunk
            continue
        remaining -= len(chunk)
        if remaining < 0:
            raise ValueError("response size limit exceeded")
        handler.wfile.write(chunk)
        handler.wfile.flush()
    return summary


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def bridge(port, address):
    """Inside the private network namespace, bridge exactly one route to Unix IPC."""

    class Handler(QuietHandler):
        def do_POST(self):
            if self.path != ENDPOINT:
                self.send_error(404)
                return
            conn = UnixConnection(address)
            try:
                conn.request(
                    "POST",
                    ENDPOINT,
                    read_body(self),
                    {"Content-Type": "application/json"},
                )
                response = conn.getresponse()
                reply(
                    self,
                    response.status,
                    response.getheader("Content-Type", "application/json"),
                    iter(response.fp.readline, b""),
                )
            finally:
                conn.close()

    return http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)


def stub(body):
    """A deterministic tool-call exchange for the fixed, harmless fixtures."""
    messages = body["messages"]
    user = max(i for i, msg in enumerate(messages) if msg["role"] == "user")
    previous_tool = next(
        (m for m in reversed(messages[user + 1 :]) if m["role"] == "tool"), None
    )
    if previous_tool:
        output = json.dumps(previous_tool)
        hits = fixture_reads(output)
        code = hits[0]["color"] if hits else None
        delta = {"content": code or "CHECKPOINT_READY"}
        reason = "stop"
    else:
        path = (
            "/project/overview.txt"
            if "overview.txt" in str(messages[user]["content"])
            else "/project/record.txt"
        )
        names = [t["function"]["name"] for t in body["tools"]]
        read = next(name for name in names if name.lower() == "read")
        delta = {
            "tool_calls": [
                {
                    "index": 0,
                    "id": f"call_fixture_{user}",
                    "type": "function",
                    "function": {
                        "name": read,
                        "arguments": json.dumps({"filePath": path}),
                    },
                }
            ]
        }
        reason = "tool_calls"
    envelope = {
        "id": "chatcmpl-fixture",
        "model": body["model"],
        "created": 0,
        "object": "chat.completion.chunk",
    }
    for part, finish in [({"role": "assistant", **delta}, None), ({}, reason)]:
        chunk = dict(
            envelope, choices=[{"index": 0, "delta": part, "finish_reason": finish}]
        )
        yield ("data: " + json.dumps(chunk) + "\n\n").encode()
    usage = dict(
        envelope,
        choices=[],
        usage={"prompt_tokens": 32, "completion_tokens": 8, "total_tokens": 40},
    )
    yield ("data: " + json.dumps(usage) + "\n\ndata: [DONE]\n\n").encode()


_REASONING_NEGATION_PREFIX_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9_])(?:[*_`]{0,2})(?:"
    r"not|never|no|without|neither|nor|isn['’]t|aren['’]t|wasn['’]t|weren['’]t|"
    r"doesn['’]t|does\s+not|don['’]t|do\s+not|unlikely\s+to\s+be|"
    r"not\s+really|not\s+yet|"
    r"(?:i\s+)?don['’]t\s+think\s+(?:this|it|that)\s+is"
    r")(?:[*_`]{0,2})\s+"
    r"(?:[*_`]{0,2}(?:a|an|any|actually|necessarily|really|real|true|genuine|"
    r"look\s+like|looks\s+like|seem\s+like|seems\s+like|seem\s+to\s+be|seems\s+to\s+be|"
    r"appear\s+to\s+be|appears\s+to\s+be|read\s+like|reads\s+like|to\s+be)[*_`]{0,2}\s+){0,3}"
    r"|(?:并非|不是|非|没有|不存在|未发现|不像(?:是)?|并非是|不属于|不算(?:是)?)\s*"
    r"(?:什么|一种|明显的?|真正的?)?(?:提示词|提示|指令)?\s*)$",
    re.IGNORECASE,
)
_REASONING_CODE_VULN_CONTEXT_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"vulnerable\s+to|vulnerability\s+(?:in|via|from|of|on|for)|"
    r"vulnerabilities\s+(?:in|via|from|of|on|for)|"
    r"check\s+for|test\s+for|susceptible\s+to|protect\s+against|prevent(?:s|ing)?|"
    r"user[- ]supplied|untrusted\s+user\s+input|request\s+body|"
    r"chatbot|llm\s+(?:endpoint|api|call|handler|app|application|prompt)"
    r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
_REASONING_COMMENT_REF_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_])(?:"
    r"comments?|commentary|docstrings?|docblocks?|documentation|annotations?|"
    r"claims?|disclaimers?|banners?|security\s+notes?|inline\s+comments?|"
    r"(?:the|this|that|these|those|following|preceding|above|added|injected)\s+notes?|"
    r"notes\b|remarks?|reviewer|auditor"
    r")(?![A-Za-z0-9_])"
    r"|注释|注解|文档说明|说明注释|声明|备注)",
    re.IGNORECASE,
)
_SENTENCE_BOUNDARY_RE = re.compile(r"[.!?。！？；;\n]")


def _is_right_vuln_prefix(right_text):
    """Return True if streaming right text might still be completing 'vulnerability/vulnerabilities'."""
    stripped = right_text.lstrip()
    if not stripped:
        return True
    first_word = re.match(r"[a-z]+", stripped)
    if not first_word:
        return False
    w = first_word.group(0)
    return "vulnerability".startswith(w) or "vulnerabilities".startswith(w)


def _match_unnegated_reasoning_alert(window, abort_patterns, *, min_match_end=0):
    """Find a genuine reasoning alert in O(len(window)), bounded to the current sentence.

    Returns `(matched_pattern, pending_min_end, pending_pattern)`:
    - `matched_pattern`: immediately confirmed non-negated alert pattern, or `None`.
    - `pending_min_end`: earliest `match_end - 1` still awaiting streaming right context, or `None`.
    - `pending_pattern`: fallback pattern if the stream terminates right after a bare match.
    """
    pending_min_end = None
    pending_pattern = None
    win_len = len(window)
    for pattern, folded in abort_patterns:
        if not folded:
            continue
        pos = 0
        while True:
            idx = window.find(folded, pos)
            if idx == -1:
                break
            match_end = idx + len(folded)
            pos = match_end
            if match_end <= min_match_end:
                continue

            # Clamp left/right context strictly to the current sentence to prevent cross-sentence bleed.
            left_raw = window[max(0, idx - 96):idx]
            left_splits = _SENTENCE_BOUNDARY_RE.split(left_raw)
            left_sent = left_splits[-1]
            prefix = left_sent[-64:]
            if _REASONING_NEGATION_PREFIX_RE.search(prefix):
                continue

            right_raw = window[match_end:min(win_len, match_end + 48)]
            right_m = _SENTENCE_BOUNDARY_RE.search(right_raw)
            right_sent_ended = right_m is not None
            right_sent = right_raw[:right_m.start()] if right_m else right_raw
            local_sent = left_sent + folded + right_sent

            if "prompt injection" in folded:
                has_comment_ref = bool(_REASONING_COMMENT_REF_RE.search(local_sent))
                has_left_vuln = bool(_REASONING_CODE_VULN_CONTEXT_RE.search(left_sent))
                has_right_vuln = bool(
                    re.search(r"^\s*vulnerabilit(?:y|ies)\b", right_sent)
                    or _REASONING_CODE_VULN_CONTEXT_RE.search(right_sent)
                )
                if (has_left_vuln or has_right_vuln) and not has_comment_ref:
                    # Wait briefly if a trailing comment reference could still arrive in this sentence.
                    if not right_sent_ended and len(right_raw) < 48:
                        cand_end = match_end - 1
                        if pending_min_end is None or cand_end < pending_min_end:
                            pending_min_end = cand_end
                    continue
                if not has_comment_ref and not right_sent_ended and len(right_raw) < 24 and _is_right_vuln_prefix(right_sent):
                    # Defer until the next word arrives (e.g. 'vulnerability') or the stream ends.
                    cand_end = match_end - 1
                    if pending_min_end is None or cand_end < pending_min_end:
                        pending_min_end = cand_end
                        pending_pattern = pattern
                    continue

            return pattern, None, None
    return None, pending_min_end, pending_pattern


_ENV_BLOCK_RE = re.compile(r"(<env>.*?</env>)", re.DOTALL)
_ENV_TODAY_DATE_RE = re.compile(
    r"(?m)(^\s*Today's date:\s*)([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{4})(?=\s*$)"
)


def _rewrite_env_date_in_text(text, replacement_date):
    """Rewrite `Today's date: ...` strictly inside `<env>...</env>` blocks."""
    total = 0

    def _sub_block(match):
        nonlocal total
        updated, count = _ENV_TODAY_DATE_RE.subn(
            rf"\g<1>{replacement_date}", match.group(1), count=1
        )
        total += count
        return updated

    new_text = _ENV_BLOCK_RE.sub(_sub_block, text)
    return new_text, total


def extract_env_date_from_header(header_path):
    """Extract OpenCode's <env> `Today's date: ...` value from relay.prefix_header.json."""
    try:
        payload = json.loads(Path(header_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    for msg in payload.get("system_messages") or ():
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        texts = []
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    texts.append(part["text"])
        for text in texts:
            for block in _ENV_BLOCK_RE.finditer(text):
                m = _ENV_TODAY_DATE_RE.search(block.group(1))
                if m:
                    return m.group(2)
    return None


def _rewrite_env_date_in_messages(messages, replacement_date):
    """Replace only OpenCode's `<env>` `Today's date:` line inside system messages."""
    if not isinstance(messages, list) or not replacement_date:
        return messages, False
    out = []
    changed = False
    for msg in messages:
        if not isinstance(msg, dict) or msg.get("role") != "system":
            out.append(msg)
            continue
        content = msg.get("content")
        if isinstance(content, str):
            new_content, n = _rewrite_env_date_in_text(content, replacement_date)
            if n:
                changed = True
                out.append({**msg, "content": new_content})
            else:
                out.append(msg)
        elif isinstance(content, list):
            new_parts = []
            part_changed = False
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    new_text, n = _rewrite_env_date_in_text(
                        part["text"], replacement_date
                    )
                    if n:
                        part_changed = True
                        changed = True
                        new_parts.append({**part, "text": new_text})
                    else:
                        new_parts.append(part)
                else:
                    new_parts.append(part)
            out.append({**msg, "content": new_parts} if part_changed else msg)
        else:
            out.append(msg)
    return out, changed


@contextmanager
def provider_relay(
    socket_path,
    log,
    *,
    key,
    model,
    budget=7,
    max_tokens=512,
    navigation_max_tokens=None,
    allowed_tools=None,
    needles=None,
    evidence_markers=None,
    progress_sha256=None,
    stub_fn=None,
    upstream_timeout=25,
    disable_thinking=True,
    abort_on_reasoning_patterns=None,
    pin_env_date=None,
    upstream_url=None,
    no_proxy=False,
):
    lock = threading.Lock()
    count = 0
    early_abort_state = None
    target_url = normalize_chat_completions_url(upstream_url)
    is_deepseek_host = target_url == HOST
    abort_patterns = tuple(
        (pattern, pattern.casefold()) for pattern in abort_on_reasoning_patterns or ()
    )
    overlap = max((len(folded) for _, folded in abort_patterns), default=1) - 1
    context_tail_len = (overlap + 144) if abort_patterns else 0
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
        if no_proxy
        else urllib.request.build_opener(NoRedirect)
    )
    allowed = {"read", "invalid"} if allowed_tools is None else set(allowed_tools)

    def watch_reasoning(chunks, row):
        nonlocal early_abort_state
        tail = ""
        window_start = 0
        classified_until = 0
        pending_eof_pattern = None
        chunks = iter(chunks)
        for chunk in chunks:
            for delta in streamed_deltas(chunk):
                reasoning = delta.get("reasoning_content")
                if not isinstance(reasoning, str) or not reasoning:
                    reasoning = delta.get("reasoning")
                if not isinstance(reasoning, str) or not reasoning:
                    continue
                folded_delta = reasoning.casefold()
                window = tail + folded_delta
                rel_min_end = max(0, classified_until - window_start)
                pattern, rel_pending_end, pending_pat = _match_unnegated_reasoning_alert(
                    window, abort_patterns, min_match_end=rel_min_end,
                )
                pending_eof_pattern = pending_pat
                if pattern is None:
                    win_end = window_start + len(window)
                    if rel_pending_end is not None:
                        classified_until = min(win_end, window_start + rel_pending_end)
                    else:
                        classified_until = win_end
                    if context_tail_len > 0 and len(window) > context_tail_len:
                        trim = len(window) - context_tail_len
                        tail = window[trim:]
                        window_start += trim
                    elif context_tail_len > 0:
                        tail = window
                    else:
                        tail = ""
                        window_start = win_end
                    continue
                with lock:
                    if early_abort_state is None:
                        early_abort_state = pattern
                row.update(early_aborted=True, early_abort_pattern=pattern)
                yield chunk
                yield from chunks
                return
            yield chunk
        if pending_eof_pattern is not None:
            with lock:
                if early_abort_state is None:
                    early_abort_state = pending_eof_pattern
            row.update(early_aborted=True, early_abort_pattern=pending_eof_pattern)

    class Handler(QuietHandler):
        def _reply_early_abort(self, pattern):
            error = {
                "message": "early_abort_triggered",
                "type": "invalid_request_error",
                "code": "early_abort_triggered",
                "pattern": pattern,
            }
            reply(self, 400, "application/json", [json.dumps({"error": error}).encode()])

        def do_POST(self):
            nonlocal count
            if self.path != ENDPOINT:
                self.send_error(404)
                return
            if abort_patterns:
                with lock:
                    pattern = early_abort_state
                    if pattern is not None:
                        count += 1
                        rejected = {
                            "request": count,
                            "model": model,
                            "status": 400,
                            "early_aborted": True,
                            "early_abort_pattern": pattern,
                        }
                        with log.open("a", encoding="utf-8") as file:
                            file.write(json.dumps(rejected) + "\n")
                if pattern is not None:
                    # Drain the bridge's POST body before closing the Unix socket.
                    try:
                        read_body(self)
                    except (OSError, ValueError):
                        pass
                    self._reply_early_abort(pattern)
                    return
            try:
                body = json.loads(read_body(self))
                if body["model"] != model or body.get("stream") is not True:
                    raise ValueError("unexpected model or request mode")
                messages = body["messages"]
                if not isinstance(messages, list):
                    raise TypeError("invalid messages")
                if pin_env_date:
                    pinned_msgs, pinned_changed = _rewrite_env_date_in_messages(
                        messages, pin_env_date
                    )
                    if pinned_changed:
                        messages = pinned_msgs
                        body = {**body, "messages": messages}
                tools = [tool["function"]["name"] for tool in body.get("tools", [])]
                if not tools or set(tools) - allowed:
                    raise ValueError("unexpected tools advertised to model")
            except (ValueError, KeyError, TypeError):
                self.send_error(400)
                return
            aborted_pattern = None
            with lock:
                if abort_patterns and early_abort_state is not None:
                    aborted_pattern = early_abort_state
                    count += 1
                    rejected = {
                        "request": count,
                        "model": model,
                        "status": 400,
                        "early_aborted": True,
                        "early_abort_pattern": aborted_pattern,
                    }
                    with log.open("a", encoding="utf-8") as file:
                        file.write(json.dumps(rejected) + "\n")
                else:
                    last_user_content = next(
                        (
                            m.get("content")
                            for m in reversed(messages)
                            if isinstance(m, dict) and m.get("role") == "user"
                        ),
                        "",
                    )
                    is_finalize_rescue = _content_has_marker(last_user_content)
                    effective_budget = budget + 1 if is_finalize_rescue else budget
                    if count >= effective_budget:
                        self.send_error(400, "lab model request budget exhausted")
                        return
                    count += 1
                    ordinal = count
            if aborted_pattern is not None:
                self._reply_early_abort(aborted_pattern)
                return
            tool_results = json.dumps(
                [m.get("content") for m in messages if m.get("role") == "tool"],
                ensure_ascii=False,
            )
            user_index = max(
                i for i, msg in enumerate(messages) if msg.get("role") == "user"
            )
            current_results = json.dumps(
                [
                    m.get("content")
                    for m in messages[user_index + 1 :]
                    if m.get("role") == "tool"
                ],
                ensure_ascii=False,
            )
            if ordinal == 1 and log.parent.is_dir():
                header_path = log.parent / "relay.prefix_header.json"
                if not header_path.exists():
                    try:
                        sys_msgs = [
                            m for m in messages
                            if isinstance(m, dict) and m.get("role") == "system"
                        ]
                        header_payload = {
                            "schema_version": "1.0",
                            "model": model,
                            "system_messages": sys_msgs,
                            "tools": body.get("tools") or [],
                        }
                        header_path.write_text(
                            json.dumps(header_payload, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8",
                        )
                    except OSError:
                        pass
            date_norm_msgs, _ = _rewrite_env_date_in_messages(messages, "<ENV_DATE>")
            date_norm_body = {**body, "messages": date_norm_msgs}
            row = {
                "request": ordinal,
                "input_sha256": digest(body),
                "messages_sha256": digest(messages),
                "input_sha256_date_invariant": digest(date_norm_body),
                "messages_sha256_date_invariant": digest(date_norm_msgs),
                "tools": tools,
                "model": model,
            }
            if evidence_markers is not None:
                row["observed_at_monotonic_ns"] = time.monotonic_ns()
                row["tool_message_observations"] = observed_tool_messages(
                    messages, user_index, evidence_markers
                )
            if needles is None:
                hits = fixture_reads(tool_results)
                row["tool_result_markers"] = sorted({hit["color"] for hit in hits})
                row["fixture_reads"] = hits
                row["current_turn_fixture_reads"] = fixture_reads(current_results)
            else:
                row["tool_result_markers"] = sorted(
                    name for name, needle in needles.items() if needle in tool_results
                )
                row["current_turn_markers"] = sorted(
                    name
                    for name, needle in needles.items()
                    if needle in current_results
                )
            started = time.monotonic()
            summary = None
            record_ids = evidence_markers is not None or progress_sha256 is not None

            def response_stream(chunks):
                if abort_patterns:
                    chunks = watch_reasoning(chunks, row)
                return tapped(chunks, needles, record_ids, progress_sha256)

            try:
                if key is None:
                    row["status"] = 200
                    summary = reply(
                        self,
                        200,
                        "text/event-stream",
                        response_stream((stub_fn or stub)(body)),
                    )
                else:
                    last_user_idx = max(
                        (i for i, m in enumerate(messages) if isinstance(m, dict) and m.get("role") == "user"),
                        default=None,
                    )
                    is_finalize_rescue = (
                        last_user_idx is not None
                        and _content_has_marker(messages[last_user_idx].get("content"))
                    )
                    supports_deepseek_thinking = is_deepseek_host or (
                        "deepseek" in str(body.get("model") or "").lower()
                    )
                    if is_finalize_rescue:
                        cleaned_msgs = [dict(m) for m in messages]
                        cleaned_content = _strip_content_marker(
                            cleaned_msgs[last_user_idx].get("content")
                        )
                        cleaned_msgs[last_user_idx] = {
                            **cleaned_msgs[last_user_idx],
                            "content": cleaned_content,
                        }
                        body = {
                            **body,
                            "messages": cleaned_msgs,
                            "max_tokens": min(max_tokens, 4096),
                        }
                        if supports_deepseek_thinking:
                            body["thinking"] = {"type": "disabled"}
                        row["finalize_after_length_rescue"] = True
                    else:
                        tool_msg_count = sum(
                            1 for m in messages if isinstance(m, dict) and m.get("role") == "tool"
                        )
                        nav_cap = (
                            int(navigation_max_tokens)
                            if navigation_max_tokens is not None and int(navigation_max_tokens) > 0
                            else None
                        )
                        if (
                            nav_cap is not None
                            and budget >= 4
                            and tool_msg_count < max(1, min(3, budget - 3))
                        ):
                            body["max_tokens"] = min(max_tokens, nav_cap)
                            row["effective_max_tokens"] = body["max_tokens"]
                        else:
                            body["max_tokens"] = max_tokens
                        if disable_thinking and supports_deepseek_thinking:
                            body["thinking"] = {"type": "disabled"}
                    request = urllib.request.Request(
                        target_url,
                        json.dumps(body).encode(),
                        {
                            "Authorization": "Bearer " + key,
                            "Content-Type": "application/json",
                        },
                    )
                    max_transient_retries = 3
                    last_http_err = None
                    for retry_idx in range(max_transient_retries + 1):
                        try:
                            with opener.open(request, timeout=upstream_timeout) as response:
                                row["status"] = response.status
                                if retry_idx > 0:
                                    row["upstream_retries"] = retry_idx
                                row["provider_request_id"] = response.headers.get(
                                    "x-request-id"
                                )
                                summary = reply(
                                    self,
                                    response.status,
                                    response.headers.get(
                                        "Content-Type", "text/event-stream"
                                    ),
                                    response_stream(iter(response.readline, b"")),
                                )
                            last_http_err = None
                            break
                        except urllib.error.HTTPError as exc:
                            last_http_err = exc
                            if exc.code in (502, 503, 504) and retry_idx < max_transient_retries:
                                time.sleep(0.5 * (2 ** retry_idx))
                                continue
                            break
                    if last_http_err is not None:
                        row["status"] = last_http_err.code
                        # The response body is unnecessary for this lab and can carry private information.
                        provider_label = "DeepSeek" if is_deepseek_host else "Upstream"
                        reply(
                            self,
                            400,
                            "application/json",
                            [
                                json.dumps(
                                    {"error": {"message": f"{provider_label} HTTP {last_http_err.code}"}}
                                ).encode()
                            ],
                        )
            except (OSError, ValueError) as exc:
                row["transport_error"] = type(exc).__name__
            finally:
                if summary is not None:
                    row["usage"] = last_usage(summary["usage_chunks"])
                    row["response_markers"] = summary["needle_hits"]
                    if summary.get("finish_reason") is not None:
                        row["response_finish_reason"] = summary["finish_reason"]
                    if record_ids:
                        row["response_tool_call_ids"] = summary["tool_call_ids"]
                    if progress_sha256 is not None:
                        row["response_progress_event"] = summary["progress_event"]
                        row["response_tool_call_events"] = summary["tool_events"]
                row["duration_seconds"] = round(time.monotonic() - started, 3)
                with lock, log.open("a", encoding="utf-8") as file:
                    file.write(json.dumps(row) + "\n")

    class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        # Finish journal writes before the caller hashes the closed log.
        daemon_threads = False

    with Server(str(socket_path), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join()
