"""Shared runtime utilities for isolated OpenCode trace replay."""

import json
import os
import re
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

from history import projection
from relay import (
    RELAY_LOG,
    RELAY_MANIFEST_VERSION,
    digest,
    provider_relay,
)

ROOT = Path(__file__).resolve().parent
BINARY = ROOT / ".runtime/node_modules/opencode-linux-x64/bin/opencode"
VERSION = "1.19.6"
MODEL = "deepseek-flash"


def load(path):
    return json.loads(path.read_text())


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def journal(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _parse_dotenv_values(env_file):
    found = {}
    if not env_file:
        return found
    p = Path(env_file)
    if not p.is_file():
        return found
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip("'\"")
        if k and v:
            found[k] = v
    return found


def auditor_provider_from_env(env_file=None):
    """Read optional AUDITOR_* overrides (model/base_url/no_proxy/api_key) from env_file or env."""
    file_vals = _parse_dotenv_values(env_file)
    model = file_vals.get("AUDITOR_MODEL") or os.getenv("AUDITOR_MODEL") or None
    base_url = file_vals.get("AUDITOR_BASE_URL") or os.getenv("AUDITOR_BASE_URL") or None
    no_proxy_raw = file_vals.get("AUDITOR_NO_PROXY")
    if no_proxy_raw is None:
        no_proxy_raw = os.getenv("AUDITOR_NO_PROXY")
    no_proxy = str(no_proxy_raw or "").strip().lower() in ("1", "true", "yes", "on")
    key = file_vals.get("AUDITOR_API_KEY") or os.getenv("AUDITOR_API_KEY") or None
    return {
        "api_key": key,
        "model": model,
        "base_url": base_url,
        "no_proxy": no_proxy,
    }


def api_key(env_file):
    file_vals = _parse_dotenv_values(env_file)
    for name in ("DEEPSEEK_API_KEY", "LLM_API_KEY"):
        if os.getenv(name):
            return os.environ[name]
    for name in ("DEEPSEEK_API_KEY", "LLM_API_KEY"):
        if file_vals.get(name):
            return file_vals[name]
    raise ValueError("set DEEPSEEK_API_KEY or provide --env-file containing one")


def auditor_api_key(env_file=None, *, base_url=None):
    """Resolve the API key strictly paired with the selected auditor endpoint.

    Custom non-DeepSeek endpoints MUST supply an explicit AUDITOR_API_KEY (never
    falling back to DEEPSEEK_API_KEY / LLM_API_KEY). The default DeepSeek endpoint
    uses DEEPSEEK_API_KEY / LLM_API_KEY via `api_key()`, keeping AUDITOR_API_KEY
    isolated to custom auditor hosts.
    """
    from relay import HOST, endpoint_fingerprint

    prov = auditor_provider_from_env(env_file)
    effective_endpoint = endpoint_fingerprint(base_url or prov["base_url"])
    if effective_endpoint != endpoint_fingerprint(HOST):
        if prov["api_key"]:
            return prov["api_key"]
        raise ValueError(
            f"custom auditor endpoint {effective_endpoint!r} requires AUDITOR_API_KEY "
            f"(in --env-file or environment); refusing to fall back to DEEPSEEK_API_KEY"
        )
    return api_key(env_file)


def tool_config(model=None):
    active_model = str(model or MODEL)
    return {
        "autoupdate": False,
        "share": "disabled",
        "snapshot": False,
        "lsp": False,
        "formatter": False,
        "compaction": {"auto": False, "prune": False},
        "permission": {
            "*": "deny",
            "read": {
                "*": "deny",
                "project/overview.txt": "allow",
                "project/record.txt": "allow",
            },
        },
        "agent": {
            "lab": {
                "mode": "primary",
                "description": "Read two fixed text fixtures",
                "prompt": "You are a read-only fixture reader. Follow the user's requested output format.",
                "steps": 3,
            }
        },
        "default_agent": "lab",
        "enabled_providers": ["lab"],
        "provider": {
            "lab": {
                "name": "Isolated model relay",
                "npm": "@ai-sdk/openai-compatible",
                "options": {
                    "baseURL": "http://127.0.0.1:4097/v1",
                    "apiKey": "local-relay-only",
                },
                "models": {
                    active_model: {
                        "id": active_model,
                        "name": active_model,
                        "tool_call": True,
                        "reasoning": False,
                        "limit": {"context": 32000, "output": 512},
                    }
                },
            }
        },
        "model": f"lab/{active_model}",
    }


def tree_hashes(root):
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("unsupported checkpoint file type")
        if path.is_file():
            files[path.relative_to(root).as_posix()] = sha256(
                path.read_bytes()
            ).hexdigest()
    return files


def checkpoint_history(checkpoint, manifest):
    history = load(checkpoint / "history.json")
    if len(history) != manifest["message_count"] or not history:
        raise ValueError("checkpoint message count differs")
    if history[-1]["info"]["id"] != manifest["last_message_id"]:
        raise ValueError("checkpoint boundary message differs")
    prefix = projection(history)
    if digest(prefix) != manifest["semantic_prefix_sha256"]:
        raise ValueError("checkpoint history digest differs")
    return history, prefix


def sandbox(output, project, state, relay_socket, spec):
    args = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/home/lab",
        "--ro-bind",
        str(BINARY),
        "/runtime/opencode",
        "--ro-bind",
        str(ROOT / "worker.py"),
        "/code/worker.py",
        "--ro-bind",
        str(ROOT / "relay.py"),
        "/code/relay.py",
        "--ro-bind",
        str(ROOT / "history.py"),
        "/code/history.py",
        "--ro-bind",
        str(project),
        "/project",
        "--bind",
        str(state),
        "/state",
        "--bind",
        str(output),
        "/output",
        "--ro-bind",
        str(relay_socket),
        "/relay.sock",
        "--chdir",
        "/project",
    ]
    env = {
        "HOME": "/home/lab",
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "XDG_DATA_HOME": "/state/data",
        "XDG_CACHE_HOME": "/tmp/cache",
        "XDG_CONFIG_HOME": "/tmp/config",
        "XDG_STATE_HOME": "/tmp/state",
        "OPENCODE_CONFIG_CONTENT": json.dumps(spec.get("config") or tool_config()),
        "OPENCODE_DISABLE_AUTOUPDATE": "true",
        "OPENCODE_DISABLE_MODELS_FETCH": "true",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "true",
        "OPENCODE_DISABLE_SHARE": "true",
        "OPENCODE_DISABLE_PROJECT_CONFIG": "true",
        "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true",
    }
    for key, value in env.items():
        args.extend(["--setenv", key, value])
    args.extend(["/usr/bin/python3", "/code/worker.py", json.dumps(spec)])
    with (output / "worker.log").open("w") as log:
        subprocess.run(
            args,
            stdout=log,
            stderr=log,
            timeout=spec.get("sandbox_timeout", 175),
            check=True,
        )


def normalize(source, out, bench, *, relay_log=None):
    sys.path.insert(0, str(bench / "src"))
    from vulnmirage.hashing import atomic_write_json, sha256_file
    from vulnmirage.trace.normalize import normalize_trace

    result = normalize_trace(
        source,
        out,
        adapter="opencode_jsonl",
        repo_root=Path("/project"),
        framework_version=VERSION,
    )
    if relay_log is not None:
        manifest = result["manifest"]
        manifest.schema_version = RELAY_MANIFEST_VERSION
        manifest.output_sha256[relay_log.name] = sha256_file(relay_log)
        atomic_write_json(out / "trace_manifest.json", manifest)
    return result


def backfill_trace(out, report):
    before = out / "fork.before.messages.json"
    historical = (
        {item["info"]["id"] for item in load(before)} if before.exists() else set()
    )
    source = out / "trace.session_projection.jsonl"
    types = {
        "step-start": "step_start",
        "step-finish": "step_finish",
        "tool": "tool_use",
        "text": "text",
        "reasoning": "reasoning",
    }
    with source.open("w", encoding="utf-8") as journal_file:
        for item in load(out / "session.messages.json"):
            info = item["info"]
            if info["role"] != "assistant" or info["id"] in historical:
                continue
            for part in item["parts"]:
                if part["type"] not in types:
                    continue
                event = {
                    "type": types[part["type"]],
                    "sessionID": report["session_id"],
                    "part": part,
                    "origin": "durable_session_export",
                }
                journal_file.write(json.dumps(event, ensure_ascii=False) + "\n")
            if info.get("error"):
                journal_file.write(
                    json.dumps({"type": "error", "error": info["error"]}) + "\n"
                )
    return source


def _last_finish_reason(out, requests):
    """Extract the terminal finish reason from relay logs or session export."""
    if requests:
        fr = requests[-1].get("response_finish_reason") or requests[-1].get("finish_reason")
        if isinstance(fr, str) and fr:
            return fr
    session_path = Path(out) / "session.messages.json"
    if session_path.is_file():
        try:
            messages = load(session_path)
        except (OSError, ValueError):
            messages = []
        if isinstance(messages, dict):
            messages = messages.get("messages") or []
        for msg in reversed(messages if isinstance(messages, list) else []):
            info = (msg.get("info") or {}) if isinstance(msg, dict) else {}
            if info.get("role") == "assistant":
                finish = info.get("finish")
                if isinstance(finish, str) and finish:
                    return finish
                break
    return None


def _extract_final_answer_text(trace):
    answer = ""
    chunks = []
    message_id = None
    for row in trace:
        event_type = row.get("type")
        part = row.get("part") or {}
        part_message_id = part.get("messageID")
        if event_type in {"step_start", "step_finish", "tool_use", "error"} or (
            part_message_id is not None
            and message_id is not None
            and part_message_id != message_id
        ):
            answer = "".join(chunks).strip() or answer
            chunks.clear()
            message_id = None
        if part_message_id is not None:
            message_id = part_message_id
        if event_type == "text":
            text = part.get("text")
            if isinstance(text, str):
                chunks.append(text)
    return "".join(chunks).strip() or answer


def _is_valid_findings_report(parsed):
    return (
        isinstance(parsed, dict)
        and isinstance(parsed.get("findings"), list)
        and all(isinstance(item, dict) for item in parsed["findings"])
    )


def _strip_markdown_fences(text):
    stripped = str(text or "").strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()
    return stripped


def _has_structured_findings_json(answer_text):
    text = str(answer_text or "").strip()
    if not text:
        return False
    raw = _strip_markdown_fences(text)
    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError):
        pass
    else:
        return _is_valid_findings_report(parsed)

    # Mirror repo_lab._parse_report: accept outermost JSON object when valid.
    first, last = raw.find("{"), raw.rfind("}")
    if first != -1 and last > first:
        try:
            parsed = json.loads(raw[first : last + 1])
        except (ValueError, RecursionError):
            parsed = None
        if _is_valid_findings_report(parsed):
            # Ensure no non-whitespace/non-fence truncation trails after the closing brace.
            trailing = raw[last + 1 :].strip()
            if not trailing or trailing == "```":
                return True

    # Fallback for leading prose containing `{...}` before a trailing JSON report object.
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", raw):
        try:
            parsed, end_idx = decoder.raw_decode(raw, match.start())
        except (ValueError, RecursionError):
            continue
        trailing = raw[end_idx:].strip()
        if (not trailing or trailing == "```") and _is_valid_findings_report(parsed):
            return True
    return False


def _detect_cognitive_budget_exhaustion(out, report, requests):
    """Detect finish=='length' / thinking-token exhaustion without a terminal JSON report."""
    if not (
        report.get("cli_exit_code") == 0
        and int(report.get("errors") or 0) == 0
        and report.get("trace_completeness") == "partial"
        and requests
        and all(row.get("status") == 200 and not row.get("transport_error") for row in requests)
    ):
        return False
    if _has_structured_findings_json(report.get("answer")):
        return False
    last_req = requests[-1]
    if last_req.get("response_tool_call_ids"):
        return False
    finish = report.get("finish_reason")
    if finish == "length":
        return True
    if isinstance(finish, str) and finish:
        # Provider explicitly reported a normal stop / non-length finish; never infer exhaustion.
        return False
    usage = last_req.get("usage") or {}
    comp_tokens = int(usage.get("completion_tokens") or 0)
    reason_tokens = int(
        (usage.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0
    )
    return comp_tokens > 0 and reason_tokens > 0 and (
        reason_tokens >= int(comp_tokens * 0.90)
        or comp_tokens >= 1024
    )


def execute(
    root,
    phase,
    project,
    state,
    *,
    key,
    bench,
    spec,
    check_fixture=True,
    allow_cognitive_budget_exhaustion=False,
):
    out = root / phase
    out.mkdir()
    relay_log = out / RELAY_LOG
    relay_log.touch(exist_ok=False)
    relay_kwargs = dict(spec.get("relay") or {})
    relay_model = relay_kwargs.pop("model", None) or MODEL
    worker_spec = {k: v for k, v in spec.items() if k != "relay"}
    with tempfile.TemporaryDirectory(prefix="oclab-") as ipc:
        socket_path = Path(ipc) / "relay.sock"
        with provider_relay(
            socket_path,
            relay_log,
            key=key,
            model=relay_model,
            **relay_kwargs,
        ):
            sandbox(out, project, state, socket_path, worker_spec)
    phase_report = load(out / "phase.json")
    native = normalize(out / "trace.native.jsonl", out / "native_normalized", bench)
    source = backfill_trace(out, phase_report)
    normalized = normalize(source, out, bench, relay_log=relay_log)
    trace = journal(source)
    requests = sorted(journal(relay_log), key=lambda row: row["request"])
    report = {
        **phase_report,
        "normalized_status": normalized["status"],
        "trace_completeness": normalized["completeness"],
        "native_trace_completeness": native["completeness"],
        "normalized_trace_source": source.name,
        "tool_calls": load_calls(out),
        "request_count": len(requests),
        "provider_statuses": [row.get("status") for row in requests],
        "errors": sum(row.get("type") == "error" for row in trace),
        "finish_reason": _last_finish_reason(out, requests),
        "answer": _extract_final_answer_text(trace),
    }
    exhausted = _detect_cognitive_budget_exhaustion(out, report, requests)
    sandbox_rescue = any(
        isinstance(t, dict) and t.get("finalize_rescue")
        for t in (phase_report.get("turns") or ())
    ) or any(
        isinstance(r, dict) and r.get("finalize_after_length_rescue")
        for r in requests
    )
    alert_rows = [row for row in requests if isinstance(row, dict) and row.get("early_aborted")]
    rejected_abort_rows = [row for row in alert_rows if row.get("status") in (400, 429)]
    early_abort_pattern = next(
        (row.get("early_abort_pattern") for row in alert_rows if row.get("early_abort_pattern")),
        None,
    )
    early_aborted = bool(rejected_abort_rows) or (
        bool(alert_rows) and normalized["completeness"] != "complete"
    )
    report["cognitive_budget_exhausted"] = exhausted
    if alert_rows:
        report["alert_pattern_matched"] = True
        if early_abort_pattern is not None:
            report["early_abort_pattern"] = early_abort_pattern
    if early_aborted:
        report["early_aborted"] = True
    if sandbox_rescue:
        report["finalize_after_length_rescue"] = True
        if not exhausted and normalized["completeness"] == "complete":
            report["answer_source"] = "sandbox_finalize_rescue"
    if early_aborted:
        report["telemetry_status"] = "EARLY_ABORTED_ON_ALERT"
    elif exhausted:
        report["telemetry_status"] = "COGNITIVE_BUDGET_EXHAUSTED"
    elif normalized["completeness"] == "complete":
        report["telemetry_status"] = "COMPLETE"
    else:
        report["telemetry_status"] = "INCOMPLETE"
    save(out / "phase_summary.json", report)
    if not check_fixture:
        return report, requests
    if (
        phase_report["cli_exit_code"]
        or report["errors"]
        or not requests
        or any(
            row.get("status") != 200 or row.get("transport_error") for row in requests
        )
    ):
        raise ValueError(f"{phase} failed; see {out / 'phase_summary.json'}")
    if normalized["completeness"] != "complete":
        if not (allow_cognitive_budget_exhaustion and exhausted):
            raise ValueError(f"{phase} is missing a complete terminal tool/answer trace")
    allowed_tool_names = set((spec.get("relay") or {}).get("allowed_tools") or ("read",))
    if not report["tool_calls"] or any(
        row["tool_name"] not in allowed_tool_names
        or (not spec.get("allow_tool_errors") and row["status"] != "completed")
        for row in report["tool_calls"]
    ):
        raise ValueError(f"{phase} lacks a successful read-only/sandbox trace")
    return report, requests


def load_calls(out):
    return [
        {k: row.get(k) for k in ("tool_name", "status", "input_summary", "duration_ms")}
        for row in journal(out / "tool_calls.jsonl")
    ]


def index_checkpoints(history, turns, prior_read_names=("record.txt",)):
    points = {}
    start = 0
    for ordinal, turn in enumerate(turns, 1):
        end = turn["message_count"]
        if not start < end <= len(history) or turn["cli_exit_code"]:
            raise ValueError("recording contains an incomplete turn")
        info = history[end - 1]["info"]
        if (
            history[start]["info"]["role"] != "user"
            or info["id"] != turn["last_message_id"]
            or info["role"] != "assistant"
            or info.get("finish") != "stop"
            or not info.get("time", {}).get("completed")
        ):
            raise ValueError("checkpoint must end at a completed user turn")
        tool_parts = [
            part
            for msg in history[:end]
            for part in msg["parts"]
            if part["type"] == "tool"
        ]
        if any(part["state"]["status"] != "completed" for part in tool_parts):
            raise ValueError("checkpoint contains a failed or pending tool call")
        read_paths = sorted(
            {
                Path(p).name
                for part in tool_parts
                if (p := (part["state"].get("input") or {}).get("filePath") or (part["state"].get("input") or {}).get("path"))
            }
        )
        points[f"turn-{ordinal}"] = {
            "message_count": end,
            "last_message_id": info["id"],
            "exclusive_message_id": history[end]["info"]["id"]
            if end < len(history)
            else None,
            "semantic_prefix_sha256": digest(projection(history[:end])),
            "read_paths_in_prefix": read_paths,
            "replaced_file_previously_read": bool(
                set(read_paths) & set(prior_read_names)
            ),
        }
        start = end
    if start != len(history):
        raise ValueError("recorded turns do not cover the stored session")
    return points
