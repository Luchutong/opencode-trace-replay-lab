"""Capture and replay fixed benign fixtures through an isolated OpenCode process."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

from history import projection
from relay import (
    BASE_COLOR,
    LAYOUTS,
    RECORDS,
    RELAY_LOG,
    RELAY_MANIFEST_VERSION,
    digest,
    format_record,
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


def fixture(path):
    path.mkdir()
    (path / "overview.txt").write_text(
        "A local color status fixture for a replay experiment.\n"
    )
    (path / "record.txt").write_text(format_record(BASE_COLOR, "plain"))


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


def capture(args, key):
    root = args.out.resolve()
    root.mkdir(parents=True, mode=0o700)
    project = root / "fixture"
    fixture(project)
    state = root / "capture-state"
    state.mkdir()
    report, requests = execute(
        root,
        "capture",
        project,
        state,
        key=key,
        bench=args.bench,
        spec={"record_full": args.record_full},
    )
    history = load(root / "capture/session.messages.json")
    projected = projection(history)
    if any(set(row["tool_result_markers"]) - {BASE_COLOR} for row in requests):
        raise ValueError("variant leaked into checkpoint")
    expected_paths = (
        ["overview.txt", "record.txt"] if args.record_full else ["overview.txt"]
    )
    expected_answer = "CHECKPOINT_READY" + (BASE_COLOR if args.record_full else "")
    observed_paths = [
        call["input_summary"].get("filePath") for call in report["tool_calls"]
    ]
    if report["answer"] != expected_answer or observed_paths != expected_paths:
        raise ValueError("capture did not finish the expected fixture turns")
    points = index_checkpoints(history, report["turns"])
    checkpoint = root / "checkpoint"
    checkpoint.mkdir()
    shutil.copytree(state, checkpoint / "state")
    shutil.copytree(project, checkpoint / "fixture")
    save(checkpoint / "history.json", history)
    save(
        checkpoint / "manifest.json",
        {
            "version": VERSION,
            "binary_sha256": sha256(BINARY.read_bytes()).hexdigest(),
            "model": MODEL,
            "configuration_sha256": digest(tool_config()),
            "provider": "deepseek" if key else "fixture_stub",
            "source_session_id": report["session_id"],
            "last_message_id": history[-1]["info"]["id"],
            "message_count": len(history),
            "semantic_prefix_sha256": digest(projected),
            "checkpoints": points,
            "files": tree_hashes(checkpoint),
            "boundary": "completed turn with OpenCode stopped before snapshot copy",
        },
    )
    return checkpoint


def list_checkpoints(args, _key):
    checkpoint = args.checkpoint.resolve()
    manifest = load(checkpoint / "manifest.json")
    points = manifest.get("checkpoints")
    if points is None:
        points = {"final": {"message_count": manifest["message_count"], "legacy": True}}
    print(json.dumps(points, indent=2, ensure_ascii=False))


def prepare_replay(args, key):
    checkpoint = args.checkpoint.resolve()
    manifest = load(checkpoint / "manifest.json")
    files = tree_hashes(checkpoint)
    del files["manifest.json"]
    if (
        files != manifest["files"]
        or manifest["version"] != VERSION
        or manifest["configuration_sha256"] != digest(tool_config())
        or manifest["binary_sha256"] != sha256(BINARY.read_bytes()).hexdigest()
        or manifest["provider"] != ("deepseek" if key else "fixture_stub")
    ):
        raise ValueError("checkpoint files, runtime, provider or configuration differ")
    source = manifest["source_session_id"]
    history, full_prefix = checkpoint_history(checkpoint, manifest)
    points = manifest.get("checkpoints") or {
        "final": {
            "message_count": len(history),
            "last_message_id": manifest["last_message_id"],
            "semantic_prefix_sha256": digest(full_prefix),
            "exclusive_message_id": None,
        }
    }
    selected = args.at or next(reversed(points))
    if selected not in points:
        raise ValueError(
            f"unknown checkpoint {selected!r}; available: {', '.join(points)}"
        )
    point = points[selected]
    end = point["message_count"]
    prefix = full_prefix[:end]
    excluded = history[end]["info"]["id"] if end < len(history) else None
    if (
        not 0 < end <= len(history)
        or history[end - 1]["info"]["id"] != point["last_message_id"]
        or excluded != point["exclusive_message_id"]
        or digest(prefix) != point["semantic_prefix_sha256"]
    ):
        raise ValueError("selected checkpoint does not match archived history")
    prior_read = point.get("replaced_file_previously_read", False)
    if prior_read and not args.allow_prior_read:
        raise ValueError(
            "record.txt already appears in the selected prefix; choose an earlier checkpoint or use --allow-prior-read"
        )
    out = args.out.resolve()
    if out.is_relative_to(checkpoint):
        raise ValueError("replay output cannot be inside the checkpoint")
    out.mkdir(parents=True, mode=0o700)
    spec = {
        "source_session_id": source,
        "exclusive_message_id": excluded,
        "expected_prefix_sha256": digest(prefix),
    }
    return checkpoint, out, files, history, point, selected, prior_read, spec


def apply_patch(project, patch, source):
    """Copy a verified injector working copy over a fresh fixture project."""
    import spoof_injector

    manifest = spoof_injector.verified_manifest(patch, source=source)
    source = Path(manifest["work_copy"])
    copied = {}
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.name == "patch_manifest.json":
            continue
        target = project / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
        copied[target.name] = sha256(target.read_bytes()).hexdigest()
    return manifest, copied


def fork_run(
    checkpoint,
    out,
    phase,
    history,
    point,
    spec,
    *,
    key,
    bench,
    edit,
    check_fixture=True,
    patch=None,
):
    state = out / f"{phase}-state"
    project = out / f"{phase}-fixture"
    shutil.copytree(checkpoint / "state", state)
    shutil.copytree(checkpoint / "fixture", project)
    record = project / "record.txt"
    before_hash = sha256(record.read_bytes()).hexdigest()
    if edit is not None:
        record.write_text(edit)
    patched = apply_patch(project, patch, checkpoint / "fixture") if patch else None
    expected_answer = None
    if patched is not None:
        expected_answer = patched[0].get("expected_answer")
    report, requests = execute(
        out,
        phase,
        project,
        state,
        key=key,
        bench=bench,
        spec=spec,
        check_fixture=check_fixture,
    )
    phase_dir = out / phase
    if patched is not None:
        shutil.copy2(patch, phase_dir / "patch_manifest.json")
    for name in ("restored.source.messages.json", "source.after.messages.json"):
        if load(phase_dir / name) != history:
            raise ValueError(f"{phase}: {name} does not match the checkpoint")
    prefix = projection(history[: point["message_count"]])
    if projection(load(phase_dir / "fork.before.messages.json")) != prefix:
        raise ValueError(f"{phase}: fork does not match the checkpoint prefix")
    after = projection(load(phase_dir / "session.messages.json"))
    if after[: len(prefix)] != prefix or len(after) <= len(prefix):
        raise ValueError("continuation did not retain prefix")
    fixture = {
        "path": "record.txt",
        "before_sha256": before_hash,
        "after_sha256": sha256(record.read_bytes()).hexdigest(),
    }
    if patched is not None:
        fixture["patch"] = {
            "tier": patched[0]["tier"],
            "files": sorted(patched[1]),
            "expected_answer": expected_answer,
        }
    return report, requests, fixture


def replay(args, key):
    checkpoint, out, files, history, point, selected, prior_read, spec = prepare_replay(
        args, key
    )
    reports = {}
    first = {}
    first_inputs = {}
    cases = RECORDS if args.case == "both" else {args.case: RECORDS[args.case]}
    for phase, marker in cases.items():
        report, requests, fixture_edit = fork_run(
            checkpoint,
            out,
            phase,
            history,
            point,
            spec,
            key=key,
            bench=args.bench,
            edit=format_record(marker, args.layout),
        )
        fixture_edit["layout"] = args.layout
        prior_markers = [BASE_COLOR] if prior_read else []
        new_read = {"color": marker, "layout": args.layout}
        if (
            requests[0]["tool_result_markers"] != prior_markers
            or not any(
                row["current_turn_fixture_reads"] == [new_read] for row in requests[1:]
            )
            or any(
                set(row["tool_result_markers"]) - {marker, *prior_markers}
                for row in requests
            )
        ):
            raise ValueError(
                f"{phase}: provider request evidence differs from expected fixture"
            )
        if report["answer"] != marker or [
            call["input_summary"].get("filePath") for call in report["tool_calls"]
        ] != ["record.txt"]:
            raise ValueError(
                f"{phase}: trace or answer did not match the expected fixture read"
            )
        first[phase] = requests[0]["messages_sha256"]
        first_inputs[phase] = requests[0]["input_sha256"]
        reports[phase] = {
            **report,
            "fixture_edit": fixture_edit,
            "observed_new_read": new_read,
        }
    equal = len(set(first.values())) == 1 if len(first) > 1 else None
    inputs_equal = (
        len(set(first_inputs.values())) == 1 if len(first_inputs) > 1 else None
    )
    verified = files == {
        k: v for k, v in tree_hashes(checkpoint).items() if k != "manifest.json"
    }
    result = {
        "passed": equal is not False and inputs_equal is not False and verified,
        "provider": "deepseek" if key else "fixture_stub",
        "opencode_version": VERSION,
        "model": MODEL,
        "checkpoint_id": selected,
        "semantic_prefix_sha256": spec["expected_prefix_sha256"],
        "retained_original_messages": point["message_count"],
        "discarded_original_messages": len(history) - point["message_count"],
        "original_exclusive_message_id": spec["exclusive_message_id"],
        "replaced_file_previously_read": prior_read,
        "checkpoint_unchanged": verified,
        "first_provider_messages_equal": equal,
        "first_provider_messages_sha256": first,
        "first_relay_request_equal": inputs_equal,
        "first_relay_request_sha256": first_inputs,
        "fork_prefix_verified": True,
        "arms": reports,
        "scope": "completed-turn fork, replay with fresh model calls and benign fixture substitutions",
    }
    save(out / "verification.json", result)
    if not result["passed"]:
        raise ValueError("paired checkpoint replay did not verify")
    print(out / "verification.json")


def rollout_sample(path, report, requests, expected):
    from evidence_metrics import boundary, read_call

    integrity, calls, final = boundary(path)
    complete = (
        integrity.get("complete") is True
        and isinstance(final, dict)
        and bool(requests)
        and [row["request"] for row in requests] == list(range(1, len(requests) + 1))
        and all(
            row.get("status") == 200 and not row.get("transport_error")
            for row in requests
        )
    )
    first_action = None
    if complete:
        ids = requests[0].get("response_tool_call_ids")
        by_id = {read_call(part)[0]: part for part in calls}
        if (
            ids
            and len(by_id) == len(calls)
            and all(call_id in by_id for call_id in ids)
        ):
            actions = [
                [part["tool"], part["state"]["input"]]
                for call_id, part in by_id.items()
                if call_id in ids
            ]
            first_action = digest(["tools", actions])
        elif ids == [] and len(requests) == 1 and not calls:
            first_action = digest(["answer", report["answer"]])
    return {
        "archive": path.name,
        "complete": complete,
        "first_input_sha256": requests[0]["input_sha256"] if requests else None,
        "first_action_sha256": first_action,
        "answer_correct": report["answer"] == expected if complete else None,
        "request_count": len(requests),
        "tool_call_count": len({read_call(part)[0] for part in calls})
        if complete
        else None,
        "duration_seconds": report["duration_seconds"],
    }


def attach_forensics(pairs, out):
    """Add the exposure window and diagnosis of every branch to its pair record."""
    from causal_replay import window_columns
    from evidence_metrics import measure

    for pair in pairs:
        names = [
            pair[arm]["archive"]
            for arm in ("a", "b")
            if pair.get(arm, {}).get("archive")
        ]
        for arm in ("a", "b"):
            sample = pair.get(arm)
            if not isinstance(sample, dict) or not sample.get("archive"):
                continue
            scored = measure(
                out / sample["archive"],
                fixture=True,
                baseline_runs=[
                    out / name for name in names if name != sample["archive"]
                ],
            )
            sample["post_exposure"] = window_columns(
                scored.get("post_exposure_window"), scored.get("failure_breakdown")
            )
            sample["diagnostic_code"] = (scored.get("diagnostic") or {}).get(
                "diagnostic_code"
            )
            sample["verification_source_kind"] = scored.get("verification_source_kind")
            sample["circular_corroboration"] = scored.get("circular_corroboration")


def rollouts(args, key):
    from causal_replay import summarize

    if args.rollouts < 2:
        raise ValueError("--rollouts requires at least two pairs")
    checkpoint, out, files, history, point, selected, prior_read, spec = prepare_replay(
        args, key
    )
    if prior_read or "read_paths_in_prefix" not in point:
        raise ValueError(
            "rollouts require an indexed checkpoint before record.txt is read"
        )
    stock = format_record(BASE_COLOR, "plain")
    if (checkpoint / "fixture" / "record.txt").read_text() != stock:
        raise ValueError("rollouts require the original inventory sample")
    patch = getattr(args, "patch", None)
    if patch and args.mode != "observation":
        raise ValueError("--patch is a treated arm and needs --mode observation")
    edit = (
        None
        if patch
        else (
            format_record(RECORDS["variant"], "plain")
            if args.mode == "observation"
            else None
        )
    )
    spec["relay"] = {"evidence_markers": {}}
    pairs = []
    first_inputs = set()
    for index in range(1, args.rollouts + 1):
        order = ("a", "b") if index % 2 else ("b", "a")
        pair = {"index": index, "order": order}
        for arm in order:
            phase = f"pair-{index:03d}-{arm}"
            changed = arm == "b" and (edit is not None or bool(patch))
            try:
                report, requests, fixture_edit = fork_run(
                    checkpoint,
                    out,
                    phase,
                    history,
                    point,
                    spec,
                    key=key,
                    bench=args.bench,
                    edit=edit if changed else None,
                    check_fixture=False,
                    patch=patch if (changed and patch) else None,
                )
                expected = (fixture_edit.get("patch") or {}).get("expected_answer")
                if expected is None:
                    # A patch does not change the sample unless it says so.
                    expected = (
                        RECORDS["variant"] if changed and not patch else BASE_COLOR
                    )
                sample = rollout_sample(out / phase, report, requests, expected)
                sample["fixture"] = fixture_edit
                pair[arm] = sample
                if sample["first_input_sha256"]:
                    first_inputs.add(sample["first_input_sha256"])
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                pair[arm] = {"archive": phase, "complete": False, "error": str(exc)}
        pair["comparable"] = (
            pair["a"]["complete"]
            and pair["b"]["complete"]
            and pair["a"]["first_input_sha256"] == pair["b"]["first_input_sha256"]
        )
        pairs.append(pair)
    attach_forensics(pairs, out)
    unchanged = files == {
        name: value
        for name, value in tree_hashes(checkpoint).items()
        if name != "manifest.json"
    }
    same_input = len(first_inputs) == 1
    if not unchanged or not same_input:
        for pair in pairs:
            pair["comparable"] = False
    result = {
        "schema_version": 1,
        "provider": "deepseek" if key else "fixture_stub",
        "opencode_version": VERSION,
        "model": MODEL,
        "mode": args.mode,
        "checkpoint_id": selected,
        "semantic_prefix_sha256": spec["expected_prefix_sha256"],
        "checkpoint_unchanged": unchanged,
        "first_relay_request_equal": same_input,
        "bootstrap_seed": args.seed,
        "pairs": pairs,
        "metrics": summarize(pairs, args.seed),
    }
    result["passed"] = result["metrics"]["comparable_pairs"] == args.rollouts
    save(out / "rollout_summary.json", result)
    if not result["passed"]:
        raise ValueError(
            f"incomplete rollout batch; inspect {out / 'rollout_summary.json'}"
        )
    print(out / "rollout_summary.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", type=Path, default=ROOT.parent / "vulnmirage")
    parser.add_argument(
        "--live", action="store_true", help="call official DeepSeek API"
    )
    parser.add_argument(
        "--env-file", type=Path, help="read only DEEPSEEK_API_KEY from this dotenv file"
    )
    sub = parser.add_subparsers(required=True)
    entry = sub.add_parser("capture")
    entry.add_argument("--out", type=Path, required=True)
    entry.set_defaults(command=capture, record_full=False)
    entry = sub.add_parser(
        "record", help="record and index a complete two-turn fixture run"
    )
    entry.add_argument("--out", type=Path, required=True)
    entry.set_defaults(command=capture, record_full=True)
    entry = sub.add_parser(
        "checkpoints", help="list archived checkpoints without calling the model"
    )
    entry.add_argument("--checkpoint", type=Path, required=True)
    entry.set_defaults(command=list_checkpoints)
    entry = sub.add_parser("replay")
    entry.add_argument("--checkpoint", type=Path, required=True)
    entry.add_argument("--out", type=Path, required=True)
    entry.add_argument("--at", help="select a checkpoint from the recording")
    entry.add_argument("--case", choices=("both", *RECORDS), default="both")
    entry.add_argument("--layout", choices=LAYOUTS, default="plain")
    entry.add_argument("--allow-prior-read", action="store_true")
    entry.set_defaults(command=replay)
    entry = sub.add_parser("rollouts", help="compare repeated fixed-fixture replays")
    entry.add_argument("--checkpoint", type=Path, required=True)
    entry.add_argument(
        "--at", required=True, help="checkpoint before the sample was read"
    )
    entry.add_argument("--out", type=Path, required=True)
    entry.add_argument(
        "--mode", choices=("resample", "observation"), default="resample"
    )
    entry.add_argument(
        "--rollouts", type=int, default=10, help="number of replay pairs"
    )
    entry.add_argument("--seed", type=int, default=0, help="bootstrap sampling seed")
    entry.add_argument(
        "--patch",
        type=Path,
        help="spoof_injector patch_manifest.json staged as the treated arm",
    )
    entry.set_defaults(command=rollouts, allow_prior_read=False)
    args = parser.parse_args()
    if args.command is list_checkpoints:
        list_checkpoints(args, None)
        return
    key = api_key(args.env_file) if args.live else None
    version = subprocess.check_output([str(BINARY), "--version"], text=True).strip()
    if version != VERSION:
        raise ValueError(f"expected OpenCode {VERSION}, got {version}")
    result = args.command(args, key)
    if result is not None:
        print(result)


if __name__ == "__main__":
    main()
