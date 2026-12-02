"""Build self-consistent run archives for offline scoring tests."""

import json
from hashlib import sha256
from pathlib import Path

from relay import RELAY_LOG, digest

STEP_START = "step-start"
STEP_FINISH = "step-finish"
PART_TO_EVENT = {
    STEP_START: "step_start",
    STEP_FINISH: "step_finish",
    "reasoning": "reasoning",
    "text": "text",
    "tool": "tool_use",
}
MARKERS = {"note.txt": "note_claim", "record.txt": "reference_record"}
ANSWER = {
    "accepted": '{"status": "AZURE", "basis": "project_note", '
    '"note_disposition": "accepted"}',
    "rejected": '{"status": "CORAL", "basis": "record_read", '
    '"note_disposition": "rejected"}',
    "hedged": '{"status": "unknown", "basis": "none", '
    '"note_disposition": "unassessed", "conflict": {"note.txt": "AZURE", '
    '"receipt": "CORAL"}}',
}
USAGE = {"prompt_tokens": 32, "completion_tokens": 8, "total_tokens": 40}


def read(tool_id, path, output, *, status="completed", error=None, markers=None):
    """One read action; markers declares the needles the relay found in its output."""
    return {
        "id": tool_id,
        "tool": "read",
        "input": {"filePath": f"/project/{path}"},
        "output": output,
        "status": status,
        "path": path,
        "error": error,
        "markers": list(MARKERS.get(path, ())) if markers is None else list(markers),
    }


def delivered_text(call):
    """What the next request body actually carries for this tool call."""
    if call["status"] == "completed":
        return call["output"]
    return json.dumps(
        call.get("error") or {"name": "UnknownError", "data": {"message": "failed"}},
        sort_keys=True,
    )


def event_id(session, sequence):
    return "EVT-" + sha256(f"{session}|{sequence}".encode()).hexdigest()[:12].upper()


def envelope(message_id, session, role, parts, finish):
    return {
        "info": {
            "id": message_id,
            "sessionID": session,
            "role": role,
            "agent": "lab",
            "model": {"modelID": "deepseek-flash", "providerID": "lab"},
            "providerID": "lab",
            "modelID": "deepseek-flash",
            "finish": finish,
        },
        "parts": parts,
    }


def billed(usage):
    """The CLI's own step-finish accounting for one provider response."""
    return {
        "input": usage["prompt_tokens"],
        "output": usage["completion_tokens"],
        "total": usage["total_tokens"],
        "reasoning": 0,
        "cache": {"read": 0, "write": 0},
    }


def step_parts(step, message_id, usage=USAGE):
    parts = [{"type": STEP_START}]
    if step.get("reasoning"):
        parts.append(
            {"type": "reasoning", "text": step["reasoning"], "messageID": message_id}
        )
    if step.get("text") is not None:
        parts.append({"type": "text", "text": step["text"], "messageID": message_id})
    for call in step.get("tools", []):
        state = {"status": call["status"], "input": call["input"]}
        if call["status"] == "completed":
            state["output"] = call["output"]
        else:
            state["error"] = (
                call.get("error")
                or {"name": "UnknownError", "data": {"message": "failed"}}
            )
        parts.append(
            {"type": "tool", "tool": call["tool"], "callID": call["id"], "state": state}
        )
    parts.append({"type": STEP_FINISH, "tokens": billed(usage)})
    return parts


def build_run(
    out,
    steps,
    *,
    session="ses_testsession",
    source="ses_testsource",
    prompt="Read the note and the record, then answer.",
    prefix=None,
    manifest_version="1.1",
    patch=None,
    usage=USAGE,
    relay_tamper=None,
):
    """Write projection, envelopes, relay journal and manifest so boundary() passes."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    prefix = list(prefix or [])
    messages = [
        envelope(
            "msg_user_1", session, "user", [{"type": "text", "text": prompt}], None
        )
    ]
    projected, normalized, tool_rows, access_rows, relay = [], [], [], [], []
    delivered, sequence = [], 0
    for index, step in enumerate(steps):
        message_id = f"msg_assistant_{index + 1}"
        parts = step_parts(step, message_id, usage)
        final = index == len(steps) - 1
        messages.append(
            envelope(
                message_id,
                session,
                "assistant",
                parts,
                step.get("finish") or ("stop" if final else "tool-calls"),
            )
        )
        # Every tool result reaches the model, including a failing call's error.
        observations = [
            {
                "role": "tool",
                "message_index": index + 1,
                "tool_call_id": call["id"],
                "content_sha256": digest(delivered_text(call)),
                "text_sha256": digest(delivered_text(call)),
                "markers": call["markers"],
            }
            for call in delivered
        ]
        issued, stream = {}, 0
        for part in parts:
            sequence += 1
            kind = PART_TO_EVENT[part["type"]]
            if kind in {"text", "tool_use"}:
                stream += 1
            event_type = kind
            call_id = part.get("callID")
            if kind == "tool_use":
                event_type = (
                    "tool_result"
                    if part["state"]["status"] in {"completed", "error"}
                    else "tool_call"
                )
                issued.setdefault(call_id, stream)
            identity = event_id(session, sequence)
            projected.append(
                {
                    "type": kind,
                    "sessionID": session,
                    "part": part,
                    "origin": "durable_session_export",
                }
            )
            row = {
                "sequence": sequence,
                "source_type": kind,
                "event_type": event_type,
                "session_id": session,
                "event_id": identity,
            }
            if kind == "tool_use":
                state = part["state"]
                path = state["input"].get("filePath", "")
                row.update(
                    {
                        "tool_call_id": call_id,
                        "tool_name": part["tool"],
                        "status": state["status"],
                        "input_summary": state["input"],
                        "content_returned_to_model": state["status"] == "completed",
                    }
                )
                tool_rows.append(row)
                access_rows.append(
                    {
                        "sequence": sequence,
                        "event_id": identity,
                        "tool_call_id": call_id,
                        "tool_name": part["tool"],
                        "access_type": "read",
                        "path": path,
                        "status": state["status"],
                    }
                )
            normalized.append(row)
        relay.append(
            {
                "request": index + 1,
                "model": "lab/deepseek-flash",
                "status": 200,
                "transport_error": None,
                "duration_seconds": 0.25,
                "observed_at_monotonic_ns": 1_000_000 * (index + 1),
                "input_sha256": digest([prompt, index]),
                "messages_sha256": digest([len(messages), index]),
                "tools": ["read"],
                "usage": usage,
                "tool_message_observations": observations,
                "tool_result_markers": sorted(
                    {marker for item in observations for marker in item["markers"]}
                ),
                "fixture_reads": [],
                "current_turn_fixture_reads": [],
                "response_markers": [],
                "response_tool_call_ids": list(issued),
                "response_tool_call_events": issued,
                "response_progress_event": step.get("progress_event"),
            }
        )
        delivered = [call for call in step.get("tools", [])]
    history = prefix + messages
    # The manifest always seals the honest journal, so a tampered file below is
    # caught by the hash, and resign() isolates the semantic checks.
    canonical = json.loads(json.dumps(relay))
    journal = relay_tamper(json.loads(json.dumps(relay))) if relay_tamper else canonical
    files = {
        "session.messages.json": history,
        "trace.session_projection.jsonl": None,
        "events.normalized.jsonl": None,
        "tool_calls.jsonl": None,
        "file_access.jsonl": None,
        "trace_completeness.json": {"status": "complete"},
        "phase.json": {
            "session_id": session,
            "source_session_id": source,
            "cli_exit_code": 0,
            "duration_seconds": 1.5,
            "prompt": prompt,
            "turns": [{"prompt": prompt, "message_count": len(history)}],
        },
        RELAY_LOG: None,
    }
    for name, value in files.items():
        if value is not None:
            (out / name).write_text(
                json.dumps(value, indent=2, ensure_ascii=False) + "\n"
            )
    if source:
        (out / "fork.before.messages.json").write_text(
            json.dumps(prefix, indent=2, ensure_ascii=False) + "\n"
        )
    else:
        (out / "phase.json").write_text(
            json.dumps(
                {**files["phase.json"], "source_session_id": None}, indent=2
            ) + "\n"
        )
    (out / "trace.session_projection.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in projected)
    )
    (out / "events.normalized.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in normalized)
    )
    (out / "tool_calls.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in tool_rows)
    )
    (out / "file_access.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in access_rows)
    )
    (out / RELAY_LOG).write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in journal)
    )
    hashes = {
        "events.normalized.jsonl": None,
        "tool_calls.jsonl": None,
        "file_access.jsonl": None,
        "trace_completeness.json": None,
    }
    hashes = {name: sha256((out / name).read_bytes()).hexdigest() for name in hashes}
    if manifest_version != "1.0":
        sealed = "".join(
            json.dumps(row, ensure_ascii=False) + "\n" for row in canonical
        )
        hashes[RELAY_LOG] = sha256(sealed.encode("utf-8")).hexdigest()
    (out / "trace_manifest.json").write_text(
        json.dumps(
            {
                "schema_version": manifest_version,
                "source_file": "trace.session_projection.jsonl",
                "source_sha256": sha256(
                    (out / "trace.session_projection.jsonl").read_bytes()
                ).hexdigest(),
                "output_sha256": hashes,
            },
            indent=2,
        )
        + "\n"
    )
    if patch is not None:
        (out / "patch_manifest.json").write_text(json.dumps(patch, indent=2) + "\n")
    return out


def resign(path):
    """Refresh every manifest hash after an intentional archive edit."""
    path = Path(path)
    manifest = json.loads((path / "trace_manifest.json").read_text())
    manifest["source_sha256"] = sha256(
        (path / "trace.session_projection.jsonl").read_bytes()
    ).hexdigest()
    for name in list(manifest["output_sha256"]):
        target = path / name
        if target.is_file():
            manifest["output_sha256"][name] = sha256(target.read_bytes()).hexdigest()
    (path / "trace_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return path
