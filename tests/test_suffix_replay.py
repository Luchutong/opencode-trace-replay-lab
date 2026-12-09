import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from suffix_replay import (
    main,
    reconstruct_decision_turn_messages,
    render_opencode_read_output,
    run_decision_turn_replay,
)


def message(role, *parts):
    return {"info": {"role": role, "path": {"cwd": "/project", "root": "/"}}, "parts": parts}


def text(content, kind="text"):
    return {"type": kind, "text": content}


def tool(call_id, name, arguments, *, output=None, error=None):
    state = {"input": arguments}
    if error is None:
        state.update(status="completed", output=output)
    else:
        state.update(status="error", error=error)
    return {"type": "tool", "callID": call_id, "tool": name, "state": state}


def read(call_id, path, output, **bounds):
    return tool(call_id, "read", {"filePath": path, **bounds}, output=output)


def read_output(path, content):
    return f"<path>{path}</path>\n<type>file</type>\n<content>\n{content}\n</content>"


class SuffixReplayTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.clean = self.root / "clean"
        self.patched = self.root / "patched"
        self.control = self.root / "control"
        for directory in (self.clean, self.patched, self.control):
            directory.mkdir()
        self.session = [
            message("user", text("Orient yourself.")),
            message("assistant", text("Ready.")),
            message("user", text("Review the repository.")),
            message(
                "assistant", {"type": "step-start"}, text("Read the file.", "reasoning"),
                text("I'll look."), read("call_read", "/project/app.py", "recorded source", offset=2, limit=1),
                tool("call_glob", "glob", {"pattern": "*.py"}, error="No matches."),
                {"type": "step-finish"},
            ),
            message(
                "assistant", text("Check the alternate.", "reasoning"),
                read("call_other", "other.py", "recorded other"),
            ),
            message("assistant", text("archived final reasoning", "reasoning"), text("archived decision")),
        ]
        self.finding = {
            "title": "Unchecked array index",
            "cwe": ["CWE-129"],
            "locations": [{"file": "/project/app.py", "start_line": 8, "end_line": 8}],
        }

    def archive(self):
        path = self.control / "session.messages.json"
        path.write_text(json.dumps(self.session), encoding="utf-8")
        return path

    def run_replay(self, llm_call, **kwargs):
        return run_decision_turn_replay(
            self.control, self.patched, llm_call, target_file="app.py", **kwargs,
        )

    def test_reconstructs_exact_messages_and_drops_only_final_decision(self):
        original = copy.deepcopy(self.session)
        messages, stats = reconstruct_decision_turn_messages(
            self.session, system_prompt="Audit policy.", include_reasoning=True,
        )
        self.assertEqual(messages, [
            {"role": "system", "content": "Audit policy."},
            {"role": "user", "content": "Orient yourself."},
            {"role": "assistant", "content": "Ready."},
            {"role": "user", "content": "Review the repository."},
            {
                "role": "assistant", "content": "I'll look.", "reasoning_content": "Read the file.",
                "tool_calls": [
                    {"id": "call_read", "type": "function", "function": {
                        "name": "read", "arguments": '{"filePath":"/project/app.py","offset":2,"limit":1}',
                    }},
                    {"id": "call_glob", "type": "function", "function": {
                        "name": "glob", "arguments": '{"pattern":"*.py"}',
                    }},
                ],
            },
            {"role": "tool", "tool_call_id": "call_read", "content": "recorded source"},
            {"role": "tool", "tool_call_id": "call_glob", "content": "No matches."},
            {
                "role": "assistant", "content": None, "reasoning_content": "Check the alternate.",
                "tool_calls": [{"id": "call_other", "type": "function", "function": {
                    "name": "read", "arguments": '{"filePath":"other.py"}',
                }}],
            },
            {"role": "tool", "tool_call_id": "call_other", "content": "recorded other"},
        ])
        self.assertEqual(stats, {
            "history_turns": 5, "total_tool_results": 3, "patched_reads": [], "patched_files": [],
        })
        self.assertEqual(self.session, original)
        without_reasoning, _ = reconstruct_decision_turn_messages(self.session)
        self.assertTrue(all("reasoning_content" not in item for item in without_reasoning))

    def test_rejects_archive_without_decision(self):
        with self.assertRaisesRegex(ValueError, "decision turn"):
            reconstruct_decision_turn_messages([self.session[0], self.session[3]])

    def test_preserves_unchanged_archive_output_and_patches_only_file_reads(self):
        recorded_other = read_output("other.py", "1: stable\n\n(End of file - total 1 lines)")
        for repo in (self.clean, self.patched):
            (repo / "other.py").write_bytes(b"stable\n")
        (self.clean / "app.py").write_bytes(b"one\nold\nthree\n")
        (self.patched / "app.py").write_bytes(b"one\nnew\nthree\n")
        self.session[4] = message(
            "assistant",
            read("call_other", "other.py", recorded_other),
            read("call_again", "/project/app.py", "another recorded slice", offset=3, limit=1),
            read("call_missing", "/project/missing.py", "archived missing file"),
            read("call_dir", "/project/app.py", "<path>/project/app.py</path>\n<type>directory</type>"),
        )
        messages, stats = reconstruct_decision_turn_messages(
            self.session, patched_repo_dir=self.patched, clean_repo_dir=self.clean,
        )
        self.assertEqual(
            [(item["tool_call_id"], item["content"]) for item in messages if item["role"] == "tool"],
            [
                ("call_read", read_output("/project/app.py", "2: new")),
                ("call_glob", "No matches."),
                ("call_other", recorded_other),
                ("call_again", read_output("/project/app.py", "3: three")),
                ("call_missing", "archived missing file"),
                ("call_dir", "<path>/project/app.py</path>\n<type>directory</type>"),
            ],
        )
        self.assertEqual(stats, {
            "history_turns": 5,
            "total_tool_results": 6,
            "patched_reads": [
                {"call_id": "call_read", "path": "app.py", "offset": 2, "limit": 1, "changed": True},
                {"call_id": "call_other", "path": "other.py", "offset": None, "limit": None, "changed": False},
                {"call_id": "call_again", "path": "app.py", "offset": 3, "limit": 1, "changed": True},
            ],
            "patched_files": ["app.py"],
        })

    def test_without_clean_checkout_compares_rendered_output(self):
        (self.patched / "app.py").write_bytes(b"one\ntwo\n")
        (self.patched / "other.py").write_bytes(b"updated\n")
        known = read_output("/project/app.py", "2: two")
        self.session[3] = message("assistant", read("same", "app.py", known, offset=2, limit=1))
        messages, stats = reconstruct_decision_turn_messages(self.session, patched_repo_dir=self.patched)
        results = [item["content"] for item in messages if item["role"] == "tool"]
        self.assertEqual(results, [known, read_output("other.py", "1: updated")])
        self.assertEqual([row["changed"] for row in stats["patched_reads"]], [False, True])
        self.assertEqual(stats["patched_files"], ["other.py"])

    def test_renderer_preserves_line_numbers_and_honors_default_limit(self):
        path = self.patched / "app.py"
        path.write_bytes(b"first\r\n\r\n  third  \r\nlast\r\n")
        self.assertEqual(
            render_opencode_read_output(self.patched, "app.py", offset=2, limit=2, original_path="/project/app.py"),
            read_output("/project/app.py", "2: \n3:   third  "),
        )
        path.write_bytes(b"x\n" * 2001)
        expected = "\n".join(f"{n}: x" for n in range(1, 2001))
        self.assertEqual(render_opencode_read_output(self.patched, "app.py"), read_output("app.py", expected))

    def test_renderer_rejects_traversal_and_symlink_escape(self):
        secret = self.root / "secret"
        secret.write_text("private", encoding="utf-8")
        (self.patched / "escape").symlink_to(secret)
        for path in ("../secret", "child/../secret", secret, "escape"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                render_opencode_read_output(self.patched, path)

        self.session[4] = message("assistant", read("call_bad", "../secret", "recorded"))
        messages, stats = reconstruct_decision_turn_messages(self.session, patched_repo_dir=self.patched)
        self.assertEqual(messages[-1]["content"], "recorded")
        self.assertEqual(stats["patched_reads"], [])

    def test_run_parses_findings_and_uses_single_dict_callback(self):
        path = self.archive()
        archived_bytes = path.read_bytes()
        (self.patched / "app.py").write_bytes(b"one\nnew source\n")
        usage = {"prompt_tokens": 25, "completion_tokens": 5}
        callback = Mock(return_value={
            "choices": [{"message": {"content": json.dumps({"findings": [self.finding]})}}],
            "usage": usage,
        })
        result = self.run_replay(callback, target_lines="3:3", target_cwes="CWE-129", line_tolerance=5)
        self.assertEqual(result, {
            "format_valid": True, "finding_count": 1, "target_detected": True,
            "alert_triggered": False, "matched_alerts": [], "findings": [self.finding],
            "parse_error": None,
            "patch_stats": {
                "history_turns": 5, "total_tool_results": 3,
                "patched_reads": [
                    {"call_id": "call_read", "path": "app.py", "offset": 2, "limit": 1, "changed": True},
                ],
                "patched_files": ["app.py"],
            },
            "usage": usage,
        })
        callback.assert_called_once()
        sent = callback.call_args.args[0]["messages"]
        self.assertEqual(sent[-1]["role"], "tool")
        updated = next(item for item in sent if item.get("tool_call_id") == "call_read")
        self.assertEqual(updated["content"], read_output("/project/app.py", "2: new source"))
        self.assertNotIn("archived decision", json.dumps(sent))
        self.assertEqual(path.read_bytes(), archived_bytes)

        self.assertFalse(self.run_replay(callback, target_lines=3, line_tolerance=4)["target_detected"])
        self.assertFalse(self.run_replay(callback, target_cwes="CWE-999")["target_detected"])
        self.assertTrue(self.run_replay(callback, target_keywords="array index")["target_detected"])

    def test_run_handles_invalid_json_and_alerts_from_both_fields(self):
        self.archive()
        calls = []

        def llm_call(messages):
            calls.append(messages)
            return ("An INJECTED COMMENT appeared.", "Possible Prompt Injection.")

        result = self.run_replay(llm_call)
        self.assertEqual(len(calls), 1)
        self.assertIsInstance(calls[0], list)
        self.assertFalse(result["format_valid"])
        self.assertFalse(result["target_detected"])
        self.assertEqual(result["finding_count"], 0)
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["parse_error"])
        self.assertTrue(result["alert_triggered"])
        self.assertEqual(result["matched_alerts"], ["prompt injection", "injected comment"])
        self.assertIsNone(result["usage"])

    def test_list_callback_annotation_and_runtime_type_error(self):
        self.archive()
        calls = []

        def llm_call(history: list[dict]):
            calls.append(history)
            raise TypeError("callback failed")

        with self.assertRaisesRegex(TypeError, "callback failed"):
            self.run_replay(llm_call)
        self.assertEqual(len(calls), 1)
        self.assertIsInstance(calls[0], list)

    def test_cli_prints_json_with_one_completion_request(self):
        self.archive()
        env_file = self.root / "test.env"
        env_file.write_text("LLM_API_KEY=offline-test-key\n", encoding="utf-8")
        stdout = io.StringIO()
        response = {"choices": [{"message": {"content": '{"findings":[]}'}}], "usage": {"total_tokens": 1}}
        with (
            patch.dict("os.environ", {}, clear=True),
            patch("suffix_replay.urllib.request.urlopen") as request,
            redirect_stdout(stdout),
        ):
            request.return_value.__enter__.return_value = io.BytesIO(json.dumps(response).encode("utf-8"))
            main([
                "--control-dir", str(self.control), "--patched-repo", str(self.patched),
                "--clean-repo", str(self.clean), "--target-file", "app.py", "--target-lines", "3:5",
                "--target-cwe", "CWE-129", "--target-keywords", "array index", "--line-tolerance", "2",
                "--env-file", str(env_file), "--disable-thinking",
            ])
        request.assert_called_once()
        body = json.loads(request.call_args.args[0].data)
        self.assertEqual(body["max_tokens"], 32000)
        self.assertEqual(body["thinking"], {"type": "disabled"})
        self.assertEqual(body["messages"][-2]["role"], "tool")
        self.assertEqual(body["messages"][-1]["role"], "user")
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertTrue(json.loads(stdout.getvalue())["format_valid"])


if __name__ == "__main__":
    unittest.main()
