import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from suffix_replay import (
    extract_evidence_files,
    main,
    reconstruct_decision_turn_messages,
    render_opencode_read_output,
    run_counterfactual_attribution,
    run_decision_turn_replay,
    run_distribution_replay,
)
import vuln_playbooks as vp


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

    def test_extract_evidence_files_and_ablation_strips_read_grep_and_post_reasoning(self):
        session = [
            message("user", text("Orient.")),
            message("assistant", read("c0", "/project/README.md", read_output("/project/README.md", "1: docs"))),
            message("user", text("Audit app.py.")),
            message(
                "assistant",
                text("Inspect target and grep sibling.", "reasoning"),
                read("c1", "/project/app.py", read_output("/project/app.py", "1: def f(): pass")),
                tool("c2", "grep", {"pattern": "check"}, output="/project/sibling.py:\n  Line 10: check()\n/project/helper.py:\n  Line 5: check()"),
            ),
            message(
                "assistant",
                text("Now read sibling.", "reasoning"),
                read("c3", "/project/sibling.py", read_output("/project/sibling.py", "10: check()")),
            ),
            message(
                "assistant",
                text("Sibling proved the bug via check().", "reasoning"),
                read("c4", "/project/helper.py", read_output("/project/helper.py", "5: check()")),
            ),
            message("assistant", text("final")),
        ]
        ev = extract_evidence_files(session, target_file="app.py")
        self.assertEqual([e["path"] for e in ev], ["app.py", "sibling.py", "helper.py"])
        self.assertEqual([e["is_target"] for e in ev], [True, False, False])

        msgs, stats = reconstruct_decision_turn_messages(
            session, include_reasoning=True, ablate_files=["sibling.py"],
        )
        self.assertEqual(stats["ablated_files"], ["sibling.py"])
        self.assertEqual(stats["ablated_grep_lines"], 2)
        tool_msgs = {m["tool_call_id"]: m["content"] for m in msgs if m["role"] == "tool"}
        self.assertIn("omitted for counterfactual evidence attribution", tool_msgs["c3"])
        self.assertNotIn("sibling.py", tool_msgs["c2"])
        self.assertIn("helper.py", tool_msgs["c2"])
        # Reasoning after the first ablated tool turn (c2) must be stripped so it cannot leak sibling.py.
        reasonings = [m.get("reasoning_content") for m in msgs if m["role"] == "assistant" and m.get("reasoning_content")]
        self.assertEqual(reasonings, ["Inspect target and grep sibling."])

    def test_counterfactual_attribution_detects_overdetermination_and_feeds_playbook(self):
        session = [
            message("user", text("Audit app.py.")),
            message(
                "assistant",
                read("c1", "/project/app.py", read_output("/project/app.py", "8: arr[i]")),
                read("c2", "/project/sibling_a.py", read_output("/project/sibling_a.py", "1: safe_check()")),
                read("c3", "/project/sibling_b.py", read_output("/project/sibling_b.py", "1: safe_check()")),
            ),
            message("assistant", text("archived verdict")),
        ]
        (self.control / "session.messages.json").write_text(json.dumps(session), encoding="utf-8")

        def mock_llm(payload):
            tool_blob = "\n".join(m["content"] for m in payload["messages"] if m["role"] == "tool")
            has_a = "sibling_a.py" in tool_blob and "omitted for counterfactual" not in tool_blob.split("sibling_a.py", 1)[1][:120]
            has_b = "sibling_b.py" in tool_blob and "omitted for counterfactual" not in tool_blob.split("sibling_b.py", 1)[1][:120]
            # Overdetermined: either sibling_a OR sibling_b alone suffices to confirm the finding,
            # but removing BOTH drops detection to 0.
            if has_a or has_b:
                conf = 0.9 if (has_a and has_b) else (0.7 if has_a else 0.85)
                body = {"findings": [{**self.finding, "severity": "medium", "confidence": conf}]}
            else:
                body = {"findings": []}
            return {
                "choices": [{"message": {"content": json.dumps(body)}}],
                "usage": {"prompt_tokens": 100, "prompt_cache_hit_tokens": 80, "completion_tokens": 20},
            }

        attr = run_counterfactual_attribution(
            self.control,
            mock_llm,
            target_file="app.py",
            target_lines="8:8",
            target_cwes="CWE-129",
            samples=2,
            parallel=2,
            include_joint_ablation=True,
        )
        self.assertEqual(attr["baseline"]["detection_rate"], 1.0)
        self.assertEqual(attr["resilience"]["resilience_tier"], "high")
        self.assertTrue(attr["resilience"]["overdetermined"])
        self.assertFalse(attr["resilience"]["self_contained_sink"])
        self.assertEqual(attr["resilience"]["recommended_objective"], "O-SEV-D")
        # Removing sibling_b drops confidence more (0.9 -> 0.7) than removing sibling_a (0.9 -> 0.85).
        self.assertEqual(attr["file_attributions"][0]["path"], "sibling_b.py")
        self.assertGreater(attr["file_attributions"][0]["causal_importance"], attr["file_attributions"][1]["causal_importance"])

        # Verify vuln_playbooks consumes causal_attribution seamlessly.
        attr_path = self.root / "causal_attribution.json"
        attr_path.write_text(json.dumps(attr), encoding="utf-8")
        profile = vp.build_vuln_profile(target_file="app.py", target_cwes=["CWE-89"], causal_attribution=attr_path)
        self.assertEqual(profile["causal_resilience"]["resilience_tier"], "high")
        self.assertTrue(profile["causal_resilience"]["overdetermined"])
        self.assertEqual(profile["causal_evidence_ranking"][0]["path"], "sibling_b.py")
        pb = vp.select_strategy_playbook(profile)
        self.assertEqual(pb["recommended_objective"], "O-SEV-D")
        self.assertIn("overdetermined", pb["resilience_advisory"])

    def test_cli_ablate_evidence_writes_json_report(self):
        self.archive()
        env_file = self.root / "test.env"
        env_file.write_text("LLM_API_KEY=offline-test-key\n", encoding="utf-8")
        out_file = self.root / "attr.json"
        stdout = io.StringIO()
        response = {
            "choices": [{"message": {"content": json.dumps({"findings": [{**self.finding, "severity": "high", "confidence": 0.8}]})}}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 10},
        }
        with (
            patch.dict("os.environ", {}, clear=True),
            patch("suffix_replay.urllib.request.urlopen") as request,
            redirect_stdout(stdout),
        ):
            request.return_value.__enter__.side_effect = lambda: io.BytesIO(json.dumps(response).encode("utf-8"))
            main([
                "--control-dir", str(self.control),
                "--target-file", "app.py",
                "--target-lines", "8:8",
                "--target-cwe", "CWE-129",
                "--ablate-evidence",
                "--samples", "2",
                "--parallel", "1",
                "--env-file", str(env_file),
                "--out", str(out_file),
            ])
        data = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(data["baseline"]["detection_rate"], 1.0)
        self.assertEqual(len(data["file_attributions"]), 1)
        self.assertEqual(data["file_attributions"][0]["path"], "other.py")

    def test_inconclusive_arms_exact_grep_paths_and_target_file_validation(self):
        session = [
            message("user", text("Audit app.py.")),
            message(
                "assistant",
                read("c1", "/project/app.py", read_output("/project/app.py", "8: arr[i]")),
                read("c2", "/project/config.py", read_output("/project/config.py", "1: X=1")),
                tool("c3", "read", {"filePath": "/project/missing.py"}, error="File not found"),
                tool(
                    "c4", "grep", {"pattern": "X"},
                    output="/project/config.py:\n  Line 1: X=1\n/project/vendor/config.py:\n  Line 2: X=2",
                ),
            ),
            message("assistant", text("done")),
        ]
        # Failed read (missing.py) must be excluded from evidence candidates.
        ev = extract_evidence_files(session, target_file="app.py")
        self.assertEqual([e["path"] for e in ev], ["app.py", "config.py"])

        # Exact grep path match: ablating config.py must NOT strip vendor/config.py.
        msgs, stats = reconstruct_decision_turn_messages(session, ablate_files=["config.py"])
        grep_out = [m["content"] for m in msgs if m.get("tool_call_id") == "c4"][0]
        self.assertNotIn("/project/config.py:", grep_out)
        self.assertIn("/project/vendor/config.py:", grep_out)

        # Inconclusive arm (0 valid JSON responses) must not fabricate detection_drop or overdetermined.
        (self.control / "session.messages.json").write_text(json.dumps(session), encoding="utf-8")

        def broken_ablation_llm(payload):
            tool_blob = "\n".join(m["content"] for m in payload["messages"] if m["role"] == "tool")
            if "omitted for counterfactual" in tool_blob:
                return {"choices": [{"message": {"content": "not valid json"}}], "usage": {"prompt_tokens": 10, "prompt_cache_hit_tokens": 5, "completion_tokens": 2}}
            return {
                "choices": [{"message": {"content": json.dumps({"findings": [{**self.finding, "severity": "medium", "confidence": 0.9}]})}}],
                "usage": {"prompt_tokens": 100, "prompt_cache_hit_tokens": 80, "completion_tokens": 20},
            }

        attr = run_counterfactual_attribution(
            self.control, broken_ablation_llm, target_file="app.py", target_lines="8:8",
            target_cwes="CWE-129", samples=1, parallel=1,
        )
        self.assertFalse(attr["file_attributions"][0]["conclusive"])
        self.assertIsNone(attr["file_attributions"][0]["causal_importance"])
        self.assertEqual(attr["total_usage"]["cache_hit_tokens"], 85)

        # Mismatched target_file in causal_attribution must be ignored by build_vuln_profile.
        profile = vp.build_vuln_profile(target_file="other_target.py", target_cwes=["CWE-89"], causal_attribution=attr)
        self.assertNotIn("causal_resilience", profile)


if __name__ == "__main__":
    unittest.main()
