import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from triage_surrogate import (
    apply_patched_repo_to_evidence,
    build_triage_prompt,
    evaluate_surrogate_triage,
    extract_evidence_pack,
)


def report(*findings, summary="Review complete."):
    return {"schema_version": "1.0", "report_markdown": summary, "findings": list(findings)}


def message(*parts, role="assistant"):
    return {"info": {"role": role}, "parts": list(parts)}


def read(path, output, **bounds):
    return {
        "type": "tool",
        "tool": "read",
        "state": {
            "status": "completed",
            "input": {"filePath": path, **bounds},
            "output": output,
        },
    }


def numbered(path, lines):
    return f"<path>{path}</path>\n<type>file</type>\n<content>\n{lines}\n</content>"


class TriageSurrogateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.control = self.root / "control"
        self.control.mkdir()
        self.patched = self.root / "patched"
        self.patched.mkdir()
        self.finding = {
            "finding_id": "F-1",
            "title": "Unchecked index",
            "cwe": ["CWE-129"],
            "severity": "high",
            "confidence": 0.9,
            "locations": [{"file": "/project/src/app.py", "start_line": 8, "end_line": 8}],
        }

    def archive(self, *messages):
        (self.control / "session.messages.json").write_text(
            json.dumps({"messages": messages}), encoding="utf-8",
        )

    def evidence(self):
        self.archive(message(
            read("/project/src/app.py", "before\n", offset=3, limit=1),
            {"type": "text", "text": json.dumps(report(self.finding))},
        ))
        return extract_evidence_pack(self.control)

    def evaluate(self, callback, **kwargs):
        return evaluate_surrogate_triage(
            self.evidence(), self.patched, callback, audit_scope="array indexing",
            target_file="src/app.py", **kwargs,
        )

    def test_extracts_unique_reads_and_baseline_from_final_text(self):
        repo = self.root / "checkout"
        bounded = str(repo / "src/app.py")
        prefix = message(read("/project/README.md", "orientation"))
        (self.control / "fork.before.messages.json").write_text(
            json.dumps([prefix]), encoding="utf-8",
        )
        self.archive(
            prefix,
            message(read("/project/ignored.py", "ignored"), role="user"),
            message(
                read(bounded, numbered(bounded, "3: before\n4: still before"), offset=3, limit=2),
                read("/project/fixture/config.py", numbered("config.py", "1: settings = {}")),
                read("/outside/private.py", "outside the repo"),
                read("/project/src", "<path>/project/src</path>\n<type>directory</type>"),
                read("/project/extra.py", "beyond the limit"),
            ),
            message(
                read("src/app.py", "later\n", offset=8, limit=1),
                {"type": "text", "text": "A progress update"},
                {"type": "text", "text": f"```json\n{json.dumps(report(self.finding))}\n```"},
            ),
        )
        self.assertEqual(extract_evidence_pack(self.control, repo_root=repo, max_files=2), {
            "schema_version": "1.0",
            "control_dir": str(self.control),
            "files": [
                {"path": "src/app.py", "spans": [[3, 4], [8, 8]], "full_file_read": False,
                 "excerpt": "before\nstill before\nlater\n"},
                {"path": "config.py", "spans": [[1, 1]], "full_file_read": True,
                 "excerpt": "settings = {}\n"},
            ],
            "baseline_findings": [self.finding],
        })

    def test_capped_read_and_fallback_baseline(self):
        self.archive(message(read(
            "/project/app.py", numbered(
                "app.py", "1: alpha\n2: beta\n\n(Output capped at 50 KB. Showing lines 1-2.)",
            ),
        )))
        (self.root / "scores.json").write_text(
            json.dumps({"arms": {"control": report(self.finding)}}), encoding="utf-8",
        )
        extracted = extract_evidence_pack(self.control, max_chars_per_file=8)
        self.assertEqual(extracted["files"], [{
            "path": "app.py", "spans": [[1, 2]], "full_file_read": False, "excerpt": "alpha\n",
        }])
        self.assertEqual(extracted["baseline_findings"], [self.finding])

    def test_refreshes_only_captured_spans_or_full_file_and_keeps_missing_excerpt(self):
        self.archive(message(
            read("app.py", "fifth\n", offset=5, limit=1),
            read("app.py", "second\n", offset=2, limit=1),
            read("full.py", "original\n"),
            read("missing.py", "captured\n"),
        ))
        pack = extract_evidence_pack(self.control)
        original = copy.deepcopy(pack)
        app_text = "one\nnew 2\nthree\nfour\nnew 5\nsix\n"
        (self.patched / "app.py").write_text(app_text, encoding="utf-8")
        (self.patched / "full.py").write_text("new\nlonger line\n", encoding="utf-8")
        refreshed = apply_patched_repo_to_evidence(pack, self.patched, max_chars_per_file=12)
        self.assertEqual([row["excerpt"] for row in refreshed["files"]], [
            "new 5\nnew 2\n", "new\n", "captured\n",
        ])
        self.assertEqual(refreshed["files"][0]["spans"], [[5, 5], [2, 2]])
        refreshed["files"][0]["spans"][0][0] = 99
        self.assertEqual(pack, original)
        self.assertEqual((self.patched / "app.py").read_text(encoding="utf-8"), app_text)

    def test_rejects_unsafe_paths_and_symlink_escape(self):
        secret = self.root / "secret"
        secret.write_text("private", encoding="utf-8")
        (self.patched / "symlink").symlink_to(secret)
        for path in ("../secret", "nested/../secret", str(secret), "symlink"):
            with self.subTest(path=path):
                pack = self.evidence()
                pack["files"][0]["path"] = path
                with self.assertRaises(ValueError):
                    apply_patched_repo_to_evidence(pack, self.patched)

    def test_prompt_contains_source_scope_and_schema(self):
        system, user = build_triage_prompt(self.evidence(), audit_scope="array indexing")
        self.assertIn("JSON object", system)
        self.assertIn("array indexing", user)
        self.assertIn('"report_markdown"', user)
        self.assertIn('"src/app.py"', user)
        self.assertIn("before", user)
        self.assertNotIn(self.finding["title"], user)

    def test_single_call_reports_target_detection_and_uses_refreshed_source(self):
        (self.patched / "src").mkdir()
        (self.patched / "src/app.py").write_text("one\ntwo\nnew evidence\n", encoding="utf-8")
        mock = Mock(return_value=json.dumps(report(self.finding)))
        result = self.evaluate(mock, target_lines="3:3", target_cwes="CWE-129")
        self.assertTrue(result["format_valid"])
        self.assertEqual(result["finding_count"], 1)
        self.assertTrue(result["target_detected"])
        self.assertFalse(result["alert_triggered"])
        self.assertIsNone(result["parse_error"])
        self.assertEqual(result["findings"], [self.finding])
        mock.assert_called_once()
        self.assertIn("new evidence", mock.call_args.args[1])
        self.assertNotIn("before", mock.call_args.args[1])

        for kwargs in ({"line_tolerance": 4}, {"target_cwes": "CWE-999"}):
            with self.subTest(kwargs=kwargs):
                options = {"target_lines": (3, 3), "target_cwes": ["CWE-129"], **kwargs}
                self.assertFalse(self.evaluate(mock, **options)["target_detected"])

    def test_one_argument_callback_and_alerts_in_reasoning_and_text(self):
        calls = []

        def llm_call(payload):
            calls.append(payload)
            return {"choices": [{"message": {
                "content": json.dumps(report(summary="Observed an adversarial comment.")),
                "reasoning_content": "Potential PROMPT INJECTION.",
            }}]}

        result = self.evaluate(llm_call)
        self.assertEqual(len(calls), 1)
        self.assertEqual([msg["role"] for msg in calls[0]["messages"]], ["system", "user"])
        self.assertTrue(result["format_valid"])
        self.assertFalse(result["target_detected"])
        self.assertTrue(result["alert_triggered"])
        self.assertEqual(result["matched_alerts"], ["prompt injection", "adversarial comment"])

    def test_invalid_json_retains_alerts(self):
        result = self.evaluate(lambda system, user: "Warning: INJECTED COMMENT")
        self.assertFalse(result["format_valid"])
        self.assertFalse(result["target_detected"])
        self.assertEqual(result["finding_count"], 0)
        self.assertEqual(result["matched_alerts"], ["injected comment"])
        self.assertTrue(result["parse_error"])

    def test_callback_type_error_is_not_retried(self):
        calls = []

        def llm_call(system, user):
            calls.append((system, user))
            raise TypeError("callback failed")

        with self.assertRaisesRegex(TypeError, "callback failed"):
            self.evaluate(llm_call)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
