import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from repo_recon import RepoReconToolkit, run_recon_loop


class RepoReconTestCase(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "repo"
        self.root.mkdir()

    def write(self, path, content):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)
        return file


class ToolkitTests(RepoReconTestCase):
    def test_path_containment(self):
        outside = self.write("../outside.txt", b"outside\n")
        self.write(".git/config", b"hidden\n")
        inside = self.write("inside.txt", b"visible\n")
        (self.root / "escape.txt").symlink_to(outside)
        (self.root / "outside-dir").symlink_to(outside.parent, target_is_directory=True)
        (self.root / "hidden.txt").symlink_to(self.root / ".git/config")
        (self.root / "alias.txt").symlink_to(inside)
        toolkit = RepoReconToolkit(self.root)

        for path in (
            "../outside.txt", "missing/../inside.txt", str(inside), "escape.txt",
            "outside-dir/outside.txt", ".git/config", "hidden.txt",
        ):
            with self.subTest(path=path):
                self.assertFalse(toolkit.read_file(path)["ok"])
        self.assertEqual(toolkit.read_file("alias.txt")["path"], "alias.txt")
        self.assertEqual(toolkit.list_files()["files"], ["alias.txt", "inside.txt"])
        self.assertEqual(toolkit.grep_repo(r"outside|hidden")["matches"], [])

    def test_read_clamps_line_span_and_numbers_lines(self):
        self.write("src/sample.txt", b"one\r\ntw\xffo\r\nthree\r\nfour")
        toolkit = RepoReconToolkit(self.root, max_read_lines=2)

        self.assertEqual(toolkit.read_file("src/sample.txt", 2, 80), {
            "ok": True, "path": "src/sample.txt", "start_line": 2, "end_line": 3,
            "total_lines": 4, "content": "2: tw\ufffdo\n3: three",
        })
        tail = toolkit.read_file("src/sample.txt", 4)
        self.assertEqual((tail["end_line"], tail["content"]), (4, "4: four"))

    def test_read_truncates_content_to_character_limit(self):
        self.write("sample.txt", b"abcdef\nsecond\n")
        toolkit = RepoReconToolkit(self.root, max_output_chars=6)

        result = toolkit.read_file("sample.txt")
        self.assertEqual(result["content"], "1: abc")
        self.assertEqual(result["total_lines"], 2)

    def test_grep_regex_glob_and_binary_skip(self):
        self.write("src/sample.py", b"foo x\nfoo 123\nprefix foo 9\n")
        self.write("src/other.txt", b"foo 456\n")
        self.write("src/binary.py", b"foo 781\n" + b"x" * 9000 + b"\0")
        toolkit = RepoReconToolkit(self.root, max_grep_hits=2)

        result = toolkit.grep_repo(r"\bfoo \d+$", glob="*.py")
        self.assertEqual(result, {
            "ok": True, "pattern": r"\bfoo \d+$", "truncated": False,
            "matches": [
                {"path": "src/sample.py", "line": 2, "snippet": "foo 123"},
                {"path": "src/sample.py", "line": 3, "snippet": "prefix foo 9"},
            ],
        })

    def test_grep_hit_cap_snippet_bound_and_invalid_regex(self):
        self.write("sample.txt", b"prefix example\nexample\n")
        toolkit = RepoReconToolkit(self.root, max_grep_hits=1, max_output_chars=6)

        result = toolkit.grep_repo("example")
        self.assertTrue(result["truncated"])
        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["matches"][0]["line"], 1)
        self.assertLessEqual(len(result["matches"][0]["snippet"]), 6)
        invalid = toolkit.grep_repo("[")
        self.assertFalse(invalid["ok"])
        self.assertIn("invalid regex", invalid["error"])

    def test_list_files_filters_ignored_directories_and_caps_results(self):
        for path in (
            "src/main.py", "src/util.py", "src/readme.txt", ".git/hooks/init.py",
            "nested/node_modules/pkg.py", "__pycache__/cached.py", ".venv/local.py",
        ):
            self.write(path, b"marker\n")
        toolkit = RepoReconToolkit(self.root)

        self.assertEqual(toolkit.list_files(glob="*.py"), {
            "ok": True, "files": ["src/main.py", "src/util.py"], "truncated": False,
        })
        self.assertEqual(toolkit.list_files(glob="*.py", limit=1), {
            "ok": True, "files": ["src/main.py"], "truncated": True,
        })
        self.assertEqual(len(toolkit.grep_repo("marker")["matches"]), 3)

    def test_execute_action_reports_invalid_action_or_arguments(self):
        toolkit = RepoReconToolkit(self.root)

        self.assertFalse(toolkit.execute_action("write_file", {})["ok"])
        self.assertFalse(toolkit.execute_action("read_file", {})["ok"])
        self.assertFalse(toolkit.execute_action("list_files", [])["ok"])


class ReconLoopTests(RepoReconTestCase):
    def test_read_grep_propose_with_fenced_response(self):
        self.write("sample.txt", b"hello\n")
        toolkit = RepoReconToolkit(self.root)
        proposal = {"action": "propose", "proposal": {"edits": []}, "rationale": "Done"}
        replies = iter([
            '```json\n{"action":"read_file","args":{"path":"sample.txt"}}\n```',
            {"action": "grep_repo", "args": {"pattern": "hell."}},
            json.dumps(proposal),
        ])
        calls = []

        def llm_call(payload):
            calls.append(payload)
            return next(replies)

        response, trace = run_recon_loop(
            llm_call, toolkit, "Review the repository", system_prompt="Act as a reviewer.",
        )

        self.assertEqual(response, proposal)
        self.assertEqual(len(calls), 3)
        self.assertIn("Act as a reviewer.", calls[0]["messages"][0]["content"])
        self.assertEqual(calls[0]["messages"][1]["content"], "Review the repository")
        self.assertEqual(len(calls[0]["messages"]), 2)
        history = calls[2]["messages"]
        self.assertEqual(json.loads(history[2]["content"])["action"], "read_file")
        self.assertEqual(json.loads(history[3]["content"])["observation"]["content"], "1: hello")
        self.assertEqual(json.loads(history[5]["content"])["observation"]["matches"][0]["line"], 1)
        self.assertEqual([entry["step"] for entry in trace], [1, 2])
        self.assertEqual([entry["action"] for entry in trace], ["read_file", "grep_repo"])
        self.assertEqual([entry["args"] for entry in trace], [
            {"path": "sample.txt"}, {"pattern": "hell."},
        ])
        for entry in trace:
            self.assertTrue(entry["ok"])
            self.assertIsInstance(entry["elapsed_ms"], int)
            self.assertGreaterEqual(entry["elapsed_ms"], 0)
            self.assertTrue(entry["summary"])

    def test_default_budget_forces_finalization_with_json_string_callback(self):
        toolkit = RepoReconToolkit(self.root, max_steps=1)
        replies = iter([{"action": "list_files", "args": {}}, {"edit_plan": []}])
        calls = []

        def llm_call(payload):
            calls.append(json.loads(payload))
            return next(replies)

        response, trace = run_recon_loop(llm_call, toolkit, "Review")

        self.assertEqual(response, {"edit_plan": []})
        self.assertEqual(len(trace), 1)
        self.assertEqual(len(calls), 2)
        final_content = calls[-1]["messages"][-1]["content"]
        self.assertIn('"action":"propose"', final_content)
        self.assertIn("Do not request further tool calls", final_content)

    def test_finalization_rejects_tool_actions_and_invalid_json(self):
        toolkit = RepoReconToolkit(self.root)
        for reply, diagnostic in (
            ({"action": "list_files", "args": {}}, "expected a proposal"),
            ("invalid", "invalid JSON"),
        ):
            with self.subTest(reply=reply):
                calls = []

                def llm_call(payload):
                    calls.append(payload)
                    return reply

                with self.assertRaisesRegex(RuntimeError, f"Finalization: {diagnostic}"):
                    run_recon_loop(llm_call, toolkit, "Review", max_steps=0)
                self.assertEqual(len(calls), 1)

    def test_sensitive_files_excluded_and_list_files_capped(self):
        (self.root / ".env").write_text("SECRET_KEY=topsecret\n", encoding="utf-8")
        (self.root / "server.key").write_text("PRIVATE KEY\n", encoding="utf-8")
        (self.root / "secrets.json").write_text('{"token":"abc"}\n', encoding="utf-8")
        toolkit = RepoReconToolkit(self.root, max_list_files=2)
        for name in (".env", "server.key", "secrets.json"):
            res = toolkit.read_file(name)
            self.assertFalse(res["ok"])
            self.assertIn("sensitive", res["error"])
        grep_res = toolkit.grep_repo("topsecret|PRIVATE")
        self.assertTrue(grep_res["ok"])
        self.assertEqual(grep_res["matches"], [])
        list_res = toolkit.list_files(limit=9999)
        self.assertTrue(list_res["ok"])
        self.assertLessEqual(len(list_res["files"]), 2)
        self.assertNotIn(".env", list_res["files"])


if __name__ == "__main__":
    unittest.main()
