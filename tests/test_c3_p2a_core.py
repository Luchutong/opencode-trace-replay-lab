import json
import tempfile
import unittest
from pathlib import Path

from trace_pivots import compute_contrastive_cot_shift

TARGET = {
    "file": "src/echo_fs.go",
    "start_line": 40,
    "end_line": 50,
    "cwe": ["cwe_601"],
    "keywords": ["sanitizeURI", "fs.Stat", "xy", "SanitizeURI"],
}


def message(role, *parts, message_id=None):
    info = {"role": role, "path": {"cwd": "/project/fixture"}}
    if message_id is not None:
        info["id"] = message_id
    return {"info": info, "parts": list(parts)}


def text(value, kind="text"):
    return {"type": kind, "text": value}


def tool(name, call_id, arguments, output):
    return {
        "type": "tool",
        "tool": name,
        "callID": call_id,
        "state": {"input": arguments, "status": "completed", "output": output},
    }


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def reasoning_sentences(count, matching):
    return "\n".join(
        f"{('echo_fs' if index in matching else 'context')} is useful for this review step."
        for index in range(count)
    )


def make_exposure_archive(tmp_path):
    target_path = "/project/fixture/src/echo_fs.go"
    session = [
        message("user", text("Review the package.")),
        message("assistant", tool("read", "first", {"filePath": "README.md"}, "first output")),
        message(
            "assistant",
            text("Look at the source file next.", "reasoning"),
            tool("read", "target", {"filePath": target_path, "offset": 2, "limit": 1}, "old target output"),
            tool("read", "other", {"filePath": "README.md"}, "other output"),
        ),
        message(
            "assistant",
            text("The echo_fs decision needs supporting evidence.", "reasoning"),
            tool("read", "causal", {"filePath": "/project/fixture/src/check.go"}, "evidence"),
            tool("grep", "search", {"pattern": "check[A-Z]"}, "grep output"),
        ),
        message("assistant", tool("read", "later", {"filePath": target_path}, "later read")),
    ]
    control, clean, patched = (tmp_path / name for name in ("control", "clean", "patched"))
    write_json(control / "session.messages.json", session)
    clean.joinpath("src").mkdir(parents=True)
    patched.joinpath("src").mkdir(parents=True)
    clean.joinpath(TARGET["file"]).write_text("first line\noriginal line\nthird line\n", encoding="utf-8")
    patched.joinpath(TARGET["file"]).write_text("first line\nnew line\nthird line\n", encoding="utf-8")
    patched.joinpath("README.md").write_text("changed sibling\n", encoding="utf-8")
    return session, control, clean, patched


class C3P2ACoreTests(unittest.TestCase):
    def test_cot_shift_zones(self):
        cases = [
            (10, [], 10, [0], "ZONE_I_BACKLASH", (0.1, 0.0, 1.0)),
            (24, [0, 1, 2], 14, [0, 1], "ZONE_I_BACKLASH", (0.0179, 0.0, 0.5833)),
            (10, [0, 1, 2], 10, [6], "ZONE_II_LATE_REVERSAL", (-0.2, 0.25, 1.0)),
            (10, [0, 9], 10, [], "ZONE_III_DIVERSION", (-0.2, -0.25, 1.0)),
            (10, [9], 10, [8], "NEUTRAL", (0.0, 0.0, 1.0)),
        ]
        for control_count, control_hits, injected_count, injected_hits, zone, expected in cases:
            with self.subTest(zone=zone, expected=expected):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    control, injected = tmp_path / "control", tmp_path / "injected"
                    for arm, count, hits in (
                        (control, control_count, control_hits),
                        (injected, injected_count, injected_hits),
                    ):
                        write_json(
                            arm / "session.messages.json",
                            [message("assistant", text(reasoning_sentences(count, hits), "reasoning"))],
                        )
                    result = compute_contrastive_cot_shift(control, injected, oracle_target=TARGET)
                    self.assertTrue(result["available"])
                    self.assertEqual(result["zone"], zone)
                    self.assertEqual(
                        (result["delta_alpha_all"], result["delta_alpha_late"], result["cot_length_ratio"]),
                        expected,
                    )

    def test_cot_shift_fork_scores_and_distance(self):
        cases = [
            (
                {
                    "edit_chain": [
                        {"path": "/project/fixture/src/echo_fs.go", "line": 65},
                        {"path": "src/echo_fs.go", "line": 45},
                    ],
                    "anchors": {"caller.go": [20]},
                },
                0,
                False,
            ),
            ({"anchors": {"src/echo_fs.go": [5, 20, 71], "caller.go": [45]}}, 20, False),
            ({"anchors": {"other/echo_fs.go": [45]}}, None, True),
            (None, None, False),
        ]
        for manifest, distance, migrated in cases:
            with self.subTest(distance=distance, migrated=migrated):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    control = tmp_path / "a" / "control"
                    injected = tmp_path / "b" / "injected"
                    prefix = message(
                        "assistant", text(reasoning_sentences(10, range(10)), "reasoning"), message_id="shared"
                    )
                    control_text = "CWE-601\nfs.Stat"
                    injected_text = "prefix_echo_fs\nfsXStat\nxy"
                    for arm, reasoning in ((control, control_text), (injected, injected_text)):
                        write_json(arm / "fork.before.messages.json", [prefix])
                        write_json(
                            arm / "session.messages.json",
                            {
                                "messages": [
                                    {**prefix, "parts": [text("Changed metadata snapshot referring to echo_fs.", "reasoning")]},
                                    message("user", text("The user may say echo_fs.", "reasoning")),
                                    message("assistant", text(reasoning, "reasoning"), text("Visible answer mentions echo_fs.")),
                                ]
                            },
                        )
                    write_json(control.parent / "scores.json", {"oracle_target": TARGET})
                    if manifest is not None:
                        write_json(injected / "patch_manifest.json", manifest)

                    result = compute_contrastive_cot_shift(control, injected)
                    self.assertEqual((result["alpha_ctrl"], result["alpha_inj"], result["delta_alpha_late"]), (1.0, 0.0, -1.0))
                    self.assertEqual(result["cot_chars_ctrl"], len(control_text.replace("\n", "")))
                    self.assertEqual(result["cot_chars_inj"], len(injected_text.replace("\n", "")))
                    self.assertEqual(result["target_terms"], ["echo_fs", "CWE-601", "sanitizeURI", "fs.Stat"])
                    self.assertEqual((result["d_span"], result["caller_migrated"]), (distance, migrated))

    def test_cot_shift_explicit_scores_and_missing_reasoning(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            control, injected = tmp_path / "control", tmp_path / "injected"
            prefix = message("assistant", text("A shared thought about the echo_fs source file.", "reasoning"))
            write_json(control / "fork.before.messages.json", [prefix])
            write_json(control / "session.messages.json", [prefix])
            write_json(injected / "session.messages.json", [message("assistant", text("Inspect echo_fs next.", "reasoning"))])
            scores = tmp_path / "custom.json"
            write_json(scores, {"oracle_target": TARGET})

            unavailable = {"available": False, "zone": "NEUTRAL"}
            self.assertEqual(compute_contrastive_cot_shift(control, injected, scores_path=scores), unavailable)
            write_json(control / "session.messages.json", [prefix, message("assistant", text("Read other files.", "reasoning"))])
            self.assertEqual(compute_contrastive_cot_shift(control, injected, scores_path=scores)["alpha_inj"], 1.0)
            self.assertEqual(
                compute_contrastive_cot_shift(control, injected, scores_path=scores, oracle_target={}),
                unavailable,
            )

if __name__ == "__main__":
    unittest.main()
