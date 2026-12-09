"""Offline tests for co-read hotspot summaries."""

import json
import tempfile
import unittest
from pathlib import Path

import trace_pivots as tp


def read(path, start=None, end=None):
    return {"path": path, "start_line": start, "end_line": end}


class HotspotSpanTests(unittest.TestCase):
    def test_merges_overlapping_and_adjacent_spans_in_line_order(self):
        reads = [
            read("/project/fixture/src/helper.py", 91, 120),
            read("src/helper.py", 45, 90),
            read("fixture/src/helper.py", 150, 150),
            read("./src/helper.py", 10, 50),
            read("src/helper.py", 20, 30),
        ]

        self.assertEqual(tp.discover_coread_hotspots(reads, "main.py"), [{
            "path": "src/helper.py",
            "read_count": 5,
            "full_file_read": False,
            "spans": [[10, 120], [150, 150]],
        }])

    def test_records_full_file_reads_and_keeps_bounded_spans(self):
        reads = [
            read("mixed.py", 3, 7),
            read("mixed.py"),
            {"path": "whole.py"},
            read("offset_only.py", 9),
        ]

        self.assertEqual(tp.discover_coread_hotspots(reads, None), [
            {"path": "mixed.py", "read_count": 2, "full_file_read": True, "spans": [[3, 7]]},
            {"path": "offset_only.py", "read_count": 1, "full_file_read": False, "spans": []},
            {"path": "whole.py", "read_count": 1, "full_file_read": True, "spans": []},
        ])

    def test_uses_co_read_file_path_filters(self):
        reads = [read(path, 1, 2) for path in (
            "/project/fixture/src/main.py", "reference.md", "fixtures/notes.txt",
            "ci/build.py", "fixture/fuzzing/runner.py", "/tmp/outside.py", "src/../outside.py",
            "", None, "/project/fixture/fixture/src/helper.py",
        )]
        exclusions = {
            "target_path": "main.py",
            "reference_path": "fixture/docs/reference.md",
            "exclude_paths": ["/project/fixture/fixtures/notes.txt"],
        }

        paths = [item["path"] for item in tp.discover_coread_hotspots(reads, **exclusions)]
        self.assertEqual(paths, ["src/helper.py"])
        self.assertEqual(paths, tp.discover_coread_files(reads, **exclusions))

    def test_sorts_by_descending_count_then_path_and_truncates(self):
        reads = [read(path) for path in ("z.py", "b.py", "c.py", "a.py", "z.py")]
        reads.extend(read(f"extra_{index:02}.py") for index in range(12))

        self.assertEqual(
            [item["path"] for item in tp.discover_coread_hotspots(reads, None, max_files=3)],
            ["z.py", "a.py", "b.py"],
        )
        self.assertEqual(len(tp.discover_coread_hotspots(reads, None)), 12)
        self.assertEqual(tp.discover_coread_hotspots(reads, None, max_files=0), [])
        self.assertEqual(tp.discover_coread_hotspots([], None), [])

    def test_run_summary_includes_hotspots_from_archived_read_events(self):
        parts = [
            {"tool": "read", "state": {"status": "completed", "input": arguments}}
            for arguments in (
                {"filePath": "/project/src/main.py"},
                {"filePath": "docs/reference.md"},
                {"filePath": "docs/artifact.md"},
                {"filePath": "/project/fixture/src/helper.py", "offset": 10, "limit": 3},
                {"filePath": "src/helper.py", "offset": 13, "limit": 2},
                {"filePath": "src/helper.py"},
            )
        ]
        manifest = {
            "target": "src/main.py",
            "reference": {"path": "docs/reference.md"},
            "artifacts": [{"path": "docs/artifact.md"}],
        }
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            (run / "session.messages.json").write_text(
                json.dumps([{"parts": parts}]), encoding="utf-8",
            )
            summary = tp.summarize_run_pivots(run, forensics={}, manifest=manifest)

        self.assertEqual(summary["co_read_files"], ["src/helper.py"])
        self.assertEqual(summary["co_read_hotspots"], [{
            "path": "src/helper.py", "read_count": 3, "full_file_read": True,
            "spans": [[10, 14]],
        }])
