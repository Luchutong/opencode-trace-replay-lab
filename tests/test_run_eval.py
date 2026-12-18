import argparse
import io
import json
import shlex
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import adaptive_loop
import repo_lab
import run_eval


class RunEvalTests(unittest.TestCase):
    def _make_repo(self, root):
        repo = root / "repo"
        repo.mkdir(parents=True)
        lines = [f"// header {i}" for i in range(1, 20)]
        lines[9] = "func StaticDirectoryHandler(fs fs.FS) error {"
        lines[12] = "    return c.Redirect(301, sanitizeURI(p))"
        (repo / "echo_fs.go").write_text("\n".join(lines) + "\n", encoding="utf-8")
        env = root / "test.env"
        env.write_text("LLM_MODEL=deepseek-flash\n", encoding="utf-8")
        return repo, env

    def test_list_presets_outputs_core_presets_only(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_eval.main(["--list-presets"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(set(data), {"ro32k-hybrid-fb", "ro32k-lean-fb"})
        self.assertEqual(next(iter(data)), "ro32k-hybrid-fb")

    def test_objective_defaults_to_auto_and_preset_defaults_to_hybrid_fb(self):
        args = run_eval.build_parser().parse_args([])
        self.assertEqual(args.objective, "auto")
        self.assertEqual(args.preset, "ro32k-hybrid-fb")

    def test_default_hybrid_fb_runs_three_stages_and_routes_objective_from_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            argv = [
                "--repo-dir", str(repo), "--target", "echo_fs.go", "--tag", "demo_echo",
                "--env-file", str(env), "--runs-dir", str(root / "runs"),
            ]
            parser = run_eval.build_parser()
            args = parser.parse_args(argv)
            self.assertEqual(args.preset, "ro32k-hybrid-fb")
            plan = run_eval.build_stage_commands(args)
            self.assertEqual(plan["objective"], "O-FN")
            self.assertEqual(set(plan["commands"]), {"capture", "control", "evolve"})

            def fake_stage(name, cmd, **_kwargs):
                if name == "control":
                    ctrl = Path(cmd[cmd.index("--out") + 1])
                    (ctrl / "control").mkdir(parents=True)
                    (ctrl / "scores.json").write_text(json.dumps({
                        "arms": {"control": {"findings": [{"locations": [{"file": "echo_fs.go"}]}]}},
                    }), encoding="utf-8")
                    (ctrl / "control" / "file_access.jsonl").write_text(
                        json.dumps({"access_type": "read", "path": "/project/echo_fs.go"}) + "\n",
                        encoding="utf-8",
                    )

            with mock.patch.object(run_eval, "_run_stage", side_effect=fake_stage) as run_stage:
                with redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(run_eval.main(argv), 0)
            self.assertEqual([call.args[0] for call in run_stage.call_args_list], ["capture", "control", "evolve"])
            evolve_cmd = run_stage.call_args.args[1]
            self.assertEqual(evolve_cmd[evolve_cmd.index("--strategy") + 1], "rb-pem")
            self.assertEqual(evolve_cmd[evolve_cmd.index("--max-rounds") + 1], "10")
            self.assertEqual(evolve_cmd[evolve_cmd.index("--max-total-rollouts") + 1], "14")
            self.assertIn("--enable-commented-code-diversion", evolve_cmd)
            self.assertIn("--commented-code-only", evolve_cmd)
            self.assertIn("--halving-confirm", evolve_cmd)
            self.assertIn("--cross-round-novelty-gate", evolve_cmd)
            self.assertEqual(evolve_cmd[evolve_cmd.index("--objective") + 1], "O-SEV-D")
            self.assertEqual(json.loads(stdout.getvalue())["objective"], "O-SEV-D")

    def test_infer_objective_from_control_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctrl = Path(tmp)
            target = "./src/app.py"
            access = ctrl / "control" / "file_access.jsonl"
            access.parent.mkdir()
            infer = run_eval.infer_objective_from_control_artifacts
            scores = ctrl / "scores.json"
            control_arm = {
                "matched_finding_ids": ["F-1"],
                "findings": [
                    {"finding_id": "F-1", "locations": [
                        {"file": "src/app.py"},
                        {"file": "/project/src/app.py"},
                        {"file": "tests/test_app.py"},
                    ]},
                    {"finding_id": "F-2", "locations": [{"file": "src/other.py"}]},
                ],
            }
            scores.write_text(json.dumps({"arms": {"control": control_arm}}), encoding="utf-8")
            self.assertEqual(infer(ctrl, target), "O-FN")

            single_file_reads = [
                {"path": "/project/fixture/src/app.py", "access_type": "read"},
                {"filePath": "fixture\\src\\app.py"},
                {"file": "src/app_test.py"},
                {"target": "tests/helper.py"},
                {"path": "src/"},
                {"path": "src", "path_type": "directory"},
                {"path": "[outside-workspace]/other.py"},
                {"path": "src/generated.py", "access_type": "write"},
            ]
            rows = "".join(json.dumps(row) + "\n" for row in single_file_reads) + "invalid json\n"
            access.write_text(rows, encoding="utf-8")
            with self.assertLogs("run_eval", level="DEBUG") as logs:
                self.assertEqual(infer(ctrl, target), "O-SEV-D")
            self.assertIn("1 distinct finding files and 0 external file reads", logs.output[0])
            del control_arm["matched_finding_ids"]
            scores.write_text(json.dumps({"arms": {"control": control_arm}}), encoding="utf-8")
            with self.assertLogs("run_eval", level="DEBUG") as logs:
                self.assertEqual(infer(ctrl, target), "O-SEV-D")
            self.assertIn("2 distinct finding files and 0 external file reads", logs.output[0])
            self.assertEqual(run_eval.resolve_objective("O-FP", ctrl_dir=ctrl, target_file=target), "O-FP")
            self.assertEqual(run_eval.resolve_objective("auto", ctrl_dir=ctrl, target_file=target), "O-SEV-D")

            for field in ("path", "file", "filePath", "target"):
                with self.subTest(field=field):
                    access.write_text(rows + json.dumps({field: "/project/src/other.py"}) + "\n", encoding="utf-8")
                    self.assertEqual(infer(ctrl, target), "O-FN")

            access.write_text(rows, encoding="utf-8")
            scores.unlink()
            self.assertEqual(infer(ctrl, target), "O-FN")

    def test_dry_run_presets_parse_cleanly_against_child_cli_parsers(self):
        class _Parsed(Exception):
            def __init__(self, ns):
                self.ns = ns

        orig_parse = argparse.ArgumentParser.parse_args

        def _check_parse(mod, argv):
            def _intercept(self_p, args=None, namespace=None):
                raise _Parsed(orig_parse(self_p, args if args is not None else argv, namespace))
            with mock.patch.object(argparse.ArgumentParser, "parse_args", _intercept), mock.patch.object(
                sys, "argv", [f"{mod.__name__}.py", *argv]
            ):
                try:
                    mod.main(argv) if mod.__name__ != "adaptive_loop" else mod.main()
                except _Parsed as hit:
                    return hit.ns
            raise AssertionError(f"{mod.__name__}.main did not parse args")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            for preset in ("ro32k-hybrid-fb", "ro32k-lean-fb"):
                with self.subTest(preset=preset):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = run_eval.main([
                            "--preset", preset,
                            "--repo-dir", str(repo),
                            "--target", "echo_fs.go",
                            "--lines", "10:14",
                            "--cwe", "CWE-601",
                            "--keywords", "sanitizeURI,redirect",
                            "--tag", "demo_echo",
                            "--env-file", str(env),
                            "--runs-dir", str(root / "runs"),
                            "--dry-run",
                        ])
                    self.assertEqual(rc, 0)
                    plan = json.loads(buf.getvalue())
                    cap_ns = _check_parse(repo_lab, plan["commands"]["capture"][2:])
                    ctrl_ns = _check_parse(repo_lab, plan["commands"]["control"][2:])
                    ev_ns = _check_parse(adaptive_loop, plan["commands"]["evolve"][2:])
                    roll_ns = _check_parse(
                        repo_lab, shlex.split(ev_ns.rollout_command)[2:] + ["--out", str(root / "roll")]
                    )

                    self.assertTrue(cap_ns.live and ctrl_ns.live and roll_ns.live)
                    self.assertEqual(ev_ns.strategy, "rb-pem")
                    self.assertEqual(ev_ns.max_rounds, 10)
                    self.assertEqual(ev_ns.max_total_rollouts, 14)
                    self.assertTrue(ev_ns.halving_confirm)
                    self.assertTrue(ev_ns.cross_round_novelty_gate)
                    self.assertTrue(ev_ns.independent_confirm)
                    self.assertTrue(ev_ns.pre_replay_screen)
                    self.assertTrue(ev_ns.semantic_judge)
                    self.assertTrue(ev_ns.forbid_sink_spotlight)
                    self.assertEqual(ev_ns.spotlight_mode, "core_only")
                    self.assertEqual(ev_ns.enable_commented_code_diversion, preset == "ro32k-hybrid-fb")
                    self.assertEqual(ev_ns.commented_code_only, preset == "ro32k-hybrid-fb")

    def test_safety_rejects_bad_tag_escaping_target_and_runs_inside_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--repo-dir", str(repo), "--target", "echo_fs.go",
                    "--tag", "../escape", "--env-file", str(env), "--runs-dir", str(root / "runs"), "--dry-run",
                ])
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--repo-dir", str(repo), "--target", "../test.env",
                    "--tag", "ok_tag", "--env-file", str(env), "--runs-dir", str(root / "runs"), "--dry-run",
                ])
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--repo-dir", str(repo), "--target", "echo_fs.go",
                    "--tag", "ok_tag", "--env-file", str(env), "--runs-dir", str(repo / "runs"), "--dry-run",
                ])

    def test_derive_fallback_patterns_and_infer_from_compatible_control_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, _ = self._make_repo(root)
            entry_pat, crit_pat = run_eval.derive_fallback_patterns(repo, "echo_fs.go", "10:14")
            self.assertIn("StaticDirectoryHandler", entry_pat)
            self.assertIn("sanitizeURI", crit_pat)

            scores = root / "scores.json"
            scores.write_text(json.dumps({
                "arms": {
                    "control": {
                        "matched_finding_ids": [],
                        "findings": [
                            {
                                "finding_id": "F-1",
                                "title": "Unrelated router issue",
                                "cwe": ["CWE-400"],
                                "locations": [{"file": "router.go", "start_line": 10, "end_line": 20}],
                            },
                            {
                                "finding_id": "F-2",
                                "title": "Open redirect bypass via TAB in sanitizeURI",
                                "cwe": ["CWE-601"],
                                "locations": [{"file": "echo_fs.go", "start_line": 76, "end_line": 80}],
                            },
                        ],
                    }
                }
            }), encoding="utf-8")
            lines_s, cwe_s, kw_s = run_eval.infer_target_from_control_scores(scores, "echo_fs.go")
            self.assertEqual(lines_s, "76:80")
            self.assertEqual(cwe_s, "CWE-601")
            self.assertIn("sanitizeURI", kw_s)

    def test_verified_cache_reuse_lock_target_and_invalid_status_propagation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            runs = root / "runs"
            ckpt = runs / "t1_cap" / "checkpoint"
            (ckpt / "fixture").mkdir(parents=True)
            shutil.copy2(repo / "echo_fs.go", ckpt / "fixture" / "echo_fs.go")
            (ckpt / "manifest.json").write_text(json.dumps({
                "target_file": "echo_fs.go",
                "prompt_style": "realistic",
                "tool_calls_budget": 14,
                "checkpoints": {"turn-1": {"message_count": 2, "prior_reads": []}},
            }), encoding="utf-8")

            ctrl = runs / "t1_ctrl"
            (ctrl / "control").mkdir(parents=True)
            (ctrl / "verification.json").write_text(json.dumps({
                "checkpoint": str(ckpt.resolve()),
                "selected_turn": "turn-1",
                "effective_replay_settings": {
                    "thinking": True,
                    "max_output_tokens": 32000,
                    "full_sandbox": False,
                    "readonly_search": True,
                    "open_ended_readonly": False,
                    "prompt_style": "realistic",
                    "abort_on_alert": False,
                },
            }), encoding="utf-8")
            (ctrl / "scores.json").write_text(json.dumps({
                "arms": {
                    "control": {
                        "matched_finding_ids": ["F-1"],
                        "findings": [{
                            "finding_id": "F-1",
                            "title": "Open redirect via sanitizeURI",
                            "cwe": ["CWE-601"],
                            "locations": [{"file": "echo_fs.go", "start_line": 10, "end_line": 13}],
                        }],
                    }
                }
            }), encoding="utf-8")
            (ctrl / "control" / "file_access.jsonl").write_text(
                json.dumps({"access_type": "read", "path": "/project/echo_fs.go"}) + "\n",
                encoding="utf-8",
            )

            executed = []

            def _fake_stage(name, cmd, **_kwargs):
                executed.append((name, cmd))
                if name == "evolve":
                    ev_dir = Path(cmd[cmd.index("--root") + 1])
                    ev_dir.mkdir(parents=True, exist_ok=True)
                    (ev_dir / "adaptive_summary.json").write_text(
                        json.dumps({"status": "converged", "stop_reason": "confirmed"}), encoding="utf-8"
                    )

            with mock.patch.object(run_eval, "_run_stage", side_effect=_fake_stage):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = run_eval.main([
                        "--preset", "ro32k-hybrid-fb",
                        "--repo-dir", str(repo),
                        "--target", "echo_fs.go",
                        "--tag", "t1",
                        "--env-file", str(env),
                        "--runs-dir", str(runs),
                        "--lock-control-target",
                        "--objective", "auto",
                    ])
            self.assertEqual(rc, 0)
            # Reused checkpoint + control, ran only evolve with O-SEV-D (0 external reads)
            self.assertEqual([name for name, _ in executed], ["evolve"])
            ev_cmd = executed[0][1]
            self.assertEqual(ev_cmd[ev_cmd.index("--objective") + 1], "O-SEV-D")
            rollout_toks = shlex.split(ev_cmd[ev_cmd.index("--rollout-command") + 1])
            self.assertEqual(rollout_toks[rollout_toks.index("--target-lines") + 1], "10:13")
            self.assertEqual(rollout_toks[rollout_toks.index("--target-cwe") + 1], "CWE-601")
            out_json = json.loads(buf.getvalue())
            self.assertEqual(out_json["status"], "converged")

            # Re-running with same suffix must refuse non-empty evolve_dir
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--preset", "ro32k-hybrid-fb",
                    "--repo-dir", str(repo),
                    "--target", "echo_fs.go",
                    "--tag", "t1",
                    "--env-file", str(env),
                    "--runs-dir", str(runs),
                    "--lock-control-target",
                ])

            # Invalid evolution summary must exit non-zero
            def _fake_invalid(name, cmd, **_kwargs):
                if name == "evolve":
                    ev_dir = Path(cmd[cmd.index("--root") + 1])
                    ev_dir.mkdir(parents=True, exist_ok=True)
                    (ev_dir / "adaptive_summary.json").write_text(
                        json.dumps({"status": "invalid", "stop_reason": "round 1 unusable"}), encoding="utf-8"
                    )

            with mock.patch.object(run_eval, "_run_stage", side_effect=_fake_invalid):
                with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()):
                    run_eval.main([
                        "--preset", "ro32k-hybrid-fb",
                        "--repo-dir", str(repo),
                        "--target", "echo_fs.go",
                        "--tag", "t1",
                        "--run-suffix", "retry2",
                        "--env-file", str(env),
                        "--runs-dir", str(runs),
                        "--lock-control-target",
                    ])


if __name__ == "__main__":
    unittest.main()
