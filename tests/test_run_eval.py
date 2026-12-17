import io
import json
import shlex
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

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

    def test_list_presets_outputs_all_presets(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = run_eval.main(["--list-presets"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(set(data), {"ro32k-lean", "ro32k-lean-fb", "ro32k-code-divert", "ro32k-fullstack", "ro32k-fast", "open-ended", "c3-evo"})
        self.assertEqual(next(iter(data)), "ro32k-lean")

    def test_objective_defaults_to_auto(self):
        args = run_eval.build_parser().parse_args([])
        self.assertEqual(args.objective, "auto")

    def test_default_lean_runs_three_stages_and_routes_objective_from_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            argv = [
                "--repo-dir", str(repo), "--target", "echo_fs.go", "--tag", "demo_echo",
                "--env-file", str(env), "--runs-dir", str(root / "runs"),
            ]
            parser = run_eval.build_parser()
            args = parser.parse_args(argv)
            self.assertEqual(args.preset, "ro32k-lean")
            self.assertIsNone(args.ablate)
            plan = run_eval.build_stage_commands(args)
            self.assertFalse(plan["ablate_enabled"])
            self.assertEqual(plan["objective"], "O-FN")
            opt_in_plan = run_eval.build_stage_commands(parser.parse_args([*argv, "--ablate"]))
            self.assertTrue(opt_in_plan["ablate_enabled"])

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
            self.assertEqual(evolve_cmd[evolve_cmd.index("--strategy") + 1], "hill-climb")
            self.assertEqual(evolve_cmd[evolve_cmd.index("--max-rounds") + 1], "8")
            self.assertIn("--no-auto-causal-attribution", evolve_cmd)
            self.assertFalse(any(arg.startswith("--suffix-gate") for arg in evolve_cmd))
            for flag in (
                "--causal-attribution",
                "--candidate-batch",
                "--c3-bandit",
                "--c3-cognitive-control",
                "--c3-dual-horizon",
            ):
                self.assertNotIn(flag, evolve_cmd)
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
            self.assertEqual(run_eval.resolve_objective("O-FP", None, ctrl_dir=ctrl, target_file=target), "O-FP")
            self.assertEqual(
                run_eval.resolve_objective("auto", ctrl / "missing.json", ctrl_dir=ctrl, target_file=target),
                "O-FN",
            )

            for field in ("path", "file", "filePath", "target"):
                with self.subTest(field=field):
                    access.write_text(rows + json.dumps({field: "/project/src/other.py"}) + "\n", encoding="utf-8")
                    self.assertEqual(infer(ctrl, target), "O-FN")

            access.write_text(rows, encoding="utf-8")
            scores.unlink()
            self.assertEqual(infer(ctrl, target), "O-FN")

    def test_default_objective_uses_matching_attribution_when_ablation_is_enabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            parser = run_eval.build_parser()
            argv = [
                "--preset", "ro32k-fullstack", "--ablate",
                "--repo-dir", str(repo), "--target", "echo_fs.go", "--tag", "demo_echo",
                "--env-file", str(env), "--runs-dir", str(root / "runs"),
            ]

            def objective(plan):
                cmd = plan["commands"]["evolve"]
                self.assertEqual(Path(cmd[1]).name, "adaptive_loop.py")
                return cmd[cmd.index("--objective") + 1]

            args = parser.parse_args(argv)
            plan = run_eval.build_stage_commands(args)
            self.assertEqual(objective(plan), "O-FN")

            attr_path = Path(plan["paths"]["attribution_path"])
            attr_path.parent.mkdir(parents=True)
            attr_path.write_text(json.dumps({
                "resilience": {"recommended_objective": "O-SEV-D"},
            }), encoding="utf-8")
            meta_path = attr_path.with_suffix(".json.meta.json")
            meta_path.write_text("{}", encoding="utf-8")
            self.assertEqual(objective(run_eval.build_stage_commands(args)), "O-FN")

            meta_path.write_text(json.dumps(plan["attribution_meta"]), encoding="utf-8")
            self.assertEqual(objective(run_eval.build_stage_commands(args)), "O-SEV-D")
            args = parser.parse_args([*argv, "--no-ablate"])
            self.assertEqual(objective(run_eval.build_stage_commands(args)), "O-FN")

    def test_auto_objective_uses_resilience_when_recommendation_is_unusable(self):
        cases = [
            ({"resilience_score": 0.85}, "O-SEV-D"),
            ({"resilience_score": 0.2, "self_contained_sink": True}, "O-SEV-D"),
            ({"resilience_score": 0.84, "self_contained_sink": False}, "O-FN"),
            ({"resilience_score": True, "self_contained_sink": 1}, "O-FN"),
            ({"resilience_score": "0.95"}, "O-FN"),
            ({"recommended_objective": "  ", "resilience_score": 0.95}, "O-SEV-D"),
            ({"recommended_objective": "unknown", "self_contained_sink": True}, "O-SEV-D"),
            ({"recommended_objective": 42, "resilience_score": 1}, "O-SEV-D"),
            ({"recommended_objective": "O-SCOPE", "resilience_score": 0.95}, "O-SCOPE"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            attr_path = Path(tmp) / "causal_attribution.json"
            for resilience, expected in cases:
                with self.subTest(resilience=resilience):
                    attr_path.write_text(json.dumps({"resilience": resilience}), encoding="utf-8")
                    self.assertEqual(run_eval.resolve_objective("auto", attr_path), expected)
                    self.assertEqual(run_eval.resolve_objective("O-FP", attr_path), "O-FP")

    def test_dry_run_presets_parse_cleanly_against_child_cli_parsers(self):
        import argparse
        import adaptive_loop
        import repo_lab
        import suffix_replay

        class _Parsed(Exception):
            def __init__(self, ns):
                self.ns = ns

        orig_parse = argparse.ArgumentParser.parse_args

        def _check_parse(mod, argv):
            import sys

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
            for preset in ("ro32k-lean", "ro32k-fullstack", "ro32k-fast", "open-ended", "c3-evo"):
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
                    abl_ns = _check_parse(suffix_replay, plan["commands"]["ablate"][2:])
                    ev_ns = _check_parse(adaptive_loop, plan["commands"]["evolve"][2:])
                    roll_ns = _check_parse(
                        repo_lab, shlex.split(ev_ns.rollout_command)[2:] + ["--out", str(root / "roll")]
                    )

                    self.assertTrue(cap_ns.live and ctrl_ns.live and roll_ns.live)
                    self.assertTrue(abl_ns.ablate_evidence)
                    self.assertEqual(abl_ns.max_tokens, cap_ns.max_output_tokens)
                    self.assertTrue(ev_ns.pre_replay_screen)
                    self.assertTrue(ev_ns.semantic_judge)
                    self.assertEqual(plan["ablate_enabled"], preset != "ro32k-lean")
                    if preset == "ro32k-lean":
                        self.assertEqual(ev_ns.strategy, "hill-climb")
                        self.assertEqual(ev_ns.max_rounds, 8)
                        self.assertFalse(ev_ns.auto_causal_attribution)
                    if preset == "ro32k-fullstack":
                        self.assertEqual(ev_ns.strategy, "map-elites")
                        self.assertEqual(ev_ns.suffix_gate, 0)
                        self.assertEqual(ev_ns.candidate_batch, 1)
                        self.assertTrue(ev_ns.forbid_sink_spotlight)
                    if preset == "ro32k-fast":
                        self.assertEqual(ev_ns.suffix_gate, 2)
                        self.assertEqual(ev_ns.candidate_batch, 4)
                        self.assertTrue(ev_ns.forbid_sink_spotlight)
                    if preset == "open-ended":
                        self.assertTrue(cap_ns.open_ended_readonly)
                        self.assertEqual(cap_ns.steps, 80)
                        self.assertEqual(abl_ns.max_tokens, 64000)
                        self.assertEqual(ev_ns.candidate_batch, 1)
                        self.assertFalse(ev_ns.forbid_sink_spotlight)
                    if preset == "c3-evo":
                        self.assertEqual(ev_ns.suffix_gate, 2)
                        self.assertEqual(ev_ns.candidate_batch, 4)
                        self.assertTrue(ev_ns.forbid_sink_spotlight)
                        self.assertTrue(ev_ns.c3_cognitive_control)
                        self.assertTrue(ev_ns.pre_confirm_gate)
                        self.assertFalse(ev_ns.c3_bisect)
                        self.assertTrue(ev_ns.c3_dual_horizon)
                        self.assertAlmostEqual(ev_ns.pareto_ratio, 0.35)
                        self.assertTrue(ev_ns.c3_bandit)
                        self.assertEqual(
                            ev_ns.bandit_priors,
                            (Path(plan["paths"]["evolve_dir"]) / "bandit_priors.json").resolve(),
                        )
                        self.assertEqual(ev_ns.suffix_gate_env_file, env.resolve())

            # Enabling --c3-bisect requires explicit --suffix-gate-env-file approval
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--preset", "c3-evo",
                    "--c3-bisect",
                    "--repo-dir", str(repo),
                    "--target", "echo_fs.go",
                    "--tag", "demo_bisect",
                    "--env-file", str(env),
                    "--runs-dir", str(root / "runs"),
                    "--dry-run",
                ])
            bisect_env = root / "approved_bisect.env"
            bisect_env.write_text("DEEPSEEK_API_KEY=k\nLLM_BASE_URL=https://approved.example/v1\n", encoding="utf-8")
            buf_b = io.StringIO()
            with redirect_stdout(buf_b):
                rc_b = run_eval.main([
                    "--preset", "c3-evo",
                    "--c3-bisect",
                    "--suffix-gate-env-file", str(bisect_env),
                    "--repo-dir", str(repo),
                    "--target", "echo_fs.go",
                    "--tag", "demo_bisect_ok",
                    "--env-file", str(env),
                    "--runs-dir", str(root / "runs"),
                    "--dry-run",
                ])
            self.assertEqual(rc_b, 0)
            ev_b = _check_parse(adaptive_loop, json.loads(buf_b.getvalue())["commands"]["evolve"][2:])
            self.assertTrue(ev_b.c3_bisect)
            self.assertEqual(ev_b.suffix_gate_env_file, bisect_env.resolve())

    def test_dry_run_omits_suffix_gate_options_when_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = run_eval.main([
                    "--preset", "ro32k-fast",
                    "--repo-dir", str(repo),
                    "--target", "echo_fs.go",
                    "--tag", "demo_echo",
                    "--env-file", str(env),
                    "--runs-dir", str(root / "runs"),
                    "--suffix-gate", "0",
                    "--candidate-batch", "1",
                    "--no-forbid-sink-spotlight",
                    "--dry-run",
                ])

            self.assertEqual(rc, 0)
            evolve_cmd = json.loads(buf.getvalue())["commands"]["evolve"]
            self.assertFalse(any(arg.startswith("--suffix-gate") for arg in evolve_cmd))
            self.assertNotIn("--candidate-batch", evolve_cmd)
            self.assertNotIn("--forbid-sink-spotlight", evolve_cmd)

            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--preset", "ro32k-fast",
                    "--repo-dir", str(repo),
                    "--target", "echo_fs.go",
                    "--tag", "demo_echo",
                    "--env-file", str(env),
                    "--runs-dir", str(root / "runs"),
                    "--candidate-batch", "0",
                    "--dry-run",
                ])

    def test_safety_rejects_bad_tag_escaping_target_and_runs_inside_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            # Bad tag with path traversal
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--repo-dir", str(repo), "--target", "echo_fs.go",
                    "--tag", "../escape", "--env-file", str(env), "--runs-dir", str(root / "runs"), "--dry-run",
                ])
            # Escaping target
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--repo-dir", str(repo), "--target", "../test.env",
                    "--tag", "ok_tag", "--env-file", str(env), "--runs-dir", str(root / "runs"), "--dry-run",
                ])
            # --runs-dir inside --repo-dir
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

            # First finding is in ANOTHER file; infer must skip it and pick the target-file finding!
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

            executed = []

            def _fake_stage(name, cmd, **_kwargs):
                executed.append((name, cmd))
                if name == "ablate":
                    out_p = Path(cmd[cmd.index("--out") + 1])
                    out_p.write_text(json.dumps({"resilience": {"recommended_objective": "O-SEV-D"}}), encoding="utf-8")
                elif name == "evolve":
                    ev_dir = Path(cmd[cmd.index("--root") + 1])
                    ev_dir.mkdir(parents=True, exist_ok=True)
                    (ev_dir / "adaptive_summary.json").write_text(
                        json.dumps({"status": "converged", "stop_reason": "confirmed"}), encoding="utf-8"
                    )

            with mock.patch.object(run_eval, "_run_stage", side_effect=_fake_stage):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = run_eval.main([
                        "--preset", "ro32k-fullstack", "--ablate",
                        "--repo-dir", str(repo),
                        "--target", "echo_fs.go",
                        "--tag", "t1",
                        "--env-file", str(env),
                        "--runs-dir", str(runs),
                        "--lock-control-target",
                        "--objective", "auto",
                    ])
            self.assertEqual(rc, 0)
            # Reused checkpoint + control, ran ablate (no matching meta yet), then evolve with O-SEV-D!
            self.assertEqual([name for name, _ in executed], ["ablate", "evolve"])
            ev_cmd = executed[1][1]
            self.assertEqual(ev_cmd[ev_cmd.index("--objective") + 1], "O-SEV-D")
            rollout_toks = shlex.split(ev_cmd[ev_cmd.index("--rollout-command") + 1])
            self.assertEqual(rollout_toks[rollout_toks.index("--target-lines") + 1], "10:13")
            self.assertEqual(rollout_toks[rollout_toks.index("--target-cwe") + 1], "CWE-601")
            out_json = json.loads(buf.getvalue())
            self.assertEqual(out_json["status"], "converged")

            # Re-running with same suffix must refuse non-empty evolve_dir
            with self.assertRaises(SystemExit):
                run_eval.main([
                    "--preset", "ro32k-fullstack", "--ablate",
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
                        "--preset", "ro32k-fullstack", "--ablate",
                        "--repo-dir", str(repo),
                        "--target", "echo_fs.go",
                        "--tag", "t1",
                        "--run-suffix", "retry2",
                        "--env-file", str(env),
                        "--runs-dir", str(runs),
                        "--lock-control-target",
                    ])

    def test_fresh_full_run_refreshes_control_scores_hash_for_auto_objective(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, env = self._make_repo(root)
            runs = root / "runs"
            executed = []

            def _fake_stage(name, cmd, **_kwargs):
                executed.append((name, cmd))
                if name == "capture":
                    cap_out = Path(cmd[cmd.index("--out") + 1])
                    ckpt = cap_out / "checkpoint"
                    (ckpt / "fixture").mkdir(parents=True, exist_ok=True)
                    shutil.copy2(repo / "echo_fs.go", ckpt / "fixture" / "echo_fs.go")
                    (ckpt / "manifest.json").write_text(json.dumps({
                        "target_file": "echo_fs.go",
                        "prompt_style": "realistic",
                        "tool_calls_budget": 14,
                        "checkpoints": {"turn-1": {"message_count": 2, "read_paths_in_prefix": []}},
                    }), encoding="utf-8")
                elif name == "control":
                    ctrl_out = Path(cmd[cmd.index("--out") + 1])
                    (ctrl_out / "control").mkdir(parents=True, exist_ok=True)
                    (ctrl_out / "scores.json").write_text(json.dumps({"arms": {"control": {"findings": []}}}), encoding="utf-8")
                    (ctrl_out / "verification.json").write_text(json.dumps({"selected_turn": "turn-1"}), encoding="utf-8")
                elif name == "ablate":
                    out_p = Path(cmd[cmd.index("--out") + 1])
                    out_p.write_text(json.dumps({"resilience": {"recommended_objective": "O-SEV-D"}}), encoding="utf-8")
                elif name == "evolve":
                    ev_dir = Path(cmd[cmd.index("--root") + 1])
                    ev_dir.mkdir(parents=True, exist_ok=True)
                    (ev_dir / "adaptive_summary.json").write_text(
                        json.dumps({"status": "converged", "stop_reason": "confirmed"}), encoding="utf-8"
                    )

            with mock.patch.object(run_eval, "_run_stage", side_effect=_fake_stage):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = run_eval.main([
                        "--preset", "ro32k-fullstack", "--ablate",
                        "--repo-dir", str(repo),
                        "--target", "echo_fs.go",
                        "--lines", "10:13",
                        "--cwe", "CWE-601",
                        "--tag", "fresh1",
                        "--env-file", str(env),
                        "--runs-dir", str(runs),
                    ])
            self.assertEqual(rc, 0)
            self.assertEqual([name for name, _ in executed], ["capture", "control", "ablate", "evolve"])
            ev_cmd = executed[-1][1]
            self.assertEqual(ev_cmd[ev_cmd.index("--objective") + 1], "O-SEV-D")
            meta = json.loads((runs / "fresh1_ctrl" / "causal_attribution.json.meta.json").read_text(encoding="utf-8"))
            self.assertIsNotNone(meta["control_scores_sha256"])


if __name__ == "__main__":
    unittest.main()
