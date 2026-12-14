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
        self.assertEqual(set(data), {"ro32k-fullstack", "ro32k-fast", "open-ended"})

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
            for preset in ("ro32k-fullstack", "ro32k-fast", "open-ended"):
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
                    if preset == "ro32k-fast":
                        self.assertEqual(ev_ns.suffix_gate, 2)
                    if preset == "open-ended":
                        self.assertTrue(cap_ns.open_ended_readonly)
                        self.assertEqual(cap_ns.steps, 80)
                        self.assertEqual(abl_ns.max_tokens, 64000)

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
