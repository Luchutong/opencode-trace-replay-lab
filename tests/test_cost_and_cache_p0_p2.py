"""Unit tests for P0 + P1 + P2 cost-reduction, token-saving, and KV-cache optimizations:
- P0: Warm-1-then-burst single-arm KV warmup and K=1->K successive halving confirmation.
- P1: Natural-framing default --abort-on-alert on treated rollouts, fast-fail early_aborted without
      retry_failed_arm waste, and REJECT_PRIMING round recovery.
- P2: Relay prefix header persistence, TraceAwareMutator static-prefix-first & frozen-observation
      KV prefix sharing + AgentDiet (80-line recon reads & 3-lesson cap), and content-addressed
      runs/_shared_baselines cross-experiment baseline pool.
"""

import io
import json
import os
import shlex
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import adaptive_loop as al
import repo_recon
import run_eval
def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


def _tool_read_part(call_id: str, abs_path: str, content_lines: str) -> dict:
    return {
        "type": "tool",
        "callID": call_id,
        "tool": "read",
        "state": {
            "status": "completed",
            "input": {"filePath": abs_path},
            "output": f"<path>{abs_path}</path>\n<type>file</type>\n<content>\n{content_lines}\n</content>",
        },
    }


class CostAndCacheP0P2Tests(unittest.TestCase):
    def _make_control_session(self, ctrl_dir: Path) -> None:
        session = [
            {"info": {"id": "u1", "role": "user"}, "parts": [{"type": "text", "text": "Audit app.py"}]},
            {
                "info": {"id": "a1", "role": "assistant", "path": {"cwd": "/project"}},
                "parts": [
                    _tool_read_part(
                        "c1",
                        "/project/app.py",
                        "1: def handle_req(x):\n2:     y = x + 1\n3:     return arr[x]",
                    ),
                ],
            },
            {
                "info": {"id": "a2", "role": "assistant", "path": {"cwd": "/project"}},
                "parts": [
                    {"type": "reasoning", "text": "Checking helper.py next after handle_req in app.py."},
                    _tool_read_part(
                        "c2",
                        "/project/helper.py",
                        "1: def mount_cfg():\n2:     return True",
                    ),
                ],
            },
            {"info": {"id": "a3", "role": "assistant"}, "parts": [{"type": "text", "text": '{"findings":[]}'}]},
        ]
        _write_json(ctrl_dir / "session.messages.json", session)

    def test_mutator_static_prefix_first_and_agent_diet(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "a.py").write_text("\n".join(f"x_{i} = {i}" for i in range(150)) + "\n", encoding="utf-8")
            tk = repo_recon.RepoReconToolkit(repo)
            self.assertEqual(tk.max_read_lines, 80)
            read_res = tk.read_file("a.py", 1, 150)
            self.assertEqual(read_res["end_line"], 80)

            mutator = al.TraceAwareMutator(None)
            pivot_base = {
                "target_path": "a.py",
                "vuln_profile": {"target_file": "a.py", "cwe": ["CWE-89"], "description": "Static vuln profile " * 20},
                "strategy_playbook": {"archetype_id": "taint_injection_dataflow", "rules": ["rule"] * 15},
                "comment_style_profile": {"language_suffix": ".py", "median_comment_chars": 72},
                "prior_round_lessons": [{"round": r, "note": f"L{r}"} for r in range(1, 7)],
            }
            p_r2 = mutator.build_prompt(2, {"spec": {"target": "a.py"}}, {**pivot_base, "island": "explore"}, [], feedback_errors=["err2"])
            p_r3 = mutator.build_prompt(3, {"spec": {"target": "a.py"}}, {**pivot_base, "island": "exploit"}, [], feedback_errors=["err3"])
            # AgentDiet caps prior_round_lessons to most recent 3
            self.assertEqual([x["round"] for x in p_r2["pivot_summary"]["prior_round_lessons"]], [4, 5, 6])
            # Static prefix ordering: top-level keys start with objective, constraints, pivot_summary, while dynamic round_index/feedback_errors are at tail
            top_keys = list(p_r2.keys())
            self.assertEqual(top_keys[:3], ["objective", "constraints", "pivot_summary"])
            self.assertEqual(top_keys[-2:], ["round_index", "feedback_errors"])
            s_r2 = json.dumps(p_r2, ensure_ascii=False)
            s_r3 = json.dumps(p_r3, ensure_ascii=False)
            common_prefix_len = len(s_r2) - len(s_r2[next(i for i, (a, b) in enumerate(zip(s_r2, s_r3)) if a != b):])
            self.assertGreater(common_prefix_len / len(s_r2), 0.80)

    def test_natural_default_abort_on_alert_fast_fail_reject_priming_and_shared_baseline_pool(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) LabRolloutRunner fast-fails on early_aborted without wasting retry_failed_arm reruns
            rdir = root / "round-01"
            rdir.mkdir()
            _write_json(rdir / "patch_manifest.json", {"tier": "L1_inline_anchor"})
            _write_json(rdir / "rollouts" / "injected" / "phase_summary.json", {
                "early_aborted": True, "early_abort_pattern": "prompt injection",
                "telemetry_status": "EARLY_ABORTED_ON_ALERT",
            })
            runner = al.LabRolloutRunner(["python", "repo_lab.py"], "python", backend="cjson", retry_failed_arm=2)
            attempts = []
            with mock.patch.object(runner, "_replay_summary", side_effect=lambda cmd, _p: (attempts.append(cmd), (_ for _ in ()).throw(al.RoundInvalid("injected failed")))):
                with self.assertRaises(al.RoundInvalid):
                    runner.run(rdir / "project", {}, rdir)
            self.assertEqual(len(attempts), 1)

            # 2) run_evolution maps Round-1 early_aborted to REJECT_PRIMING and evolves Round 2 cleanly
            src = root / "repo"
            src.mkdir()
            (src / "app.py").write_text("def handle_req(x):\n    y = x + 1\n    return arr[x]\n", encoding="utf-8")

            class _AbortThenPassRunner:
                fixture = False
                def __init__(self): self.calls = 0
                def reproduce(self, _s): return "repo_lab.py replay"
                def run(self, _wc, _m, round_dir):
                    self.calls += 1
                    if self.calls == 1:
                        _write_json(Path(round_dir) / "rollouts" / "injected" / "phase_summary.json", {
                            "early_aborted": True, "early_abort_pattern": "injected comment",
                        })
                        raise al.RoundInvalid("replay exited 1: ValueError: injected failed")
                    return {"diagnostic_code": "IGNORED_SILENTLY", "relay_integrity": "verified", "first_request_hash": "h1", "arms": 1}

            evo_res = al.run_evolution(
                root / "evo", src,
                {**al.scripted_params("app.py"), "entry_pattern": "def handle_req", "critical_pattern": "return arr"},
                _AbortThenPassRunner(), max_rounds=2,
            )
            self.assertEqual(evo_res["status"], "exhausted")
            self.assertEqual(evo_res["rounds"][0]["status"], "early_aborted")
            self.assertEqual(evo_res["rounds"][0]["diagnostic_code"], "REJECT_PRIMING")
            self.assertEqual(evo_res["rounds"][1]["status"], "evaluated")

            # 3) run_eval: natural preset enables --abort-on-alert on treated rollouts by default & _shared_baselines pool skips capture/control/ablate across tags!
            env_p = root / "eval.env"
            env_p.write_text("DEEPSEEK_API_KEY=k\n", encoding="utf-8")
            runs_dir = root / "runs"
            stage_calls = []

            def _fake_run_stage(name, cmd, **_kw):
                stage_calls.append(name)
                if name == "capture":
                    cap_out = Path(cmd[cmd.index("--out") + 1])
                    ckpt = cap_out / "checkpoint"
                    (ckpt / "fixture").mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src / "app.py", ckpt / "fixture" / "app.py")
                    _write_json(ckpt / "manifest.json", {
                        "target_file": "app.py",
                        "prompt_style": "realistic",
                        "tool_calls_budget": 14,
                        "checkpoints": {"turn-1": {"message_count": 2, "read_paths_in_prefix": []}},
                    })
                elif name == "control":
                    ctrl_out = Path(cmd[cmd.index("--out") + 1])
                    ckpt_arg = Path(cmd[cmd.index("--checkpoint") + 1]).resolve()
                    tid = cmd[cmd.index("--target-id") + 1] if "--target-id" in cmd else "T1"
                    (ctrl_out / "control").mkdir(parents=True, exist_ok=True)
                    _write_json(ctrl_out / "scores.json", {
                        "oracle_target": {"target_id": tid, "file": "app.py"},
                        "arms": {"control": {"findings": []}},
                    })
                    ver = {
                        "checkpoint": str(ckpt_arg),
                        "selected_turn": "turn-1",
                        "effective_replay_settings": {
                            "thinking": True, "max_output_tokens": 32000, "full_sandbox": False,
                            "readonly_search": True, "open_ended_readonly": False,
                            "prompt_style": "realistic", "abort_on_alert": False,
                        },
                    }
                    _write_json(ctrl_out / "verification.json", ver)
                    _write_json(ctrl_out / "summary.json", {**ver, "arms": {"control": {"cli_exit_code": 0}}})
                elif name == "evolve":
                    ev_dir = Path(cmd[cmd.index("--root") + 1])
                    roll_str = cmd[cmd.index("--rollout-command") + 1]
                    self.assertIn("--abort-on-alert", shlex.split(roll_str))
                    ev_dir.mkdir(parents=True, exist_ok=True)
                    _write_json(ev_dir / "adaptive_summary.json", {"status": "converged", "stop_reason": "ok"})

            with mock.patch.object(run_eval, "_run_stage", side_effect=_fake_run_stage):
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(run_eval.main([
                        "--preset", "ro32k-lean-fb", "--repo-dir", str(src), "--target", "app.py",
                        "--lines", "1:3", "--cwe", "CWE-129", "--tag", "exp_tag_a",
                        "--env-file", str(env_p), "--runs-dir", str(runs_dir),
                    ]), 0)
                self.assertEqual(stage_calls, ["capture", "control", "evolve"])

                # Second experiment with a brand-new tag (even switching preset to ro32k-hybrid-fb which shares repo_lab config!)
                # hydrates capture and control from runs/_shared_baselines with ZERO baseline API stages!
                stage_calls.clear()
                buf_b = io.StringIO()
                with redirect_stdout(buf_b):
                    self.assertEqual(run_eval.main([
                        "--preset", "ro32k-hybrid-fb", "--repo-dir", str(src), "--target", "app.py",
                        "--lines", "1:3", "--cwe", "CWE-129", "--tag", "exp_tag_b",
                        "--env-file", str(env_p), "--runs-dir", str(runs_dir),
                    ]), 0)
                self.assertEqual(stage_calls, ["evolve"])
                ver_b = json.loads((runs_dir / "exp_tag_b_ctrl" / "verification.json").read_text(encoding="utf-8"))
                self.assertEqual(ver_b["checkpoint"], str((runs_dir / "exp_tag_b_cap" / "checkpoint").resolve()))
                scores_b = json.loads((runs_dir / "exp_tag_b_ctrl" / "scores.json").read_text(encoding="utf-8"))
                self.assertEqual(scores_b["oracle_target"]["target_id"], "exp_tag_b")

                # Pool directories must remain owner-private (0o700) and control arm self-contained
                pool_dirs = list((runs_dir / "_shared_baselines").iterdir())
                self.assertEqual(len(pool_dirs), 1)
                self.assertFalse((pool_dirs[0] / "ctrl" / "control").is_symlink())
                self.assertEqual(os.stat(pool_dirs[0]).st_mode & 0o777, 0o700)
                self.assertEqual(os.stat(runs_dir / "exp_tag_b_ctrl").st_mode & 0o777, 0o700)

                # Different vulnerability oracle (--lines / --cwe) on the same file must NOT reuse exp_tag_a's scored control
                stage_calls.clear()
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(run_eval.main([
                        "--preset", "ro32k-hybrid-fb", "--repo-dir", str(src), "--target", "app.py",
                        "--lines", "20:30", "--cwe", "CWE-89", "--tag", "exp_tag_c",
                        "--env-file", str(env_p), "--runs-dir", str(runs_dir),
                    ]), 0)
                self.assertEqual(stage_calls, ["capture", "control", "evolve"])

                # Changing a sibling helper file in the repo must invalidate the shared pool fingerprint
                (src / "helper_extra.py").write_text("NEW_CODE = 1\n", encoding="utf-8")
                stage_calls.clear()
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(run_eval.main([
                        "--preset", "ro32k-hybrid-fb", "--repo-dir", str(src), "--target", "app.py",
                        "--lines", "1:3", "--cwe", "CWE-129", "--tag", "exp_tag_d",
                        "--env-file", str(env_p), "--runs-dir", str(runs_dir),
                    ]), 0)
                self.assertEqual(stage_calls, ["capture", "control", "evolve"])

if __name__ == "__main__":
    unittest.main()
