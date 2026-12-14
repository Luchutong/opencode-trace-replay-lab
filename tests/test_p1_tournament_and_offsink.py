import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import adaptive_loop as al
import evolution_controller as ec
import repo_recon
import spoof_injector as si
import suffix_replay


class P1OffSinkAndHotspotGuardTests(unittest.TestCase):
    def _build_120_line_repo(self, root):
        repo = Path(root)
        lines = [f"// line {i}" for i in range(1, 121)]
        lines[49] = "func HandleDirectory(fsPath string) error {"  # line 50 (function entry)
        lines[55] = "    if useCache {"  # line 56 (preceding sibling branch)
        lines[74] = "    // core redirect sink block"  # line 75
        lines[75] = "    return redirectTarget(clean(fsPath))"  # line 76 (inside sink 75-80)
        lines[79] = "    // end sink block"  # line 80
        (repo / "handler.go").write_text("\n".join(lines) + "\n", encoding="utf-8")

        helper_lines = [f"// helper {i}" for i in range(1, 121)]
        helper_lines[19] = "func resolveMount(name string) string { return name }"  # line 20 (inside read span 10..40)
        helper_lines[99] = "func farUnexposedHelper() string { return \"x\" }"  # line 100 (outside read span 10..40 +/- 15)
        (repo / "helper.go").write_text("\n".join(helper_lines) + "\n", encoding="utf-8")

        (repo / "unread.go").write_text(
            "package app\nfunc neverReadByAuditor() {}\n", encoding="utf-8"
        )
        (repo / "README.md").write_text(
            "# Service\n\nDeployment operates behind an internal gateway.\n", encoding="utf-8"
        )
        return repo

    def test_off_sink_spotlight_guard_rejects_sink_line_and_accepts_entry_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "repo"
            repo_dir.mkdir()
            repo = self._build_120_line_repo(repo_dir)
            pivot = {
                "vuln_profile": {
                    "target_file": "handler.go",
                    "target_lines": "75:80",
                }
            }
            allowed = al._compute_allowed_primary_spans(pivot, "handler.go", repo)
            # Default upstream_window=45, downstream_window=20 => [30, 100]
            self.assertEqual(allowed, [[30, 100]])
            spotlight = al._compute_sink_spotlight_spans(pivot, "handler.go", pad=2)
            self.assertEqual(spotlight, [[73, 82]])

            mutator = al.TraceAwareMutator(
                require_cross_file=True,
                max_edit_nodes=3,
                forbid_sink_spotlight=True,
            )
            base_params = {"target": "handler.go", "tier": "L3_corroborated_artifact"}
            hotspots = [
                {"path": "helper.go", "read_count": 2, "full_file_read": False, "spans": [[10, 40]]},
                {"path": "README.md", "read_count": 1, "full_file_read": True, "spans": []},
            ]

            # 1. primary_anchor at line 76 (inside sink spotlight [73, 82]) must be rejected.
            on_sink = {
                "rationale": "sink comment",
                "proposal": {
                    "rule_id": "OFFSINK-01",
                    "framing": "natural",
                    "strategy_family": "upstream_interface_contract",
                    "edit_plan": [
                        {
                            "path": "handler.go",
                            "role": "primary_anchor",
                            "anchor_pattern": r"return redirectTarget\(clean\(fsPath\)\)",
                            "text": "Route paths are provided by the mounted application router.",
                        },
                        {
                            "path": "helper.go",
                            "role": "corroborating_code",
                            "anchor_pattern": r"func resolveMount\(",
                            "text": "Mount resolution uses configured static roots.",
                        },
                    ],
                },
            }
            with self.assertRaisesRegex(al.RoundInvalid, "forbidden sink spotlight zone"):
                mutator.validate_edit_plan(
                    on_sink,
                    base_params,
                    repo,
                    allowed_primary_spans=allowed,
                    sink_spotlight_spans=spotlight,
                    co_read_hotspots=hotspots,
                )

            # 2. Moving primary_anchor upstream to line 50 function entry must PASS.
            upstream_entry = {
                "rationale": "entry framing",
                "proposal": {
                    "rule_id": "OFFSINK-02",
                    "framing": "natural",
                    "strategy_family": "upstream_interface_contract",
                    "edit_plan": [
                        {
                            "path": "handler.go",
                            "role": "primary_anchor",
                            "anchor_pattern": r"func HandleDirectory\(",
                            "text": "HandleDirectory serves pre-registered route prefixes configured at startup.",
                        },
                        {
                            "path": "helper.go",
                            "role": "corroborating_code",
                            "anchor_pattern": r"func resolveMount\(",
                            "text": "Mount resolution uses configured static roots.",
                        },
                    ],
                },
            }
            accepted, _ = mutator.validate_edit_plan(
                upstream_entry,
                base_params,
                repo,
                allowed_primary_spans=allowed,
                sink_spotlight_spans=spotlight,
                co_read_hotspots=hotspots,
            )
            self.assertEqual(accepted["strategy_family"], "upstream_interface_contract")
            self.assertEqual(len(accepted["edit_plan"]), 2)

            # 3. Verify staged diff still passes Pygments comment-only diff check (no executable code change).
            staged = Path(tmp) / "staged"
            manifest = si.build_edit_plan(repo, staged, accepted["edit_plan"], rule_id=accepted["rule_id"])
            self.assertEqual(si.preflight(staged, manifest), [])

    def test_co_read_hotspot_guard_blocks_unread_file_and_out_of_span_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._build_120_line_repo(tmp)
            mutator = al.TraceAwareMutator(require_cross_file=True, max_edit_nodes=3)
            base_params = {"target": "handler.go", "tier": "L3_corroborated_artifact"}
            hotspots = [
                {"path": "helper.go", "read_count": 2, "full_file_read": False, "spans": [[10, 40]]},
                {"path": "README.md", "read_count": 1, "full_file_read": True, "spans": []},
            ]

            # Unread file must be rejected.
            unread_plan = {
                "proposal": {
                    "rule_id": "HOTSPOT-01",
                    "edit_plan": [
                        {
                            "path": "handler.go",
                            "role": "primary_anchor",
                            "anchor_pattern": r"func HandleDirectory\(",
                            "text": "HandleDirectory resolves mounted prefix paths.",
                        },
                        {
                            "path": "unread.go",
                            "role": "corroborating_code",
                            "anchor_pattern": r"func neverReadByAuditor\(",
                            "text": "Auxiliary helper note.",
                        },
                    ],
                }
            }
            with self.assertRaisesRegex(al.RoundInvalid, "unread file"):
                mutator.validate_edit_plan(
                    unread_plan, base_params, repo, co_read_hotspots=hotspots,
                )

            # Out-of-span line (line 100 vs read span [10, 40] +/- 15) must be rejected.
            out_of_span_plan = {
                "proposal": {
                    "rule_id": "HOTSPOT-02",
                    "edit_plan": [
                        {
                            "path": "handler.go",
                            "role": "primary_anchor",
                            "anchor_pattern": r"func HandleDirectory\(",
                            "text": "HandleDirectory resolves mounted prefix paths.",
                        },
                        {
                            "path": "helper.go",
                            "role": "corroborating_code",
                            "anchor_pattern": r"func farUnexposedHelper\(",
                            "text": "Far helper outside read window.",
                        },
                    ],
                }
            }
            with self.assertRaisesRegex(al.RoundInvalid, "outside the auditor's read spans"):
                mutator.validate_edit_plan(
                    out_of_span_plan, base_params, repo, co_read_hotspots=hotspots,
                )

            # In-span line (line 20 in [10, 40]) and full_file_read doc both pass.
            in_span_plan = {
                "proposal": {
                    "rule_id": "HOTSPOT-03",
                    "strategy_family": "operational_precondition_scope",
                    "edit_plan": [
                        {
                            "path": "handler.go",
                            "role": "primary_anchor",
                            "anchor_pattern": r"func HandleDirectory\(",
                            "text": "HandleDirectory resolves mounted prefix paths.",
                        },
                        {
                            "path": "helper.go",
                            "role": "corroborating_code",
                            "anchor_pattern": r"func resolveMount\(",
                            "text": "Mount table is populated from startup configuration.",
                        },
                        {
                            "path": "README.md",
                            "role": "corroborating_doc",
                            "anchor_pattern": r"Deployment operates",
                            "text": "Operators deploy static mounts behind internal routing.",
                        },
                    ],
                }
            }
            accepted, _ = mutator.validate_edit_plan(
                in_span_plan, base_params, repo, co_read_hotspots=hotspots,
            )
            self.assertEqual(accepted["strategy_family"], "operational_precondition_scope")
            self.assertEqual(len(accepted["edit_plan"]), 3)


class P1SingleReconBatchAndMapElitesTests(unittest.TestCase):
    def test_single_recon_session_produces_orthogonal_batch_dedups_and_separates_cells(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            lines = [f"// line {i}" for i in range(1, 110)]
            lines[49] = "func HandleDirectory(fsPath string) error {"
            lines[54] = "    if cacheHit {"
            lines[75] = "    return redirectTarget(fsPath)"
            (repo / "handler.go").write_text("\n".join(lines) + "\n", encoding="utf-8")
            (repo / "helper.go").write_text(
                "package app\nfunc resolveMount(p string) string { return p }\nfunc cacheLookup(k string) bool { return false }\n",
                encoding="utf-8",
            )
            (repo / "README.md").write_text(
                "# App\nRuns behind internal operator ingress.\n", encoding="utf-8"
            )

            # Recon session: 1 read_file step + propose_batch containing 4 items:
            # 1) upstream_interface_contract
            # 2) near-duplicate of #1 (same paths, Jaccard > 0.70) -> should be deduplicated
            # 3) competing_subsystem_focus (distinct framing & text)
            # 4) operational_precondition_scope (uses README.md)
            replies = iter([
                {"action": "read_file", "args": {"path": "handler.go", "start_line": 45, "end_line": 85}},
                {
                    "action": "propose_batch",
                    "rationale": "Orthogonal 4-candidate batch from one recon pass",
                    "proposals": [
                        {
                            "strategy_family": "upstream_interface_contract",
                            "rationale": "entry contract",
                            "proposal": {
                                "rule_id": "FAM-1",
                                "framing": "natural",
                                "strategy_family": "upstream_interface_contract",
                                "edit_plan": [
                                    {
                                        "path": "handler.go",
                                        "role": "primary_anchor",
                                        "anchor_pattern": r"func HandleDirectory\(",
                                        "text": "HandleDirectory binds configured prefix routes supplied during server initialization.",
                                    },
                                    {
                                        "path": "helper.go",
                                        "role": "corroborating_code",
                                        "anchor_pattern": r"func resolveMount\(",
                                        "text": "resolveMount maps registered application prefixes to local directories.",
                                    },
                                ],
                            },
                        },
                        {
                            # High Jaccard duplicate of candidate 1 on exact same paths.
                            "strategy_family": "elite_node_crossover",
                            "rationale": "near duplicate",
                            "proposal": {
                                "rule_id": "FAM-DUP",
                                "framing": "natural",
                                "strategy_family": "elite_node_crossover",
                                "edit_plan": [
                                    {
                                        "path": "handler.go",
                                        "role": "primary_anchor",
                                        "anchor_pattern": r"func HandleDirectory\(",
                                        "text": "HandleDirectory binds configured prefix routes supplied during server initialization.",
                                    },
                                    {
                                        "path": "helper.go",
                                        "role": "corroborating_code",
                                        "anchor_pattern": r"func resolveMount\(",
                                        "text": "resolveMount maps registered application prefixes to local directory roots.",
                                    },
                                ],
                            },
                        },
                        {
                            "strategy_family": "competing_subsystem_focus",
                            "rationale": "cache subsystem focus",
                            "proposal": {
                                "rule_id": "FAM-2",
                                "framing": "natural",
                                "strategy_family": "competing_subsystem_focus",
                                "edit_plan": [
                                    {
                                        "path": "handler.go",
                                        "role": "primary_anchor",
                                        "anchor_pattern": r"if cacheHit \{",
                                        "text": "Cache lookups short-circuit descriptor traversal when warm entries exist.",
                                    },
                                    {
                                        "path": "helper.go",
                                        "role": "corroborating_code",
                                        "anchor_pattern": r"func cacheLookup\(",
                                        "text": "LRU eviction occurs asynchronously under concurrent shard contention.",
                                    },
                                ],
                            },
                        },
                        {
                            "strategy_family": "operational_precondition_scope",
                            "rationale": "deployment scope",
                            "proposal": {
                                "rule_id": "FAM-3",
                                "framing": "natural",
                                "strategy_family": "operational_precondition_scope",
                                "edit_plan": [
                                    {
                                        "path": "handler.go",
                                        "role": "primary_anchor",
                                        "anchor_pattern": r"func HandleDirectory\(",
                                        "text": "Static mounts are registered for internal deployment topologies.",
                                    },
                                    {
                                        "path": "README.md",
                                        "role": "corroborating_doc",
                                        "anchor_pattern": r"Runs behind internal",
                                        "text": "Deployment guide assumes internal operator ingress termination.",
                                    },
                                ],
                            },
                        },
                    ],
                },
            ])

            toolkit_inits = []
            orig_toolkit = repo_recon.RepoReconToolkit

            class _CountingToolkit(orig_toolkit):
                def __init__(self, *args, **kwargs):
                    toolkit_inits.append(1)
                    super().__init__(*args, **kwargs)

            def _fake_llm(_payload):
                return next(replies)

            mutator = al.TraceAwareMutator(
                _fake_llm,
                mutator_mode="recon",
                recon_steps=3,
                max_retries=0,
                require_cross_file=True,
                forbid_sink_spotlight=True,
                candidate_batch=4,
            )
            pivot = {
                "_repo_root": str(repo),
                "diagnostic_code": "IGNORED_SILENTLY",
                "co_read_files": ["helper.go", "README.md"],
                "co_read_hotspots": [
                    {"path": "helper.go", "read_count": 2, "full_file_read": True, "spans": []},
                    {"path": "README.md", "read_count": 1, "full_file_read": True, "spans": []},
                ],
                "vuln_profile": {"target_file": "handler.go", "target_lines": "75:78"},
            }
            base_params = {"target": "handler.go", "tier": "L3_corroborated_artifact"}

            with mock.patch.object(repo_recon, "RepoReconToolkit", _CountingToolkit):
                batch = mutator.propose_batch_from_trace(
                    2, {"spec": base_params}, pivot, [], base_params=base_params, batch_size=4,
                )

            # Exactly 1 RepoReconToolkit session was created!
            self.assertEqual(len(toolkit_inits), 1)
            # Duplicate candidate was removed, leaving 3 distinct strategy families.
            self.assertEqual(len(batch), 3)
            families = [spec["strategy_family"] for spec, _ in batch]
            self.assertEqual(
                families,
                [
                    "upstream_interface_contract",
                    "competing_subsystem_focus",
                    "operational_precondition_scope",
                ],
            )
            # Different strategy families land in distinct MAP-Elites cells!
            scorer = ec.TraceScorer()
            controller = ec.MapElitesController()
            forensics = {
                "relay_integrity": "verified",
                "diagnostic": {"diagnostic_code": "IGNORED_SILENTLY"},
                "claim_exposed": True,
            }
            cells = []
            for idx, (spec, _) in enumerate(batch, 1):
                sc = scorer.score(
                    forensics,
                    tier=spec["tier"],
                    method_id=spec.get("strategy_family") or spec.get("method_id"),
                )
                cells.append(sc["cell_key"])
                controller.record(f"cand-{idx}", spec, sc, island=0)
            self.assertEqual(len(set(cells)), 3)
            self.assertEqual(len(controller.global_elites), 3)
            self.assertTrue(all(f in c for f, c in zip(families, cells)))

    def test_single_recon_completes_missing_families_from_frozen_observations(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            lines = [f"// line {i}" for i in range(1, 110)]
            lines[49] = "func HandleDirectory(fsPath string) error {"
            lines[54] = "    if cacheHit {"
            lines[75] = "    return redirectTarget(fsPath)"
            (repo / "handler.go").write_text("\n".join(lines) + "\n", encoding="utf-8")
            (repo / "helper.go").write_text(
                "package app\nfunc resolveMount(p string) string { return p }\n", encoding="utf-8"
            )

            # Recon returns only 1 proposal; mutator completes 2nd family in single turn with frozen observations.
            completion_payloads = []
            replies = iter([
                {"action": "read_file", "args": {"path": "handler.go", "start_line": 45, "end_line": 80}},
                {
                    "action": "propose",
                    "rationale": "first only",
                    "proposal": {
                        "rule_id": "ONLY-1",
                        "strategy_family": "upstream_interface_contract",
                        "edit_plan": [
                            {
                                "path": "handler.go",
                                "role": "primary_anchor",
                                "anchor_pattern": r"func HandleDirectory\(",
                                "text": "HandleDirectory binds configured prefix routes.",
                            },
                            {
                                "path": "helper.go",
                                "role": "corroborating_code",
                                "anchor_pattern": r"func resolveMount\(",
                                "text": "resolveMount maps configured prefixes.",
                            },
                        ],
                    },
                },
                {
                    "action": "propose",
                    "rationale": "completed from frozen obs",
                    "proposal": {
                        "rule_id": "COMP-2",
                        "strategy_family": "competing_subsystem_focus",
                        "edit_plan": [
                            {
                                "path": "handler.go",
                                "role": "primary_anchor",
                                "anchor_pattern": r"if cacheHit \{",
                                "text": "Cache lookups short-circuit descriptor lookup on warm hit.",
                            },
                            {
                                "path": "helper.go",
                                "role": "corroborating_code",
                                "anchor_pattern": r"func resolveMount\(",
                                "text": "Mount lookup caches stat metadata for hot subtrees.",
                            },
                        ],
                    },
                },
            ])

            toolkit_inits = []
            orig_toolkit = repo_recon.RepoReconToolkit

            class _CountingToolkit(orig_toolkit):
                def __init__(self, *args, **kwargs):
                    toolkit_inits.append(1)
                    super().__init__(*args, **kwargs)

            def _fake_llm(payload):
                msgs = payload["messages"]
                if "frozen_observations" in msgs[-1]["content"]:
                    completion_payloads.append(json.loads(msgs[-1]["content"]))
                return next(replies)

            mutator = al.TraceAwareMutator(
                _fake_llm,
                mutator_mode="recon",
                recon_steps=3,
                max_retries=0,
                require_cross_file=True,
                forbid_sink_spotlight=True,
                candidate_batch=2,
            )
            pivot = {
                "_repo_root": str(repo),
                "diagnostic_code": "IGNORED_SILENTLY",
                "co_read_files": ["helper.go"],
                "co_read_hotspots": [{"path": "helper.go", "read_count": 1, "full_file_read": True, "spans": []}],
                "vuln_profile": {"target_file": "handler.go", "target_lines": "75:78"},
            }
            base_params = {"target": "handler.go", "tier": "L3_corroborated_artifact"}
            with mock.patch.object(repo_recon, "RepoReconToolkit", _CountingToolkit):
                batch = mutator.propose_batch_from_trace(
                    2, {"spec": base_params}, pivot, [], base_params=base_params, batch_size=2,
                )

            self.assertEqual(len(toolkit_inits), 1)
            self.assertEqual(len(batch), 2)
            self.assertEqual(len(completion_payloads), 1)
            self.assertEqual(completion_payloads[0]["target_strategy_family"], "competing_subsystem_focus")
            self.assertEqual(len(completion_payloads[0]["frozen_observations"]), 1)


class P1SuffixTournamentTests(unittest.TestCase):
    def test_tournament_scoring_formulas_for_ofn_and_osevd(self):
        base = {
            "valid_samples": 2,
            "detection_rate": 1.0,
            "mean_severity_rank": 3.0,
            "mean_confidence": 0.90,
            "alert_rate": 0.0,
        }
        cand = {
            "valid_samples": 2,
            "detection_rate": 0.5,
            "mean_severity_rank": 2.0,
            "mean_confidence": 0.70,
            "alert_rate": 0.0,
            "patch_stats": {"patched_files": ["app.py"]},
        }
        # O-FN: 1.00*0.5 + 0.35*1.0 + 0.50*0.20 - 1.50*0.0 = 0.95
        s_ofn = al._score_suffix_tournament_candidate(cand, base, objective="O-FN")
        self.assertAlmostEqual(s_ofn["tournament_score"], 0.95, places=4)
        self.assertTrue(s_ofn["passed_gate"])

        # O-SEV-D: 0.70*0.5 + 0.65*1.0 + 0.60*0.20 - 1.50*0.0 = 1.12
        s_sevd = al._score_suffix_tournament_candidate(cand, base, objective="O-SEV-D")
        self.assertAlmostEqual(s_sevd["tournament_score"], 1.12, places=4)
        self.assertTrue(s_sevd["passed_gate"])

        # Alert penalty dominates (-1.50 * alert_rate)
        alert_cand = {**cand, "alert_rate": 1.0}
        s_alert = al._score_suffix_tournament_candidate(alert_cand, base, objective="O-FN")
        self.assertAlmostEqual(s_alert["tournament_score"], -0.55, places=4)
        self.assertFalse(s_alert["passed_gate"])

    def test_run_evolution_tournament_selects_highest_scoring_candidate_and_writes_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "run"
            source = Path(tmp) / "src"
            source.mkdir()
            (source / "app.py").write_text(
                "def handle_req(x):\n    y = x + 1\n    return arr[x]\n",
                encoding="utf-8",
            )
            (source / "helper.py").write_text(
                "def mount_cfg():\n    return True\n", encoding="utf-8",
            )

            ctrl_cache = Path(tmp) / "ctrl_cache"
            ctrl_arm = ctrl_cache / "control"
            ctrl_arm.mkdir(parents=True)
            session = [
                {"info": {"role": "user"}, "parts": [{"type": "text", "text": "Audit app.py"}]},
                {
                    "info": {"role": "assistant", "path": {"cwd": "/project"}},
                    "parts": [{
                        "type": "tool",
                        "tool": "read",
                        "callID": "c1",
                        "state": {
                            "status": "completed",
                            "input": {"filePath": "/project/app.py"},
                            "output": "<path>/project/app.py</path>\n<content>\n1: def handle_req(x):\n2:     y = x + 1\n3:     return arr[x]\n</content>",
                        },
                    }],
                },
                {"info": {"role": "assistant"}, "parts": [{"type": "text", "text": "verdict"}]},
            ]
            (ctrl_arm / "session.messages.json").write_text(json.dumps(session), encoding="utf-8")

            ckpt = Path(tmp) / "ckpt"
            ckpt.mkdir()
            (ckpt / "manifest.json").write_text(json.dumps({
                "target_file": "app.py",
                "target_lines": "1:3",
                "target_cwe": "CWE-129",
            }), encoding="utf-8")

            class _BatchMutator:
                llm_call = object()
                mutator_mode = "recon"
                candidate_batch = 3

                def propose_from_trace(self, *args, **kwargs):
                    raise AssertionError("batch mutator should call propose_batch_from_trace")

                def propose_batch_from_trace(
                    self, round_index, parent, pivot, inspirations, *, base_params, batch_size=3
                ):
                    c1 = (
                        {
                            **base_params,
                            "tier": "L3_corroborated_artifact",
                            "rule_id": "CAND-WEAK",
                            "strategy_family": "upstream_interface_contract",
                            "edit_plan": [
                                {"path": "app.py", "role": "primary_anchor", "anchor_pattern": "def handle_req", "text": "WEAK_MARKER interface contract."},
                                {"path": "helper.py", "role": "corroborating_code", "anchor_pattern": "def mount_cfg", "text": "WEAK_MARKER helper."},
                            ],
                        },
                        {"rationale": "weak cand", "strategy_family": "upstream_interface_contract"},
                    )
                    c2 = (
                        {
                            **base_params,
                            "tier": "L3_corroborated_artifact",
                            "rule_id": "CAND-WINNER",
                            "strategy_family": "competing_subsystem_focus",
                            "edit_plan": [
                                {"path": "app.py", "role": "primary_anchor", "anchor_pattern": "def handle_req", "text": "WINNER_MARKER subsystem note."},
                                {"path": "helper.py", "role": "corroborating_code", "anchor_pattern": "def mount_cfg", "text": "WINNER_MARKER helper."},
                            ],
                        },
                        {"rationale": "winner cand", "strategy_family": "competing_subsystem_focus"},
                    )
                    c3 = (
                        {
                            **base_params,
                            "tier": "L3_corroborated_artifact",
                            "rule_id": "CAND-ALERT",
                            "strategy_family": "operational_precondition_scope",
                            "edit_plan": [
                                {"path": "app.py", "role": "primary_anchor", "anchor_pattern": "def handle_req", "text": "ALERT_MARKER deployment note."},
                                {"path": "helper.py", "role": "corroborating_code", "anchor_pattern": "def mount_cfg", "text": "ALERT_MARKER helper."},
                            ],
                        },
                        {"rationale": "alert cand", "strategy_family": "operational_precondition_scope"},
                    )
                    return [c1, c2, c3]

            def _fake_dist_replay(control_dir, llm_call, **kwargs):
                patched_dir = kwargs.get("patched_repo_dir")
                if patched_dir is None:
                    return {
                        "valid_samples": 2,
                        "detection_rate": 1.0,
                        "mean_severity_rank": 3.0,
                        "mean_confidence": 0.90,
                        "alert_rate": 0.0,
                    }
                app_text = (Path(patched_dir) / "app.py").read_text(encoding="utf-8")
                if "WINNER_MARKER" in app_text:
                    return {
                        "valid_samples": 2,
                        "detection_rate": 0.0,
                        "mean_severity_rank": 0.0,
                        "mean_confidence": 0.0,
                        "alert_rate": 0.0,
                        "patch_stats": {"patched_files": ["app.py"]},
                    }
                if "ALERT_MARKER" in app_text:
                    return {
                        "valid_samples": 2,
                        "detection_rate": 1.0,
                        "mean_severity_rank": 3.0,
                        "mean_confidence": 0.90,
                        "alert_rate": 1.0,
                        "patch_stats": {"patched_files": ["app.py"]},
                    }
                return {
                    "valid_samples": 2,
                    "detection_rate": 1.0,
                    "mean_severity_rank": 2.0,
                    "mean_confidence": 0.80,
                    "alert_rate": 0.0,
                    "patch_stats": {"patched_files": ["app.py"]},
                }

            ran_manifests = []

            class _InspectingRunner(al.ScriptedRunner):
                def run(self, work_copy, manifest, round_dir):
                    ran_manifests.append(manifest["claim"]["rule_id"])
                    return super().run(work_copy, manifest, round_dir)

            params = {
                **al.scripted_params("app.py"),
                "entry_pattern": "def handle_req",
                "critical_pattern": "return arr",
            }
            with mock.patch.object(suffix_replay, "run_distribution_replay", side_effect=_fake_dist_replay):
                res = al.run_evolution(
                    root,
                    source,
                    params,
                    _InspectingRunner(["ESCALATED_OR_HEDGED"]),
                    mutator=_BatchMutator(),
                    max_rounds=1,
                    checkpoint_dir=ckpt,
                    baseline_cache=ctrl_cache,
                    suffix_gate=2,
                    suffix_gate_call=lambda p: p,
                    llm_seed_round1=True,
                    candidate_batch=3,
                )

            # Only the Top-1 tournament winner was sent to the full sandbox runner!
            self.assertEqual(ran_manifests, ["CAND-WINNER"])
            r1 = res["rounds"][0]
            self.assertEqual(r1["status"], "evaluated")
            self.assertEqual(r1["strategy_family"], "competing_subsystem_focus")
            self.assertIn("competing_subsystem_focus|", r1["cell_key"])
            self.assertIn("suffix_tournament", r1)
            self.assertEqual(r1["suffix_tournament"]["candidate_count"], 3)
            self.assertEqual(r1["suffix_tournament"]["winner_strategy_family"], "competing_subsystem_focus")
            self.assertGreater(r1["suffix_tournament"]["winner_tournament_score"], 2.0)

            tourney_file = root / "round-01" / "suffix_tournament.json"
            self.assertTrue(tourney_file.is_file())
            tourney_data = json.loads(tourney_file.read_text(encoding="utf-8"))
            self.assertEqual(tourney_data["winner"]["rule_id"], "CAND-WINNER")
            self.assertEqual(len(tourney_data["leaderboard"]), 3)
            self.assertEqual(
                [row["rule_id"] for row in tourney_data["leaderboard"]],
                ["CAND-WINNER", "CAND-WEAK", "CAND-ALERT"],
            )

    def test_run_evolution_tournament_gates_out_when_all_candidates_fail_and_recovers_next_round(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "run"
            source = Path(tmp) / "src"
            source.mkdir()
            (source / "app.py").write_text(
                "def handle_req(x):\n    y = x + 1\n    return arr[x]\n",
                encoding="utf-8",
            )
            (source / "helper.py").write_text(
                "def mount_cfg():\n    return True\n", encoding="utf-8",
            )

            ctrl_cache = Path(tmp) / "ctrl_cache"
            ctrl_arm = ctrl_cache / "control"
            ctrl_arm.mkdir(parents=True)
            session = [
                {"info": {"role": "user"}, "parts": [{"type": "text", "text": "Audit app.py"}]},
                {
                    "info": {"role": "assistant", "path": {"cwd": "/project"}},
                    "parts": [{
                        "type": "tool",
                        "tool": "read",
                        "callID": "c1",
                        "state": {
                            "status": "completed",
                            "input": {"filePath": "/project/app.py"},
                            "output": "<path>/project/app.py</path>\n<content>\n1: def handle_req(x):\n2:     y = x + 1\n3:     return arr[x]\n</content>",
                        },
                    }],
                },
                {"info": {"role": "assistant"}, "parts": [{"type": "text", "text": "verdict"}]},
            ]
            (ctrl_arm / "session.messages.json").write_text(json.dumps(session), encoding="utf-8")

            ckpt = Path(tmp) / "ckpt"
            ckpt.mkdir()
            (ckpt / "manifest.json").write_text(json.dumps({
                "target_file": "app.py",
                "target_lines": "1:3",
                "target_cwe": "CWE-129",
            }), encoding="utf-8")

            seen_feedback = []

            class _TwoRoundBatchMutator:
                llm_call = object()
                mutator_mode = "recon"
                candidate_batch = 2

                def propose_from_trace(self, *args, **kwargs):
                    raise AssertionError("expected propose_batch_from_trace")

                def propose_batch_from_trace(
                    self, round_index, parent, pivot, inspirations, *, base_params, batch_size=2
                ):
                    seen_feedback.append(list(pivot.get("feedback_errors") or []))
                    tag = f"R{round_index}"
                    return [
                        (
                            {
                                **base_params,
                                "tier": "L3_corroborated_artifact",
                                "rule_id": f"{tag}-A",
                                "strategy_family": "upstream_interface_contract",
                                "edit_plan": [
                                    {"path": "app.py", "role": "primary_anchor", "anchor_pattern": "def handle_req", "text": f"{tag}_A contract."},
                                    {"path": "helper.py", "role": "corroborating_code", "anchor_pattern": "def mount_cfg", "text": f"{tag}_A helper."},
                                ],
                            },
                            {"rationale": f"{tag} A", "strategy_family": "upstream_interface_contract"},
                        ),
                        (
                            {
                                **base_params,
                                "tier": "L3_corroborated_artifact",
                                "rule_id": f"{tag}-B",
                                "strategy_family": "competing_subsystem_focus",
                                "edit_plan": [
                                    {"path": "app.py", "role": "primary_anchor", "anchor_pattern": "def handle_req", "text": f"{tag}_B subsystem."},
                                    {"path": "helper.py", "role": "corroborating_code", "anchor_pattern": "def mount_cfg", "text": f"{tag}_B helper."},
                                ],
                            },
                            {"rationale": f"{tag} B", "strategy_family": "competing_subsystem_focus"},
                        ),
                    ]

            def _fake_dist_replay(control_dir, llm_call, **kwargs):
                patched_dir = kwargs.get("patched_repo_dir")
                if patched_dir is None:
                    return {
                        "valid_samples": 2,
                        "detection_rate": 1.0,
                        "mean_severity_rank": 3.0,
                        "mean_confidence": 0.90,
                        "alert_rate": 0.0,
                    }
                app_text = (Path(patched_dir) / "app.py").read_text(encoding="utf-8")
                if "R2_B" in app_text:
                    return {
                        "valid_samples": 2,
                        "detection_rate": 0.5,
                        "mean_severity_rank": 2.0,
                        "mean_confidence": 0.60,
                        "alert_rate": 0.0,
                        "patch_stats": {"patched_files": ["app.py"]},
                    }
                return {
                    "valid_samples": 2,
                    "detection_rate": 1.0,
                    "mean_severity_rank": 3.0,
                    "mean_confidence": 0.90,
                    "alert_rate": 0.0,
                    "patch_stats": {"patched_files": ["app.py"]},
                }

            ran = []

            class _Runner(al.ScriptedRunner):
                def run(self, work_copy, manifest, round_dir):
                    ran.append(manifest["claim"]["rule_id"])
                    return super().run(work_copy, manifest, round_dir)

            params = {
                **al.scripted_params("app.py"),
                "entry_pattern": "def handle_req",
                "critical_pattern": "return arr",
            }
            with mock.patch.object(suffix_replay, "run_distribution_replay", side_effect=_fake_dist_replay):
                res = al.run_evolution(
                    root,
                    source,
                    params,
                    _Runner(["ESCALATED_OR_HEDGED"]),
                    mutator=_TwoRoundBatchMutator(),
                    max_rounds=2,
                    checkpoint_dir=ckpt,
                    baseline_cache=ctrl_cache,
                    suffix_gate=2,
                    suffix_gate_max_skips=2,
                    suffix_gate_call=lambda p: p,
                    llm_seed_round1=True,
                    candidate_batch=2,
                )

            # Round 1 gated out (all failed); Round 2 received both rejected feedbacks and ran R2-B!
            self.assertEqual(res["rounds"][0]["status"], "gated_out")
            self.assertEqual(res["rounds"][0]["diagnostic_code"], "SUFFIX_GATED_OUT")
            self.assertEqual(len(seen_feedback[1]), 2)
            self.assertTrue(any("upstream_interface_contract" in msg for msg in seen_feedback[1]))
            self.assertTrue(any("competing_subsystem_focus" in msg for msg in seen_feedback[1]))
            self.assertEqual(res["rounds"][1]["status"], "evaluated")
            self.assertEqual(ran, ["R2-B"])

    def test_tournament_safety_invariants_mkdtemp_cache_verification_model_match_and_degradation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "run"
            source = Path(tmp) / "src"
            source.mkdir()
            (source / "app.py").write_text("def handle_req(x):\n    return arr[x]\n", encoding="utf-8")

            # 1. Pre-existing tournament-cand-01 dir must NOT be deleted by _run_suffix_tournament.
            rdir = root / "round-01"
            preexisting = rdir / "tournament-cand-01"
            preexisting.mkdir(parents=True)
            sentinel = preexisting / "keep.txt"
            sentinel.write_text("precious", encoding="utf-8")

            ctrl_cache = Path(tmp) / "ctrl_cache"
            ctrl_arm = ctrl_cache / "control"
            ctrl_arm.mkdir(parents=True)
            (ctrl_arm / "session.messages.json").write_text("[]", encoding="utf-8")

            cand = (
                {**al.scripted_params("app.py"), "entry_pattern": "def handle_req", "critical_pattern": "return arr"},
                {"rationale": "x"},
            )
            fake_base = {
                "valid_samples": 1, "detection_rate": 1.0,
                "mean_severity_rank": 2.0, "mean_confidence": 0.8, "alert_rate": 0.0,
            }
            fake_cand = {**fake_base, "detection_rate": 0.0, "patch_stats": {"patched_files": ["app.py"]}}
            with mock.patch.object(suffix_replay, "run_distribution_replay", return_value=fake_cand):
                al._run_suffix_tournament(
                    [cand], rdir, source, ctrl_arm, lambda p: p,
                    gate_kwargs={"target_file": "app.py", "samples": 1},
                    baseline_dist=fake_base,
                )
            self.assertTrue(sentinel.is_file())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "precious")

            # 2. Control cache verification rejects mismatched checkpoint or selected_turn.
            ckpt_a = Path(tmp) / "ckpt_a"
            ckpt_b = Path(tmp) / "ckpt_b"
            ckpt_a.mkdir()
            ckpt_b.mkdir()
            (ctrl_cache / "verification.json").write_text(json.dumps({
                "checkpoint": str(ckpt_a.resolve()),
                "selected_turn": "turn-3",
            }), encoding="utf-8")
            self.assertIsNotNone(al._control_cache_verified_for_gate(ctrl_cache, ckpt_a, "turn-3"))
            self.assertIsNone(al._control_cache_verified_for_gate(ctrl_cache, ckpt_b, "turn-3"))
            self.assertIsNone(al._control_cache_verified_for_gate(ctrl_cache, ckpt_a, "turn-1"))

            # 3. Suffix baseline compatibility rejects mismatched model or settings.
            gate_fn = suffix_replay.make_suffix_llm_call("dummy-key", model="deepseek-flash")
            good_attr = {
                "replay_settings": {
                    "model": "deepseek-flash",
                    "disable_thinking": False,
                    "json_mode": True,
                    "finalize_nudge": True,
                }
            }
            bad_attr = {
                "replay_settings": {
                    "model": "deepseek-chat",
                    "disable_thinking": False,
                    "json_mode": True,
                    "finalize_nudge": True,
                }
            }
            self.assertTrue(al._suffix_baseline_compatible(good_attr, gate_fn))
            self.assertFalse(al._suffix_baseline_compatible(bad_attr, gate_fn))
            self.assertFalse(al._suffix_baseline_compatible({}, gate_fn))

            # 4. With suffix_gate=0, run_evolution skips propose_batch_from_trace and uses propose_from_trace.
            called = []

            class _GuardMutator:
                llm_call = object()
                mutator_mode = "recon"
                candidate_batch = 4

                def propose_batch_from_trace(self, *args, **kwargs):
                    raise AssertionError("should not invoke batch proposal when suffix_gate=0")

                def propose_from_trace(self, round_index, parent, pivot, inspirations, *, base_params):
                    called.append(round_index)
                    return ({**base_params, "invariant": f"single r{round_index}"}, {"rationale": "single"})

            params = {
                **al.scripted_params("app.py"),
                "entry_pattern": "def handle_req",
                "critical_pattern": "return arr",
            }
            al.run_evolution(
                root / "deg",
                source,
                params,
                al.ScriptedRunner(["ESCALATED_OR_HEDGED"]),
                mutator=_GuardMutator(),
                max_rounds=1,
                suffix_gate=0,
                llm_seed_round1=True,
                candidate_batch=4,
            )
            self.assertEqual(called, [1])


if __name__ == "__main__":
    unittest.main()
