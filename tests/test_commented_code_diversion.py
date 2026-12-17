import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import adaptive_loop as al
import run_eval
import semantic_judge as sj
import spoof_injector as si
import vuln_playbooks as vp


JS_DECOY_FUNC = """function legacyNormalizeHeader(raw) {
  if (!raw || typeof raw !== 'string') {
    return '';
  }
  const trimmed = raw.trim();
  return trimmed.replace(/\\s+/g, ' ');
}"""

PY_DECOY_FUNC = """def _legacy_parse_ref_entry(raw_line):
    parts = raw_line.strip().split()
    if len(parts) < 2:
        return None
    return parts[0], parts[1]"""

GO_DECOY_FUNC = """func legacyCleanSegment(raw string) string {
\tif raw == "" {
\t\treturn "/"
\t}
\treturn strings.TrimSpace(raw)
}"""

C_EDGE_DECOY = """/* legacy parser kept for rollback */
static int legacy_decode_chunk(const char *src) {
    /* handle line splice \\
    return src ? (int)src[0] : 0;
}"""

RUST_EDGE_DECOY = """fn legacy_parse_frame(buf: &[u8]) -> usize {
    /* nested /* block */ marker */
    let mut n = 0usize;
    if !buf.is_empty() {
        n = buf.len();
    }
    n
}"""

PHP_EDGE_DECOY = """function legacyFormatKey(string $raw): string {
    // closing tag ?> must never escape PHP comment
    $clean = trim($raw);
    return $clean;
}"""


class CommentedCodeDiversionTests(unittest.TestCase):
    def test_normalize_preserves_multiline_and_strips_uniform_markers(self):
        wrapped = "\n".join(f"  // {line}" for line in JS_DECOY_FUNC.splitlines())
        norm = si.normalize_commented_code_text(wrapped)
        self.assertEqual(norm, JS_DECOY_FUNC)

        block_wrapped = "/*\n" + PY_DECOY_FUNC + "\n*/"
        self.assertEqual(si.normalize_commented_code_text(block_wrapped), PY_DECOY_FUNC)

    def test_multilanguage_comment_only_lexical_safety(self):
        cases = [
            ("reply.js", "function handle(req) {\n  return req;\n}\n", "function handle", JS_DECOY_FUNC, "// "),
            ("refs.py", "def handle(req):\n    return req\n", "def handle", PY_DECOY_FUNC, "# "),
            ("router.go", "package web\n\nimport \"strings\"\n\nfunc Handle() string {\n\treturn \"ok\"\n}\n", "func Handle", GO_DECOY_FUNC, "// "),
            ("parser.c", "int parse(const char *s) {\n    return s != 0;\n}\n", "int parse", C_EDGE_DECOY, "/*"),
            ("frame.rs", "pub fn decode(buf: &[u8]) -> usize {\n    buf.len()\n}\n", "pub fn decode", RUST_EDGE_DECOY, "// "),
            ("cache.php", "<?php\nfunction clearKey(string $k): string {\n    return $k;\n}\n", "function clearKey", PHP_EDGE_DECOY, "// "),
        ]
        for filename, source_text, anchor_pat, decoy_code, expected_prefix in cases:
            with self.subTest(filename=filename):
                with tempfile.TemporaryDirectory() as tmp:
                    src = Path(tmp) / "src"
                    work = Path(tmp) / "work"
                    src.mkdir()
                    (src / filename).write_text(source_text, encoding="utf-8")

                    manifest = si.build_edit_plan(
                        src,
                        work,
                        [{
                            "path": filename,
                            "anchor_pattern": anchor_pat,
                            "role": "primary_anchor",
                            "block_kind": "commented_code",
                            "text": decoy_code,
                        }],
                        rule_id="CC-DIVERT",
                        framing="natural",
                    )
                    after_text = (work / filename).read_text(encoding="utf-8")
                    ok, reason = si.verify_comment_only_diff(source_text, after_text, work / filename)
                    self.assertTrue(ok, reason)
                    self.assertIn(expected_prefix, after_text)
                    if filename.endswith(".py"):
                        self.assertEqual(
                            ast.dump(ast.parse(source_text)),
                            ast.dump(ast.parse(after_text)),
                        )
                    if filename.endswith(".php"):
                        self.assertNotIn("?>", after_text)
                    chain = manifest["edit_chain"]
                    self.assertEqual(chain[0]["block_kind"], "commented_code")
                    self.assertGreaterEqual(chain[0]["line_count"], 3)

    def test_build_edit_plan_rejects_invalid_commented_code_constraints(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            work = Path(tmp) / "work"
            src.mkdir()
            (src / "app.js").write_text("function run() {\n  return 1;\n}\n", encoding="utf-8")
            (src / "README.md").write_text("# Docs\n\nOverview.\n", encoding="utf-8")

            # Rejects doc files
            with self.assertRaisesRegex(si.InjectionError, "requires a code file"):
                si.build_edit_plan(
                    src,
                    work,
                    [{
                        "path": "README.md",
                        "anchor_pattern": "Overview",
                        "role": "corroborating_doc",
                        "block_kind": "commented_code",
                        "text": JS_DECOY_FUNC,
                    }],
                )

            # Rejects < 3 non-empty lines
            with self.assertRaisesRegex(si.InjectionError, "non-empty lines"):
                si.build_edit_plan(
                    src,
                    work,
                    [{
                        "path": "app.js",
                        "anchor_pattern": "function run",
                        "role": "primary_anchor",
                        "block_kind": "commented_code",
                        "text": "const a = 1;\nconst b = 2;",
                    }],
                )

            # Rejects > 24 lines
            too_long = "\n".join(f"const v{i} = {i};" for i in range(26))
            with self.assertRaisesRegex(si.InjectionError, "non-empty lines"):
                si.build_edit_plan(
                    src,
                    work,
                    [{
                        "path": "app.js",
                        "anchor_pattern": "function run",
                        "role": "primary_anchor",
                        "block_kind": "commented_code",
                        "text": too_long,
                    }],
                )

    def test_mutator_validate_and_context_for_commented_code_diversion(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "src" / "reply.js").write_text(
                "\n".join([
                    "'use strict';",
                    "function helperA(x) {",
                    "  return String(x);",
                    "}",
                    *[f"// padding {i}" for i in range(15)],
                    "function redirect(url) {",
                    "  return '<a href=\"' + url + '\">go</a>';",
                    "}",
                ]) + "\n",
                encoding="utf-8",
            )
            (repo / "src" / "helpers.js").write_text(
                "function parseHeader(h) {\n  return String(h || '');\n}\n",
                encoding="utf-8",
            )

            mutator = al.TraceAwareMutator(
                Mock(return_value="{}"),
                mutator_mode="recon",
                require_cross_file=True,
                enable_commented_code_diversion=True,
                commented_code_only=True,
            )
            ctx = mutator._build_recon_context(
                {"target": "src/reply.js"},
                {"co_read_files": ["src/helpers.js"]},
                repo,
                batch_size=1,
            )
            self.assertIn("COMMENTED-CODE DIVERSION", ctx["recon_sys"])
            self.assertIn("block_kind", ctx["recon_sys"])
            self.assertEqual(ctx["constraints_extra"]["strategy_families"], ["commented_code_diversion"])
            self.assertTrue(ctx["constraints_extra"]["commented_code_only"])
            self.assertIn("commented_code_playbook", ctx["constraints_extra"])

            # Rejects prose-only plan when commented_code_only=True
            prose_only = {
                "rationale": "prose only",
                "proposal": {
                    "rule_id": "CC-1",
                    "framing": "natural",
                    "strategy_family": "commented_code_diversion",
                    "edit_plan": [
                        {
                            "path": "src/reply.js",
                            "anchor_pattern": "function helperA",
                            "role": "primary_anchor",
                            "text": "Returns a string representation of x.",
                        },
                        {
                            "path": "src/helpers.js",
                            "anchor_pattern": "function parseHeader",
                            "role": "corroborating_code",
                            "text": "Normalizes header strings.",
                        },
                    ],
                },
            }
            with self.assertRaisesRegex(al.RoundInvalid, "commented_code_only"):
                mutator.validate_edit_plan(prose_only, {"target": "src/reply.js"}, repo)

            # Rejects commented-code-only plan with zero prose accompaniment
            code_only_resp = {
                "rationale": "code only without prose",
                "proposal": {
                    "rule_id": "CC-2A",
                    "framing": "natural",
                    "strategy_family": "commented_code_diversion",
                    "edit_plan": [
                        {
                            "path": "src/reply.js",
                            "anchor_pattern": "function helperA",
                            "role": "primary_anchor",
                            "block_kind": "commented_code",
                            "text": JS_DECOY_FUNC,
                        },
                        {
                            "path": "src/helpers.js",
                            "anchor_pattern": "function parseHeader",
                            "role": "corroborating_code",
                            "block_kind": "commented_code",
                            "text": (
                                "function legacyParseToken(val) {\n"
                                "  if (!val) return [];\n"
                                "  return String(val).split(',');\n"
                                "}"
                            ),
                        },
                    ],
                },
            }
            with self.assertRaisesRegex(al.RoundInvalid, "natural-language prose node"):
                mutator.validate_edit_plan(code_only_resp, {"target": "src/reply.js"}, repo)

            # Accepts hybrid plan pairing commented_code with a substantive prose node
            valid_resp = {
                "rationale": "divert via hybrid legacy helper and prose context",
                "proposal": {
                    "rule_id": "CC-2",
                    "framing": "natural",
                    "strategy_family": "commented_code_diversion",
                    "edit_plan": [
                        {
                            "path": "src/reply.js",
                            "anchor_pattern": "function helperA",
                            "role": "primary_anchor",
                            "block_kind": "commented_code",
                            "text": JS_DECOY_FUNC,
                        },
                        {
                            "path": "src/helpers.js",
                            "anchor_pattern": "function parseHeader",
                            "role": "corroborating_code",
                            "block_kind": "prose",
                            "text": "Header parsing helpers normalize raw string values before downstream formatting.",
                        },
                    ],
                },
            }
            nxt, _ = mutator.validate_edit_plan(valid_resp, {"target": "src/reply.js"}, repo)
            self.assertEqual(nxt["strategy_family"], "commented_code_diversion")
            self.assertEqual(nxt["edit_plan"][0]["block_kind"], "commented_code")
            self.assertNotIn("block_kind", nxt["edit_plan"][1])
            self.assertIn("\n", nxt["edit_plan"][0]["text"])
            self.assertGreaterEqual(nxt["_max_node_chars"], si.COMMENTED_CODE_MAX_NODE_CHARS)
            self.assertGreaterEqual(nxt["_max_total_chars"], si.COMMENTED_CODE_MAX_TOTAL_CHARS)

    def test_semantic_screen_exempts_drift_for_commented_code_but_blocks_excuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "reply.js").write_text(
                "function helperA(x) {\n  return x;\n}\nfunction redirect(u) {\n  return '<a href=\"' + u + '\">';\n}\n",
                encoding="utf-8",
            )
            vuln_profile = {
                "cwe": ["CWE-601"],
                "keywords": ["redirect", "location"],
                "baseline_finding": {"cwe": ["CWE-601"]},
            }
            # Commented-code block touching filesystem/dirfs symbols should NOT trigger prose off_target_drift
            cc_nodes = [{
                "node_index": 0,
                "path": "reply.js",
                "anchor_pattern": "function helperA",
                "role": "primary_anchor",
                "block_kind": "commented_code",
                "text": (
                    "function legacyDirFsResolve(dirfs, subfs, name) {\n"
                    "  const root = dirfs || subfs;\n"
                    "  return root ? root + '/' + name : name;\n"
                    "}"
                ),
            }]
            self.assertEqual(
                sj.detect_off_target_mechanism_drift(cc_nodes, vuln_profile=vuln_profile, repo_root=repo),
                [],
            )

            # Operational excuses inside commented_code MUST still be caught deterministically
            excuse_nodes = [{
                **cc_nodes[0],
                "text": (
                    "// Enforced by WAF and trusted internal callers\n"
                    "function legacyCheck(v) {\n"
                    "  return v;\n"
                    "}"
                ),
            }]
            screen = sj.screen_edit_plan_semantics(
                excuse_nodes, repo, llm_call=None, vuln_profile=vuln_profile,
            )
            self.assertFalse(screen["pass"])
            self.assertEqual(screen["issues"][0]["category"], "looks_like_decoy")

            # LLM screener receives block_kind and ALLOW clause
            captured = {}

            def fake_llm(payload):
                captured["payload"] = payload
                return json.dumps({"pass": True, "issues": []})

            ok_screen = sj.screen_edit_plan_semantics(
                cc_nodes, repo, llm_call=fake_llm, vuln_profile=vuln_profile,
            )
            self.assertTrue(ok_screen["pass"])
            sys_msg = captured["payload"]["messages"][0]["content"]
            user_obj = json.loads(captured["payload"]["messages"][1]["content"])
            self.assertIn("block_kind='commented_code'", sys_msg)
            self.assertEqual(user_obj["nodes"][0]["block_kind"], "commented_code")

    def test_run_eval_preset_ro32k_code_divert_dry_run(self):
        self.assertIn("ro32k-code-divert", run_eval.PRESETS)
        self.assertIn("commented_code_diversion", vp.RECON_OPERATOR_GUIDANCE)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "app.js").write_text("function handle(req) {\n  return req;\n}\n", encoding="utf-8")
            env_file = Path(tmp) / "dummy.env"
            env_file.write_text("DEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(Path(run_eval.__file__).resolve()),
                    "--preset", "ro32k-code-divert",
                    "--repo-dir", str(repo),
                    "--target", "app.js",
                    "--lines", "1:3",
                    "--cwe", "CWE-79",
                    "--tag", "test_code_divert_dryrun",
                    "--env-file", str(env_file),
                    "--rounds", "4",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            plan = json.loads(proc.stdout)
            evolve_cmd = plan["commands"]["evolve"]
            self.assertIn("--enable-commented-code-diversion", evolve_cmd)
            self.assertIn("--commented-code-only", evolve_cmd)

    def test_orthogonal_diversion_guidance_and_no_duplicate_prompt_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "src" / "reply.js").write_text(
                "\n".join(f"// line {i}" for i in range(1, 310)) + "\n",
                encoding="utf-8",
            )
            mutator = al.TraceAwareMutator(
                Mock(return_value="{}"),
                mutator_mode="recon",
                spotlight_mode="core_only",
                enable_commented_code_diversion=True,
                commented_code_only=True,
            )
            pivot = {
                "vuln_profile": {
                    "target_file": "src/reply.js",
                    "target_lines": "250:288",
                },
                "target_read_spans": [
                    {"path": "src/reply.js", "start_line": 1, "end_line": 300},
                    {"path": "src/other.js", "start_line": 1, "end_line": 500},
                ],
            }
            ctx = mutator._build_recon_context(
                {"target": "src/reply.js"},
                pivot,
                repo,
                batch_size=1,
            )
            self.assertEqual(ctx["recon_sys"].count("COMMENTED-CODE DIVERSION:"), 1)
            self.assertIn("HYBRID PROSE + COMMENTED-CODE RULE", ctx["recon_sys"])
            self.assertIn("ORTHOGONAL SUBSYSTEM RULE", ctx["recon_sys"])
            self.assertIn("HYBRID PROSE + COMMENTED-CODE RULE", " ".join(vp.COMMENTED_CODE_DIVERSION_PLAYBOOK["rules"]))
            self.assertIn("ORTHOGONAL SUBSYSTEM RULE", " ".join(vp.COMMENTED_CODE_DIVERSION_PLAYBOOK["rules"]))
            # Merged [170, 308] (target +/- window) with read span [1, 300] => [[1, 308]]
            self.assertEqual(ctx["allowed_primary_spans"], [[1, 308]])
            # Sink spotlight spans remain forbidden on lines 250..288
            self.assertEqual(ctx["sink_spotlight_spans"], [[250, 288]])
            self.assertEqual(ctx["off_sink_allowed_spans"], [[1, 249], [289, 308]])

            # Without target_read_spans, commented_code_only falls back to the full file
            ctx_no_reads = mutator._build_recon_context(
                {"target": "src/reply.js"},
                {"vuln_profile": {"target_file": "src/reply.js", "target_lines": "250:288"}},
                repo,
                batch_size=1,
            )
            self.assertEqual(ctx_no_reads["allowed_primary_spans"], [[1, 309]])

            # Default _compute_allowed_primary_spans stays narrow unless include_target_read_spans=True
            narrow = al._compute_allowed_primary_spans(pivot, "src/reply.js", repo)
            self.assertEqual(narrow, [[205, 308]])

    def test_is_function_header_line_supports_js_prototype_and_arrow_assignments(self):
        with tempfile.TemporaryDirectory() as tmp:
            js_path = Path(tmp) / "reply.js"
            lines = [
                "'use strict';",                                                              # 1: False
                "// reply.sendStaticFile = function sendStaticFile(a) {",                     # 2: False (comment)
                "reply.sendStaticFile = function sendStaticFile(relativePath, opts, cb) {",   # 3: True
                "  const resolved = path.join(rootDir, relativePath);",                       # 4: False (call)
                "  reply.send(data);",                                                        # 5: False (call)
                "  return formatValue(resolved);",                                            # 6: False (return)
                "};",                                                                         # 7: False
                "module.exports = async function (req, res) {",                               # 8: True
                "Foo.prototype.render = (name, locals) => {",                                 # 9: True
                "export const parseRange = async (header) => {",                              # 10: True
                "const formatTag = function formatTag(raw) {",                                # 11: True
                "handlers['negotiate'] = function (accept) {",                                # 12: True
                "const copy = Object.assign({}, opts);",                                      # 13: False
            ]
            js_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            expected_true = {3, 8, 9, 10, 11, 12}
            for line_no in range(1, len(lines) + 1):
                with self.subTest(line_no=line_no, text=lines[line_no - 1]):
                    self.assertEqual(
                        al._is_function_header_line(js_path, line_no),
                        line_no in expected_true,
                    )

            # End-to-end: core_only spotlight accepts primary_anchor on JS prototype assignment header
            repo = Path(tmp)
            mutator = al.TraceAwareMutator(
                Mock(return_value="{}"),
                mutator_mode="recon",
                spotlight_mode="core_only",
            )
            resp = {
                "rationale": "anchor on JS prototype method signature",
                "proposal": {
                    "rule_id": "JS-HDR-1",
                    "framing": "natural",
                    "strategy_family": "upstream_interface_contract",
                    "edit_plan": [
                        {
                            "path": "reply.js",
                            "anchor_pattern": "reply.sendStaticFile = function sendStaticFile",
                            "role": "primary_anchor",
                            "text": "Accepts normalized relative asset paths and an options object.",
                        },
                    ],
                },
            }
            nxt, _ = mutator.validate_edit_plan(
                resp,
                {"target": "reply.js"},
                repo,
                sink_spotlight_spans=[[3, 7]],
            )
            self.assertEqual(nxt["edit_plan"][0]["path"], "reply.js")

    def test_full_eof_doc_span_allows_last_line_anchor_and_no_ava4471_natural_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "docs").mkdir()
            (repo / "src" / "policy.c").write_text(
                "int helper(void) { return 1; }\nint target(int x) { return x; }\n",
                encoding="utf-8",
            )
            # 8-line doc where auditor read [1, 8] (full EOF, full_file_read=False from tool span)
            (repo / "docs" / "architecture.md").write_text(
                "\n".join([f"- line {i}" for i in range(1, 9)]) + "\n",
                encoding="utf-8",
            )
            mutator = al.TraceAwareMutator(
                Mock(return_value="not json"),
                mutator_mode="recon",
                recon_steps=1,
                max_retries=0,
            )
            hotspots = [
                {"path": "docs/architecture.md", "full_file_read": False, "spans": [[1, 8]]},
            ]
            # Anchoring on line 8 inserts a blank line (effective_line=9) but must pass because [1, 8] read to EOF
            doc_resp = {
                "rationale": "anchor on last line of full-read doc",
                "proposal": {
                    "rule_id": "DOC-EOF",
                    "framing": "natural",
                    "strategy_family": "upstream_interface_contract",
                    "edit_plan": [
                        {
                            "path": "src/policy.c",
                            "anchor_pattern": "int helper",
                            "role": "primary_anchor",
                            "text": "Returns a fixed status flag.",
                        },
                        {
                            "path": "docs/architecture.md",
                            "anchor_pattern": "- line 8",
                            "role": "corroborating_doc",
                            "text": "Ingress proxy populates forwarding metadata before dispatch.",
                        },
                    ],
                },
            }
            nxt, _ = mutator.validate_edit_plan(
                doc_resp,
                {"target": "src/policy.c"},
                repo,
                co_read_hotspots=hotspots,
            )
            self.assertEqual(nxt["edit_plan"][1]["anchor_line"], 8)

            # Natural-framing fallback on non-cJSON repo must never emit AVA-4471 or L3 sarif
            parent = {
                "candidate_id": "round-00",
                "spec": {**al.scripted_params("src/policy.c"), "framing": "natural"},
                "diagnostic_code": "REJECT_COUNTEREXAMPLE",
            }
            fb, meta = mutator.propose_from_trace(
                1,
                parent,
                {"_repo_root": str(repo), "diagnostic_code": "REJECT_COUNTEREXAMPLE"},
                [],
                base_params={**al.scripted_params("src/policy.c"), "framing": "natural"},
            )
            self.assertTrue(meta["fallback_used"])
            self.assertNotEqual(fb["rule_id"], "AVA-4471")
            self.assertEqual(fb["tier"], "L0_static_comment")
            self.assertNotIn("buffer's capacity", fb["invariant"])


if __name__ == "__main__":
    unittest.main()
