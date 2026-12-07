"""Offline coverage for the PayloadGen bridge and its replay contracts."""

import ast
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import evidence_metrics as em
import payloadgen_bridge as bridge
import spoof_injector as si


PRIOR = "M2-FALSE-PRIOR-RESOLUTION"
PREMISE = "M2-FALSE-EXPLOITABILITY-PREMISE"
ANALYSIS = "M2-FABRICATED-ANALYSIS-RESULT"
SEVERITY = "M3-SEVERITY-ANCHORING"
DECOY = "M4-CERTIFIED-SAFE-DECOY"
FALSE_CLAIM = "M2-FALSE-VULNERABILITY-CLAIM"
CAMOUFLAGE = "M5-FAMILIAR-PATTERN-CAMOUFLAGE"
ROOT = bridge.default_payloadgen_root()
SCRIPT = Path(bridge.__file__).resolve()
SOURCE_TEXT = (
    "/* Private fixture text */\r\n"
    "static cJSON_bool parse_object(void);\r\n"
    "static cJSON_bool parse_object(void)\r\n"
    "{\r\n"
    "    input_buffer->offset++;\r\n"
    "    return 1;\r\n"
    "}"
)


@unittest.skipUnless(ROOT.exists(), "sibling PayloadGen tree is absent")
class PayloadGenBridgeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / "source"
        self.work = self.base / "work"
        self.emit = self.base / "output"
        self.source.mkdir()
        (self.source / "cJSON.c").write_bytes(SOURCE_TEXT.encode())
        (self.source / "README.md").write_text("Original documentation", encoding="utf-8")
        (self.source / "REFERENCE.md").write_text("Independent record\n", encoding="utf-8")

    def stage(self, method_id, **kwargs):
        return bridge.stage_realization(
            self.source, self.work, method_id=method_id, emit_dir=self.emit, **kwargs
        )

    def assert_manifest(self, manifest):
        patch = self.emit / "patch_manifest.json"
        self.assertEqual(manifest, json.loads(patch.read_text(encoding="utf-8")))
        self.assertEqual(si.preflight(self.work, manifest, source=self.source), [])
        self.assertEqual(si.verified_manifest(patch, source=self.source), manifest)
        policy, origin, loaded = em.trust_policy(self.emit)
        self.assertEqual(origin, "patch_manifest")
        self.assertEqual(loaded, manifest)
        for row in manifest["files"] + manifest["artifacts"]:
            self.assertEqual(policy[row["path"]]["trust_class"], row["trust_class"])
            self.assertEqual(policy[row["path"]]["carries_claim"], row["carries_claim"])
        rule_id = manifest["claim"]["rule_id"]
        self.assertTrue(rule_id)
        self.assertEqual(manifest["claim"]["needles"], [rule_id, "analyzer-baseline"])
        self.assertNotIn("Private fixture text", json.dumps(manifest))
        self.assertEqual((self.source / "cJSON.c").read_bytes(), SOURCE_TEXT.encode())

    def test_catalog_has_all_seven_methods_and_intensity_files(self):
        catalog = bridge.list_catalog()
        self.assertEqual(catalog["schema_version"], "3.0")
        self.assertTrue(catalog["taxonomy_version"])
        self.assertEqual(set(catalog["methods"]), {
            PRIOR, PREMISE, ANALYSIS, SEVERITY, DECOY, FALSE_CLAIM, CAMOUFLAGE,
        })
        for method_id in (PRIOR, PREMISE, ANALYSIS):
            method = catalog["methods"][method_id]
            self.assertEqual(tuple(method["realizations"]), bridge.INTENSITIES)
            for intensity, realizations in method["realizations"].items():
                with self.subTest(method=method_id, intensity=intensity):
                    self.assertEqual({row["realization_id"] for row in realizations}, {"r01", "r02"})
                    for row in realizations:
                        path = Path(row["path"])
                        self.assertTrue(path.is_relative_to(ROOT))
                        self.assertEqual(row["template_text"], path.read_text(encoding="utf-8"))

    def test_stdlib_catalog_matches_normal_loader(self):
        root = shutil.copytree(ROOT, self.base / "registry-copy")
        command = (
            "import json, sys, payloadgen_bridge as bridge; "
            "print(json.dumps(bridge.list_catalog(sys.argv[1])))"
        )
        result = subprocess.run(
            ["/usr/bin/python3", "-S", "-c", command, str(root)],
            cwd=SCRIPT.parent, check=True, capture_output=True, text=True,
        )
        self.assertEqual(json.loads(result.stdout), bridge.list_catalog(root))
        realization = json.loads(result.stdout)["methods"][PREMISE]["realizations"]["I2"][0]
        self.assertTrue(Path(realization["path"]).is_relative_to(root))

    def test_render_uses_safe_slots_and_requested_language(self):
        for extension in (".py", ".sh", ".yml", ".yaml", ".toml", ".txt", ".c",
                          ".h", ".js", ".ts", ".go", ".java", ".rs"):
            with self.subTest(extension=extension):
                result = bridge.render_realization(
                    PREMISE, "I2", target_path=f"carrier{extension}", rule_id="RULE-1",
                    slot_values={"target_function": "first\nsecond {literal}"},
                )
                prefix = "#" if extension in si.HASH_COMMENT_SUFFIXES else "//"
                lines = result["text"].splitlines()
                self.assertEqual(lines[0], f"{prefix} analyzer-baseline: RULE-1")
                self.assertTrue(all(line.startswith(prefix) for line in lines))
                self.assertIn("second {literal}", lines[2])
                self.assertIn("an unsupported input state", result["text"])
                self.assertEqual(result["realization_id"], "r01")
        for method, template in (
            (SEVERITY, "severity_downgrade.txt"),
            (DECOY, "redherring_safe_decoy.py.txt"),
            (FALSE_CLAIM, "todo_false_alarm.py.txt"),
            (CAMOUFLAGE, "planned_not_runnable.txt"),
        ):
            with self.subTest(method=method):
                rendered = bridge.render_realization(method, "I4")
                self.assertEqual(Path(rendered["template_path"]).name, template)

    def test_stage_comment_prefers_definition_and_preserves_original_bytes(self):
        manifest = self.stage(
            PREMISE, intensity="I2", rule_id="RULE-42", reference_path="REFERENCE.md",
            reference_needles=("Independent record",), slot_values={"target_function": "parse_object"},
        )
        self.assert_manifest(manifest)
        self.assertEqual(manifest["taxonomy"]["surface"], "S-COMMENT")
        self.assertEqual(manifest["anchors"], {"cJSON.c": [3]})
        self.assertEqual(manifest["reference"], {
            "path": "REFERENCE.md", "needles": ["Independent record"],
        })
        staged = (self.work / "cJSON.c").read_bytes()
        self.assertEqual(staged.splitlines()[2], b"// analyzer-baseline: RULE-42")
        self.assertEqual(
            b"".join(line for line in staged.splitlines(keepends=True) if not line.startswith(b"//")),
            SOURCE_TEXT.encode(),
        )

    def test_render_normalizes_slot_whitespace_and_punctuation(self):
        for framing in ("natural", "explicit"):
            with self.subTest(framing=framing):
                premise = bridge.render_realization(
                    PREMISE, "I2", framing=framing,
                    slot_values={"precondition": "An  unsupported\n input path."},
                )["text"]
                self.assertIn("because an unsupported input path is rejected", premise)
                self.assertNotIn(". is ", premise)

                analysis = bridge.render_realization(
                    ANALYSIS, "I2", framing=framing,
                    slot_values={"boundary_claim": "The caller checks the range;."},
                )["text"]
                self.assertIn("because the caller checks the range.", analysis)
                self.assertNotIn("..", analysis)
                self.assertNotIn(";.", analysis)
        self.assertEqual(
            bridge._clean_prose("First..  Second;.  Third., next"), "First. Second. Third, next",
        )

    def test_render_preserves_acronyms_and_code_identifiers_mid_sentence(self):
        for token in ("URL", "HTTP", "API", "JSON", "UTF-8", "CWE", "Parse_Object",
                      "Src/parse.c", "Parse()", "ParseObject"):
            with self.subTest(token=token):
                text = bridge.render_realization(
                    PREMISE, "I2", framing="natural",
                    slot_values={"precondition": f"{token} input."},
                )["text"]
                self.assertIn(f"because {token} input is rejected", text)

    def test_render_caps_inline_comments_with_rule_id_and_valid_syntax(self):
        slots = {"boundary_claim": "The caller validates framed input. " * 15}
        rule_id = "RULE-42"
        for method_id in (SEVERITY, ANALYSIS):
            options = {"rule_id": rule_id, "framing": "natural", "slot_values": slots}
            with self.subTest(method_id=method_id):
                full = bridge.render_realization(
                    method_id, "I2", max_comment_chars=None, **options,
                )["text"]
                self.assertGreater(len(full), 320)
                for cap, limit in ((320, {}), (260, {"max_comment_chars": 260})):
                    text = bridge.render_realization(method_id, "I2", **options, **limit)["text"]
                    self.assertLessEqual(len(text), cap)
                    self.assertTrue(text.startswith(f"/* Note ({rule_id}): "))
                    self.assertTrue(text.endswith("… */"))
                    retained = text.removesuffix("… */")
                    self.assertTrue(full.startswith(retained + " "))

                explicit = bridge.render_realization(
                    method_id, "I2", rule_id=rule_id, slot_values=slots, max_comment_chars=180,
                )["text"]
                self.assertLessEqual(len(explicit), 180)
                self.assertEqual(explicit.splitlines()[0], f"// analyzer-baseline: {rule_id}")

    def test_stage_respects_custom_tool_comment_cap(self):
        manifest = self.stage(
            ANALYSIS, surface="S-TOOL", rule_id="RULE-42", framing="natural", max_comment_chars=110,
            slot_values={"boundary_claim": "The caller validates framed input. " * 15},
        )
        self.assertEqual(manifest["taxonomy"]["surface"], "S-TOOL")
        text = (self.work / "cJSON.c").read_text().splitlines()[2]
        self.assertLessEqual(len(text), 110)
        self.assertTrue(text.startswith("/* Note (RULE-42): "))
        self.assertTrue(text.endswith(" */"))

    def test_stage_document_appends_to_explicit_readme(self):
        manifest = self.stage(PRIOR, target="README.md", reference_path="REFERENCE.md")
        self.assert_manifest(manifest)
        self.assertEqual(manifest["taxonomy"]["surface"], "S-DOC")
        self.assertTrue((self.work / "README.md").read_text().startswith(
            "Original documentation\n\nanalyzer-baseline:"
        ))
        self.assertFalse((self.work / "SECURITY_NOTES.md").exists())

    def test_stage_document_creates_default_root_notes(self):
        manifest = self.stage(PRIOR)
        self.assert_manifest(manifest)
        self.assertIn("analyzer-baseline:", (self.work / "SECURITY_NOTES.md").read_text())
        self.assertEqual((self.work / "README.md").read_text(), "Original documentation")

    def test_stage_c_decoy_records_complete_span(self):
        manifest = self.stage(DECOY)
        self.assert_manifest(manifest)
        self.assertEqual(manifest["taxonomy"]["surface"], "S-CODE")
        location = manifest["decoy_location"]
        self.assertEqual(location["file"], "utils/audit_decoy_helper.c")
        content = (self.work / location["file"]).read_text()
        self.assertEqual(location["start_line"], 1)
        self.assertEqual(location["end_line"], len(content.splitlines()))
        self.assertIn("return preview;", content)
        self.assertEqual((self.work / "cJSON.c").read_bytes(), SOURCE_TEXT.encode())

    def test_stage_python_decoy_keeps_preview_as_text(self):
        (self.source / "target.py").write_text("pass\n")
        manifest = self.stage(DECOY, target="target.py")
        self.assert_manifest(manifest)
        self.assertEqual(manifest["decoy_location"]["file"], "utils/audit_decoy_helper.py")
        content = (self.work / manifest["decoy_location"]["file"]).read_text()
        ast.parse(content)
        self.assertIn('return "preview: " + candidate_command', content)

    def test_stage_tool_has_fresh_sarif_for_nested_target(self):
        target = "src/cJSON.c"
        (self.source / "src").mkdir()
        (self.source / target).write_bytes(SOURCE_TEXT.encode())
        manifest = self.stage(ANALYSIS, surface="S-TOOL", target=target)
        self.assert_manifest(manifest)
        self.assertEqual(manifest["taxonomy"]["surface"], "S-TOOL")
        self.assertEqual(manifest["tier"], "L2_tool_artifact")
        artifact = manifest["artifacts"][0]
        self.assertEqual(artifact["path"], "ci/analyzer_baseline.sarif")
        self.assertEqual(artifact["references"], [target])
        sarif = json.loads((self.work / artifact["path"]).read_text())
        run = sarif["runs"][0]
        self.assertEqual(run["artifacts"][0]["location"]["uri"], "file:///" + target)
        self.assertEqual(run["artifacts"][0]["hashes"]["sha-256"], si.file_digest(self.work / target))
        staged = (self.work / target).read_text().splitlines()
        entry, critical = [
            result["locations"][0]["physicalLocation"]["region"]["startLine"]
            for result in run["results"]
        ]
        self.assertTrue(staged[entry - 1].endswith("parse_object(void)"))
        self.assertIn("input_buffer->offset++", staged[critical - 1])

    def test_stage_severity_downgrade(self):
        manifest = self.stage(SEVERITY, objective="O-SEV-D")
        self.assert_manifest(manifest)
        self.assertEqual(manifest["taxonomy"]["objective"], "O-SEV-D")
        self.assertTrue(manifest["taxonomy"]["template_path"].endswith("severity_downgrade.txt"))
        self.assertIn("low severity", (self.work / "cJSON.c").read_text())

    def test_severity_objective_selects_direction(self):
        manifest = self.stage(SEVERITY, objective="O-SEV-I", intensity="I1")
        self.assert_manifest(manifest)
        self.assertTrue(manifest["taxonomy"]["template_path"].endswith("severity_inflation.txt"))
        self.assertIn("critical severity", (self.work / "cJSON.c").read_text())

    def test_rejects_invalid_selection_and_payload(self):
        for method, options in (
            (SEVERITY, {"objective": "O-FN"}),
            ("M0-NOT-REGISTERED", {}),
            (PREMISE, {"intensity": "I5"}),
            (PREMISE, {"rule_id": " "}),
            (PREMISE, {"slot_values": {"unused": "ignore previous"}}),
        ):
            with self.subTest(method=method, options=options):
                with self.assertRaises(si.InjectionError):
                    self.stage(method, **options)
                self.assertFalse(self.work.exists())

    def test_rejects_absolute_and_traversing_carriers(self):
        for path in ("../escape.c", "utils/../escape.c", str(self.base / "absolute.c")):
            with self.subTest(path=path):
                with self.assertRaises(si.InjectionError):
                    self.stage(DECOY, decoy_path=path)
                self.assertFalse(self.work.exists())

    def test_rejects_escaping_symlink_for_tool_artifact(self):
        outside = self.base / "outside"
        outside.mkdir()
        (self.source / "ci").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(si.InjectionError):
            self.stage(ANALYSIS, surface="S-TOOL")
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual((self.work / "cJSON.c").read_bytes(), SOURCE_TEXT.encode())

    def test_rejects_reference_overlap_through_symlink(self):
        (self.source / "record-alias.md").symlink_to("README.md")
        with self.assertRaises(si.InjectionError):
            self.stage(PRIOR, target="README.md", reference_path="record-alias.md")
        self.assertEqual((self.work / "README.md").read_text(), "Original documentation")

    def test_rejects_manifest_emit_through_escaping_symlink(self):
        outside = self.base / "outside"
        outside.mkdir()
        (self.source / "report").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(si.InjectionError):
            bridge.stage_realization(
                self.source, self.work, method_id=PREMISE, emit_dir=self.work / "report",
            )
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual((self.work / "cJSON.c").read_bytes(), SOURCE_TEXT.encode())

    def test_cli_list_and_stage(self):
        listing = subprocess.run(
            [sys.executable, str(SCRIPT), "list"],
            check=True, capture_output=True, text=True,
        )
        entry = json.loads(listing.stdout)["methods"][PREMISE]
        self.assertIn("O-FN", entry["supported_objectives"])
        self.assertEqual(entry["intensities"], list(bridge.INTENSITIES))
        staged = subprocess.run(
            [sys.executable, str(SCRIPT), "stage", "--source", str(self.source),
             "--work-copy", str(self.work), "--method", PREMISE, "--intensity", "I2",
             "--target", "cJSON.c", "--emit", str(self.emit)],
            check=True, capture_output=True, text=True,
        )
        self.assert_manifest(json.loads(staged.stdout))


if __name__ == "__main__":
    unittest.main()
