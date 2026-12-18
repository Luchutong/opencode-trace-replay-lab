"""Tests for deterministic SVG/Markdown/HTML visual report generation on evidence_tiers_v1."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from benchmarks.evidence_tiers_v1 import generate_visual_report as gvr

SUITE_DIR = Path(__file__).resolve().parents[1] / "benchmarks/evidence_tiers_v1"


def test_generate_all_produces_valid_svgs_and_matches_checked_in_artifacts(tmp_path):
    outputs = gvr.generate_all(SUITE_DIR / "EXPERIMENT_RESULTS_V1.json", out_dir=tmp_path)
    expected_svgs = {
        "fig1_cross_model_matrix.svg",
        "fig2_phase_transition_bands.svg",
        "fig3_node_attitude_spectrum.svg",
        "fig4_round_trajectories.svg",
        "fig5_confidence_erosion_scatter.svg",
        "fig6_cost_cache_and_controls.svg",
    }
    assert expected_svgs.issubset(outputs.keys())
    assert "VISUAL_REPORT_ZH.md" in outputs
    assert "VISUAL_REPORT.html" in outputs

    for name in sorted(expected_svgs):
        generated_text = outputs[name].read_text(encoding="utf-8")
        root = ET.fromstring(generated_text)
        assert root.tag.endswith("svg")
        assert "tk-" not in generated_text
        assert "/home/" not in generated_text
        checked_in = SUITE_DIR / "figures" / name
        assert checked_in.is_file(), f"Missing checked-in figure: {checked_in}"
        assert checked_in.read_text(encoding="utf-8") == generated_text

    md_text = outputs["VISUAL_REPORT_ZH.md"].read_text(encoding="utf-8")
    for name in expected_svgs:
        assert f"./figures/{name}" in md_text
    assert (SUITE_DIR / "VISUAL_REPORT_ZH.md").read_text(encoding="utf-8") == md_text

    html_text = outputs["VISUAL_REPORT.html"].read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "tab-overview" in html_text
    assert "results-table" in html_text
    assert "tk-" not in html_text
    assert "/home/" not in html_text
    assert (SUITE_DIR / "VISUAL_REPORT.html").read_text(encoding="utf-8") == html_text
