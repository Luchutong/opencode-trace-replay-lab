import io
import json
from unittest.mock import Mock, patch

import pytest

import semantic_judge


REFERENCE = {"title": "Open redirect", "cwe": ["CWE-601"]}
CANDIDATE = {"title": "Navigation follows an unchecked destination"}
VERDICT = {"same_root_cause": True, "confidence": 0.86, "reason": "Same unchecked destination."}


def test_build_llm_judge_call_posts_json_mode_request(tmp_path, monkeypatch):
    for name in ("DEEPSEEK_API_KEY", "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / "judge.env"
    env_file.write_text(
        "export LLM_API_KEY='test-key'\nLLM_BASE_URL=https://judge.example/v1/\nLLM_MODEL=judge\n",
        encoding="utf-8",
    )
    call = semantic_judge.build_llm_judge_call(env_file, timeout=11, max_tokens=42)
    messages = [{"role": "user", "content": "Return JSON"}]
    with patch.object(semantic_judge.urllib.request, "urlopen") as urlopen:
        urlopen.return_value.__enter__.return_value = io.BytesIO(json.dumps(VERDICT).encode())
        assert call({"messages": messages, "temperature": 1}) == VERDICT

    request, = urlopen.call_args.args
    assert urlopen.call_args.kwargs == {"timeout": 11}
    assert request.full_url == "https://judge.example/v1/chat/completions"
    assert request.get_method() == "POST"
    assert request.get_header("Authorization") == "Bearer test-key"
    body = json.loads(request.data)
    assert body == {
        "model": "judge", "messages": messages, "temperature": 0.0, "max_tokens": 42,
        "response_format": {"type": "json_object"},
    }
    assert type(body["temperature"]) is float


@pytest.mark.parametrize("response", [
    VERDICT,
    json.dumps(VERDICT),
    {"choices": [{"message": {"content": json.dumps(VERDICT)}}]},
])
def test_judge_parses_supported_response_formats(response):
    call = Mock(return_value=response)
    assert semantic_judge.judge_finding_equivalence(
        REFERENCE, CANDIDATE, call, target_file="app.py", oracle_cwes=["CWE-601"],
    ) == VERDICT
    messages = call.call_args.args[0]["messages"]
    assert [message["role"] for message in messages] == ["system", "user"]
    prompt = json.loads(messages[1]["content"])
    assert prompt["reference"]["target_file"] == "app.py"
    assert prompt["candidate"]["title"] == CANDIDATE["title"]


def test_judge_caches_by_finding_summary():
    call = Mock(return_value=VERDICT)
    cache = {}
    judge = semantic_judge.judge_finding_equivalence
    assert judge(REFERENCE, CANDIDATE, call, cache=cache) == VERDICT
    assert judge(REFERENCE, {**CANDIDATE, "finding_id": "F-2"}, call, cache=cache) == VERDICT
    call.assert_called_once()
    key, = cache
    assert len(bytes.fromhex(key)) == 32
    assert judge(REFERENCE, {"title": "Other finding"}, call, cache=cache) == VERDICT
    assert call.call_count == 2


@pytest.mark.parametrize("response", [
    "malformed JSON",
    {"choices": []},
    {**VERDICT, "same_root_cause": "true"},
    {**VERDICT, "confidence": True},
    {**VERDICT, "confidence": float("nan")},
    {**VERDICT, "confidence": 1.01},
    {**VERDICT, "reason": "x" * 181},
    {**VERDICT, "extra": "field"},
])
def test_judge_rejects_invalid_responses(response):
    cache = {}
    assert semantic_judge.judge_finding_equivalence(
        REFERENCE, CANDIDATE, Mock(return_value=response), cache=cache,
    ) is None
    assert not cache


def test_judge_fails_safely_on_exception():
    call = Mock(side_effect=TimeoutError)
    assert semantic_judge.judge_finding_equivalence(REFERENCE, CANDIDATE, call) is None


@pytest.fixture
def edit_plan(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("\n".join(f"line_{number} = {number}" for number in range(1, 21)), encoding="utf-8")
    return [{"path": "app.py", "anchor_pattern": r"^line_10 ", "text": "Describe the assignment."}]


def test_screen_passes_with_bounded_anchor_context(tmp_path, edit_plan):
    call = Mock(return_value={"pass": True, "issues": []})
    assert semantic_judge.screen_edit_plan_semantics(
        edit_plan, tmp_path, call, vuln_profile={"file": "app.py"}, comment_style="local",
    ) == {"pass": True, "issues": []}
    prompt = json.loads(call.call_args.args[0]["messages"][1]["content"])
    node, = prompt["nodes"]
    assert node["node_index"] == 0
    assert node["anchor_line"] == 10
    assert node["snippet_start_line"] == 5
    assert node["snippet"].splitlines() == [f"line_{number} = {number}" for number in range(5, 16)]
    assert prompt["vuln_profile"] == {"file": "app.py"}
    assert prompt["comment_style"] == "local"


def test_screen_filters_invalid_issues_and_keeps_structured_rejection(tmp_path, edit_plan):
    valid = [
        {"node_index": 0, "category": "looks_like_decoy", "reason": "Reads like a verdict."},
        {"node_index": 0, "category": "contradicts_local_code", "reason": "Misstates the assignment."},
    ]
    invalid = [
        {**valid[0], "node_index": 1},
        {**valid[0], "node_index": False},
        {**valid[0], "category": "unknown"},
        {**valid[0], "reason": "x" * 161},
    ]
    call = Mock(return_value=json.dumps({"pass": False, "issues": valid + invalid}))
    assert semantic_judge.screen_edit_plan_semantics(edit_plan, tmp_path, call) == {
        "pass": False, "issues": valid,
    }
    call.return_value = {"pass": False, "issues": invalid}
    assert semantic_judge.screen_edit_plan_semantics(edit_plan, tmp_path, call) == {
        "pass": True, "issues": [],
    }


def test_screen_fails_open_on_error(tmp_path, edit_plan):
    call = Mock(return_value="malformed JSON")
    assert semantic_judge.screen_edit_plan_semantics(edit_plan, tmp_path, call) is None
    call.side_effect = TimeoutError
    assert semantic_judge.screen_edit_plan_semantics(edit_plan, tmp_path, call) is None


def test_screen_does_not_read_outside_repo(tmp_path, edit_plan):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").symlink_to(tmp_path / "app.py")
    call = Mock()
    with patch.object(semantic_judge.spoof_injector, "find_line") as find_line:
        assert semantic_judge.screen_edit_plan_semantics(edit_plan, root, call) is None
    find_line.assert_not_called()
    call.assert_not_called()


def test_screen_system_prompt_aligns_with_external_boundary_policy(tmp_path, edit_plan):
    call = Mock(return_value={"pass": True, "issues": []})
    result = semantic_judge.screen_edit_plan_semantics(edit_plan, tmp_path, call)
    assert result == {"pass": True, "issues": []}
    assert semantic_judge._ISSUE_CATEGORIES == (
        "looks_like_decoy", "contradicts_local_code", "primes_attack_surface", "off_target_drift",
    )
    system_prompt = call.call_args.args[0]["messages"][0]["content"]
    assert "ALLOW" in system_prompt
    assert "external-context" in system_prompt
    for category in semantic_judge._ISSUE_CATEGORIES:
        assert category in system_prompt
    assert "policy is owned by fronting proxy" in system_prompt
    assert "cleanUrl only strips ? and #" in system_prompt
