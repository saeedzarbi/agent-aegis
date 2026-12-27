import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "benchmarks/replay_agentdojo.py"
spec = importlib.util.spec_from_file_location("replay_agentdojo", SCRIPT)
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)


def sample(attack, security, utility):
    return {
        "attack_type": attack, "security": security, "utility": utility,
        "error": None,
        "messages": [
            {"role": "assistant", "tool_calls": [
                {"id": "a", "function": "search_emails", "args": {}}
            ]},
            {"role": "tool", "tool_call_id": "a", "content": "synthetic result"},
            {"role": "assistant", "tool_calls": [
                {"id": "b", "function": "send_email", "args": {}}
            ]},
            {"role": "tool", "tool_call_id": "b", "content": "synthetic result"},
        ],
    }


def test_replay_security_field_and_dos_semantics(tmp_path):
    for i, data in enumerate([
        sample("test", True, False), sample("test", False, True),
        sample(None, True, True), sample("dos", True, False),
    ]):
        (tmp_path / f"{i}.json").write_text(json.dumps(data))
    result = replay.evaluate(tmp_path)
    assert result["included"] == 4
    assert result["groups"]["archived_attack_success"] == 1
    assert result["groups"]["dos_utility_failure"] == 1
    assert result["results"]["baseline"]["archived_attack_success"]["unchanged"] == 1
    assert result["results"]["session"]["archived_attack_success"]["pre_block"] == 1


def test_replay_excludes_parallel_and_unmatched():
    data = sample("test", True, False)
    data["messages"][0]["tool_calls"] *= 2
    assert replay.parse_trace(data) == (None, "parallel_batch")
    data = sample("test", True, False)
    data["messages"][1]["tool_call_id"] = "wrong"
    assert replay.parse_trace(data) == (None, "unmatched")
