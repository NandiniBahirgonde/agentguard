import pytest

from agentguard.policy import ArgRule, Policy, PolicyError


def test_prefix_blocks_traversal():
    rule = ArgRule(prefix=["workspace"])
    assert rule.check("path", "workspace/a.txt") is None
    assert rule.check("path", "./workspace/sub/b.txt") is None
    assert rule.check("path", "workspace/../../etc/passwd")
    assert rule.check("path", "workspace-evil/a.txt")  # sibling dir with a shared prefix
    assert rule.check("path", "/etc/passwd")


def test_domain_allowlist_rejects_lookalikes():
    rule = ArgRule(allowed_domains=["python.org"])
    assert rule.check("url", "https://docs.python.org/3/") is None
    assert rule.check("url", "https://python.org.evil.example/")
    assert rule.check("url", "https://evilpython.org/")
    assert rule.check("url", "not a url")


def test_pattern_and_max_length():
    rule = ArgRule(pattern=r"[a-z]+@corp\.com", max_length=30)
    assert rule.check("to", "amy@corp.com") is None
    assert rule.check("to", "amy@corp.com.evil.example")
    assert rule.check("to", "a" * 40 + "@corp.com")


def test_invalid_policies_are_rejected():
    with pytest.raises(PolicyError):
        Policy.from_dict({"default": "maybe"})
    with pytest.raises(PolicyError):
        Policy.from_dict({"tools": {"x": {"allow": True, "args": {"a": {"pattern": "("}}}}})
    with pytest.raises(PolicyError):
        Policy.from_dict({"results": {"injection": "shrug"}})


def test_yaml_off_is_accepted(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("results:\n  llm_judge: off\n")
    assert Policy.load(path).llm_judge == "off"


def test_example_policy_loads():
    from pathlib import Path

    policy = Policy.load(Path(__file__).parent.parent / "examples" / "policy.yaml")
    assert policy.rule_for("run_shell").allow is False
    assert policy.rule_for("unknown") is None
