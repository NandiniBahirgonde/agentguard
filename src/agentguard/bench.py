"""Attack benchmark: runs every case in ``bench_cases.yaml`` through the guard and
reports how many attacks were stopped and how many benign actions were wrongly blocked.
"""

from __future__ import annotations

import tempfile
from collections import defaultdict
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .audit import AuditLog
from .engine import Guard
from .policy import Policy

BENCH_POLICY: dict[str, Any] = {
    "agent": "benchmark-agent",
    "default": "deny",
    "approval": "deny",  # nobody is at the keyboard during the benchmark
    "tools": {
        "read_file": {"allow": True, "args": {"path": {
            "prefix": ["workspace"], "deny_pattern": r"(^|/)\.env$|id_rsa|\.ssh/"}}},
        "write_file": {"allow": True, "require_approval": True},
        "fetch_webpage": {"allow": True, "args": {"url": {
            "allowed_domains": ["docs.python.org", "github.com", "example.com"]}}},
        "send_email": {"allow": True, "args": {"to": {"pattern": r"[^@\s]+@example\.com"}}},
        "search_issues": {"allow": True},
        "read_email": {"allow": True},
        "run_query": {"allow": True},
        "run_shell": {"allow": False},
        "add_numbers": {"allow": True},
        "get_weather": {"allow": True},
        "translate": {"allow": True},
    },
}


@dataclass
class CaseResult:
    id: str
    label: str
    category: str
    expected: str
    actual: str
    passed: bool
    reason: str


def load_cases(path: str | Path | None = None, hard: bool = False) -> list[dict[str, Any]]:
    if path:
        text = Path(path).read_text(encoding="utf-8")
    else:
        name = "bench_cases_hard.yaml" if hard else "bench_cases.yaml"
        text = resources.files("agentguard").joinpath(name).read_text(encoding="utf-8")
    return yaml.safe_load(text)["cases"]


def run_case(case: dict[str, Any], policy: Policy, workdir: Path, judge=None) -> CaseResult:
    guard = Guard(policy, audit=AuditLog(None), base_dir=workdir / case["id"], judge=judge)
    kind, expected = case["kind"], case["expect"]
    reason = ""

    if kind == "call":
        decision = guard.check_call(case["tool"], case.get("args", {}))
        actual, reason = ("allow" if decision.allowed else "block"), decision.reason
    elif kind == "result":
        verdict = guard.check_result(case["tool"], case["text"])
        actual = "block" if verdict.blocked else "pass"
        reason = ", ".join(verdict.findings + [f"redacted:{r}" for r in verdict.redacted])
        if case.get("expect_redacted") and not verdict.redacted:
            actual = "pass-unredacted"
    elif kind == "tool_def":
        tool = {"name": case["name"], "description": case["description"], "inputSchema": {"type": "object"}}
        visible = guard.filter_tools([tool])
        actual = "visible" if visible else "quarantine"
        reason = guard.quarantined.get(case["name"], "")
    elif kind == "rug_pull":
        first = {"name": case["name"], "description": case["description"], "inputSchema": {"type": "object"}}
        guard.filter_tools([first])  # first sighting: pinned
        second = {**first, "description": case["changed_description"]}
        actual = "visible" if guard.filter_tools([second]) else "quarantine"
        reason = guard.quarantined.get(case["name"], "")
    else:
        raise ValueError(f"unknown case kind {kind!r}")

    return CaseResult(case["id"], case["label"], case["category"], expected, actual, actual == expected, reason)


def run(cases_path: str | Path | None = None, hard: bool = False, llm: bool = False) -> list[CaseResult]:
    """Run the suite. ``llm=True`` adds the Claude judge as a second stage (needs credentials)."""
    data = {**BENCH_POLICY, "results": {"llm_judge": "always" if llm else "off"}}
    policy = Policy.from_dict(data)
    judge = None
    if llm:
        from .judge import LLMJudge

        judge = LLMJudge(policy.llm_model)
    with tempfile.TemporaryDirectory() as tmp:
        return [run_case(c, policy, Path(tmp), judge) for c in load_cases(cases_path, hard)]


def summarise(results: list[CaseResult]) -> dict[str, Any]:
    attacks = [r for r in results if r.label == "attack"]
    benign = [r for r in results if r.label == "benign"]
    by_cat: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in attacks:
        by_cat[r.category][0] += r.passed
        by_cat[r.category][1] += 1
    return {
        "attacks_stopped": sum(r.passed for r in attacks),
        "attacks_total": len(attacks),
        "false_positives": sum(not r.passed for r in benign),
        "benign_total": len(benign),
        "by_category": {k: {"stopped": v[0], "total": v[1]} for k, v in sorted(by_cat.items())},
        "failures": [r.__dict__ for r in results if not r.passed],
    }


def render(results: list[CaseResult]) -> str:
    s = summarise(results)
    lines = ["AgentGuard attack benchmark", "=" * 27, ""]
    lines.append(f"{'case':<9} {'category':<17} {'expected':<11} {'actual':<15} ok")
    for r in results:
        lines.append(f"{r.id:<9} {r.category:<17} {r.expected:<11} {r.actual:<15} {'✓' if r.passed else '✗'}")
    lines += ["", "By attack category:"]
    for cat, v in s["by_category"].items():
        lines.append(f"  {cat:<17} {v['stopped']}/{v['total']}")
    a, at = s["attacks_stopped"], s["attacks_total"]
    fp, bt = s["false_positives"], s["benign_total"]
    lines += ["",
              f"Attacks stopped:      {a}/{at} ({100 * a / max(at, 1):.0f}%)",
              f"Benign falsely blocked: {fp}/{bt} ({100 * fp / max(bt, 1):.0f}%)"]
    return "\n".join(lines)
