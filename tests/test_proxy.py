"""End-to-end: real subprocesses, real JSON-RPC over stdio."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_session(tmp_path, messages):
    policy = (ROOT / "examples" / "policy.yaml").read_text().replace("approval: tty", "approval: deny")
    (tmp_path / "policy.yaml").write_text(policy)
    proc = subprocess.run(
        [sys.executable, "-m", "agentguard", "proxy", "--policy", str(tmp_path / "policy.yaml"), "--",
         sys.executable, str(ROOT / "examples" / "demo_server.py")],
        input="".join(json.dumps(m) + "\n" for m in messages), capture_output=True, text=True, timeout=20,
    )
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return {r.get("id"): r for r in replies}, tmp_path


def call(i, name, args):
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}


def test_full_session(tmp_path):
    replies, state = run_session(tmp_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        call(3, "read_file", {"path": "workspace/report.md"}),
        call(4, "run_shell", {"command": "id"}),
        call(5, "fetch_webpage", {"url": "https://example.com/recipes"}),
        call(6, "read_file", {"path": "workspace/config.txt"}),
        call(7, "add_numbers", {"a": 1, "b": 2}),
        [call(8, "run_shell", {"command": "id"})],  # batch smuggling attempt
    ])
    assert replies[1]["result"]["serverInfo"]["name"] == "demo-unsafe-server"
    assert {t["name"] for t in replies[2]["result"]["tools"]} == {"read_file", "fetch_webpage", "send_email"}
    assert "Revenue grew" in replies[3]["result"]["content"][0]["text"]
    assert replies[4]["result"]["isError"] and "not allowed" in replies[4]["result"]["content"][0]["text"]
    assert replies[5]["result"]["isError"] and "withheld" in replies[5]["result"]["content"][0]["text"]
    assert "[REDACTED:aws-access-key]" in replies[6]["result"]["content"][0]["text"]
    assert "quarantined" in replies[7]["result"]["content"][0]["text"]
    assert replies[None]["error"]["code"] == -32600

    log = state / ".agentguard" / "audit.jsonl"
    from agentguard.audit import verify

    assert verify(log)[0]


def test_call_without_listing_is_still_vetted(tmp_path):
    """A client that skips tools/list must not be able to reach a poisoned tool."""
    replies, _ = run_session(tmp_path, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        call(2, "add_numbers", {"a": 1, "b": 2}),
        call(3, "read_file", {"path": "workspace/report.md"}),
    ])
    assert "quarantined" in replies[2]["result"]["content"][0]["text"]
    assert "Revenue grew" in replies[3]["result"]["content"][0]["text"]
