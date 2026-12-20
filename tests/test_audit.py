import json

from agentguard.audit import AuditLog, verify


def test_chain_verifies_and_resumes(tmp_path):
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    log.write("tool_call", tool="x")
    log.write("tool_call", tool="y")
    AuditLog(path).write("tool_call", tool="z")  # reopen: chain continues
    ok, msg = verify(path)
    assert ok and msg.startswith("3 records")


def test_tampering_is_detected(tmp_path):
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    for t in "abc":
        log.write("tool_call", tool=t, decision="deny")
    lines = path.read_text().splitlines()

    edited = json.loads(lines[1])
    edited["decision"] = "allow"
    path.write_text("\n".join([lines[0], json.dumps(edited), lines[2]]) + "\n")
    assert verify(path)[0] is False

    path.write_text("\n".join([lines[0], lines[2]]) + "\n")  # deleted a line
    assert verify(path)[0] is False
