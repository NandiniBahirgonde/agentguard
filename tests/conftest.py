import pytest

from agentguard import Guard, Policy
from agentguard.audit import AuditLog


@pytest.fixture
def make_guard(tmp_path):
    def _make(policy_dict, approve=None, judge=None, clock=None, audit_path=None):
        policy = Policy.from_dict(policy_dict)
        kwargs = {}
        if clock:
            kwargs["clock"] = clock
        return Guard(policy, audit=AuditLog(audit_path), approve=approve, base_dir=tmp_path, judge=judge, **kwargs)
    return _make
