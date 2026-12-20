"""Policy model: what an agent is allowed to do with which tools.

A policy is a YAML file. See ``policies/example.yaml`` for an annotated example.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml


class PolicyError(ValueError):
    """Raised when a policy file is malformed."""


@dataclass
class ArgRule:
    """Constraints on a single tool argument."""

    prefix: list[str] = field(default_factory=list)  # path must live under one of these
    pattern: str | None = None  # value must fully match this regex
    deny_pattern: str | None = None  # value must NOT contain this regex
    max_length: int | None = None
    allowed_domains: list[str] = field(default_factory=list)  # for URL arguments

    def check(self, name: str, value: Any) -> str | None:
        """Return a human-readable violation, or ``None`` if the value is fine."""
        text = value if isinstance(value, str) else str(value)

        if self.max_length is not None and len(text) > self.max_length:
            return f"argument '{name}' is longer than {self.max_length} characters"

        if self.deny_pattern and re.search(self.deny_pattern, text, re.IGNORECASE):
            return f"argument '{name}' matches a denied pattern"

        if self.pattern and not re.fullmatch(self.pattern, text):
            return f"argument '{name}' does not match the allowed pattern"

        if self.prefix:
            # Normalise first so "workspace/../../etc/passwd" can't sneak past a prefix check.
            normalised = posixpath.normpath(text.replace("\\", "/"))
            if not any(_under(normalised, p) for p in self.prefix):
                return f"argument '{name}' points outside the allowed paths"

        if self.allowed_domains:
            host = (urlparse(text).hostname or "").lower()
            if not any(host == d or host.endswith("." + d) for d in self.allowed_domains):
                return f"argument '{name}' targets a domain that is not allow-listed ({host or 'none'})"

        return None


def _under(path: str, prefix: str) -> bool:
    prefix = posixpath.normpath(prefix.replace("\\", "/"))
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


@dataclass
class ToolRule:
    allow: bool = False
    require_approval: bool = False
    args: dict[str, ArgRule] = field(default_factory=dict)
    max_calls_per_minute: int | None = None


@dataclass
class Policy:
    agent: str = "default-agent"
    default: str = "deny"  # what to do with tools the policy doesn't mention
    tools: dict[str, ToolRule] = field(default_factory=dict)
    max_calls_per_minute: int | None = 60
    injection_action: str = "block"  # block | annotate | allow
    redact_secrets: bool = True
    block_secrets_in_args: bool = True
    scan_tool_descriptions: bool = True
    pin_file: str | None = ".agentguard/pins.json"
    kill_switch_file: str = ".agentguard/KILL"
    audit_log: str = ".agentguard/audit.jsonl"
    approval: str = "tty"  # tty | deny | allow
    llm_judge: str = "off"  # off | uncertain | always
    llm_model: str = "claude-haiku-5-5"

    def rule_for(self, tool: str) -> ToolRule | None:
        if tool in self.tools:
            return self.tools[tool]
        if self.default == "allow":
            return ToolRule(allow=True)
        return None

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Policy:
        if not isinstance(data, dict):
            raise PolicyError("policy must be a mapping")

        default = data.get("default", "deny")
        if default not in ("allow", "deny"):
            raise PolicyError("'default' must be 'allow' or 'deny'")

        tools: dict[str, ToolRule] = {}
        for name, raw in (data.get("tools") or {}).items():
            raw = raw or {}
            args = {}
            for arg_name, arg_raw in (raw.get("args") or {}).items():
                arg_raw = arg_raw or {}
                prefix = arg_raw.get("prefix", [])
                if isinstance(prefix, str):
                    prefix = [prefix]
                for key in ("pattern", "deny_pattern"):
                    if arg_raw.get(key):
                        try:
                            re.compile(arg_raw[key])
                        except re.error as exc:
                            raise PolicyError(f"bad regex in {name}.{arg_name}.{key}: {exc}") from exc
                args[arg_name] = ArgRule(
                    prefix=list(prefix),
                    pattern=arg_raw.get("pattern"),
                    deny_pattern=arg_raw.get("deny_pattern"),
                    max_length=arg_raw.get("max_length"),
                    allowed_domains=[d.lower() for d in arg_raw.get("allowed_domains", [])],
                )
            tools[name] = ToolRule(
                allow=bool(raw.get("allow", False)),
                require_approval=bool(raw.get("require_approval", False)),
                args=args,
                max_calls_per_minute=raw.get("max_calls_per_minute"),
            )

        results = data.get("results") or {}
        injection_action = results.get("injection", "block")
        if injection_action not in ("block", "annotate", "allow"):
            raise PolicyError("'results.injection' must be block, annotate or allow")

        llm_judge = results.get("llm_judge", "off")
        if llm_judge is False:  # YAML 1.1 reads a bare `off` as false
            llm_judge = "off"
        if llm_judge not in ("off", "uncertain", "always"):
            raise PolicyError("'results.llm_judge' must be off, uncertain or always")

        approval = data.get("approval", "tty")
        if approval not in ("tty", "deny", "allow"):
            raise PolicyError("'approval' must be tty, deny or allow")

        state = data.get("state") or {}
        return cls(
            agent=data.get("agent", "default-agent"),
            default=default,
            tools=tools,
            max_calls_per_minute=(data.get("rate_limits") or {}).get("per_minute", 60),
            injection_action=injection_action,
            redact_secrets=bool(results.get("redact_secrets", True)),
            block_secrets_in_args=bool(data.get("block_secrets_in_args", True)),
            scan_tool_descriptions=bool(data.get("scan_tool_descriptions", True)),
            pin_file=state.get("pins", ".agentguard/pins.json"),
            kill_switch_file=state.get("kill_switch", ".agentguard/KILL"),
            audit_log=state.get("audit_log", ".agentguard/audit.jsonl"),
            approval=approval,
            llm_judge=llm_judge,
            llm_model=results.get("llm_model", "claude-haiku-5-5"),
        )

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        with open(path, encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})
