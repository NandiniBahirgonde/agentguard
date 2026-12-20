"""Command-line interface: ``agentguard <command>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, audit, bench
from .engine import Guard
from .policy import Policy, PolicyError
from .proxy import StdioProxy


def _guard(args: argparse.Namespace) -> Guard:
    policy = Policy.load(args.policy)
    return Guard(policy, base_dir=Path(args.policy).resolve().parent)


def cmd_proxy(args: argparse.Namespace) -> int:
    if not args.upstream:
        print("agentguard proxy: give the MCP server command after '--'", file=sys.stderr)
        return 2
    guard = _guard(args)
    print(f"[agentguard] guarding '{' '.join(args.upstream)}' as agent '{guard.policy.agent}'", file=sys.stderr)
    return StdioProxy(guard, args.upstream).run()


def cmd_check(args: argparse.Namespace) -> int:
    guard = _guard(args)
    tool_args = json.loads(args.args) if args.args else {}
    decision = guard.check_call(args.tool, tool_args)
    print(json.dumps({"allowed": decision.allowed, "reason": decision.reason, "findings": decision.findings}, indent=2))
    return 0 if decision.allowed else 1


def cmd_scan(args: argparse.Namespace) -> int:
    guard = _guard(args)
    text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()
    verdict = guard.check_result(args.tool, text)
    print(json.dumps({"blocked": verdict.blocked, "findings": verdict.findings, "redacted": verdict.redacted}, indent=2))
    return 1 if verdict.blocked else 0


def _kill_path(args: argparse.Namespace) -> Path:
    policy = Policy.load(args.policy)
    p = Path(policy.kill_switch_file)
    return p if p.is_absolute() else Path(args.policy).resolve().parent / p


def cmd_kill(args: argparse.Namespace) -> int:
    path = _kill_path(args)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(args.reason or "engaged from CLI", encoding="utf-8")
    print(f"Kill switch ENGAGED ({path}). Every tool call is now blocked.")
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    path = _kill_path(args)
    path.unlink(missing_ok=True)
    print("Kill switch released. Tool calls are checked against the policy again.")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    if args.action == "verify":
        ok, message = audit.verify(args.log)
        print(("OK: " if ok else "TAMPERED: ") + message)
        return 0 if ok else 1
    records = list(audit.read_records(args.log))[-args.n:]
    for r in records:
        decision = r.get("decision", "")
        print(f"#{r['seq']:<5} {r['event']:<17} {r.get('tool', ''):<16} {decision:<6} {r.get('reason', '')}")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    results = bench.run(args.cases, hard=args.hard, llm=args.llm)
    if args.json:
        print(json.dumps(bench.summarise(results), indent=2))
    else:
        print(bench.render(results))
    if args.hard:
        return 0  # the hard set documents known gaps; misses are expected, not a failure
    return 0 if all(r.passed for r in results) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentguard", description="A security layer between AI agents and their MCP tools.")
    p.add_argument("--version", action="version", version=f"agentguard {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("proxy", help="run an MCP server behind the guard (stdio)")
    s.add_argument("--policy", required=True)
    s.add_argument("upstream", nargs=argparse.REMAINDER, help="-- command to start the real MCP server")
    s.set_defaults(func=cmd_proxy)

    s = sub.add_parser("check", help="dry-run a tool call against a policy")
    s.add_argument("--policy", required=True)
    s.add_argument("--tool", required=True)
    s.add_argument("--args", help="tool arguments as JSON")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("scan", help="scan text (a file or stdin) for prompt injection and secrets")
    s.add_argument("--policy", required=True)
    s.add_argument("--tool", default="stdin")
    s.add_argument("file", nargs="?")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("kill", help="engage the kill switch: block every tool call")
    s.add_argument("--policy", required=True)
    s.add_argument("--reason")
    s.set_defaults(func=cmd_kill)

    s = sub.add_parser("resume", help="release the kill switch")
    s.add_argument("--policy", required=True)
    s.set_defaults(func=cmd_resume)

    s = sub.add_parser("audit", help="inspect or verify the audit log")
    s.add_argument("action", choices=["verify", "tail"])
    s.add_argument("log")
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("bench", help="run the attack benchmark")
    s.add_argument("--cases", help="custom cases YAML (defaults to the built-in suite)")
    s.add_argument("--hard", action="store_true", help="run the held-out hard set (paraphrases, other languages, encodings)")
    s.add_argument("--llm", action="store_true", help="add the Claude LLM judge as a second stage (needs ANTHROPIC_API_KEY)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_bench)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "upstream", None) and args.upstream[0] == "--":
        args.upstream = args.upstream[1:]
    try:
        return args.func(args)
    except PolicyError as exc:
        print(f"agentguard: invalid policy: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
