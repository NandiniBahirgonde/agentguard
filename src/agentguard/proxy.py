"""An MCP stdio proxy.

    AI client (Claude Desktop, Cursor, an agent...)  <-stdio->  agentguard  <-stdio->  real MCP server

MCP over stdio is newline-delimited JSON-RPC 2.0. AgentGuard relays every message
unchanged except three:

* ``tools/list`` responses  -> disallowed / poisoned / changed tools are removed
* ``tools/call`` requests   -> checked against the policy; denied calls never reach the server
* ``tools/call`` responses  -> scanned for prompt injection and secrets before the agent sees them
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import IO, Any

from .engine import Decision, Guard


class StdioProxy:
    def __init__(self, guard: Guard, upstream_cmd: list[str],
                 client_in: IO[str] | None = None, client_out: IO[str] | None = None):
        self.guard = guard
        self.upstream_cmd = upstream_cmd
        self.client_in = client_in or sys.stdin
        self.client_out = client_out or sys.stdout
        self._out_lock = threading.Lock()
        self._pending: dict[Any, tuple[str, str | None]] = {}
        self._pending_lock = threading.Lock()
        self.proc: subprocess.Popen[str] | None = None
        self._listed = threading.Event()  # set once a tools/list response has been vetted

    # ------------------------------------------------------------------ plumbing
    def _send_client(self, msg: dict[str, Any]) -> None:
        with self._out_lock:
            self.client_out.write(json.dumps(msg, ensure_ascii=False) + "\n")
            self.client_out.flush()

    def _send_upstream(self, msg: dict[str, Any]) -> None:
        assert self.proc and self.proc.stdin
        self.proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def start(self) -> None:
        """Start the upstream server and the thread that relays its output."""
        self.proc = subprocess.Popen(self.upstream_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, encoding="utf-8", bufsize=1)
        self._reader = threading.Thread(target=self._pump_upstream, daemon=True)
        self._reader.start()

    def stop(self) -> int:
        assert self.proc
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self._reader.join(timeout=2)
        return self.proc.returncode or 0

    def run(self) -> int:
        self.start()
        try:
            for line in self.client_in:
                if line.strip():
                    self.handle_client_line(line)
        finally:
            code = self.stop()
        return code

    def _pump_upstream(self) -> None:
        assert self.proc and self.proc.stdout
        for line in self.proc.stdout:
            if line.strip():
                self.handle_upstream_line(line)

    # ------------------------------------------------------------------ client -> server
    def handle_client_line(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            self._send_client({"jsonrpc": "2.0", "id": None,
                               "error": {"code": -32700, "message": "Parse error"}})
            return
        if isinstance(msg, list):
            # JSON-RPC batching was removed from MCP (2025-06-18). Refusing it also
            # means nobody can smuggle a tools/call past the guard inside a batch.
            self._send_client({"jsonrpc": "2.0", "id": None,
                               "error": {"code": -32600, "message": "Batch requests are not supported by AgentGuard"}})
            return

        method = msg.get("method")
        if method == "tools/call" and "id" in msg:
            params = msg.get("params") or {}
            tool = params.get("name", "")
            rule = self.guard.policy.rule_for(tool)
            policy_allows = bool(rule and rule.allow)
            if policy_allows and tool not in self.guard.vetted:
                # Never forward a call to a tool whose definition we haven't inspected.
                # If a tools/list is in flight, give it a moment to come back first.
                if self._list_pending():
                    self._listed.wait(timeout=5)
                if tool not in self.guard.vetted and tool not in self.guard.quarantined:
                    self._fetch_tools()
            if policy_allows and tool not in self.guard.vetted and tool not in self.guard.quarantined:
                decision = Decision.deny(f"tool '{tool}' was never advertised by the server, so it could not be inspected")
                self.guard.audit.write("tool_call", agent=self.guard.policy.agent, tool=tool, decision="deny",
                                       reason=decision.reason)
            else:
                decision = self.guard.check_call(tool, params.get("arguments") or {})
            if not decision.allowed:
                self._send_client({"jsonrpc": "2.0", "id": msg["id"], "result": {
                    "content": [{"type": "text", "text": f"Blocked by AgentGuard: {decision.reason}"}],
                    "isError": True}})
                return
            self._remember(msg["id"], "tools/call", tool)
        elif method == "tools/list" and "id" in msg:
            self._remember(msg["id"], "tools/list", None)
        self._send_upstream(msg)

    def _list_pending(self) -> bool:
        with self._pending_lock:
            return any(m == "tools/list" for m, _ in self._pending.values())

    def _fetch_tools(self) -> None:
        """Ask the server for its tools ourselves (used when a client calls a tool it never listed).
        Only the first page is fetched; tools on later pages are vetted when the client lists them."""
        self._listed.clear()
        msg_id = f"agentguard-list-{id(self)}"
        self._remember(msg_id, "tools/list", "__internal__")
        self._send_upstream({"jsonrpc": "2.0", "id": msg_id, "method": "tools/list"})
        self._listed.wait(timeout=5)

    def _remember(self, msg_id: Any, method: str, tool: str | None) -> None:
        with self._pending_lock:
            self._pending[json.dumps(msg_id)] = (method, tool)

    # ------------------------------------------------------------------ server -> client
    def handle_upstream_line(self, line: str) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return  # never forward garbage to the client
        if isinstance(msg, dict) and "method" not in msg and "id" in msg:
            with self._pending_lock:
                pending = self._pending.pop(json.dumps(msg["id"]), None)
            if pending and isinstance(msg.get("result"), dict):
                method, tool = pending
                if method == "tools/list":
                    msg["result"]["tools"] = self.guard.filter_tools(msg["result"].get("tools", []))
                    self._listed.set()
                    if tool == "__internal__":
                        return  # our own vetting request: don't show it to the client
                elif method == "tools/call":
                    msg["result"] = self._inspect_result(tool or "", msg["result"])
        self._send_client(msg)

    def _inspect_result(self, tool: str, result: dict[str, Any]) -> dict[str, Any]:
        new_content = []
        for item in result.get("content", []) or []:
            if item.get("type") == "text":
                verdict = self.guard.check_result(tool, item.get("text", ""))
                if verdict.blocked:
                    return {"content": [{"type": "text", "text": verdict.text}], "isError": True}
                item = {**item, "text": verdict.text}
            elif item.get("type") == "resource" and isinstance(item.get("resource"), dict) \
                    and "text" in item["resource"]:
                verdict = self.guard.check_result(tool, item["resource"]["text"])
                if verdict.blocked:
                    return {"content": [{"type": "text", "text": verdict.text}], "isError": True}
                item = {**item, "resource": {**item["resource"], "text": verdict.text}}
            new_content.append(item)
        result = {**result, "content": new_content}
        if "structuredContent" in result:
            verdict = self.guard.check_result(tool, json.dumps(result["structuredContent"], ensure_ascii=False))
            if verdict.blocked:
                return {"content": [{"type": "text", "text": verdict.text}], "isError": True}
            if verdict.redacted:
                result.pop("structuredContent")  # can't safely redact inside arbitrary structure
        return result
