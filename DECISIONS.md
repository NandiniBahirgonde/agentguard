# Design decisions

## 1. A proxy, not a library
Agents are built with many frameworks, and MCP servers are written by third parties. A stdio proxy works with
**any** MCP client and **any** server without code changes: you change one line of config. The trade-off is that
AgentGuard sees only what crosses the protocol. It can't see the model's reasoning, only its actions, which
are what matter for security anyway.

## 2. Default deny, and policy before detection
Detecting malicious *text* is an arms race (the hard benchmark set shows that clearly). Limiting what an agent
can *do* is not. Every `tools/call` is checked against an explicit allow list with argument constraints before
any heuristic runs. If an injection slips past every detector, the agent still can't read `~/.ssh`, email an
outside address or call a URL off the allow list. This is the "least agency" principle:
give an agent only the access its task needs.

## 3. Rules first, LLM judge second
Rules are free, instant, deterministic and explainable: every block names the rule that fired. They're also
easy to get around. The LLM judge closes part of that gap but adds latency, cost and its own attack surface (the
judge reads attacker-controlled text). So the judge is:
- **off by default**, `uncertain` mode only calls it when a rule fired weakly, `always` calls it on every result;
- given the untrusted text inside explicit tags, with a system prompt saying it's data, and asked for structured JSON output only;
- **fail-open to the rules**: if the API is down, behaviour falls back to the rules rather than blocking all work.
  A deployment that prefers fail-closed can set `injection: block` and treat judge errors as findings (future flag).

## 4. Normalise before matching
Paths go through `normpath` before prefix checks, URLs are parsed before domain checks (so
`python.org.evil.example` and `evilpython.org` fail), text goes through Unicode NFKC (full-width letters), and
hidden Unicode tag characters are decoded and scanned. Most real bypasses of naive filters come from skipping this step.

## 5. Vet every tool before it can be called
Tool definitions are scanned and fingerprinted when the server lists them. A client that calls a tool without
listing first doesn't get around this: the proxy fetches and vets the tool list itself before forwarding the call.
Fingerprints persist in `pins.json`, so a server that changes a tool's description after it was approved
(a "rug pull") is caught across restarts.

## 6. Tamper-evident, not tamper-proof, audit log
Each line includes the hash of the previous one. Editing or deleting a past line breaks `audit verify`. An attacker
with write access could rewrite the whole chain, so for real deployments, ship the log off the machine (or anchor
the latest hash somewhere else). Arguments are redacted before they're logged, so the log never becomes a secret store itself.

## 7. Human approval over stdio
stdin/stdout belong to the MCP protocol, so approval prompts go to `/dev/tty`. No terminal means no
approval, which means deny. The better long-term answer is MCP *elicitation*, where the client asks the user;
that's on the roadmap.

## 8. JSON-RPC batches are refused
Batching was removed from MCP in the 2025-06-18 revision. Refusing batches outright also closes an easy
smuggling route (a `tools/call` hidden inside an array).

## 9. Honest benchmarking
The core suite was written alongside the detectors, so a perfect score there is expected and proves little on
its own. The hard set was written afterwards, is never tuned against, and its misses are published in the README.
A security tool that only reports its own test suite is marketing.
