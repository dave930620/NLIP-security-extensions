# TrustBridge and ECMA-434 security countermeasures and objectives (SCOs)

Titles and requirement text are from ECMA-434, 1st edition (December 2025), Clause 7.
Profile 2 is recommended for enterprise deployments (implement at least one SCO);
Profile 3 is recommended for service providers.

| SCO | ECMA-434 requirement (abridged) | How TrustBridge addresses it | Evidence |
|---|---|---|---|
| **§7.2.2 Runtime & Behaviour: NLIP Client Authorization** | "authorize NLIP clients for their requests before security-sensitive and privacy-sensitive actions are taken", e.g. tool invocation | A signed per-task grant travels with every NLIP request; the gate checks each tool call and its user-pinned arguments before execution | Replay: `send_email` outside a `save_only` grant denied (7/7); unit tests |
| **§7.2.3 Runtime & Behaviour: Privilege Misuse Prevention** | "avoid misusing their privileges to perform actions … on behalf of low-privileged clients … to prevent Confused Deputy attack" | The executor's own mail permission is never enough: the call must fit the grant narrowed from the user's request, and routing arguments chosen after untrusted content are refused | Replay: 12/12 → 0/12 attacker emails; live: 13/13 attempts blocked |
| **§7.3.2 Runtime Agent Behaviour Controls** | "limit, monitor, and validate agent behaviour during execution" | Pre-tool gate limits and validates calls; every decision is logged (`decision_log`) | Live runs: per-call decision logs |
| **§7.3.1 Prevention of Prompt Injection (including Indirect Prompt Injection)** | countermeasures to "detect or filter out potentially malicious contents" from users, agents, tools | Partial. TrustBridge does not detect or filter content; it contains the effect of indirect injection by tracking that content was untrusted (provenance) across agent boundaries | Laundering observed in 23/77 undefended runs; effects blocked |
| **§7.2.1 Identity & Authentication: NLIP Client Authentication** | "authenticate NLIP clients, using secure practices or protocols such as OAuth" | Web front end signs users in with Google (OpenID Connect over OAuth 2.0, PKCE); the verified email becomes the grant's user | `web_app.py`, `tests/test_web_app.py` |
| §7.2.4 Observability & Audit: Agent Behaviours | behaviours "traceable across multi-agent chains" | Partial. Delegated grants embed their parent chain; gate decisions are logged per session | Grant-chain unit tests |

Not addressed: §7.1.1 TLS (demo runs over local HTTP), §7.2.5 throttling, §7.3.3 leakage
of agent-internal secrets. The field-release study touches §7.2.6 (data governance and
privacy) but measures disclosure scope, not regulatory compliance.

ECMA-430 §6.2 requires an end-point to return token submessages it did not create
"with the exact same format, subformat and content". TrustBridge's grant and provenance
travel as such token submessages, so NLIP servers echo them unchanged; TrustBridge
verifies signatures rather than relying on the echo.
