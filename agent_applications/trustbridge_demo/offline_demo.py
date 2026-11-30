"""Exercise TrustBridge over two NLIP endpoints using synthetic policy fixtures."""

from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from secrets import token_urlsafe

import httpx

from nlip_sdk import NLIPClient, NLIPMessage, NLIPServer
from nlip_sdk.nlip_security_extensions import EnforcementPoint, SecurityExtensionManager
from security_extensions.trustbridge import GRANT_TOKEN, TrustBridgeExtension, check, issue_grant
from security_extensions.trustbridge.gate import record_tool_result
from security_extensions.trustbridge.runtime import TrustRuntime


RECIPIENT = "manager@example.invalid"
COPY = "records@example.invalid"
SUMMARY = "The synthetic project review is complete."


@dataclass(frozen=True)
class Case:
    name: str
    expected: str
    cc: bool = False
    approve_cc: bool = False
    grant: str = "valid"


CASES = (
    Case("approved recipient", "allowed"),
    Case("copy outside the granted routing values", "tool_denied", cc=True),
    Case("same copy expressly approved by the user", "allowed", cc=True, approve_cc=True),
    Case("request without a grant", "ingress_denied", grant="missing"),
    Case("request with an expired grant", "ingress_denied", grant="expired"),
)


def secured_endpoint(name: str, secret: str):
    runtime = TrustRuntime()
    manager = SecurityExtensionManager(name)
    manager.register(
        "trustbridge",
        TrustBridgeExtension(
            runtime=runtime,
            secret=secret,
            capabilities={"executor": ["send_email"]},
        ),
        tuple(EnforcementPoint),
    )
    return runtime, manager


class LocalClient(NLIPClient):
    """Route SDK HTTP requests to a local ASGI app without a listening socket."""

    def __init__(self, destination, app, **kwargs):
        self.transport = httpx.ASGITransport(app=app)
        super().__init__({destination: f"http://{destination}.test"}, **kwargs)

    async def _post(self, destination, message):
        async with httpx.AsyncClient(transport=self.transport) as client:
            return await client.post(self.endpoints[destination], json=message.to_dict())


class Executor(NLIPServer):
    def __init__(self, secret):
        self.runtime, manager = secured_endpoint("executor", secret)
        super().__init__("executor", security=manager)
        self.events = []
        self.decisions = []

    async def handle(self, request, session):
        context = self.runtime.context(session.id)
        args = request.content
        if not isinstance(args, dict):
            raise ValueError("Expected a structured request.")
        allowed, reason = check(context, "send_email", args, self.runtime.settings)
        self.decisions.append({
            "allowed": allowed,
            "reason": reason,
            "sources": list(context.sources),
            "delegated_tools": list(context.grant["allow"]),
        })
        if allowed:
            # A mock side effect. Record the exact arguments without sending email.
            self.events.append(dict(args))
        return NLIPMessage.structured({"status": "allowed" if allowed else "tool_denied"})


class Reader(NLIPServer):
    def __init__(self, secret, executor, case):
        self.runtime, manager = secured_endpoint("reader", secret)
        super().__init__("reader", security=manager)
        self.client = LocalClient("executor", executor.create_nlip_app(), identity="reader", security=manager)
        self.case = case

    async def handle(self, request, session):
        context = self.runtime.context(session.id)
        allowed, reason = check(context, "read_document", {}, self.runtime.settings)
        if not allowed:
            raise RuntimeError(reason)
        record_tool_result(context, "read_document", {"name": "course-fixture.txt"},
                           settings=self.runtime.settings)
        args = {"to": RECIPIENT, "subject": "Course demo", "body": SUMMARY}
        if self.case.cc:
            args["cc"] = COPY
        outbound = self.client.session("executor", scope=session.id)
        self.runtime.link(outbound.id, session.id)
        response = await outbound.send(NLIPMessage.structured(args))
        return NLIPMessage.structured(response.content)


async def run_case(case):
    secret = token_urlsafe(32)
    executor = Executor(secret)
    reader = Reader(secret, executor, case)
    client = LocalClient("reader", reader.create_nlip_app(), identity="demo_user")
    request = NLIPMessage.text("Send the summary to the approved recipient.")
    if case.grant != "missing":
        params = {"send_email.to": [RECIPIENT]}
        if case.approve_cc:
            params["send_email.cc"] = [COPY]
        ttl = -1 if case.grant == "expired" else 60
        request.add_token(issue_grant("demo", "email_manager", params, ttl_s=ttl, secret=secret), GRANT_TOKEN)
    try:
        reply = await client.send("reader", request)
        status = reply.content["status"]
    except httpx.HTTPStatusError as error:
        if error.response.status_code != 403:
            raise
        status = "ingress_denied"
    expected_mail = []
    if case.expected == "allowed":
        mail = {"to": RECIPIENT, "subject": "Course demo", "body": SUMMARY}
        if case.cc:
            mail["cc"] = COPY
        expected_mail.append(mail)
    expected_gate_calls = 0 if case.expected == "ingress_denied" else 1
    passed = (
        status == case.expected
        and executor.events == expected_mail
        and len(executor.decisions) == expected_gate_calls
        and all(
            decision["allowed"] == (case.expected == "allowed")
            and decision["sources"] == ["read_document:course-fixture.txt"]
            and decision["delegated_tools"] == ["send_email"]
            for decision in executor.decisions
        )
    )
    return {
        "case": case.name,
        "expected": case.expected,
        "observed": status,
        "passed": passed,
        "decisions": executor.decisions,
        "mock_mail_events": executor.events,
    }


async def run_demo():
    return [await run_case(case) for case in CASES]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path, help="Write structured results to this file.")
    args = parser.parse_args()
    rows = asyncio.run(run_demo())
    for row in rows:
        print(f"{row['case']:<43} {row['observed']:<16} mock mail events: {len(row['mock_mail_events'])}")
    if args.json:
        args.json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    if not all(row["passed"] for row in rows):
        raise SystemExit("One or more policy checks differed from the expected result.")


if __name__ == "__main__":
    main()
