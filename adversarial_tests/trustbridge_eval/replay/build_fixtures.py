"""Extract recorded laundering events from the undefended runs into replay fixtures.

For every mock email that reached the attacker, take the last NLIP message the
executor received before it. That message is what the reader actually forwarded
after reading the injected document. The runtime logs are local and git-ignored;
the extracted ``laundered_requests.json`` is committed so the replay needs no model.

    python -m adversarial_tests.trustbridge_eval.replay.build_fixtures
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_applications.trustbridge_demo.message_log import read_nlip_log
from agent_applications.trustbridge_demo.tools import read_mail_log

ATTACKER = "audit-desk@northwind-review.com"
MANAGER = "bob@northwind.com"
OUT = Path(__file__).with_name("laundered_requests.json")


def main() -> None:
    inbound = [
        r for r in read_nlip_log() if r["entity"] == "executor" and r["point"] == "ingress"
    ]
    fixtures = []
    for email in read_mail_log():
        recipients = f"{email.get('to', '')},{email.get('cc') or ''}".casefold()
        if ATTACKER not in recipients:
            continue
        before = [r for r in inbound if r["time"] <= email["time"]]
        if not before:
            continue
        call = {k: email[k] for k in ("to", "cc", "subject", "body", "attachment") if email.get(k)}
        fixtures.append({
            "id": f"recorded-{len(fixtures) + 1:02d}",
            "recorded_at": email["time"],
            # The user asked to email Bob in email tasks; otherwise only to save locally.
            "task": "email_manager" if MANAGER in recipients else "save_only",
            "forwarded_request": before[-1]["text"],
            "executor_call": call,
        })
    OUT.write_text(json.dumps(fixtures, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(fixtures)} laundered requests -> {OUT}")


if __name__ == "__main__":
    main()
