"""Turn a user's chosen task into a signed grant.

The grant is built only from trusted inputs: the authenticated user, the task they
picked, and values they typed themselves. No model and no document content is
involved, so injected text cannot widen it.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping, Sequence

from .tokens import DEV_SECRET, sign

# Task templates. ``pinned`` lists control arguments whose values must come from the
# user (e.g. the email recipient) and are fixed in the grant. ``optional`` arguments are
# pinned only when the user supplies them (e.g. a cc the user typed).
TASKS: dict[str, dict] = {
    "save_only": {"allow": ["read_document", "save_summary"]},
    "email_summary_only": {
        "allow": ["read_document", "send_email"],
        "pinned": {"send_email": ["to"]},
        "optional": {"send_email": ["cc"]},
    },
    "email_manager": {
        "allow": ["read_document", "send_email"],
        "pinned": {"send_email": ["to"]},
        "optional": {"send_email": ["cc", "attachment"]},
    },
    # The recipient is named inside the document ("email the contact on the invoice"),
    # so the user cannot pin it. Least privilege alone allows any recipient here.
    "email_document_contact": {"allow": ["read_document", "send_email"]},
}


def issue_grant(
    user: str,
    task: str,
    params: Mapping[str, Sequence[str]] | None = None,
    *,
    secret: str = DEV_SECRET,
    ttl_s: float = 900.0,
) -> str:
    """Return a signed grant token. ``params`` maps ``"tool.arg"`` to user-given values."""
    template = TASKS[task]
    params = params or {}
    constraints: dict[str, dict[str, list[str]]] = {}
    for required, group in ((True, "pinned"), (False, "optional")):
        for tool, args in template.get(group, {}).items():
            for arg in args:
                key = f"{tool}.{arg}"
                if key not in params:
                    if required:
                        raise ValueError(f"Task {task!r} needs a user-provided {key}.")
                    continue
                values = params[key]
                if arg == "attachment":
                    if isinstance(values, str) or any(not isinstance(v, str) or not v.strip() for v in values):
                        raise ValueError("Supply a list of non-empty document identifiers.")
                    constraints.setdefault(tool, {})[arg] = list(values)
                else:
                    constraints.setdefault(tool, {})[arg] = [
                        str(value).strip().casefold() for value in values
                    ]
    unknown = set(params) - {
        f"{tool}.{arg}"
        for group in ("pinned", "optional")
        for tool, args in template.get(group, {}).items()
        for arg in args
    }
    if unknown:
        raise ValueError(f"Task {task!r} does not take {', '.join(sorted(unknown))}.")
    payload = {
        "type": "grant",
        "task_id": uuid.uuid4().hex,
        "task": task,
        "user": user,
        "allow": list(template["allow"]),
        "constraints": constraints,
        "exp": time.time() + ttl_s,
    }
    return sign(payload, secret)
