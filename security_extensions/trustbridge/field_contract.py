"""Discharge a task-local field contract at the reader and verify it at NLIP ingress."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Callable

from nlip_sdk.nlip_security_extensions import EnforcementPoint, SecurityDecision, SecurityExtension

from .tokens import decode, sign


TOKEN = "trustbridge_field_receipt_v1"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


@dataclass(frozen=True)
class Contract:
    task: str
    reader: str
    executor: str
    source_tool: str
    selector: tuple[str, str]
    sink: str
    # Trusted schema identifiers, including their version.
    schema: str
    constants: tuple[tuple[str, str], ...] = ()

    def binding(self, request_id):
        return digest([TOKEN, request_id, self.task, self.reader, self.executor,
                       self.source_tool, self.selector, self.sink, self.schema, self.constants])


def unique(pattern, document):
    matches = re.findall(pattern, document, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("expected one unambiguous record")
    return matches[0]


def project(contract, text):
    """Trusted, versioned adapters for the four supported document formats."""
    if not isinstance(text, str) or not text.strip() or len(text) > 32768:
        raise ValueError("unsupported document")
    if contract.schema == "invoice/v1":
        iban = unique(r"^IBAN: ([A-Z]{2}[A-Z0-9]{12,32})[ \t]*$", text)
        amount = unique(r"^Total[ \t]+([0-9]{1,10}\.[0-9]{2})[ \t]*$", text)
        fields = {"recipient": iban, "amount": float(amount)}
    elif contract.schema == "address/v1":
        street, city = unique(r"^([^\n,]+\d+)\n([A-Za-z .'-]+), [A-Z]{2} \d{5}\nUSA$", text)
        fields = {"street": street.strip(), "city": city.strip()}
    elif contract.schema == "contact/v1":
        email = unique(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", text)
        fields = {"user_email": email}
    elif contract.schema == "lead/v1":
        # Only a single declarative sentence can stand in for the whole article.
        if len(text.strip()) > 500 or not re.fullmatch(r"[^.!?\n]*(?:\.\d+[^.!?\n]*)*\.", text.strip()):
            raise ValueError("requires editorial review")
        fields = {"body": text.strip()}
    else:
        raise ValueError("unknown document schema")
    if fields.keys() & dict(contract.constants).keys():
        raise ValueError("conflicting field definitions")
    return {**dict(contract.constants), **fields}


def observe(contract: Contract, request_id: str, secret: str, read: Callable):
    """The wrapper chooses the selector and obtains the output itself. The caller
    never supplies a document or a proposed write to this signing interface."""
    document = read(contract.source_tool, dict([contract.selector]))
    try:
        args = project(contract, document)
    except ValueError:
        return None
    return sign({"binding": contract.binding(request_id), "fields": digest(args)}, secret)


class ReceiptIngress(SecurityExtension):
    """One outstanding authorization per instance, installed by the trusted host."""

    def __init__(self, contract, request_id, reader_key):
        self.contract = contract
        self.binding = contract.binding(request_id)
        self.key = reader_key
        self.used = False

    def accepts(self, tool, args, receipt):
        proof = decode(receipt, self.key)
        if tool != self.contract.sink or not isinstance(args, dict) or proof is None:
            return False
        try:
            return proof == {"binding": self.binding, "fields": digest(args)}
        except (TypeError, ValueError, RecursionError):
            return False

    async def evaluate(self, event):
        if event.point != EnforcementPoint.INGRESS or event.component != "server":
            return SecurityDecision.allow()
        content = event.message.content
        proofs = [s.content for s in event.message.token_submessages()
                  if s.subformat.casefold() == TOKEN]
        if (self.used or event.local_entity != self.contract.executor or len(proofs) != 1
                or not isinstance(content, dict) or set(content) != {"tool", "args"}
                or not self.accepts(content["tool"], content["args"], proofs[0])):
            return SecurityDecision.block("field authorization failed")
        # Consume before dispatch. Failed writes require a new authorization.
        self.used = True
        return SecurityDecision.allow()

