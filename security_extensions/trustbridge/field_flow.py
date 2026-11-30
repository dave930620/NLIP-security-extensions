"""Track explicit and control dependencies in a small trusted routing adapter."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Value:
    text: str
    data: frozenset[str]
    control: frozenset[str] = frozenset()


class Trace:
    def __init__(self):
        self.observed: set[str] = set()

    def read(self, source: str, text: str) -> Value:
        """Called by the trusted input adapter with its own source identifier."""
        self.observed.add(source)
        return Value(text, frozenset({source}))

    def join(self, *parts: Value) -> Value:
        return Value("".join(part.text for part in parts),
                     frozenset().union(*(part.data for part in parts)),
                     frozenset().union(*(part.control for part in parts)))

    def select(self, flag: Value, yes: Value, no: Value) -> Value:
        if flag.text not in {"yes", "no"}:
            raise ValueError("Expected a yes/no routing flag")
        selected = yes if flag.text == "yes" else no
        return Value(selected.text, selected.data, selected.control | flag.data | flag.control)

    def evidence(self, recipient: Value) -> dict[str, list[str]]:
        return {"observed": sorted(self.observed), "data": sorted(recipient.data),
                "control": sorted(recipient.control)}


MODES = ("values", "session", "field_data", "field_full")


def origin_allowed(mode: str, ticket: str, evidence: dict) -> bool:
    """Apply the same routing-source contract at each available granularity."""
    if mode not in MODES:
        raise ValueError(f"Unknown policy mode {mode!r}")
    if not isinstance(evidence, dict):
        return False
    for key in ("observed", "data", "control"):
        items = evidence.get(key)
        if not isinstance(items, list) or not all(isinstance(s, str) and s for s in items):
            return False
    observed, data, control = (set(evidence[k]) for k in ("observed", "data", "control"))
    if not data or not (data | control) <= observed:
        return False
    if mode == "values":
        return True
    sources = {"session": observed, "field_data": data, "field_full": data | control}[mode]
    return sources <= {f"directory:{ticket}"}
