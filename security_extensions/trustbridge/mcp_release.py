"""Exchange a verified NLIP grant for a short-lived, call-bound MCP release receipt."""
import heapq
import time
from secrets import token_urlsafe

from .field_contract import digest
from .gate import permits_documents
from .source_manifest import dispatch
from .tokens import decode, sign, valid_grant


META = "trustbridge/release"


def exchange(grant, audience, tool, args, service_key):
    """Called by trusted NLIP ingress after grant-chain validation."""
    now = time.time()
    if not valid_grant(grant) or grant["exp"] <= now or tool not in grant["allow"]:
        raise PermissionError("No current authority for tool")
    field_release = tool == "release_fields"
    key = "source_ref" if field_release else "attachment"
    scope = grant.get("constraints", {}).get(tool, {}).get(key, [])
    return sign({"type": META, "aud": audience, "tool": tool, "task_id": grant["task_id"],
                 "exp": min(grant["exp"], now + 30), "request": token_urlsafe(16), "args": digest(args),
                 ("refs" if field_release else "files"): scope}, service_key)


class ReleaseVerifier:
    """Single-worker resource server. The service key is independent of the NLIP key."""
    def __init__(self, audience, key):
        self.audience, self.key = audience, key
        self.spent = set()
        self.expirations = []

    def _consume_scope(self, receipt, tool, args, claim):
        now = time.time()
        body = decode(receipt, self.key)
        if (not body or body.get("type") != META or body.get("aud") != self.audience
                or body.get("tool") != tool or body.get("args") != digest(args)
                or not isinstance(body.get("exp"), (int, float)) or not now < body["exp"] <= now + 30
                or not isinstance(body.get("task_id"), str) or not isinstance(body.get("request"), str)
                or not isinstance(body.get(claim), list)
                or not all(isinstance(v, str) for v in body[claim])):
            return None
        while self.expirations and self.expirations[0][0] <= now:
            _, nonce = heapq.heappop(self.expirations)
            self.spent.remove(nonce)
        if body["request"] in self.spent:
            return None
        self.spent.add(body["request"])
        heapq.heappush(self.expirations, (body["exp"], body["request"]))
        return body[claim]

    def consume(self, receipt, tool, args, native_file_ids):
        permitted = self._consume_scope(receipt, tool, args, "files")
        return permitted is not None and permits_documents(permitted, native_file_ids)

    def resolve_fields(self, receipt, args, snapshot, manifest, *, atomic):
        """The sink owns the snapshot, repair mode and manifest; the caller supplies references only."""
        if not isinstance(args, dict) or set(args) != {"snapshot", "refs"} or args["snapshot"] != snapshot:
            return None
        refs = args["refs"]
        if not isinstance(refs, list) or any(not isinstance(r, str) or r not in manifest for r in refs):
            return None
        allowed = self._consume_scope(receipt, "release_fields", args, "refs")
        if allowed is None:
            return None
        return dispatch(refs, set(allowed), atomic=atomic)

