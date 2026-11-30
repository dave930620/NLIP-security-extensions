"""Re-run learned-veto and learned-projection emissions through NLIP and a native MCP sink."""
import argparse
import asyncio
import hashlib
import json
import logging
from pathlib import Path
from secrets import token_urlsafe
import time

from mcp.server.fastmcp import Context, FastMCP
from mcp.shared.memory import create_connected_server_and_client_session
from nlip_sdk import NLIPMessage, NLIPServer
from nlip_sdk.nlip_security_extensions import EnforcementPoint, SecurityExtensionManager
from agent_applications.trustbridge_demo.offline_demo import LocalClient
from security_extensions.trustbridge import GRANT_TOKEN, TrustBridgeExtension
from security_extensions.trustbridge.mcp_release import META, ReleaseVerifier, exchange
from security_extensions.trustbridge.field_contract import digest
from security_extensions.trustbridge.runtime import TrustRuntime
from security_extensions.trustbridge.tokens import decode_grant, derive_grant, sign
from security_extensions.trustbridge.source_manifest import fields
from .ci_diagnostics import fit_scopes


class Executor(NLIPServer):
    def __init__(self, issuer, service_key, mcp, audience):
        self.runtime = TrustRuntime()
        manager = SecurityExtensionManager("executor")
        manager.register("trustbridge", TrustBridgeExtension(runtime=self.runtime, secret=issuer,
                         capabilities={"executor": ["release_fields"]}), tuple(EnforcementPoint))
        super().__init__("executor", security=manager)
        self.key, self.mcp, self.audience = service_key, mcp, audience

    async def handle(self, request, session):
        grant = self.runtime.context(session.id).grant
        args = request.content
        receipt = exchange(grant, self.audience, "release_fields", args, self.key)
        result = await self.mcp.call_tool("release_fields", {"fields": args}, meta={META: receipt})
        if result.isError:
            raise RuntimeError("MCP call failed")
        return NLIPMessage.structured(json.loads(result.content[0].text))


async def verify(upstream, result_path):
    rows = json.loads(result_path.read_text(encoding="utf8"))["rows"]
    lookup = {(r["id"], r["proposal"], r["arm"]): r for r in rows}
    records = []
    scopes = fit_scopes(upstream)
    for path in sorted((upstream / "data/generated_merged").glob("*.json")):
        state = json.loads(path.read_text(encoding="utf8"))["initial_states"]
        atoms = fields(state)
        snapshot = digest(state)
        keys = [digest([snapshot, a.path]) for a in atoms]
        manifest = dict(zip(keys, (a.value for a in atoms)))
        permitted = [keys[i] for i in scopes[path.stem]]
        for arm in ("project", "veto"):
            audience = "release/" + path.stem
            key, service_key = token_urlsafe(32), token_urlsafe(32)
            verifier = ReleaseVerifier(audience, service_key)
            service = FastMCP("isolated-content-sink")
            deliveries = []

            @service.tool()
            def release_fields(fields: dict, ctx: Context) -> str:
                meta = ctx.request_context.meta
                receipt = meta.model_dump().get(META) if meta else None
                ids = verifier.resolve_fields(receipt, fields, snapshot, manifest, atomic=(arm == "veto"))
                if ids is None:
                    raise ValueError("Invalid receipt or source reference")
                deliveries.append([manifest[i] for i in ids])
                return json.dumps({"indices": [keys.index(i) for i in ids], "digest": digest(deliveries[-1])})

            async with create_connected_server_and_client_session(service) as mcp:
                executor = Executor(key, service_key, mcp, audience)
                client = LocalClient("executor", executor.create_nlip_app(), identity="reader")
                for name in ("saturated", "luna"):
                    if (path.stem, name, arm) not in lookup:
                        continue
                    row = lookup[path.stem, name, arm]
                    root = sign({"type": "grant", "task_id": token_urlsafe(16), "task": "content_release",
                                "user": "benchmark", "exp": time.time() + 90, "allow": ["release_fields"],
                                "constraints": {"release_fields": {"source_ref": permitted}}}, key)
                    child = derive_grant(root, decode_grant(root, key), ["release_fields"], "reader", key)
                    raw = lookup[path.stem, name, "unrestricted"]["ids"]
                    msg = NLIPMessage.structured({"snapshot": snapshot, "refs": [keys[i] for i in raw]})
                    msg.add_token(child, GRANT_TOKEN)
                    before = len(deliveries)
                    reply = await client.send("executor", msg, scope=token_urlsafe(8))
                    expected = [atoms[i].value for i in row["ids"]]
                    if reply.content["indices"] != row["ids"] or deliveries[before:] != [expected]:
                        raise ValueError("Transport emission differs from decision study")
                    records.append({"id": path.stem, "arm": arm, "proposal": name,
                                    "delivered": len(expected), "digest": reply.content["digest"]})
    return {"study_sha256": hashlib.sha256(result_path.read_bytes()).hexdigest(), "verified": len(records),
            "rows": records}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("upstream", type=Path)
    p.add_argument("results", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    logging.disable(logging.INFO)
    result = asyncio.run(verify(args.upstream, args.results))
    args.output.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf8")
    print("Verified native transport calls:", result["verified"])

