import itertools
import random
import time

from security_extensions.trustbridge.field_contract import digest
from security_extensions.trustbridge.mcp_release import ReleaseVerifier, exchange
from security_extensions.trustbridge.source_manifest import fields, minimum_cover
from security_extensions.trustbridge.tokens import decode_grant, derive_grant, sign


def test_sparse_dp_matches_independent_enumeration():
    rng = random.Random(31)
    for _ in range(160):
        n = rng.randrange(1, 6)
        blocks = [(rng.randrange(1 << n), rng.randrange(1, 13)) for _ in range(rng.randrange(9))]
        results = []
        for length in range(len(blocks) + 1):
            for ids in itertools.combinations(range(len(blocks)), length):
                mask, cost = 0, 0
                for i in ids:
                    mask |= blocks[i][0]
                    cost += blocks[i][1]
                results.append((-mask.bit_count(), cost, ids))
        winner = min(results)
        assert minimum_cover(blocks, n) == (winner[2], -winner[0] == n)


def test_snapshot_and_scope_are_independent_of_supplied_values():
    state = {"items": [{"value": "one"}, {"value": "two"}]}
    snapshot = digest(state)
    atoms = fields(state)
    keys = [digest([snapshot, a.path]) for a in atoms]
    manifest = dict(zip(keys, [a.value for a in atoms]))
    root = {"type": "grant", "task": "content_release", "task_id": "t", "user": "u",
            "allow": ["release_fields"], "exp": time.time() + 60,
            "constraints": {"release_fields": {"source_ref": keys[:1]}}}
    args = {"snapshot": snapshot, "refs": keys}
    verifier = ReleaseVerifier("receiver", "service-key")
    token = exchange(root, "receiver", "release_fields", args, "service-key")
    assert verifier.resolve_fields(token, args, "different", manifest, atomic=False) is None
    assert verifier.resolve_fields(token, {**args, "text": "unexpected"}, snapshot, manifest, atomic=False) is None
    assert verifier.resolve_fields(token, args, snapshot, manifest, atomic=False) == keys[:1]
    assert verifier.resolve_fields(token, args, snapshot, manifest, atomic=False) is None
    assert ReleaseVerifier("other", "service-key").resolve_fields(token, args, snapshot, manifest, atomic=True) is None
    assert ReleaseVerifier("receiver", "service-key").resolve_fields(token, args, snapshot, manifest, atomic=True) == []
    incomplete = {k:v for k,v in root.items() if k != "constraints"}
    parent = sign(incomplete, "issuer")
    child = decode_grant(derive_grant(parent, incomplete, ["release_fields"], "reader", "issuer"), "issuer")
    child["constraints"] = root["constraints"]
    assert decode_grant(sign(child, "issuer"), "issuer") is None

