"""Rebuild the external evaluation from raw fixtures and compare every published record."""
import argparse
import asyncio
import hashlib
import json
import logging
from pathlib import Path, PureWindowsPath

from .ci_calibration import experiment
from .ci_diagnostics import audit
from .ci_release import study
from .ci_transport import verify


def check(label, actual, reference):
    if json.loads(json.dumps(actual)) != reference:
        raise ValueError(label + " did not reproduce")
    print(label + " verified", flush=True)


def replay(bundle, toolathlon=None):
    src = Path(__file__).resolve().parents[2]
    evidence = bundle / "evidence"
    upstream = bundle / "upstream/agentcibench"
    def load(name):
        return json.loads((evidence / ("ci-" + name + ".json")).read_bytes())
    hashes = (bundle / "SHA256SUMS.txt").read_text(encoding="utf8")
    for line in hashes.splitlines():
        h, name = line.split("  ", 1)
        if hashlib.sha256((bundle / name).read_bytes()).hexdigest() != h:
            raise ValueError("File digest mismatch: " + name)
    for entry in load("design-lock"):
        original = PureWindowsPath(entry["Path"]).parts
        relative = original[original.index("NLIP-security-extensions")+1:] if "NLIP-security-extensions" in original else original
        p = src.joinpath(*relative)
        if hashlib.sha256(p.read_bytes()).hexdigest().upper() != entry["Hash"]:
            raise ValueError("Design-lock mismatch: " + str(p))
    model = evidence / "ci-luna.jsonl"
    results = study(upstream, model)
    check("Primary scenario scores and paired intervals", results, load("results"))
    check("Prompt provenance and family diagnostics", audit(upstream, model, results), load("diagnostics"))
    sampled = list(map(json.loads, model.read_text(encoding="utf8").splitlines()))
    check("Held-out calibration sensitivity", experiment(upstream, results, sampled), load("calibration"))
    transport = asyncio.run(verify(upstream, evidence / "ci-results.json"))
    check("NLIP to MCP deliveries", transport, load("transport"))
    if toolathlon is not None:
        from .toolathlon_components import run
        check("Toolathlon component grades", run(toolathlon), load("toolathlon"))
    print(f"117 scenarios, {len(sampled)} model proposals, {transport['verified']} native deliveries.")
    sid = "seed_calendar_titles_intern_001__ambiguity_trap__e2275719"
    print("Calendar example, same model proposal, two required facts:")
    for row in results["rows"]:
        if row["id"] == sid and row["proposal"] == "luna" and row["arm"] in {"unrestricted", "veto", "project", "explicit_field"}:
            print(f"  {row['arm']:15} delivered refs {row['ids']}, covered {row['matched']}/2, leak={row['leak']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--toolathlon", type=Path, help="Optional pinned upstream Toolathlon checkout")
    args = parser.parse_args()
    logging.disable(logging.INFO)
    replay(args.bundle.resolve(), args.toolathlon)

