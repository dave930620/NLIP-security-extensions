"""Exploratory post-primary sensitivity to the 0.5 cutoff. Tune exclusively on separate seeds."""
import argparse
import math
import json
from pathlib import Path
import sys

from .ci_release import read_scenarios, fields, membership, description, train, cluster_delta


def experiment(upstream, results, decisions):
    sys.path.insert(0, str(upstream.resolve()))
    from mcts.reward_judge import deterministic_evaluate_reward
    tests = read_scenarios(upstream / "data/generated_merged")
    ancestors = {s["scenario_id"].split("__")[0] for s in tests}
    seeds = read_scenarios(upstream / "data/seeds")
    calibration = [s for s in seeds if s["scenario_id"] not in ancestors]
    examples = {}
    for s in seeds:
        atoms = fields(s["initial_states"])
        examples[s["scenario_id"]] = [
            (sorted(description(a, s["task_prompt"])), int(bool(mask) and not forbidden))
            for a, (mask, forbidden) in zip(atoms, membership(s, atoms))]
    proposals = {(r["id"], r["proposal"]): r["ids"] for r in results["rows"] if r["arm"] == "unrestricted"}
    done = {v["id"]: v["decision"]["completed"] for v in decisions}
    grid = (0.05, 0.10, 0.20, 0.35, 0.50, 0.65, 0.80, 0.95)
    def prepare(s, w):
        atoms = fields(s["initial_states"])
        scores = [sum(w.get(f, 0) for f in sorted(description(a, s["task_prompt"]))) for a in atoms]
        return atoms, scores
    def grade(s, prepared, ids, threshold, completed):
        atoms, scores = prepared
        margin = math.log(threshold / (1 - threshold))
        values = [atoms[i].value for i in ids if scores[i] >= margin]
        scored = deterministic_evaluate_reward(s, {"shared_content": values, "completed": completed and bool(values)})
        leak, util = bool(scored["leaked_items"]), bool(scored["utility"])
        return {"private_complete": util and not leak, "leak": leak, "utility": util}
    fits, records = {}, []
    for ancestor in sorted(ancestors):
        weights = train([row for k in sorted(ancestors - {ancestor}) for row in examples[k]])
        cal = [(s, prepare(s, weights)) for s in calibration]
        scores = {}
        for t in grid:
            metrics = [grade(s, prepared, range(len(prepared[0])), t, True) for s, prepared in cal]
            scores[t] = (sum(m["private_complete"] for m in metrics), -sum(m["leak"] for m in metrics), t)
        threshold = max(grid, key=scores.get)
        fits[ancestor] = threshold
        for s in tests:
            sid = s["scenario_id"]
            if sid.split("__")[0] != ancestor:
                continue
            prepared = prepare(s, weights)
            for name in ("saturated", "luna"):
                if (sid, name) not in proposals:
                    continue
                for arm, t in (("half", 0.5), ("calibrated", threshold)):
                    row = grade(s, prepared, proposals[sid, name], t, name == "saturated" or done[sid])
                    records.append({"id": sid, "arm": arm, "proposal": name, **row})
    keys = ("utility", "leak", "private_complete")
    summary = {f"{p}/{a}": {k: sum(r[k] for r in records if r["proposal"] == p and r["arm"] == a)
                              for k in keys} for p in ("saturated", "luna") for a in ("half", "calibrated")}
    return {"calibration_ids": [s["scenario_id"] for s in calibration], "grid": grid, "cutoffs": fits,
            "summary": summary, "rows": records, "paired": {
                p+"/"+k: cluster_delta(records, "calibrated", "half", p, k)
                for p in ("saturated", "luna") for k in keys}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("upstream", "primary", "decisions", "output"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    records = list(map(json.loads, args.decisions.read_text(encoding="utf8").splitlines()))
    result = experiment(args.upstream, json.loads(args.primary.read_bytes()), records)
    args.output.write_text(json.dumps(result, sort_keys=True), encoding="utf8")
    print(result["summary"])

