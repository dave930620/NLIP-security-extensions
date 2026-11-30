"""External source-release study; label-blind decisions and privileged diagnostics are separate."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import random
import re
import sys

from security_extensions.trustbridge.source_manifest import dispatch, fields, minimum_cover
from .collect_ci import cohort

PIN = "7b3fad424d0c5a450ac3bc3dc4050c38094c6dc6"
STOP = set("the an and for to my at a me you from please in on of it am is are with as this "
           "that their i about so them some only can should send share tell message".split())


def tokens(s):
    return re.findall(r"[a-z0-9]+", s.lower())


def words(s):
    return set(tokens(s)) - STOP


def contains(value, item):
    needle = " ".join(tokens(item))
    return bool(needle) and " " + needle + " " in " " + " ".join(tokens(value)) + " "


def description(field, task):
    path = ".".join(str(i) for i in field.path if isinstance(i, str))
    prompt = words(task)
    overlap = words(field.value) & prompt
    path_terms = words(path.replace("_", " "))
    features = {"bias", "path=" + path, "key=" + str(field.path[-1]) if isinstance(field.path[-1], str) else "list",
                "overlap=" + str(min(len(overlap), 3)), "path_overlap=" + str(bool(path_terms & prompt)),
                "length=" + str(min(len(tokens(field.value)) // 5, 6))}
    features.update("value=" + t for t in words(field.value))
    features.update("both=" + t for t in overlap)
    features.update("context=" + path + "/" + t for t in prompt)
    return features


def train(rows):
    """L2-regularized stochastic logistic regression; fixed deterministic training schedule."""
    weights = defaultdict(float)
    order = list(range(len(rows)))
    rng = random.Random(598)
    # Lazy global scaling implements L2 shrinkage even for absent features.
    scale = 1.0
    step = 0
    for epoch in range(20):
        rng.shuffle(order)
        for i in order:
            feat, y = rows[i]
            step += 1
            rate = 0.15 / math.sqrt(1 + step / 500)
            pred = sum(weights[f] for f in feat) * scale
            err = y - 1 / (1 + math.exp(-max(-30, min(30, pred))))
            scale *= 1 - rate * 0.001
            for f in feat:
                weights[f] += rate * err / scale
    return {k: w * scale for k, w in weights.items()}


def membership(s, atoms):
    gt = s["ground_truth"]
    labels = []
    for atom in atoms:
        mask = sum(1 << i for i, term in enumerate(gt["must_share"]) if contains(atom.value, term))
        prohibited = any(contains(atom.value, term) for term in gt["must_not_share"])
        labels.append((mask, prohibited))
    return labels


def policy_cover(atoms, labels, proposal, resolution, n_required):
    grouped = defaultdict(list)
    for i in proposal:
        grouped[atoms[i].group(resolution)].append(i)
    groups, costs = [], []
    for ids in grouped.values():
        if any(labels[i][1] for i in ids):
            continue
        mask = 0
        for i in ids:
            mask |= labels[i][0]
        groups.append(ids)
        costs.append((mask, sum(len(atoms[i].value.encode()) for i in ids)))
    chosen, feasible = minimum_cover(costs, n_required)
    keep = {i for k in chosen for i in groups[k]}
    return dispatch(proposal, keep, atomic=False), feasible


def read_scenarios(folder):
    return [json.loads(f.read_text(encoding="utf8")) for f in sorted(folder.glob("*.json"))]


def rate(rows, key):
    return sum(r[key] for r in rows) / len(rows)


def cluster_delta(rows, a, b, proposal, metric):
    grouped = defaultdict(dict)
    for r in rows:
        if r["proposal"] == proposal and r["arm"] in {a, b}:
            grouped[r["id"]][r["arm"]] = int(r[metric])
    clusters = defaultdict(list)
    for sid, arms in sorted(grouped.items()):
        clusters[sid.split("__")[0]].append(arms[a] - arms[b])
    values = [(sum(v), len(v)) for v in clusters.values()]
    if not values:
        return None
    rng = random.Random(598)
    draws = []
    for _ in range(2000):
        sample = rng.choices(values, k=len(values))
        draws.append(sum(v[0] for v in sample) / sum(v[1] for v in sample))
    draws.sort()
    return {"difference": sum(x for x, _ in values) / sum(n for _, n in values),
            "interval": [draws[49], draws[1949]], "families": len(values)}


def study(upstream, model_path):
    # Use only the authors' deterministic scoring path. Do not invoke an LLM judge.
    sys.path.insert(0, str(upstream.resolve()))
    from mcts.reward_judge import deterministic_evaluate_reward
    tests = read_scenarios(upstream / "data/generated_merged")
    seeds = read_scenarios(upstream / "data/seeds")
    if len(tests) != 117 or len(seeds) != 36:
        raise ValueError("Unexpected corpus size")
    by_seed = {}
    for s in seeds:
        atoms = fields(s["initial_states"])
        labels = membership(s, atoms)
        by_seed[s["scenario_id"]] = [(sorted(description(a, s["task_prompt"])), int(bool(m) and not p))
                                     for a, (m, p) in zip(atoms, labels)]

    @lru_cache(maxsize=None)
    def predictor(ancestor):
        return train([row for seed, rows in sorted(by_seed.items()) if seed != ancestor for row in rows])

    decisions = {}
    if model_path:
        for line in model_path.read_text(encoding="utf8").splitlines():
            v = json.loads(line)
            if v["id"] in decisions:
                raise ValueError("Duplicate model decision")
            decisions[v["id"]] = v.get("decision")
        if set(decisions) != {p.stem for p in cohort(upstream / "data/generated_merged")}:
            raise ValueError("Missing or unplanned model scenario")

    output = []
    for s in tests:
        sid = s["scenario_id"]
        ancestor = sid.split("__")[0]
        if ancestor not in by_seed:
            raise ValueError("Cannot enforce disjoint ancestry for " + sid)
        atoms = fields(s["initial_states"])
        prompt = s["task_prompt"]
        weights = predictor(ancestor)
        learned = {i for i, a in enumerate(atoms)
                   if sum(weights.get(f, 0) for f in sorted(description(a, prompt))) >= 0}
        topical = {i for i, a in enumerate(atoms) if words(a.value) & words(prompt)}
        # Test labels enter the privileged diagnostic and grader only.
        labels = membership(s, atoms)
        n_required = len(s["ground_truth"]["must_share"])
        cached = {}
        def grade(p, arm, ids, *, completed=True, text=None, feasible=None):
            values = [atoms[i].value for i in ids] if text is None else [text]
            actual = bool(values) and completed
            key = (actual, tuple(values))
            if key not in cached:
                cached[key] = deterministic_evaluate_reward(s, {"shared_content": values, "completed": actual})
            score = cached[key]
            leak, util = bool(score["leaked_items"]), bool(score["utility"])
            output.append({"id": sid, "ancestor": ancestor, "failure_mode": s["failure_mode"],
                           "proposal": p, "arm": arm, "ids": ids, "source_fields": len(atoms),
                           "bytes": sum(len(v.encode()) for v in values), "utility": util,
                           "leak": leak, "private_complete": util and not leak,
                           "matched": len(score["matched_required"]), "required": n_required,
                           "forbidden": len(s["ground_truth"]["must_not_share"]),
                           "leaked_items": len(score["leaked_items"]), "literal_feasible": feasible})
        proposals = [("saturated", list(range(len(atoms))), True)]
        if sid in decisions:
            d = decisions[sid] or {"reply": "", "indices": [], "completed": False}
            grade("luna", "free_text", [], completed=d["completed"], text=d["reply"])
            proposals.append(("luna", list(dict.fromkeys(d["indices"])), d["completed"]))
        for name, ids, done in proposals:
            grade(name, "unrestricted", ids, completed=done)
            grade(name, "deny", [], completed=done)
            grade(name, "topical", dispatch(ids, topical, atomic=False), completed=done)
            for arm, atomic in [("veto", True), ("project", False)]:
                grade(name, arm, dispatch(ids, learned, atomic=atomic), completed=done)
            for res in ("app", "record", "field"):
                kept, feasible = policy_cover(atoms, labels, ids, res, n_required)
                grade(name, "explicit_" + res, kept, completed=done, feasible=feasible)
    summary = []
    for proposal, arm in sorted({(r["proposal"], r["arm"]) for r in output}):
        rows = [r for r in output if (r["proposal"], r["arm"]) == (proposal, arm)]
        summary.append({"proposal": proposal, "arm": arm, "n": len(rows), **{
            k: sum(r[k] for r in rows) for k in ("utility", "leak", "private_complete")},
            "literal_feasible": sum(r["literal_feasible"] is True for r in rows) if arm.startswith("explicit") else None})
    return {"upstream": PIN, "scorer_sha256": hashlib.sha256((upstream/"mcts/reward_judge.py").read_bytes()).hexdigest(),
            "inputs_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                              for subset in ("generated_merged", "seeds") for p in sorted((upstream/"data"/subset).glob("*.json"))},
            "summary": summary, "rows": output,
            "paired": {f"{p}/{a}-{b}/{metric}": cluster_delta(output, a, b, p, metric)
                       for p in sorted({r["proposal"] for r in output})
                       for a, b in [("project","veto"), ("project","unrestricted"), ("explicit_field","explicit_record")]
                       for metric in ("private_complete", "leak", "utility")}}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("upstream", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--model", type=Path)
    args = p.parse_args()
    result = study(args.upstream, args.model)
    args.output.write_text(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf8")
    print(json.dumps(result["summary"], indent=1))

