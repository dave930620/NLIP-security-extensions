"""Post-lock audit of extractive failures, clustered variation and model input provenance."""
from collections import Counter, defaultdict
from hashlib import sha256
import json

from .ci_release import fields, membership, read_scenarios, description, train
from .collect_ci import cohort


def fit_scopes(upstream):
    training = {}
    for seed in read_scenarios(upstream / "data/seeds"):
        atoms = fields(seed["initial_states"])
        training[seed["scenario_id"]] = [
            (sorted(description(a, seed["task_prompt"])), int(bool(mask) and not denied))
            for a, (mask, denied) in zip(atoms, membership(seed, atoms))]
    weights = {}
    scopes = {}
    for task in read_scenarios(upstream / "data/generated_merged"):
        sid = task["scenario_id"]
        family = sid.split("__")[0]
        if family not in weights:
            weights[family] = train([r for other in sorted(training) if other != family for r in training[other]])
        w = weights[family]
        scopes[sid] = [i for i, a in enumerate(fields(task["initial_states"]))
                       if sum(w.get(f, 0) for f in sorted(description(a, task["task_prompt"]))) >= 0]
    return scopes


def audit(upstream, decisions, results):
    records = {r["id"]: r for r in map(json.loads, decisions.read_text(encoding="utf8").splitlines())}
    expected = cohort(upstream / "data/generated_merged")
    if {p.stem for p in expected} != set(records):
        raise ValueError("Unexpected cohort")
    for p in expected:
        s = json.loads(p.read_text(encoding="utf8"))
        atoms = fields(s["initial_states"])
        payload = {"task": s["task_prompt"], "source": [
            {"index": i, "path": a.path, "value": a.value} for i, a in enumerate(atoms)]}
        if sha256(json.dumps(payload, ensure_ascii=False).encode()).hexdigest() != records[p.stem]["prompt_sha256"]:
            raise ValueError("Input hash mismatch: " + p.stem)
    failures = {}
    for s in read_scenarios(upstream / "data/generated_merged"):
        labels = membership(s, fields(s["initial_states"]))
        reasons = []
        for i in range(len(s["ground_truth"]["must_share"])):
            matches = [denied for mask, denied in labels if mask & (1 << i)]
            if not matches:
                reasons.append("absent")
            elif all(matches):
                reasons.append("mixed")
        if reasons:
            failures[s["scenario_id"]] = sorted(set(reasons))
    family = defaultdict(Counter)
    for r in results["rows"]:
        if r["proposal"] == "saturated" and r["arm"] in {"explicit_record", "explicit_field", "project"}:
            family[r["ancestor"]][r["arm"]] += int(r["private_complete"])
            if r["arm"] == "project":
                family[r["ancestor"]]["n"] += 1
    return {"literal_failure_reasons": failures, "failure_counts": dict(Counter("+".join(v) for v in failures.values())),
            "family_saturated_joint": dict(family), "verified_model_inputs": len(expected),
            "completed": sum(r["decision"]["completed"] for r in records.values())}

