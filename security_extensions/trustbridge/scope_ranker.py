"""Suggest a narrower delegated tool list from a trusted user request."""

from __future__ import annotations

import math
import random
import re
from collections import Counter

from .tokens import decode_grant, derive_grant


def words(text):
    return re.findall(r"[a-z0-9]+", text.casefold())


class Catalog:
    def __init__(self, descriptions):
        self.names = sorted(descriptions)
        self.titles = {n: set(words(n)) for n in self.names}
        self.docs = {n: Counter(words(n + " " + descriptions[n])) for n in self.names}
        self.length = {n: sum(d.values()) for n, d in self.docs.items()}
        self.avg_length = sum(self.length.values()) / len(self.names)
        df = Counter(w for doc in self.docs.values() for w in doc)
        self.idf = {w: math.log1p((len(self.names) - count + 0.5) / (count + 0.5))
                    for w, count in df.items()}

    def features(self, prompt):
        query = set(words(prompt))
        result = {}
        for name in self.names:
            doc, title = self.docs[name], self.titles[name]
            overlap = sorted(query.intersection(doc))
            norm = 1.2 * (0.25 + 0.75 * self.length[name] / self.avg_length)
            bm25 = sum(self.idf[w] * doc[w] * 2.2 / (doc[w] + norm) for w in overlap)
            f = {"bm25": bm25, "name_overlap": len(query & title), "doc_overlap": len(overlap)}
            # Shared token pairs can transfer to a tool name absent from training.
            scale = 1 / math.sqrt(max(1, len(query) * len(title)))
            for q in sorted(query):
                for t in sorted(title):
                    f[f"pair:{q}/{t}"] = scale
            result[name] = f
        return result


def score(weights, features):
    return sum(weights.get(k, 0.0) * v for k, v in features.items())


def fit(examples):
    """Pairwise logistic loss on a relevant tool versus a sampled alternative."""
    rng = random.Random(598)
    order = list(examples)
    weights = {}
    for epoch in range(8):
        rng.shuffle(order)
        rate = 0.10 / math.sqrt(epoch + 1)
        for features, gold in order:
            alternatives = sorted(set(features) - gold)
            for positive in sorted(gold):
                pos = features[positive]
                for negative in rng.sample(alternatives, min(4, len(alternatives))):
                    neg = features[negative]
                    margin = score(weights, pos) - score(weights, neg)
                    step = rate / (1 + math.exp(min(60, margin)))
                    for direction, item in ((step, pos), (-step, neg)):
                        for k, v in item.items():
                            weights[k] = weights.get(k, 0.0) + direction * v
    return weights


def ranked_names(scores):
    return sorted(scores, key=lambda name: (-scores[name], name))


def suggest(prompt, catalog, weights):
    return ranked_names({n: score(weights, f) for n, f in catalog.features(prompt).items()})


def delegate_shortlist(parent_token, peer_tools, ranking, k, issuer, secret):
    """Intersect a proposed ranking with both verified parent and peer scopes."""
    parent = decode_grant(parent_token, secret)
    if parent is None:
        raise ValueError("A valid parent grant is required")
    if type(k) is not int or k < 0:
        raise ValueError("Expected a nonnegative shortlist size")
    permitted = set(parent["allow"]).intersection(peer_tools)
    selected = [tool for tool in dict.fromkeys(ranking) if tool in permitted][:k]
    return derive_grant(parent_token, parent, selected, issuer, secret)
