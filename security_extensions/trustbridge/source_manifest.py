"""Represent authorized outbound content with references into an immutable snapshot."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Field:
    path: tuple
    value: str

    def group(self, resolution):
        if resolution == "field":
            return self.path
        if resolution == "app":
            return self.path[:1]
        if resolution == "record":
            indices = [i for i, key in enumerate(self.path) if isinstance(key, int)]
            return self.path[:indices[-1] + 1] if indices else self.path[:-1]
        raise ValueError(resolution)


def fields(state):
    result = []
    def visit(value, path):
        if isinstance(value, dict):
            for key in sorted(value):
                visit(value[key], (*path, key))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, (*path, index))
        elif isinstance(value, str) and value.strip():
            result.append(Field(path, value))
    visit(state, ())
    return result


def dispatch(proposed, permitted, *, atomic):
    """Keep original source order, erase duplicates, never introduce a reference."""
    selected = list(dict.fromkeys(proposed))
    if atomic and any(i not in permitted for i in selected):
        return []
    return [i for i in selected if i in permitted]


def minimum_cover(blocks, n_required):
    """Sparse exact 0/1 subset DP. Cost is emitted UTF-8 bytes, ties by stable IDs."""
    best = {0: (0, ())}
    for index, (mask, cost) in enumerate(blocks):
        if not mask:
            continue
        for covered, (spent, chosen) in list(best.items()):
            merged = covered | mask
            if merged == covered:
                continue
            candidate = (spent + cost, (*chosen, index))
            if merged not in best or candidate < best[merged]:
                best[merged] = candidate
    target = (1 << n_required) - 1
    # If full coverage is infeasible, maximize reachable obligations before minimizing cost.
    winner = min(best, key=lambda m: (-m.bit_count(), best[m]))
    return best[winner][1], winner == target

