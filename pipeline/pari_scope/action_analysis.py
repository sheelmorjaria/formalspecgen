# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Grouping-based finite preservation, including every declared output identity."""

from itertools import combinations


def analyse(model):
    ops = model.operators
    visible = [p for p in ops if p in model.allowed]
    hidden = [p for p in ops if p not in model.allowed]
    kinds = {a.id: a.kind for a in model.actions}
    by_id = {w.id: w for w in model.worlds}
    output_sets = sorted({w.outputs for w in model.worlds})
    classes = {outputs: "SET" + str(i) for i, outputs in enumerate(output_sets)}

    def groups(names):
        bins = {}
        for w in model.worlds:
            signature = "".join(w.bits[ops.index(p)] for p in names)
            bins.setdefault(signature, []).append(w)
        return [
            {
                "signature": sig,
                "cases": [w.id for w in cases],
                "output_classes": [
                    classes[o] for o in sorted({w.outputs for w in cases})
                ],
            }
            for sig, cases in bins.items()
        ]

    def witness(partition):
        for group in partition:
            if len(group["output_classes"]) > 1:
                left = by_id[group["cases"][0]]
                right = next(
                    by_id[name]
                    for name in group["cases"]
                    if by_id[name].outputs != left.outputs
                )
                different = sorted(set(left.outputs) ^ set(right.outputs))
                return {
                    "signature": group["signature"],
                    "left": left.id,
                    "right": right.id,
                    "different_outcomes": [
                        a for a in different if kinds[a] == "outcome"
                    ],
                    "different_obligations": [
                        a for a in different if kinds[a] == "obligation"
                    ],
                }
        return None

    def minimal(pool, base):
        sufficient = []
        for size in range(len(pool) + 1):
            for positions in combinations(range(len(pool)), size):
                selected = [pool[i] for i in positions]
                if any(set(prior) <= set(selected) for prior in sufficient):
                    continue
                if all(len(g["output_classes"]) == 1 for g in groups(base + selected)):
                    sufficient.append(selected)
        # Match declared predicate mask order, independently checked by the reference.
        return sorted(
            sufficient,
            key=lambda names: (len(names), sum(1 << pool.index(p) for p in names)),
        )

    partition = groups(visible)
    lost = witness(partition)
    locked = witness(groups(list(ops)))
    n = len(model.worlds)
    preserving = None if not n else lost is None
    return {
        "schema_version": "formalspecgen-action-projection-audit-v1",
        "input": model.model_dump(mode="json"),
        "case_count": n,
        "output_class_count": len(output_sets),
        "output_classes": [
            {"id": classes[outputs], "actions": list(outputs)}
            for outputs in output_sets
        ],
        "visible": visible,
        "hidden": hidden,
        "groups": partition,
        "preserving": preserving,
        "witness": lost,
        "full_vocabulary_witness": locked,
        "minimal_extensions": minimal(hidden, visible)
        if n and lost and not locked
        else [],
        "minimal_bases": minimal(visible, []) if preserving else [],
        "decision_table": [
            {"signature": g["signature"], "output_class": g["output_classes"][0]}
            for g in partition
        ]
        if preserving
        else None,
        "unreachable_actions": None
        if not n
        else [
            a.id
            for a in model.actions
            if not any(a.id in w.outputs for w in model.worlds)
        ],
        "claim": "NO_PROOF",
    }
