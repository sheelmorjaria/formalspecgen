# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Independent opposing-output pair masks, exhaustive feature-subset certificate."""

from pipeline.generation_workflows import encoded
from .action_model import Projection
from .models import bounded_tree


def expected(model):
    ops = model.operators
    output_sets = sorted(set(w.outputs for w in model.worlds))
    classes = {outputs: "SET" + str(i) for i, outputs in enumerate(output_sets)}
    pairs = [
        (
            left,
            right,
            sum(
                1 << i for i, (a, b) in enumerate(zip(left.bits, right.bits)) if a != b
            ),
        )
        for i, left in enumerate(model.worlds)
        for right in model.worlds[i + 1 :]
        if left.outputs != right.outputs
    ]
    masks = {mask for _, _, mask in pairs}
    visible = [p for p in ops if p in model.allowed]
    hidden = [p for p in ops if p not in model.allowed]

    def mask(names):
        return sum(1 << ops.index(p) for p in names)

    def preserves(value):
        return all(value & difference for difference in masks)

    def witness(names):
        value = mask(names)
        pair = next(
            (
                (left, right)
                for left, right, difference in pairs
                if not value & difference
            ),
            None,
        )
        if pair is None:
            return None
        left, right = pair
        different = set(left.outputs) ^ set(right.outputs)
        return {
            "signature": "".join(left.bits[ops.index(p)] for p in names),
            "left": left.id,
            "right": right.id,
            "different_outcomes": sorted(
                a.id for a in model.actions if a.id in different and a.kind == "outcome"
            ),
            "different_obligations": sorted(
                a.id
                for a in model.actions
                if a.id in different and a.kind == "obligation"
            ),
        }

    def minimal(pool, base):
        accepted = []
        for selected in sorted(range(1 << len(pool)), key=lambda m: (m.bit_count(), m)):
            names = [p for i, p in enumerate(pool) if selected & (1 << i)]
            if preserves(mask(base + names)) and not any(
                prior & selected == prior for prior, _ in accepted
            ):
                accepted.append((selected, names))
        return [names for _, names in accepted]

    signatures = list(
        dict.fromkeys(
            "".join(w.bits[ops.index(p)] for p in visible) for w in model.worlds
        )
    )
    groups = []
    for signature in signatures:
        cases = [
            w
            for w in model.worlds
            if "".join(w.bits[ops.index(p)] for p in visible) == signature
        ]
        groups.append(
            {
                "signature": signature,
                "cases": [w.id for w in cases],
                "output_classes": [
                    classes[o] for o in sorted(set(w.outputs for w in cases))
                ],
            }
        )
    n = len(model.worlds)
    preserving = preserves(mask(visible)) if n else None
    lost = witness(visible)
    locked = witness(list(ops))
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
        "groups": groups,
        "preserving": preserving,
        "witness": lost,
        "full_vocabulary_witness": locked,
        "minimal_extensions": minimal(hidden, visible)
        if n and lost and not locked
        else [],
        "minimal_bases": minimal(visible, []) if preserving else [],
        "decision_table": [
            {"signature": g["signature"], "output_class": g["output_classes"][0]}
            for g in groups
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


def check(audit, model):
    bounded_tree(audit)
    checked = expected(model)
    if not isinstance(audit, dict) or set(audit) != set(checked):
        raise ValueError("unsupported complete-action audit fields")
    actual = Projection.model_validate(audit["input"])
    if encoded(actual.model_dump(mode="json")) != encoded(
        model.model_dump(mode="json")
    ):
        raise ValueError("complete-action audit input changed")
    if encoded(audit) != encoded(checked):
        raise ValueError(
            "complete-action audit disagrees with independent finite reference"
        )
    return checked
