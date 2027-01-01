# Copyright 2027 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Independent pairwise distinguishability and exhaustive feature-subset oracle.

Pari groups worlds by signatures. This oracle instead intersects feature
masks separating opposing target pairs, then checks all at most 256 subsets.
Display certificates are reconstructed and compared with JSON-type fidelity.
"""

from fractions import Fraction
from pipeline.generation_workflows import encoded, sha256
from .models import ScopeInput, bounded_tree

AUDIT_FIELDS = {
    "input",
    "n",
    "yes",
    "no",
    "state",
    "probability",
    "visible",
    "hidden",
    "groups",
    "expressible",
    "witness",
    "locked",
    "extensions",
    "definitions",
}


def expected_audit(model):
    ops = model.operators
    worlds = model.worlds
    n = len(worlds)
    positives = [w for w in worlds if w.target == 1]
    negatives = [w for w in worlds if w.target == 0]
    differences = {
        sum(1 << i for i, (a, b) in enumerate(zip(x.bits, y.bits)) if a != b)
        for x in positives
        for y in negatives
    }

    def preserves(mask):
        return all(mask & difference for difference in differences)

    def mask(names):
        return sum(1 << ops.index(k) for k in names)

    visible = [k for k in ops if k in model.allowed]
    hidden = [k for k in ops if k not in model.allowed]
    visible_mask = mask(visible)
    full = (1 << len(ops)) - 1

    def signature(world, names):
        return "".join(world.bits[ops.index(k)] for k in names)

    def group(names):
        bins = {}
        for w in worlds:
            key = signature(w, names)
            bins.setdefault(key, {"signature": key, "yes": [], "no": []})[
                "yes" if w.target else "no"
            ].append(w.id)
        groups = list(bins.values())
        bad = next((g for g in groups if g["yes"] and g["no"]), None)
        return groups, (
            {"yes": bad["yes"][0], "no": bad["no"][0], "signature": bad["signature"]}
            if bad
            else None
        )

    def minimal(pool, base):
        possible = []
        # Cardinality order guarantees every proper subset has been considered.
        for selected in sorted(range(1 << len(pool)), key=lambda m: (m.bit_count(), m)):
            names = [k for j, k in enumerate(pool) if selected & (1 << j)]
            if preserves(mask(names) | base) and not any(
                previous & selected == previous for previous, _ in possible
            ):
                possible.append((selected, names))
        return [
            names
            for _, names in sorted(possible, key=lambda pair: (len(pair[1]), pair[0]))
        ]

    groups, witness = group(visible)
    locked = group(ops)[1]
    yes = len(positives)
    assert (witness is None) == preserves(visible_mask)
    extensions = minimal(hidden, visible_mask) if n and witness and not locked else []
    definitions = []
    if n and witness is None:
        for names in minimal(visible, 0):
            terms = [g["signature"] for g in group(names)[0] if g["yes"]]
            text = (
                "0"
                if not terms
                else "1"
                if not names
                else " | ".join(
                    "("
                    + " & ".join(
                        ("!" if term[i] == "0" else "") + k for i, k in enumerate(names)
                    )
                    + ")"
                    for term in terms
                )
            )
            definitions.append({"ops": names, "terms": terms, "text": text})
    probability = None
    if model.weights is not None and n:
        total = sum(model.weights)
        positive = sum(weight * w.target for weight, w in zip(model.weights, worlds))
        fraction = Fraction(positive, total)
        probability = {
            "positive": positive,
            "total": total,
            "fraction": f"{fraction.numerator}/{fraction.denominator}",
        }
    return {
        "input": model.engine_input(),
        "n": n,
        "yes": yes,
        "no": n - yes,
        "state": "conflict"
        if not n
        else "settled"
        if yes in (0, n)
        else "uncertainty"
        if model.weights is not None
        else "ignorance",
        "probability": probability,
        "visible": visible,
        "hidden": hidden,
        "groups": groups,
        "expressible": None if not n else preserves(visible_mask),
        "witness": witness,
        "locked": locked,
        "extensions": extensions,
        "definitions": definitions,
    }


def check_audit(audit, model=None):
    bounded_tree(audit)
    if not isinstance(audit, dict) or set(audit) != AUDIT_FIELDS:
        raise ValueError("unsupported Scope19 audit fields")
    actual_input = ScopeInput.model_validate(audit["input"])
    if model is not None and encoded(actual_input.engine_input()) != encoded(
        model.engine_input()
    ):
        raise ValueError("engine audit input differs from the captured projection")
    expected = expected_audit(actual_input)
    if encoded(audit) != encoded(expected):
        raise ValueError(
            "Scope19 audit disagrees with the independent finite reference"
        )
    return expected


def summary(audit):
    finding = (
        "NO_CASES"
        if not audit["n"]
        else "EXPRESSIBLE"
        if audit["expressible"]
        else "INEXPRESSIBLE"
    )
    return {
        "finding": finding,
        "case_count": audit["n"],
        "positive_cases": audit["yes"],
        "negative_cases": audit["no"],
        "scope": "DECLARED_FINITE_CASES_ONLY",
        "state": audit["state"],
        "decision_preserving": audit["expressible"],
        "visible": audit["visible"],
        "hidden": audit["hidden"],
        "witness": audit["witness"],
        "full_vocabulary_witness": audit["locked"],
        "minimal_extensions": audit["extensions"],
        "probability": audit["probability"],
        "probability_basis": "DECLARED_WEIGHTS_ONLY"
        if audit["probability"] is not None
        else None,
        "definitions": [
            {
                "operators": d["ops"],
                "term_count": len(d["terms"]),
                "text_sha256": sha256(d["text"].encode()),
            }
            for d in audit["definitions"]
        ],
        "reference_check": {
            "status": "MATCHED",
            "method": "opposing-pair-feature-masks-and-exhaustive-subsets",
            "formally_verified": False,
        },
        "complete": bool(audit["n"]),
        "claim": "NO_PROOF",
    }
