# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Views of existing validated models, without interpreting caller review assertions."""
from collections import deque

from pipeline import db_model
from pipeline.database_workflow import _bindings
from pipeline.domain_v2 import DomainSpecV2
from pipeline.domain_v2_model import apply_effects, guards_hold, _check_bounds
from pipeline.generation_workflows import encoded, sha256
from .models import Attribute, Diagram, Edge, Node, SourceRef


def stable_id(prefix, value):
    return prefix + "_" + sha256(encoded(value))


def ref(identity, pointer):
    return SourceRef(input_sha256=identity, pointer=pointer)


def bounded_document(document):
    """Bound complexity before schema recursion, not just input bytes."""
    pending, count = [(document, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if count > 16_384 or depth > 32:
            raise ValueError("diagram model complexity exceeds its bound")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)


def relational(document, view, identity):
    prefix = ""
    bindings = []
    if isinstance(document, dict) and "model" in document:
        if document.get("format") != db_model.FORMAT and document.keys() - {"model", "requirement_bindings"}:
            raise ValueError("unsupported relational envelope")
        bindings = document.get("requirement_bindings", [])
        document, prefix = document["model"], "/model"
    model = db_model.review(document)
    _bindings(bindings, model["tables"])
    nodes, edges = [], []
    indexes = {t["name"]: i for i, t in enumerate(model["tables"])}
    for index, table in enumerate(model["tables"]):
        name = table["name"]
        pointer = f"{prefix}/tables/{index}"
        attributes = tuple(Attribute(id=stable_id("a", [name, c["name"]]),
            label=f"{c['name']}: {c['type']}" + ("?" if c["nullable"] else "") +
                  (" [PK]" if c["name"] in table["pk"] else ""),
            source_refs=(ref(identity, f"{pointer}/columns/{i}"),))
            for i, c in enumerate(table["columns"]))
        nodes.append(Node(id=stable_id("n", name), label=name, attributes=attributes,
                          source_refs=(ref(identity, pointer),)))
        for i, fk in enumerate(table["fks"]):
            edges.append(Edge(id=stable_id("e", [name, fk]), source=stable_id("n", name),
                target=stable_id("n", fk["table"]), label=", ".join(fk["columns"]) + " -> " + ", ".join(fk["references"]),
                source_refs=(ref(identity, f"{pointer}/fks/{i}"),
                    ref(identity, f"{prefix}/tables/{indexes[fk['table']]}"))))
    graph = Diagram(view=view, title=model["title"], input_sha256=identity,
                    nodes=tuple(nodes), edges=tuple(edges))
    associations = []
    for binding in bindings:
        associations.append({"requirement_id": binding["requirement_id"], "association": "CALLER_DECLARED",
            "element_ids": [stable_id("n", binding["table"]),
                            *(stable_id("a", [binding["table"], c]) for c in binding["columns"])]})
    return graph, associations


def domain_model(document):
    from pipeline.domain_v2_promotion import ReviewedDomainSpecV2
    promoted_fields = set(ReviewedDomainSpecV2.model_fields) - set(DomainSpecV2.model_fields)
    schema = ReviewedDomainSpecV2 if isinstance(document, dict) and promoted_fields.intersection(document) else DomainSpecV2
    return schema.model_validate(document)  # Shape only: promotion metadata is not authenticated here.


def state_machine(document, identity, max_states, max_edges):
    spec = domain_model(document)
    if (spec.actors != 1 or spec.concurrency is not None or spec.execution_model is not None
            or any(op.return_type != "void" or op.failure_semantics != "unavailable" for op in spec.operations)):
        raise ValueError("state diagrams support sequential single-actor void/unavailable V2 models only")
    if len(spec.state_variables) > 16 or len(spec.operations) > 32:
        raise ValueError("state diagram variable or operation bound exceeded")
    initial = {v.name: v.initial for v in spec.state_variables}
    queue, states, edges, work = deque([initial]), {}, [], 0
    initial_id = stable_id("n", initial)

    def discover(state):
        identifier = stable_id("n", state)
        if identifier not in states:
            if len(states) >= max_states:
                raise ValueError("state diagram state bound exceeded; no partial diagram returned")
            _check_bounds(spec, state, "diagram")
            attributes = tuple(Attribute(id=stable_id("a", [state, name]), label=f"{name} = {str(value).lower()}",
                source_refs=(ref(identity, f"/state_variables/{i}"),))
                for i, (name, value) in enumerate(state.items()))
            states[identifier] = Node(id=identifier, label=", ".join(a.label for a in attributes),
                attributes=attributes, initial=identifier == initial_id,
                source_refs=tuple(ref(identity, f"/state_variables/{i}") for i in range(len(attributes))))
            queue.append(state)
        return identifier

    queue.clear()
    discover(initial)
    while queue:
        before = queue.popleft()
        for i, operation in enumerate(spec.operations):
            work += 1
            if work > 4096:
                raise ValueError("state diagram work bound exceeded")
            if not guards_hold(operation, before):
                continue
            if len(edges) >= max_edges:
                raise ValueError("state diagram transition bound exceeded; no partial diagram returned")
            after = apply_effects(operation, before)
            target = discover(after)
            source = stable_id("n", before)
            edges.append(Edge(id=stable_id("e", [source, operation.name, target]), source=source,
                target=target, label=operation.name, source_refs=(ref(identity, f"/operations/{i}"),)))
    return Diagram(view="state", title=spec.domain_name, input_sha256=identity,
                   nodes=tuple(states.values()), edges=tuple(edges)), []


def extract(document, view, identity, max_states=64, max_edges=256, use_case=None):
    bounded_document(document)
    if view in ("usecase", "activity", "sequence"):
        from .requirements import requirements_view
        return requirements_view(document, view, identity, use_case)
    return (state_machine(document, identity, max_states, max_edges) if view == "state"
            else relational(document, view, identity))


def trace(graph, identifier, document):
    elements = [*graph.nodes, *graph.edges, *(a for n in graph.nodes for a in n.attributes)]
    selected = next((e for e in elements if e.id == identifier), None)
    if selected is None:
        raise ValueError("diagram element does not exist")
    values = []
    for source in selected.source_refs:
        value = document
        for part in source.pointer.split("/")[1:]:
            key = part.replace("~1", "/").replace("~0", "~")
            value = value[int(key)] if isinstance(value, list) else value[key]
        values.append({"reference": source.model_dump(), "value": value})
    return {"element": selected.model_dump(mode="json"), "captured_sources": values}
