"""Views of declared use cases; alternative scenarios are independent executions."""

from pipeline.requirements.models import parse
from .models import Diagram, Node, Edge
from .views import stable_id, ref


def requirements_view(document, view, identity, use_case=None):
    catalogue = parse(document)
    prefix = (
        "/result/catalogue"
        if isinstance(document, dict)
        and document.get("schema") == "formalspecgen-generation-result-v1"
        else "/catalogue"
        if "catalogue" in document
        else ""
    )
    nodes = []
    edges = []
    associations = []

    def node(key, label, pointer, kind):
        identifier = stable_id("n", ["requirements", key])
        nodes.append(
            Node(
                id=identifier,
                label=label,
                kind=kind,
                source_refs=(ref(identity, prefix + pointer),),
            )
        )
        return identifier

    def edge(key, source, target, label, pointer, scenario=None):
        identifier = stable_id("e", ["requirements", key])
        edges.append(
            Edge(
                id=identifier,
                source=source,
                target=target,
                label=label,
                scenario=scenario,
                source_refs=(ref(identity, prefix + pointer),),
            )
        )
        return identifier

    if view == "usecase":
        actors = {
            a.id: node(a.id, a.name, f"/actors/{i}", "actor")
            for i, a in enumerate(catalogue.actors)
        }
        for i, uc in enumerate(catalogue.use_cases):
            identifier = node(uc.id, uc.name, f"/use_cases/{i}", "usecase")
            edge(
                uc.id,
                actors[uc.primary_actor],
                identifier,
                "participates",
                f"/use_cases/{i}",
            )
            for requirement in uc.requirements:
                associations.append(
                    {
                        "requirement": requirement,
                        "element_ids": [identifier],
                        "basis": "DECLARED",
                    }
                )
    else:
        found = next(
            ((i, uc) for i, uc in enumerate(catalogue.use_cases) if uc.id == use_case),
            None,
        )
        if found is None:
            raise ValueError("select an existing use_case for activity or sequence")
        index, uc = found
        base = f"/use_cases/{index}"
        main = [(step, f"{base}/main_flow/{i}") for i, step in enumerate(uc.main_flow)]
        if view == "sequence":
            actor_ids = {s.actor for s, _ in main} | {
                s.target_actor for s, _ in main if s.target_actor
            }
            for alternative in uc.alternatives:
                actor_ids.update(s.actor for s in alternative.steps)
                actor_ids.update(
                    s.target_actor for s in alternative.steps if s.target_actor
                )
            participants = {
                a.id: node(a.id, a.name, f"/actors/{i}", "actor")
                for i, a in enumerate(catalogue.actors)
                if a.id in actor_ids
            }
            scenarios = [("Main flow", main)]
            for i, alternative in enumerate(uc.alternatives):
                anchor = next(
                    j
                    for j, s in enumerate(uc.main_flow)
                    if s.id == alternative.after_step
                )
                scenarios.append(
                    (
                        alternative.id + ": " + alternative.condition,
                        main[: anchor + 1]
                        + [
                            (s, f"{base}/alternatives/{i}/steps/{j}")
                            for j, s in enumerate(alternative.steps)
                        ],
                    )
                )
            for scenario, steps in scenarios:
                for step, pointer in steps:
                    identifier = edge(
                        [scenario, step.id],
                        participants[step.actor],
                        participants[step.target_actor or step.actor],
                        step.action,
                        pointer,
                        scenario,
                    )
                    for requirement in step.requirements:
                        associations.append(
                            {
                                "requirement": requirement,
                                "element_ids": [identifier],
                                "basis": "DECLARED",
                            }
                        )
        else:
            start = node([uc.id, "start"], "Start", base, "start")
            end = node([uc.id, "end"], "End", base, "end")
            identifiers = {
                step.id: node(step.id, step.action, pointer, "activity")
                for step, pointer in main
            }
            previous = start
            for step, pointer in main:
                identifier = edge(
                    ["main", step.id], previous, identifiers[step.id], "next", pointer
                )
                previous = identifiers[step.id]
                for requirement in step.requirements:
                    associations.append(
                        {
                            "requirement": requirement,
                            "element_ids": [identifiers[step.id], identifier],
                            "basis": "DECLARED",
                        }
                    )
            edge(
                [uc.id, "success"],
                previous,
                end,
                "Main outcome",
                base + "/postconditions",
            )
            for i, alternative in enumerate(uc.alternatives):
                previous = identifiers[alternative.after_step]
                pointer = f"{base}/alternatives/{i}"
                for j, step in enumerate(alternative.steps):
                    target = node(
                        step.id, step.action, pointer + f"/steps/{j}", "activity"
                    )
                    edge(
                        [alternative.id, step.id],
                        previous,
                        target,
                        alternative.condition if j == 0 else "next",
                        pointer,
                    )
                    previous = target
                edge(
                    [alternative.id, "outcome"],
                    previous,
                    end,
                    (alternative.condition + " → " if not alternative.steps else "")
                    + alternative.outcome,
                    pointer,
                )
    if not nodes:
        raise ValueError("catalogue has no elements for this view")
    return Diagram(
        view=view,
        title=catalogue.title if view == "usecase" else uc.name,
        input_sha256=identity,
        nodes=tuple(nodes),
        edges=tuple(edges),
    ), associations
