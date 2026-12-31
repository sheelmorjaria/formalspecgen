# Copyright 2026 Sheel Morjaria
# SPDX-License-Identifier: Apache-2.0
"""Serialize only the closed diagram model; never accept caller PlantUML directives."""
import json


def quoted(value):
    # JSON escaping prevents labels from creating directives or additional lines.
    return json.dumps(value, ensure_ascii=False)


def generate(graph):
    lines = ["@startuml", "!pragma layout smetana", "hide empty methods", "skinparam shadowing false",
             "title " + quoted(graph.title)]
    if graph.view in ("usecase", "activity", "sequence"):
        return requirements_plantuml(graph, lines)
    for node in graph.nodes:
        kind = "state" if graph.view == "state" else "entity" if graph.view == "erd" else "class"
        if graph.view == "state":
            lines.append(f"{kind} {quoted(node.label)} as {node.id}")
            if node.initial:
                lines.append(f"[*] --> {node.id}")
        else:
            lines.append(f"{kind} {quoted(node.label)} as {node.id} {{")
            lines.extend("  " + quoted(a.label) for a in node.attributes)
            lines.append("}")
    for edge in graph.edges:
        arrow = "-->"  # Ordered foreign keys are dependencies, not inferred cardinalities.
        lines.append(f"{edge.source} {arrow} {edge.target} : {quoted(edge.label)}")
    lines.append("@enduml")
    return "\n".join(lines) + "\n"


def requirements_plantuml(graph, lines):
    if graph.view == "activity":
        # Classic activity notation supports explicit stable aliases and branch edges.
        declared = set()
        nodes = {n.id: n for n in graph.nodes}
        def activity(identifier):
            if identifier in declared:
                return identifier
            declared.add(identifier)
            return f"{quoted(nodes[identifier].label)} as {identifier}"
        for node in graph.nodes:
            if node.kind == "start":
                lines.append(f"(*) --> {activity(node.id)}")
        for edge in graph.edges:
            label = quoted(edge.label).replace("[", "<U+005B>").replace("]", "<U+005D>")
            lines.append(f"{activity(edge.source)} -->[{label}] {activity(edge.target)}")
        for node in graph.nodes:
            if node.kind == "end":
                lines.append(f"{node.id} --> (*)")
    else:
        for node in graph.nodes:
            kind = "actor" if node.kind == "actor" else "usecase"
            lines.append(f"{kind} {quoted(node.label)} as {node.id}")
        scenario = None
        for edge in graph.edges:
            if graph.view == "sequence" and scenario != edge.scenario:
                if scenario is not None:
                    lines.append("end")
                scenario = edge.scenario
                lines.append("group " + quoted(scenario))
            lines.append(f"{edge.source} -> {edge.target} : {quoted(edge.label)}")
        if scenario is not None:
            lines.append("end")
    lines.append("@enduml")
    return "\n".join(lines) + "\n"
