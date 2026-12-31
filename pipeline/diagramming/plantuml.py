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
