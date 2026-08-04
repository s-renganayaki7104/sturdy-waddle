"""
Blast Radius Visualizer
-------------------------
Turns the scored findings from iam_analyzer.py into an actual picture --
a graph showing the key in the center, with lines out to everything
it can touch, colored by how risky each path is.

Run this AFTER iam_analyzer.py works, it reuses that file's logic.
"""

from graphviz import Digraph
from iam_analyzer import analyze_policy


def risk_color(score):
    """Pick a color based on how risky a finding is -- red = bad, green = fine."""
    if score >= 30:
        return "#d62728"   # red
    elif score >= 15:
        return "#ff7f0e"   # orange
    elif score >= 5:
        return "#f2c744"   # yellow
    else:
        return "#2ca02c"   # green


def build_graph(key_name, findings, output_name="blast_radius_diagram"):
    dot = Digraph(comment="IAM Blast Radius")
    dot.attr(rankdir="LR", bgcolor="white")
    dot.attr("node", shape="box", style="rounded,filled", fontname="Helvetica")

    # the key itself, always in the center/left
    dot.node("KEY", key_name, fillcolor="#1f77b4", fontcolor="white")

    for i, f in enumerate(findings):
        action_id = f"action_{i}"
        resource_id = f"resource_{i}"
        color = risk_color(f["total_score"])

        dot.node(action_id, f["action"], fillcolor=color, fontcolor="white")
        dot.node(resource_id, f["resource"][:40], fillcolor=color, fontcolor="white")

        dot.edge("KEY", action_id)
        dot.edge(action_id, resource_id, label=str(f["total_score"]))

    dot.render(output_name, format="png", cleanup=True)
    print(f"Saved diagram to {output_name}.png")


if __name__ == "__main__":
    key_name, findings = analyze_policy("sample_aws_policy.json")
    build_graph(key_name, findings)
