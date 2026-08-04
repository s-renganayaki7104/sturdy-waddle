"""
Generate DOT source only (for online renderers)
--------------------------------------------------
Same blast radius graph as visualize.py, but instead of rendering a
PNG locally (which needs Graphviz installed), this just writes out
the raw .dot text. Copy/paste the contents of blast_radius.dot into
any online Graphviz renderer (e.g. dreampuf.github.io/GraphvizOnline,
or similar) to see the picture -- zero installation needed.
"""

from graphviz import Digraph
from iam_analyzer import analyze_policy


def risk_color(score):
    if score >= 30:
        return "#d62728"   # red
    elif score >= 15:
        return "#ff7f0e"   # orange
    elif score >= 5:
        return "#f2c744"   # yellow
    else:
        return "#2ca02c"   # green


def build_dot_source(key_name, findings, output_name="blast_radius.dot"):
    dot = Digraph(comment="IAM Blast Radius")
    dot.attr(rankdir="LR", bgcolor="white")
    dot.attr("node", shape="box", style="rounded,filled", fontname="Helvetica")

    dot.node("KEY", key_name, fillcolor="#1f77b4", fontcolor="white")

    for i, f in enumerate(findings):
        action_id = f"action_{i}"
        resource_id = f"resource_{i}"
        color = risk_color(f["total_score"])

        dot.node(action_id, f["action"], fillcolor=color, fontcolor="white")
        dot.node(resource_id, f["resource"][:40], fillcolor=color, fontcolor="white")

        dot.edge("KEY", action_id)
        dot.edge(action_id, resource_id, label=str(f["total_score"]))

    # this is the key part -- .source gives us the raw DOT TEXT,
    # no "dot" executable required to generate this part
    with open(output_name, "w") as f:
        f.write(dot.source)

    print(f"Saved DOT source to {output_name}")
    print("\nPaste its contents into an online Graphviz renderer to view it, e.g.:")
    print("  https://dreampuf.github.io/GraphvizOnline/")
    print("\n--- preview of the DOT text ---\n")
    print(dot.source)


if __name__ == "__main__":
    key_name, findings = analyze_policy("sample_aws_policy.json")
    build_dot_source(key_name, findings)
