"""
Blast Radius Visualizer (no-install version)
-----------------------------------------------
Same idea as visualize.py, but uses matplotlib + networkx instead of
Graphviz -- both install with plain "pip install", no separate program
needs to be installed on your system. Use this one if visualize.py
gives you a "dot not found" error.
"""

import matplotlib
matplotlib.use("Agg")  # so it works without a display, just saves to a file
import matplotlib.pyplot as plt
import networkx as nx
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


def build_graph(key_name, findings, output_name="blast_radius_diagram.png"):
    G = nx.DiGraph()
    G.add_node("KEY", label=key_name, color="#1f77b4")

    for i, f in enumerate(findings):
        action_id = f"action_{i}"
        resource_id = f"resource_{i}"
        color = risk_color(f["total_score"])

        G.add_node(action_id, label=f["action"], color=color)
        G.add_node(resource_id, label=f["resource"][:35], color=color)
        G.add_edge("KEY", action_id)
        G.add_edge(action_id, resource_id, weight=f["total_score"])

    # layout -- spread nodes out so labels don't overlap
    pos = nx.spring_layout(G, k=1.2, seed=42, iterations=100)

    colors = [G.nodes[n]["color"] for n in G.nodes]
    labels = {n: G.nodes[n]["label"] for n in G.nodes}

    plt.figure(figsize=(16, 10))
    nx.draw_networkx_nodes(G, pos, node_color=colors, node_size=2500, node_shape="o")
    nx.draw_networkx_edges(G, pos, arrows=True, arrowsize=15, edge_color="#888888")
    nx.draw_networkx_labels(G, pos, labels, font_size=7, font_color="black",
                             font_weight="bold")

    edge_labels = nx.get_edge_attributes(G, "weight")
    nx.draw_networkx_edge_labels(G, pos, edge_labels, font_size=7)

    plt.title(f"Blast Radius: {key_name}", fontsize=14, fontweight="bold")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(output_name, dpi=150, bbox_inches="tight")
    print(f"Saved diagram to {output_name}")


if __name__ == "__main__":
    key_name, findings = analyze_policy("sample_aws_policy.json")
    build_graph(key_name, findings)
