"""
graph/osgraph.py — OSHound-specific OpenGraph subclass.

Extends bhopengraph.OpenGraph with:
  - add_or_merge_node(): upsert semantics (same as SFHound)
  - print_summary(): per-kind node/edge counts
  - check_dangling(): warns about edges with missing endpoints
"""
from __future__ import annotations

from typing import Dict

from bhopengraph.Edge import Edge
from bhopengraph.Node import Node
from bhopengraph.OpenGraph import OpenGraph


_KIND_LABELS: Dict[str, str] = {
    "OS_Cluster":                 "clusters",
    "OS_User":                    "users",
    "OS_Group":                   "groups",
    "OS_ServiceAccount":          "service accounts",
    "OS_Identity":                "identities",
    "OS_ClusterRole":             "cluster roles",
    "OS_Role":                    "roles",
    "OS_ClusterRoleBinding":      "cluster role bindings",
    "OS_RoleBinding":             "role bindings",
    "OS_Namespace":               "namespaces",
    "OS_Node":                    "nodes",
    "OS_SCC":                     "SCCs",
    "OS_Pod":                     "pods",
    "OS_Deployment":              "deployments",
    "OS_Secret":                  "secrets",
    "OS_OAuthClient":             "OAuth clients",
    "OS_MutatingWebhookConfig":   "mutating webhooks",
    "OS_ValidatingWebhookConfig": "validating webhooks",
    "OS_Route":                   "routes",
    "OS_OAuthConfig":             "OAuth configs",
    "OS_BuildConfig":             "build configs",
    "OS_ClusterImagePolicy":      "image policies",
    "OS_ImageStream":             "image streams",
}


class OSGraph(OpenGraph):
    """OpenGraph subclass for the OSHound collector."""

    def add_or_merge_node(self, node: Node) -> None:
        """Add node or merge into existing (union kinds, overwrite properties)."""
        existing = self.get_node_by_id(node.id)
        if existing is None:
            self.add_node_without_validation(node)
            return

        for kind in node.kinds:
            if not existing.has_kind(kind):
                existing.add_kind(kind)
        existing.kinds.sort()

        for key, value in node.properties.get_all_properties().items():
            existing.properties.set_property(key, value)

    def print_summary(self) -> None:
        """Print per-kind node counts and edge summary."""
        kind_counts: Dict[str, int] = {}
        for node in self.nodes.values():
            primary = next(
                (k for k in node.kinds if k.startswith("OS_")),
                node.kinds[0] if node.kinds else "Unknown",
            )
            kind_counts[primary] = kind_counts.get(primary, 0) + 1

        print("\n" + "=" * 60)
        print("GRAPH SUMMARY")
        print("=" * 60)

        printed = set()
        for kind, label in _KIND_LABELS.items():
            if kind in kind_counts:
                print(f"  [+] {kind_counts[kind]:>6}  {label}")
                printed.add(kind)
        for kind, count in sorted(kind_counts.items()):
            if kind not in printed:
                print(f"  [+] {count:>6}  {kind}")

        total_nodes = sum(kind_counts.values())
        total_edges = self.get_edge_count()
        print(f"  {'-' * 40}")
        print(f"  Total: {total_nodes} nodes, {total_edges} edges")
        print("=" * 60)

    def check_dangling(self) -> None:
        """Warn about edges with missing endpoints."""
        isolated = self.get_isolated_edges()
        if not isolated:
            print("[+] No dangling edges")
            return

        print(f"[!] {len(isolated)} dangling edges (missing endpoints). First 20:")
        for edge in isolated[:20]:
            print(f"    {edge.kind}: {edge.start_node} -> {edge.end_node}")
