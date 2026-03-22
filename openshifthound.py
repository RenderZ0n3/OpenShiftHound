"""
openshifthound.py — OSHound main orchestrator.

Collects OpenShift RBAC data and builds a BloodHound OpenGraph.

Usage:
    # Bearer token
    python openshifthound.py --api-url https://api.crc.testing:6443 --token $(oc whoami -t)

    # Username/password (OAuth)
    python openshifthound.py --api-url https://api.crc.testing:6443 -u kubeadmin -p PASSWORD

    # Kubeconfig
    python openshifthound.py --kubeconfig ~/.kube/config
"""

import argparse
import os
import sys
from datetime import datetime
from urllib.parse import urlparse

from extractor.auth import OpenShiftAuth
from extractor.client import K8sClient
from extractor.metadata import MetadataExtractor
from extractor.assignments import AssignmentExtractor

from graph.nodes import NodeBuilder, make_node, _norm_id
from graph.edges import EdgeBuilder
from graph.osgraph import OSGraph


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="OSHound — OpenShift BloodHound Collector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Authentication
    auth = parser.add_argument_group("Authentication")
    auth.add_argument("--api-url", help="K8s API server URL (e.g. https://api.crc.testing:6443)")
    auth.add_argument("--token", "-t", help="Bearer token (from 'oc whoami -t')")
    auth.add_argument("--kubeconfig", help="Path to kubeconfig file")
    auth.add_argument("--username", "-u", help="Username for OAuth authentication")
    auth.add_argument("--password", "-p", help="Password for OAuth authentication")
    auth.add_argument("--oauth-url", help="OAuth server URL (if different from API URL)")
    auth.add_argument("--proxy", help="HTTP proxy URL")
    auth.add_argument("--verify-ssl", action="store_true", default=False)

    # Output
    out = parser.add_argument_group("Output")
    out.add_argument("--output", "-o", help="Output file path (default: auto-generated)")
    out.add_argument("--output-dir", default="./opengraph_output",
                     help="Output directory (default: ./opengraph_output)")

    return parser.parse_args()


def build_config(args):
    """Build config dict from CLI args."""
    config = {
        "openshift": {
            "api_url": args.api_url or "",
            "token": args.token or "",
            "kubeconfig": args.kubeconfig or "",
            "oauth_url": args.oauth_url or "",
            "username": args.username or "",
            "password": args.password or "",
            "verify_ssl": args.verify_ssl,
            "proxy": args.proxy or "",
        }
    }

    # Validate: need at least one auth method
    oc = config["openshift"]
    has_auth = oc["token"] or oc["kubeconfig"] or (oc["username"] and oc["password"])
    if not has_auth:
        print("[-] No authentication method provided.")
        print("    Use --token, --kubeconfig, or --username + --password")
        sys.exit(1)

    if not oc["api_url"] and not oc["kubeconfig"]:
        print("[-] --api-url required (unless using --kubeconfig)")
        sys.exit(1)

    return config


def build_output_path(args, api_url):
    """Build output file path."""
    if args.output:
        return args.output

    os.makedirs(args.output_dir, exist_ok=True)
    host = urlparse(api_url).hostname or "unknown"
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return os.path.join(args.output_dir, f"oshound_{host}_{timestamp}.json")


def build_sa_lookup(serviceaccounts):
    """Build namespace/name → UID lookup for ServiceAccounts."""
    lookup = {}
    for sa in serviceaccounts:
        ns = sa.get("metadata", {}).get("namespace", "")
        name = sa.get("metadata", {}).get("name", "")
        uid = sa.get("metadata", {}).get("uid", "")
        key = f"{ns}/{name}"
        lookup[key] = uid
    return lookup


def build_secret_lookup(secrets):
    """Build namespace/name → UID lookup for Secrets."""
    lookup = {}
    for s in secrets:
        ns = s.get("metadata", {}).get("namespace", "")
        name = s.get("metadata", {}).get("name", "")
        uid = s.get("metadata", {}).get("uid", "")
        lookup[f"{ns}/{name}"] = uid
    return lookup


def build_user_lookup(users):
    """Build name → UID lookup for Users."""
    lookup = {}
    for u in users:
        name = u.get("metadata", {}).get("name", "")
        uid = u.get("metadata", {}).get("uid", "")
        if name and uid:
            lookup[name] = uid
    return lookup


def build_configmap_lookup(configmaps):
    """Build namespace/name → UID lookup for ConfigMaps."""
    lookup = {}
    for cm in configmaps:
        ns = cm.get("metadata", {}).get("namespace", "")
        name = cm.get("metadata", {}).get("name", "")
        uid = cm.get("metadata", {}).get("uid", "")
        lookup[f"{ns}/{name}"] = uid
    return lookup


def build_service_lookup(services):
    """Build namespace/name → UID lookup for Services."""
    lookup = {}
    for s in services:
        ns = s.get("metadata", {}).get("namespace", "")
        name = s.get("metadata", {}).get("name", "")
        uid = s.get("metadata", {}).get("uid", "")
        lookup[f"{ns}/{name}"] = uid
    return lookup


def build_role_lookup(roles):
    """Build namespace/name → UID lookup for Roles."""
    lookup = {}
    for r in roles:
        ns = r.get("metadata", {}).get("namespace", "")
        name = r.get("metadata", {}).get("name", "")
        uid = r.get("metadata", {}).get("uid", "")
        lookup[f"{ns}/{name}"] = uid
    return lookup


def add_placeholder_nodes(graph):
    """
    Add placeholder nodes for any edge endpoints that don't exist as nodes.
    Covers virtual groups (system:authenticated, system:serviceaccounts:*),
    virtual users (system:admin, system:kube-apiserver), and controller SAs.
    """
    node_ids = {nid for nid in graph.nodes}
    missing = set()

    for edge in graph.edges.values():
        if edge.start_node not in node_ids:
            missing.add(edge.start_node)
        if edge.end_node not in node_ids:
            missing.add(edge.end_node)

    if not missing:
        return 0

    for nid in missing:
        nid_lower = nid.lower() if nid else ""
        # Determine kind from naming pattern
        if nid_lower.startswith("system:serviceaccount:"):
            kind = "OS_ServiceAccount"
        elif nid_lower.startswith("system:serviceaccounts:") or nid_lower.startswith("system:authenticated") or nid_lower.startswith("system:unauthenticated") or nid_lower.startswith("system:cluster") or nid_lower.startswith("system:nodes") or nid_lower.startswith("system:ovn"):
            kind = "OS_Group"
        elif nid_lower.startswith("system:") and not any(nid_lower.startswith(p) for p in ["system:serviceaccount", "system:controller"]):
            kind = "OS_Group"
        elif "/" in nid_lower:
            # ns/name format — likely a Role or Secret
            kind = "OS_Role"
        else:
            kind = "OS_ClusterRole"  # default for unresolved names

        graph.add_or_merge_node(make_node(nid, kind, {
            "name": nid,
            "is_placeholder": True,
        }))

    print(f"[+] Added {len(missing)} placeholder nodes for dangling edge endpoints")
    return len(missing)


def augment_node_kinds(graph):
    """
    Ensure existing nodes have correct kinds based on edge context.
    E.g. if a node is the target of OS_MemberOfGroup, it must have OS_Group kind.
    This handles cases where a CRB and a virtual group share the same name/ID
    (e.g. system:masters is both a CRB and a group).
    """
    # Map: edge kind → required kind for (start_node, end_node)
    EDGE_KIND_IMPLIES = {
        "OS_MemberOfGroup": (None, "OS_Group"),
        "OS_CanUseSCC": (None, "OS_SCC"),
        "OS_RunsAs": (None, "OS_ServiceAccount"),
        "OS_RunsOnNode": (None, "OS_Node"),
        "OS_BelongsToCluster": (None, "OS_Cluster"),
        "OS_InNamespace": (None, "OS_Namespace"),
    }

    augmented = 0
    for edge in graph.edges.values():
        rule = EDGE_KIND_IMPLIES.get(edge.kind)
        if not rule:
            continue
        start_kind, end_kind = rule
        if end_kind:
            node = graph.get_node_by_id(edge.end_node)
            if node and not node.has_kind(end_kind):
                node.add_kind(end_kind)
                node.kinds.sort()
                augmented += 1
        if start_kind:
            node = graph.get_node_by_id(edge.start_node)
            if node and not node.has_kind(start_kind):
                node.add_kind(start_kind)
                node.kinds.sort()
                augmented += 1

    if augmented:
        print(f"[+] Augmented {augmented} nodes with missing kinds from edge context")


def augment_kinds_from_subjects(graph, crbs, rbs):
    """
    Ensure nodes referenced as CRB/RB subjects have the correct kind label.
    Handles cases where a virtual group (e.g. system:masters) shares an ID
    with a CRB and was only labeled OS_ClusterRoleBinding.
    """
    SUBJECT_KIND_MAP = {
        "Group": "OS_Group",
        "User": "OS_User",
        "ServiceAccount": "OS_ServiceAccount",
    }
    augmented = 0
    for binding in list(crbs) + list(rbs):
        for subj in (binding.get("subjects", []) or []):
            k8s_kind = subj.get("kind", "")
            os_kind = SUBJECT_KIND_MAP.get(k8s_kind)
            if not os_kind:
                continue
            name = subj.get("name", "")
            ns = subj.get("namespace", "")
            # Resolve node ID the same way as edge builder
            if k8s_kind == "ServiceAccount":
                nid = _norm_id(f"{ns}/{name}")
            else:
                nid = _norm_id(name)
            if not nid:
                continue
            node = graph.get_node_by_id(nid)
            if node and not node.has_kind(os_kind):
                node.add_kind(os_kind)
                node.kinds.sort()
                augmented += 1
    if augmented:
        print(f"[+] Augmented {augmented} nodes with subject kinds from bindings")


def main():
    args = parse_arguments()
    config = build_config(args)

    # ── Phase 1: Authenticate ──
    print("=" * 60)
    print("OSHound — OpenShift BloodHound Collector")
    print("=" * 60)

    auth = OpenShiftAuth(config)
    auth.authenticate()

    client = K8sClient(auth)
    output_path = build_output_path(args, auth.api_url)

    # ── Phase 2: Extract Data ──
    print("\n" + "=" * 60)
    print("PHASE 2: DATA EXTRACTION")
    print("=" * 60)

    meta_extractor = MetadataExtractor(client)
    meta = meta_extractor.extract_all()

    assign_extractor = AssignmentExtractor(client)
    assign = assign_extractor.extract_all()

    # ── Phase 3: Build Graph ──
    print("\n" + "=" * 60)
    print("PHASE 3: GRAPH BUILDING")
    print("=" * 60)

    nb = NodeBuilder()
    eb = EdgeBuilder()
    graph = OSGraph()

    # -- Cluster node --
    version = ""
    version_data = client.get("/version")
    if version_data:
        version = version_data.get("gitVersion", "")
    cluster_node = nb.build_cluster(auth.api_url, version)
    cluster_id = cluster_node.id
    graph.add_or_merge_node(cluster_node)

    # -- Identity nodes --
    for n in nb.build_users(assign["users"]):
        graph.add_or_merge_node(n)
    for n in nb.build_groups(assign["groups"]):
        graph.add_or_merge_node(n)
    for n in nb.build_serviceaccounts(assign["serviceaccounts"]):
        graph.add_or_merge_node(n)
    for n in nb.build_identities(assign["identities"]):
        graph.add_or_merge_node(n)

    # -- RBAC nodes --
    for n in nb.build_clusterroles(meta["clusterroles"]):
        graph.add_or_merge_node(n)
    for n in nb.build_roles(meta["roles"]):
        graph.add_or_merge_node(n)
    for n in nb.build_clusterrolebindings(meta["clusterrolebindings"]):
        graph.add_or_merge_node(n)
    for n in nb.build_rolebindings(meta["rolebindings"]):
        graph.add_or_merge_node(n)

    # -- Infrastructure nodes --
    for n in nb.build_namespaces(meta["namespaces"]):
        graph.add_or_merge_node(n)
    for n in nb.build_nodes(meta["nodes"]):
        graph.add_or_merge_node(n)
    for n in nb.build_sccs(meta["sccs"]):
        graph.add_or_merge_node(n)
    for n in nb.build_oauthclients(meta["oauthclients"]):
        graph.add_or_merge_node(n)
    for n in nb.build_mutating_webhooks(meta["mutating_webhooks"]):
        graph.add_or_merge_node(n)
    for n in nb.build_validating_webhooks(meta["validating_webhooks"]):
        graph.add_or_merge_node(n)

    # -- Network / Route nodes --
    for n in nb.build_routes(meta["routes"]):
        graph.add_or_merge_node(n)
    for n in nb.build_services(meta["services"]):
        graph.add_or_merge_node(n)
    for n in nb.build_imagestreams(meta["imagestreams"]):
        graph.add_or_merge_node(n)

    # -- Workload nodes --
    for n in nb.build_pods(assign["pods"]):
        graph.add_or_merge_node(n)
    for n in nb.build_deployments(assign["deployments"]):
        graph.add_or_merge_node(n)
    for n in nb.build_secrets(assign["secrets"]):
        graph.add_or_merge_node(n)
    for n in nb.build_configmaps(assign["configmaps"]):
        graph.add_or_merge_node(n)
    for n in nb.build_cronjobs(assign["cronjobs"]):
        graph.add_or_merge_node(n)
    for n in nb.build_jobs(assign["jobs"]):
        graph.add_or_merge_node(n)

    print(f"[+] Built {graph.get_node_count()} nodes")

    # ── Build Edges ──
    print("[*] Building edges...")

    sa_lookup = build_sa_lookup(assign["serviceaccounts"])
    user_lookup = build_user_lookup(assign["users"])
    role_lookup = build_role_lookup(meta["roles"])
    secret_lookup = build_secret_lookup(assign["secrets"])
    configmap_lookup = build_configmap_lookup(assign["configmaps"])
    service_lookup = build_service_lookup(meta["services"])

    # Group memberships
    for e in eb.build_group_memberships(assign["groups"]):
        graph.add_edge_without_validation(e)

    # Identity edges
    for e in eb.build_identity_edges(assign["identities"]):
        graph.add_edge_without_validation(e)

    # Namespace membership (SAs, Pods)
    for e in eb.build_namespace_edges(assign["serviceaccounts"],
                                       lambda x: x["metadata"]["uid"]):
        graph.add_edge_without_validation(e)

    # Cluster membership
    for e in eb.build_cluster_edges(meta["namespaces"], cluster_id):
        graph.add_edge_without_validation(e)

    # ClusterRoleBinding edges
    for e in eb.build_clusterrolebinding_edges(meta["clusterrolebindings"], sa_lookup, user_lookup):
        graph.add_edge_without_validation(e)

    # RoleBinding edges
    for e in eb.build_rolebinding_edges(meta["rolebindings"], sa_lookup, user_lookup, role_lookup):
        graph.add_edge_without_validation(e)

    # Permission rule edges (ClusterRole → Cluster)
    for e in eb.build_permission_edges(meta["clusterroles"], cluster_id, is_clusterrole=True):
        graph.add_edge_without_validation(e)

    # Permission rule edges (Role → Cluster)
    for e in eb.build_permission_edges(meta["roles"], cluster_id, is_clusterrole=False):
        graph.add_edge_without_validation(e)

    # SCC edges
    for e in eb.build_scc_edges(meta["sccs"], meta["clusterroles"], sa_lookup):
        graph.add_edge_without_validation(e)

    # Workload → SA edges
    for e in eb.build_workload_sa_edges(assign["pods"], sa_lookup, "OS_Pod"):
        graph.add_edge_without_validation(e)
    for e in eb.build_workload_sa_edges(assign["deployments"], sa_lookup, "OS_Deployment"):
        graph.add_edge_without_validation(e)
    for e in eb.build_workload_sa_edges(assign["daemonsets"], sa_lookup, "OS_Deployment"):
        graph.add_edge_without_validation(e)
    for e in eb.build_workload_sa_edges(assign["statefulsets"], sa_lookup, "OS_Deployment"):
        graph.add_edge_without_validation(e)

    # Pod → Node
    for e in eb.build_pod_node_edges(assign["pods"]):
        graph.add_edge_without_validation(e)

    # Pod → Node (hostPath mounts)
    for e in eb.build_pod_hostpath_edges(assign["pods"]):
        graph.add_edge_without_validation(e)

    # Pod → Secret (mounts)
    for e in eb.build_pod_secret_edges(assign["pods"], secret_lookup):
        graph.add_edge_without_validation(e)

    # OAuthClient → Cluster
    for e in eb.build_oauthclient_edges(meta["oauthclients"], cluster_id):
        graph.add_edge_without_validation(e)

    # ClusterRole → Aggregate ClusterRole (aggregation label selectors)
    for e in eb.build_aggregation_edges(meta["clusterroles"]):
        graph.add_edge_without_validation(e)

    # Pod → ConfigMap (mounts)
    for e in eb.build_pod_configmap_edges(assign["pods"], configmap_lookup):
        graph.add_edge_without_validation(e)

    # CronJob → SA
    for e in eb.build_cronjob_sa_edges(assign["cronjobs"], sa_lookup):
        graph.add_edge_without_validation(e)

    # Job → SA (reuse workload_sa_edges)
    for e in eb.build_workload_sa_edges(assign["jobs"], sa_lookup, "OS_Job"):
        graph.add_edge_without_validation(e)

    # Route → Service
    for e in eb.build_route_service_edges(meta["routes"], service_lookup):
        graph.add_edge_without_validation(e)

    # Service → Pod (label selector matching)
    for e in eb.build_service_pod_edges(meta["services"], assign["pods"]):
        graph.add_edge_without_validation(e)

    # ImageStream → Cluster
    for e in eb.build_imagestream_edges(meta["imagestreams"], cluster_id):
        graph.add_edge_without_validation(e)

    print(f"[+] Built {graph.get_edge_count()} edges")

    # ── Phase 4: Export ──
    print("\n" + "=" * 60)
    print("PHASE 4: EXPORT")
    print("=" * 60)

    add_placeholder_nodes(graph)
    augment_node_kinds(graph)
    augment_kinds_from_subjects(graph, meta["clusterrolebindings"], meta["rolebindings"])
    graph.print_summary()
    graph.check_dangling()
    graph.export_to_file(output_path, include_metadata=False, indent=2)
    print(f"\n[+] Graph exported to {output_path}")
    print("[+] Happy graphing!")


if __name__ == "__main__":
    main()
