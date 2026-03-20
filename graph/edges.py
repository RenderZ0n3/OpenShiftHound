"""
graph/edges.py — Build BloodHound OpenGraph edges from K8s/OpenShift API objects.

Handles:
  - Identity & membership edges (User→Group, User→Identity)
  - RBAC binding edges (Subject→CRB→ClusterRole, shortcut edges)
  - Permission rule edges (ClusterRole→Cluster for each RBAC rule)
  - SCC assignment edges
  - Workload identity edges (Pod→SA, Pod→Node, Pod→Secret)
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from bhopengraph.Edge import Edge as _BHEdge
from bhopengraph.Properties import Properties as _BHProperties

# security_context.py retained as reference documentation for edge semantics

_PRIMITIVE_TYPES = (str, int, float, bool)


def _norm_id(v):
    if not v:
        return v
    return str(v).strip().upper()


def _make_edge(start, end, kind, properties=None):
    """Create a bhopengraph.Edge with normalized IDs and structural properties only.

    Security context is NOT stored on edges because BloodHound CE's React Query
    cache uses edge IDs that can collide across Cypher queries, causing stale
    context to display in the Relationship Information panel. Context descriptions
    live in oshound_queries.json (query descriptions) and security_context.py
    (reference documentation) instead.
    """
    start = _norm_id(start) or start
    end = _norm_id(end) or end

    bh_props = None
    if properties:
        clean = {k: v for k, v in properties.items()
                 if v is not None and isinstance(v, _PRIMITIVE_TYPES)}
        if clean:
            bh_props = _BHProperties(**clean)
    return _BHEdge(start, end, kind, bh_props)


# ──────────────────────────────────────────────────────────────
# Verb → edge kind mapping
# ──────────────────────────────────────────────────────────────
VERB_EDGE_MAP = {
    "get": "OS_CanGet",
    "list": "OS_CanList",
    "watch": "OS_CanWatch",
    "create": "OS_CanCreate",
    "update": "OS_CanUpdate",
    "patch": "OS_CanPatch",
    "delete": "OS_CanDelete",
    "deletecollection": "OS_CanDeleteCollection",
    "impersonate": "OS_CanImpersonate",
    "escalate": "OS_CanEscalate",
    "bind": "OS_CanBind",
    "*": "OS_WildcardVerb",
}

# Sub-resource → dedicated edge kind
SUBRESOURCE_EDGE_MAP = {
    ("pods", "exec", "create"): "OS_CanExec",
    ("pods", "attach", "create"): "OS_CanAttach",
    ("pods", "portforward", "create"): "OS_CanPortForward",
    ("pods", "log", "get"): "OS_CanReadLogs",
    ("serviceaccounts", "token", "create"): "OS_CanCreateSAToken",
    ("nodes", "proxy", "get"): "OS_CanProxyNode",
    ("nodes", "proxy", "create"): "OS_CanProxyNode",
    ("pods", "ephemeralcontainers", "patch"): "OS_CanInjectEphemeral",
    ("pods", "ephemeralcontainers", "update"): "OS_CanInjectEphemeral",
}


class EdgeBuilder:
    """Builds graph edges from K8s/OpenShift API objects."""

    # ── Identity & Membership ──

    def build_group_memberships(self, groups):
        """OS_MemberOfGroup: User → Group (from Group.users[])."""
        edges = []
        for g in groups:
            group_name = g.get("metadata", {}).get("name", "")
            members = g.get("users", []) or []
            for member_name in members:
                edges.append(_make_edge(member_name, group_name, "OS_MemberOfGroup"))
        return edges

    def build_identity_edges(self, identities):
        """OS_HasIdentity: User → Identity."""
        edges = []
        for i in identities:
            identity_name = i.get("metadata", {}).get("name", "")
            user_ref = (i.get("user", {}) or {}).get("name", "")
            if user_ref:
                edges.append(_make_edge(user_ref, identity_name, "OS_HasIdentity"))
        return edges

    def build_namespace_edges(self, items, node_id_fn):
        """OS_InNamespace: scoped resource → Namespace."""
        edges = []
        for item in items:
            ns = item.get("metadata", {}).get("namespace", "")
            if ns:
                node_id = node_id_fn(item)
                edges.append(_make_edge(node_id, ns, "OS_InNamespace"))
        return edges

    def build_cluster_edges(self, namespaces, cluster_id):
        """OS_BelongsToCluster: Namespace → Cluster."""
        edges = []
        for ns in namespaces:
            name = ns.get("metadata", {}).get("name", "")
            edges.append(_make_edge(name, cluster_id, "OS_BelongsToCluster"))
        return edges

    # ── RBAC Binding Edges ──

    def _resolve_subject_id(self, subject, sa_lookup, user_lookup=None):
        """Resolve a binding subject to a graph node ID."""
        kind = subject.get("kind", "")
        name = subject.get("name", "")
        ns = subject.get("namespace", "")

        if kind == "ServiceAccount":
            key = f"{ns}/{name}"
            return sa_lookup.get(key, name)
        elif kind == "Group":
            return name
        elif kind == "User":
            if user_lookup and name in user_lookup:
                return user_lookup[name]
            return name
        return None

    def build_clusterrolebinding_edges(self, crbs, sa_lookup, user_lookup=None):
        """
        Build edges for ClusterRoleBindings:
        - OS_BoundVia: Subject → CRB
        - OS_GrantsRole: CRB → ClusterRole
        - OS_HasClusterRoleBinding: Subject → ClusterRole (shortcut)
        """
        edges = []
        for crb in crbs:
            crb_name = crb.get("metadata", {}).get("name", "")
            role_ref = crb.get("roleRef", {})
            role_name = role_ref.get("name", "")
            subjects = crb.get("subjects", []) or []

            # CRB → ClusterRole
            edges.append(_make_edge(crb_name, role_name, "OS_GrantsRole"))

            for subj in subjects:
                subj_id = self._resolve_subject_id(subj, sa_lookup, user_lookup)
                if not subj_id:
                    subj_id = subj.get("name", "")

                edges.append(_make_edge(subj_id, crb_name, "OS_BoundVia"))
                edges.append(_make_edge(subj_id, role_name, "OS_HasClusterRoleBinding", {
                    "binding_name": crb_name,
                }))

        return edges

    def build_rolebinding_edges(self, rbs, sa_lookup, user_lookup=None, role_lookup=None):
        """
        Build edges for RoleBindings:
        - OS_BoundVia: Subject → RB
        - OS_GrantsRole: RB → Role/ClusterRole
        - OS_HasRoleBinding / OS_HasRoleBindingToClusterRole: shortcut
        - OS_RoleBindingScope: RB → Namespace
        """
        edges = []
        for rb in rbs:
            rb_uid = rb.get("metadata", {}).get("uid", "")
            rb_name = rb.get("metadata", {}).get("name", "")
            rb_ns = rb.get("metadata", {}).get("namespace", "")
            role_ref = rb.get("roleRef", {})
            role_kind = role_ref.get("kind", "")
            role_name = role_ref.get("name", "")
            subjects = rb.get("subjects", []) or []

            # Resolve role ID
            if role_kind == "ClusterRole":
                role_id = role_name  # ClusterRole IDs are names
            else:
                # Role IDs are UIDs — look up by ns/name
                role_key = f"{rb_ns}/{role_name}"
                role_id = role_lookup.get(role_key, role_name) if role_lookup else role_name

            edges.append(_make_edge(rb_uid, role_id, "OS_GrantsRole"))

            if rb_ns:
                edges.append(_make_edge(rb_uid, rb_ns, "OS_RoleBindingScope"))

            for subj in subjects:
                subj_id = self._resolve_subject_id(subj, sa_lookup, user_lookup)
                if not subj_id:
                    subj_id = subj.get("name", "")

                edges.append(_make_edge(subj_id, rb_uid, "OS_BoundVia"))

                if role_kind == "ClusterRole":
                    edges.append(_make_edge(subj_id, role_name,
                                            "OS_HasRoleBindingToClusterRole", {
                                                "scope_namespace": rb_ns,
                                                "binding_name": rb_name,
                                            }))
                else:
                    edges.append(_make_edge(subj_id, role_id, "OS_HasRoleBinding", {
                        "scope_namespace": rb_ns,
                        "binding_name": rb_name,
                    }))

        return edges

    # ── Permission Rule Edges ──

    def build_permission_edges(self, roles_or_clusterroles, cluster_id, is_clusterrole=True):
        """
        Parse RBAC rules and create permission edges:
        ClusterRole/Role → Cluster (with resource/verb properties)
        """
        edges = []
        for role in roles_or_clusterroles:
            if is_clusterrole:
                role_id = role.get("metadata", {}).get("name", "")
            else:
                role_id = role.get("metadata", {}).get("uid", "")

            role_ns = role.get("metadata", {}).get("namespace", "") if not is_clusterrole else ""
            rules = role.get("rules", []) or []

            for rule in rules:
                api_groups = rule.get("apiGroups", [""]) or [""]
                resources = rule.get("resources", []) or []
                verbs = rule.get("verbs", []) or []
                resource_names = rule.get("resourceNames", []) or []

                for resource in resources:
                    # Split resource/subresource
                    parts = resource.split("/", 1)
                    base_resource = parts[0]
                    subresource = parts[1] if len(parts) > 1 else ""

                    for verb in verbs:
                        for api_group in api_groups:
                            edge_kind = VERB_EDGE_MAP.get(verb)
                            if not edge_kind:
                                continue

                            props = {
                                "resource": base_resource,
                                "apiGroup": api_group,
                                "subresource": subresource,
                                "resourceNames": json.dumps(resource_names) if resource_names else "[]",
                                "namespace": role_ns,
                                "isWildcardResource": base_resource == "*",
                                "isWildcardApiGroup": api_group == "*",
                            }

                            edges.append(_make_edge(role_id, cluster_id, edge_kind, props))

                            # Dedicated sub-resource edge
                            sub_key = (base_resource, subresource, verb)
                            sub_edge_kind = SUBRESOURCE_EDGE_MAP.get(sub_key)
                            if sub_edge_kind:
                                edges.append(_make_edge(role_id, cluster_id, sub_edge_kind, props))

        return edges

    # ── SCC Assignment Edges ──

    def build_scc_edges(self, sccs, clusterroles, sa_lookup):
        """
        OS_CanUseSCC: Subject → SCC.
        Two sources: (1) SCC.users[]/groups[], (2) RBAC 'use' verb on SCC resource.
        """
        edges = []

        # Source 1: Direct SCC.users[] and SCC.groups[]
        for scc in sccs:
            scc_name = scc.get("metadata", {}).get("name", "")
            for user_ref in (scc.get("users", []) or []):
                # Format: system:serviceaccount:NAMESPACE:NAME or username
                edges.append(_make_edge(user_ref, scc_name, "OS_CanUseSCC", {
                    "source": "scc_direct",
                }))
            for group_ref in (scc.get("groups", []) or []):
                edges.append(_make_edge(group_ref, scc_name, "OS_CanUseSCC", {
                    "source": "scc_direct",
                }))

        # Source 2: RBAC 'use' verb on securitycontextconstraints
        for cr in clusterroles:
            cr_name = cr.get("metadata", {}).get("name", "")
            for rule in (cr.get("rules", []) or []):
                api_groups = rule.get("apiGroups", []) or []
                resources = rule.get("resources", []) or []
                verbs = rule.get("verbs", []) or []
                resource_names = rule.get("resourceNames", []) or []

                if "use" not in verbs and "*" not in verbs:
                    continue
                if "securitycontextconstraints" not in resources and "*" not in resources:
                    continue
                if "security.openshift.io" not in api_groups and "*" not in api_groups:
                    continue

                # This ClusterRole grants use on SCCs
                target_sccs = resource_names if resource_names else [s.get("metadata", {}).get("name", "") for s in sccs]
                for scc_name in target_sccs:
                    edges.append(_make_edge(cr_name, scc_name, "OS_CanUseSCC", {
                        "source": "rbac_use_verb",
                    }))

        return edges

    # ── Workload Identity Edges ──

    def build_workload_sa_edges(self, workloads, sa_lookup, node_kind="OS_Pod"):
        """OS_RunsAs: Pod/Deployment/etc → ServiceAccount."""
        edges = []
        for w in workloads:
            w_id = w.get("metadata", {}).get("uid", "")
            spec = w.get("spec", {})

            # For Deployments/DaemonSets/StatefulSets, SA is in template.spec
            if node_kind != "OS_Pod":
                spec = spec.get("template", {}).get("spec", {})

            sa_name = spec.get("serviceAccountName", "default")
            ns = w.get("metadata", {}).get("namespace", "")
            sa_key = f"{ns}/{sa_name}"
            sa_id = sa_lookup.get(sa_key)
            if sa_id:
                edges.append(_make_edge(w_id, sa_id, "OS_RunsAs"))
        return edges

    def build_pod_node_edges(self, pods):
        """OS_RunsOnNode: Pod → Node."""
        edges = []
        for p in pods:
            p_id = p.get("metadata", {}).get("uid", "")
            node_name = p.get("spec", {}).get("nodeName", "")
            if node_name:
                edges.append(_make_edge(p_id, node_name, "OS_RunsOnNode"))
        return edges

    def build_pod_secret_edges(self, pods, secret_lookup=None):
        """OS_MountsSecret: Pod → Secret (from volumes and envFrom)."""
        edges = []
        for p in pods:
            p_id = p.get("metadata", {}).get("uid", "")
            ns = p.get("metadata", {}).get("namespace", "")
            spec = p.get("spec", {})

            # Volume mounts
            for vol in (spec.get("volumes", []) or []):
                secret = vol.get("secret", {})
                if secret and secret.get("secretName"):
                    key = f"{ns}/{secret['secretName']}"
                    secret_id = secret_lookup.get(key, key) if secret_lookup else key
                    edges.append(_make_edge(p_id, secret_id, "OS_MountsSecret"))

            # envFrom on containers
            for container in (spec.get("containers", []) or []):
                for env_from in (container.get("envFrom", []) or []):
                    secret_ref = env_from.get("secretRef", {})
                    if secret_ref and secret_ref.get("name"):
                        key = f"{ns}/{secret_ref['name']}"
                        secret_id = secret_lookup.get(key, key) if secret_lookup else key
                        edges.append(_make_edge(p_id, secret_id, "OS_MountsSecret"))

        return edges

    # ── OAuth Edges ──

    def build_oauthclient_edges(self, oauthclients, cluster_id):
        """OS_HasOAuthClient: Cluster → OAuthClient."""
        edges = []
        for c in oauthclients:
            name = c.get("metadata", {}).get("name", "")
            edges.append(_make_edge(cluster_id, name, "OS_HasOAuthClient"))
        return edges

    # ── Route Edges ──

    def build_route_edges(self, routes):
        """OS_HasRoute: Namespace → Route."""
        edges = []
        for r in routes:
            uid = r.get("metadata", {}).get("uid", "")
            ns = r.get("metadata", {}).get("namespace", "")
            if ns:
                edges.append(_make_edge(ns, uid, "OS_HasRoute"))
        return edges

    # ── OAuth Config Edges ──

    def build_oauth_config_edges(self, oauth_configs, cluster_id):
        """OS_HasOAuthConfig: Cluster → OAuthConfig."""
        edges = []
        for _ in oauth_configs:
            edges.append(_make_edge(cluster_id, "oauth::cluster", "OS_HasOAuthConfig"))
        return edges

    # ── BuildConfig Edges ──

    def build_buildconfig_edges(self, buildconfigs):
        """OS_HasBuildConfig: Namespace → BuildConfig."""
        edges = []
        for bc in buildconfigs:
            uid = bc.get("metadata", {}).get("uid", "")
            ns = bc.get("metadata", {}).get("namespace", "")
            if ns:
                edges.append(_make_edge(ns, uid, "OS_HasBuildConfig"))
        return edges

    # ── ImageStream Edges ──

    def build_imagestream_edges(self, imagestreams):
        """OS_HasImageStream: Namespace → ImageStream."""
        edges = []
        for i in imagestreams:
            uid = i.get("metadata", {}).get("uid", "")
            ns = i.get("metadata", {}).get("namespace", "")
            if ns:
                edges.append(_make_edge(ns, uid, "OS_HasImageStream"))
        return edges

    # ── ClusterImagePolicy Edges ──

    def build_image_policy_edges(self, policies, cluster_id):
        """OS_HasImagePolicy: Cluster → ClusterImagePolicy."""
        edges = []
        for p in policies:
            name = p.get("metadata", {}).get("name", "")
            edges.append(_make_edge(cluster_id, f"cip::{name}", "OS_HasImagePolicy"))
        return edges

    # ── Pod Secret Env Edges ──

    def build_pod_secret_env_edges(self, pods, secret_lookup=None):
        """OS_UsesSecretEnv: Pod → Secret (from env var references, CIS 5.4.1)."""
        edges = []
        for p in pods:
            p_id = p.get("metadata", {}).get("uid", "")
            ns = p.get("metadata", {}).get("namespace", "")
            spec = p.get("spec", {})
            seen = set()
            for container in (spec.get("containers", []) or []):
                for e in (container.get("env", []) or []):
                    ref = (e.get("valueFrom") or {}).get("secretKeyRef")
                    if ref and ref.get("name"):
                        key = f"{ns}/{ref['name']}"
                        if key not in seen:
                            seen.add(key)
                            secret_id = secret_lookup.get(key, key) if secret_lookup else key
                            edges.append(_make_edge(p_id, secret_id, "OS_UsesSecretEnv", {
                                "env_var": e.get("name", ""),
                                "secret_key": ref.get("key", ""),
                            }))
                for ef in (container.get("envFrom", []) or []):
                    sr = ef.get("secretRef")
                    if sr and sr.get("name"):
                        key = f"{ns}/{sr['name']}"
                        if key not in seen:
                            seen.add(key)
                            secret_id = secret_lookup.get(key, key) if secret_lookup else key
                            edges.append(_make_edge(p_id, secret_id, "OS_UsesSecretEnv"))
        return edges

    # ── Aggregated ClusterRole Edges ──

    def build_aggregate_clusterrole_edges(self, clusterroles):
        """OS_AggregatesTo: ClusterRole → ClusterRole (via aggregate labels)."""
        edges = []
        target_map = {
            "rbac.authorization.k8s.io/aggregate-to-admin": "admin",
            "rbac.authorization.k8s.io/aggregate-to-edit": "edit",
            "rbac.authorization.k8s.io/aggregate-to-view": "view",
        }
        for cr in clusterroles:
            name = cr.get("metadata", {}).get("name", "")
            labels = cr.get("metadata", {}).get("labels", {}) or {}
            for label_key, target_role in target_map.items():
                if labels.get(label_key) == "true":
                    edges.append(_make_edge(name, target_role, "OS_AggregatesTo", {
                        "target_role": target_role,
                    }))
        return edges
