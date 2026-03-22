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

from graph.security_context import get_edge_context

_PRIMITIVE_TYPES = (str, int, float, bool)


def _norm_id(v):
    if not v:
        return v
    return str(v).strip().upper()


def _make_edge(start, end, kind, properties=None):
    """Create a bhopengraph.Edge with normalized IDs and security context."""
    start = _norm_id(start) or start
    end = _norm_id(end) or end

    # Merge explicit properties with security context for this edge kind
    merged = dict(properties or {})
    ctx = get_edge_context(kind)
    if ctx:
        for k, v in ctx.items():
            if k not in merged:
                merged[k] = v

    bh_props = None
    if merged:
        clean = {k: v for k, v in merged.items()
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
    # Phase 7: New subresource edges
    ("pods", "eviction", "create"): "OS_CanEvictPods",
    ("deployments", "scale", "update"): "OS_CanScaleWorkload",
    ("deployments", "scale", "patch"): "OS_CanScaleWorkload",
    ("replicasets", "scale", "update"): "OS_CanScaleWorkload",
    ("replicasets", "scale", "patch"): "OS_CanScaleWorkload",
    ("statefulsets", "scale", "update"): "OS_CanScaleWorkload",
    ("statefulsets", "scale", "patch"): "OS_CanScaleWorkload",
    ("nodes", "status", "update"): "OS_CanManageNodeStatus",
    ("nodes", "status", "patch"): "OS_CanManageNodeStatus",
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

    # ── HostPath Edges ──

    def build_pod_hostpath_edges(self, pods):
        """OS_MountsHostPath: Pod → Node (from hostPath volumes)."""
        CRITICAL_PATHS = {"/", "/etc", "/var/run/docker.sock", "/var/run/crio/crio.sock",
                          "/var/lib/kubelet", "/root", "/home", "/proc", "/sys"}
        edges = []
        for p in pods:
            p_id = p.get("metadata", {}).get("uid", "")
            node_name = p.get("spec", {}).get("nodeName", "")
            if not node_name:
                continue
            spec = p.get("spec", {})

            # Build volume name → hostPath mapping
            vol_map = {}  # volume_name -> {"path": ..., "type": ...}
            for vol in (spec.get("volumes", []) or []):
                hp = vol.get("hostPath")
                if hp and hp.get("path"):
                    vol_map[vol.get("name", "")] = hp

            if not vol_map:
                continue

            # Cross-reference with container volumeMounts for readOnly
            seen = set()
            containers = (spec.get("containers", []) or []) + (spec.get("initContainers", []) or [])
            for c in containers:
                for vm in (c.get("volumeMounts", []) or []):
                    vol_name = vm.get("name", "")
                    if vol_name not in vol_map:
                        continue
                    hp = vol_map[vol_name]
                    host_path = hp.get("path", "")
                    dedup_key = (p_id, host_path)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)

                    is_critical = any(host_path == cp or host_path.rstrip("/") == cp
                                      for cp in CRITICAL_PATHS)
                    edges.append(_make_edge(p_id, node_name, "OS_MountsHostPath", {
                        "hostPath": host_path,
                        "mountPath": vm.get("mountPath", ""),
                        "readOnly": vm.get("readOnly", False),
                        "isCriticalPath": is_critical,
                    }))

            # Also emit for hostPath volumes not matched to a mount (rare but possible)
            for vol_name, hp in vol_map.items():
                host_path = hp.get("path", "")
                dedup_key = (p_id, host_path)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                is_critical = any(host_path == cp or host_path.rstrip("/") == cp
                                  for cp in CRITICAL_PATHS)
                edges.append(_make_edge(p_id, node_name, "OS_MountsHostPath", {
                    "hostPath": host_path,
                    "readOnly": False,
                    "isCriticalPath": is_critical,
                }))

        return edges

    # ── OAuth Edges ──

    def build_oauthclient_edges(self, oauthclients, cluster_id):
        """OS_HasOAuthClient: Cluster → OAuthClient."""
        edges = []
        for c in oauthclients:
            name = c.get("metadata", {}).get("name", "")
            edges.append(_make_edge(cluster_id, name, "OS_HasOAuthClient"))
        return edges

    # ── ConfigMap Edges ──

    def build_pod_configmap_edges(self, pods, configmap_lookup=None):
        """OS_MountsConfigMap: Pod → ConfigMap (from volumes and envFrom)."""
        edges = []
        for p in pods:
            p_id = p.get("metadata", {}).get("uid", "")
            ns = p.get("metadata", {}).get("namespace", "")
            spec = p.get("spec", {})
            seen = set()

            # Volume mounts
            for vol in (spec.get("volumes", []) or []):
                cm = vol.get("configMap", {})
                if cm and cm.get("name"):
                    key = f"{ns}/{cm['name']}"
                    if key not in seen:
                        seen.add(key)
                        cm_id = configmap_lookup.get(key, key) if configmap_lookup else key
                        edges.append(_make_edge(p_id, cm_id, "OS_MountsConfigMap"))

            # envFrom on containers
            containers = (spec.get("containers", []) or []) + (spec.get("initContainers", []) or [])
            for container in containers:
                for env_from in (container.get("envFrom", []) or []):
                    cm_ref = env_from.get("configMapRef", {})
                    if cm_ref and cm_ref.get("name"):
                        key = f"{ns}/{cm_ref['name']}"
                        if key not in seen:
                            seen.add(key)
                            cm_id = configmap_lookup.get(key, key) if configmap_lookup else key
                            edges.append(_make_edge(p_id, cm_id, "OS_MountsConfigMap"))

        return edges

    # ── CronJob Edges ──

    def build_cronjob_sa_edges(self, cronjobs, sa_lookup):
        """OS_SchedulesAs: CronJob → ServiceAccount."""
        edges = []
        for cj in cronjobs:
            cj_id = cj.get("metadata", {}).get("uid", "")
            ns = cj.get("metadata", {}).get("namespace", "")
            tmpl_spec = (cj.get("spec", {})
                          .get("jobTemplate", {})
                          .get("spec", {})
                          .get("template", {})
                          .get("spec", {}))
            sa_name = tmpl_spec.get("serviceAccountName", "default")
            sa_key = f"{ns}/{sa_name}"
            sa_id = sa_lookup.get(sa_key)
            if sa_id:
                edges.append(_make_edge(cj_id, sa_id, "OS_SchedulesAs"))
        return edges

    # ── Route / Service Edges ──

    def build_route_service_edges(self, routes, service_lookup):
        """OS_RoutesTo: Route → Service."""
        edges = []
        for r in routes:
            r_id = r.get("metadata", {}).get("uid", "")
            ns = r.get("metadata", {}).get("namespace", "")
            to = r.get("spec", {}).get("to", {}) or {}
            svc_name = to.get("name", "")
            if svc_name:
                svc_key = f"{ns}/{svc_name}"
                svc_id = service_lookup.get(svc_key, svc_key)
                edges.append(_make_edge(r_id, svc_id, "OS_RoutesTo"))
        return edges

    def build_service_pod_edges(self, services, pods):
        """OS_SelectsPod: Service → Pod (via label selector matching)."""
        edges = []
        # Build pod label index: {ns: [{uid, labels}, ...]}
        pod_index = {}
        for p in pods:
            ns = p.get("metadata", {}).get("namespace", "")
            uid = p.get("metadata", {}).get("uid", "")
            labels = p.get("metadata", {}).get("labels", {}) or {}
            pod_index.setdefault(ns, []).append({"uid": uid, "labels": labels})

        for s in services:
            s_id = s.get("metadata", {}).get("uid", "")
            ns = s.get("metadata", {}).get("namespace", "")
            selector = s.get("spec", {}).get("selector", {}) or {}
            if not selector:
                continue

            for pod_info in pod_index.get(ns, []):
                pod_labels = pod_info["labels"]
                # All selector labels must match
                if all(pod_labels.get(k) == v for k, v in selector.items()):
                    edges.append(_make_edge(s_id, pod_info["uid"], "OS_SelectsPod"))

        return edges

    # ── ImageStream Edges ──

    def build_imagestream_edges(self, imagestreams, cluster_id):
        """OS_ImportsImage: ImageStream → Cluster (indicates external image source)."""
        edges = []
        for i in imagestreams:
            i_id = i.get("metadata", {}).get("uid", "")
            status = i.get("status", {})
            repo = status.get("dockerImageRepository", "")
            if repo:
                edges.append(_make_edge(i_id, cluster_id, "OS_ImportsImage", {
                    "registryURL": repo,
                }))
        return edges

    # ── Aggregation Edges ──

    def build_aggregation_edges(self, clusterroles):
        """
        OS_AggregatesInto: ClusterRole → Aggregate ClusterRole.

        Kubernetes aggregate ClusterRoles use label selectors to automatically
        inherit rules from other ClusterRoles. For example, the built-in 'admin'
        role aggregates from roles labeled 'rbac.authorization.k8s.io/aggregate-to-admin: true'.

        This edge connects source ClusterRoles to the aggregate roles they feed
        into, enabling attack path visualization: if an attacker can create a
        ClusterRole with the right label, the aggregate role (and all its bound
        subjects) automatically inherit the injected rules.
        """
        edges = []

        # Build a map: label key-value -> aggregate role name
        # e.g. ("rbac.authorization.k8s.io/aggregate-to-admin", "true") -> "admin"
        agg_selectors = {}  # {(label_key, label_value): agg_role_name}
        for role in clusterroles:
            name = role.get("metadata", {}).get("name", "")
            agg_rule = role.get("aggregationRule")
            if not agg_rule:
                continue
            selectors = agg_rule.get("clusterRoleSelectors", []) or []
            for selector in selectors:
                match_labels = selector.get("matchLabels", {}) or {}
                for lk, lv in match_labels.items():
                    agg_selectors[(lk, lv)] = name

        if not agg_selectors:
            return edges

        # For each non-aggregate ClusterRole, check if its labels match any
        # aggregate selector
        for role in clusterroles:
            name = role.get("metadata", {}).get("name", "")
            labels = role.get("metadata", {}).get("labels", {}) or {}
            for (lk, lv), agg_name in agg_selectors.items():
                if labels.get(lk) == lv and name != agg_name:
                    edges.append(_make_edge(name, agg_name, "OS_AggregatesInto", {
                        "selectorLabel": lk,
                        "selectorValue": lv,
                    }))

        return edges
