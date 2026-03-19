"""
graph/nodes.py — Build BloodHound OpenGraph nodes from K8s/OpenShift API objects.

Node IDs are normalized (strip + uppercase) for consistency.
Every node carries objectid + name properties.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional

from bhopengraph.Node import Node as _BHNode
from bhopengraph.Properties import Properties as _BHProperties

_PRIMITIVE_TYPES = (str, int, float, bool)


def _norm_id(v):
    """Normalize an ID: strip + uppercase."""
    if not v:
        return v
    return str(v).strip().upper()


def _filter_nulls(d):
    return {k: v for k, v in d.items() if v is not None}


def make_node(node_id, kinds, properties=None):
    """Create a bhopengraph.Node with normalized ID and filtered properties."""
    node_id = _norm_id(node_id) or node_id
    kinds_list = [kinds] if isinstance(kinds, str) else list(kinds)
    props_dict = dict(properties or {})
    props_dict.setdefault("objectid", node_id)
    clean = {
        k: v for k, v in props_dict.items()
        if v is not None and isinstance(v, _PRIMITIVE_TYPES)
    }
    return _BHNode(node_id, kinds_list, _BHProperties(**clean))


def _meta(obj):
    """Shorthand for obj['metadata']."""
    return obj.get("metadata", {})


def _labels(obj):
    return _meta(obj).get("labels", {})


class NodeBuilder:
    """Builds graph nodes from K8s/OpenShift API payloads."""

    # ── Cluster ──
    def build_cluster(self, api_url, version=""):
        from urllib.parse import urlparse
        host = urlparse(api_url).hostname or api_url
        node_id = f"cluster::{host}"
        return make_node(node_id, "OS_Cluster", {
            "name": host,
            "api_url": api_url,
            "version": version,
        })

    # ── Users ──
    def build_users(self, users):
        nodes = []
        for u in users:
            uid = _meta(u).get("uid") or _meta(u).get("name")
            name = _meta(u).get("name", "")
            nodes.append(make_node(uid, "OS_User", _filter_nulls({
                "name": name,
                "fullName": u.get("fullName", ""),
                "identities": json.dumps(u.get("identities", [])),
                "groups": json.dumps(u.get("groups", [])),
            })))
        return nodes

    # ── Groups ──
    def build_groups(self, groups):
        nodes = []
        for g in groups:
            name = _meta(g).get("name", "")
            members = g.get("users", []) or []
            nodes.append(make_node(name, "OS_Group", {
                "name": name,
                "member_count": len(members),
            }))
        return nodes

    # ── ServiceAccounts ──
    def build_serviceaccounts(self, sas):
        nodes = []
        for sa in sas:
            uid = _meta(sa).get("uid")
            name = _meta(sa).get("name", "")
            ns = _meta(sa).get("namespace", "")
            nodes.append(make_node(uid, "OS_ServiceAccount", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "automountToken": sa.get("automountServiceAccountToken", True),
            })))
        return nodes

    # ── Identities ──
    def build_identities(self, identities):
        nodes = []
        for i in identities:
            name = _meta(i).get("name", "")
            nodes.append(make_node(name, "OS_Identity", _filter_nulls({
                "name": name,
                "providerName": i.get("providerName", ""),
                "providerUserName": i.get("providerUserName", ""),
                "user_ref": (i.get("user", {}) or {}).get("name", ""),
            })))
        return nodes

    # ── ClusterRoles ──
    def build_clusterroles(self, roles):
        nodes = []
        for r in roles:
            name = _meta(r).get("name", "")
            rules = r.get("rules", []) or []
            is_system = name.startswith("system:")
            agg = r.get("aggregationRule")
            nodes.append(make_node(name, "OS_ClusterRole", _filter_nulls({
                "name": name,
                "isSystem": is_system,
                "isAggregate": agg is not None,
                "rule_count": len(rules),
            })))
        return nodes

    # ── Roles ──
    def build_roles(self, roles):
        nodes = []
        for r in roles:
            uid = _meta(r).get("uid")
            name = _meta(r).get("name", "")
            ns = _meta(r).get("namespace", "")
            rules = r.get("rules", []) or []
            nodes.append(make_node(uid, "OS_Role", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "rule_count": len(rules),
            })))
        return nodes

    # ── ClusterRoleBindings ──
    def build_clusterrolebindings(self, crbs):
        nodes = []
        for crb in crbs:
            name = _meta(crb).get("name", "")
            role_ref = crb.get("roleRef", {})
            subjects = crb.get("subjects", []) or []
            nodes.append(make_node(name, "OS_ClusterRoleBinding", _filter_nulls({
                "name": name,
                "roleRef_kind": role_ref.get("kind", ""),
                "roleRef_name": role_ref.get("name", ""),
                "subject_count": len(subjects),
            })))
        return nodes

    # ── RoleBindings ──
    def build_rolebindings(self, rbs):
        nodes = []
        for rb in rbs:
            uid = _meta(rb).get("uid")
            name = _meta(rb).get("name", "")
            ns = _meta(rb).get("namespace", "")
            role_ref = rb.get("roleRef", {})
            subjects = rb.get("subjects", []) or []
            nodes.append(make_node(uid, "OS_RoleBinding", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "roleRef_kind": role_ref.get("kind", ""),
                "roleRef_name": role_ref.get("name", ""),
                "subject_count": len(subjects),
            })))
        return nodes

    # ── Namespaces ──
    def build_namespaces(self, namespaces):
        nodes = []
        for ns in namespaces:
            name = _meta(ns).get("name", "")
            status = ns.get("status", {}).get("phase", "")
            nodes.append(make_node(name, "OS_Namespace", _filter_nulls({
                "name": name,
                "status": status,
            })))
        return nodes

    # ── Nodes ──
    def build_nodes(self, k8s_nodes):
        nodes = []
        for n in k8s_nodes:
            name = _meta(n).get("name", "")
            info = n.get("status", {}).get("nodeInfo", {})
            roles = [k.replace("node-role.kubernetes.io/", "")
                     for k in _labels(n) if k.startswith("node-role.kubernetes.io/")]
            addrs = n.get("status", {}).get("addresses", [])
            internal_ip = next((a["address"] for a in addrs if a.get("type") == "InternalIP"), "")
            nodes.append(make_node(name, "OS_Node", _filter_nulls({
                "name": name,
                "os": info.get("operatingSystem", ""),
                "architecture": info.get("architecture", ""),
                "kubeletVersion": info.get("kubeletVersion", ""),
                "roles": json.dumps(roles),
                "internalIP": internal_ip,
            })))
        return nodes

    # ── SCCs ──
    def build_sccs(self, sccs):
        nodes = []
        for s in sccs:
            name = _meta(s).get("name", "")
            nodes.append(make_node(name, "OS_SCC", _filter_nulls({
                "name": name,
                "allowPrivileged": s.get("allowPrivilegedContainer", False),
                "allowHostNetwork": s.get("allowHostNetwork", False),
                "allowHostPID": s.get("allowHostPID", False),
                "allowHostIPC": s.get("allowHostIPC", False),
                "runAsUser": (s.get("runAsUser", {}) or {}).get("type", ""),
                "volumes": json.dumps(s.get("volumes", [])),
            })))
        return nodes

    # ── OAuthClients ──
    def build_oauthclients(self, clients):
        nodes = []
        for c in clients:
            name = _meta(c).get("name", "")
            nodes.append(make_node(name, "OS_OAuthClient", _filter_nulls({
                "name": name,
                "grantMethod": c.get("grantMethod", ""),
                "redirectURIs": json.dumps(c.get("redirectURIs", [])),
            })))
        return nodes

    # ── Pods ──
    def build_pods(self, pods):
        nodes = []
        for p in pods:
            uid = _meta(p).get("uid")
            name = _meta(p).get("name", "")
            ns = _meta(p).get("namespace", "")
            spec = p.get("spec", {})
            nodes.append(make_node(uid, "OS_Pod", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "serviceAccountName": spec.get("serviceAccountName", "default"),
                "nodeName": spec.get("nodeName", ""),
                "hostNetwork": spec.get("hostNetwork", False),
                "hostPID": spec.get("hostPID", False),
                "hostIPC": spec.get("hostIPC", False),
                "status": p.get("status", {}).get("phase", ""),
            })))
        return nodes

    # ── Deployments ──
    def build_deployments(self, deploys):
        nodes = []
        for d in deploys:
            uid = _meta(d).get("uid")
            name = _meta(d).get("name", "")
            ns = _meta(d).get("namespace", "")
            spec = d.get("spec", {})
            tmpl_spec = spec.get("template", {}).get("spec", {})
            nodes.append(make_node(uid, "OS_Deployment", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "replicas": spec.get("replicas", 0),
                "serviceAccountName": tmpl_spec.get("serviceAccountName", "default"),
            })))
        return nodes

    # ── Secrets (metadata only) ──
    def build_secrets(self, secrets):
        nodes = []
        for s in secrets:
            uid = _meta(s).get("uid")
            name = _meta(s).get("name", "")
            ns = _meta(s).get("namespace", "")
            nodes.append(make_node(uid, "OS_Secret", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "type": s.get("type", "Opaque"),
            })))
        return nodes

    # ── Webhook Configs ──
    def build_mutating_webhooks(self, webhooks):
        nodes = []
        for w in webhooks:
            name = _meta(w).get("name", "")
            hooks = w.get("webhooks", []) or []
            nodes.append(make_node(name, "OS_MutatingWebhookConfig", _filter_nulls({
                "name": name,
                "webhook_count": len(hooks),
            })))
        return nodes

    def build_validating_webhooks(self, webhooks):
        nodes = []
        for w in webhooks:
            name = _meta(w).get("name", "")
            hooks = w.get("webhooks", []) or []
            nodes.append(make_node(name, "OS_ValidatingWebhookConfig", _filter_nulls({
                "name": name,
                "webhook_count": len(hooks),
            })))
        return nodes
