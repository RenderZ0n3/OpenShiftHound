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
            labels = _labels(r)
            props = {
                "name": name,
                "isSystem": is_system,
                "isAggregate": agg is not None,
                "rule_count": len(rules),
                "aggregate_to_admin": labels.get("rbac.authorization.k8s.io/aggregate-to-admin") == "true",
                "aggregate_to_edit": labels.get("rbac.authorization.k8s.io/aggregate-to-edit") == "true",
                "aggregate_to_view": labels.get("rbac.authorization.k8s.io/aggregate-to-view") == "true",
            }
            nodes.append(make_node(name, "OS_ClusterRole", _filter_nulls(props)))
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
    def build_namespaces(self, namespaces, networkpolicy_counts=None):
        nodes = []
        np_counts = networkpolicy_counts or {}
        for ns in namespaces:
            name = _meta(ns).get("name", "")
            status = ns.get("status", {}).get("phase", "")
            labels = _labels(ns)
            props = {
                "name": name,
                "status": status,
                "networkpolicy_count": np_counts.get(name, 0),
                "pod_security_enforce": labels.get("pod-security.kubernetes.io/enforce", ""),
            }
            nodes.append(make_node(name, "OS_Namespace", _filter_nulls(props)))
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
            # Count secrets referenced via env vars
            secret_env_count = 0
            secret_env_names = []
            for c in (spec.get("containers", []) or []):
                for e in (c.get("env", []) or []):
                    ref = (e.get("valueFrom") or {}).get("secretKeyRef")
                    if ref:
                        secret_env_count += 1
                        sname = ref.get("name", "")
                        if sname and sname not in secret_env_names:
                            secret_env_names.append(sname)
                for ef in (c.get("envFrom", []) or []):
                    if ef.get("secretRef"):
                        secret_env_count += 1
                        sname = ef["secretRef"].get("name", "")
                        if sname and sname not in secret_env_names:
                            secret_env_names.append(sname)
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
                "secret_env_count": secret_env_count,
                "secret_env_names": json.dumps(secret_env_names) if secret_env_names else "",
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
            # Collect failurePolicies across all webhook entries
            policies = [h.get("failurePolicy", "Fail") for h in hooks]
            has_ignore = any(p == "Ignore" for p in policies)
            nodes.append(make_node(name, "OS_MutatingWebhookConfig", _filter_nulls({
                "name": name,
                "webhook_count": len(hooks),
                "has_failure_policy_ignore": has_ignore,
                "failure_policies": json.dumps(policies) if policies else "",
            })))
        return nodes

    def build_validating_webhooks(self, webhooks):
        nodes = []
        for w in webhooks:
            name = _meta(w).get("name", "")
            hooks = w.get("webhooks", []) or []
            policies = [h.get("failurePolicy", "Fail") for h in hooks]
            has_ignore = any(p == "Ignore" for p in policies)
            nodes.append(make_node(name, "OS_ValidatingWebhookConfig", _filter_nulls({
                "name": name,
                "webhook_count": len(hooks),
                "has_failure_policy_ignore": has_ignore,
                "failure_policies": json.dumps(policies) if policies else "",
            })))
        return nodes

    # ── Routes ──
    def build_routes(self, routes):
        nodes = []
        for r in routes:
            uid = _meta(r).get("uid")
            name = _meta(r).get("name", "")
            ns = _meta(r).get("namespace", "")
            spec = r.get("spec", {})
            tls = spec.get("tls") or {}
            termination = tls.get("termination", "") if tls else ""
            insecure_policy = tls.get("insecureEdgeTerminationPolicy", "") if tls else ""
            has_tls = bool(tls)
            nodes.append(make_node(uid, "OS_Route", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "host": spec.get("host", ""),
                "has_tls": has_tls,
                "tls_termination": termination,
                "insecure_edge_policy": insecure_policy,
            })))
        return nodes

    # ── OAuth Cluster Config ──
    def build_oauth_config(self, oauth_configs):
        nodes = []
        for o in oauth_configs:
            spec = o.get("spec", {})
            token_config = spec.get("tokenConfig", {})
            max_age = token_config.get("accessTokenMaxAgeSeconds", 86400)
            inactivity = token_config.get("accessTokenInactivityTimeout", "")
            idps = spec.get("identityProviders", []) or []
            nodes.append(make_node("oauth::cluster", "OS_OAuthConfig", _filter_nulls({
                "name": "cluster",
                "accessTokenMaxAgeSeconds": max_age,
                "accessTokenInactivityTimeout": inactivity,
                "identityProviderCount": len(idps),
                "identityProviders": json.dumps([p.get("name", "") for p in idps]),
            })))
        return nodes

    # ── BuildConfigs ──
    def build_buildconfigs(self, buildconfigs):
        nodes = []
        for bc in buildconfigs:
            uid = _meta(bc).get("uid")
            name = _meta(bc).get("name", "")
            ns = _meta(bc).get("namespace", "")
            spec = bc.get("spec", {})
            strategy = spec.get("strategy", {})
            strategy_type = strategy.get("type", "")
            source = spec.get("source", {})
            source_type = source.get("type", "")
            # Check for CVE-2024-7387 indicator: secrets with destinationDir
            secrets = source.get("secrets", []) or []
            dest_dirs = [s.get("destinationDir", "") for s in secrets if s.get("destinationDir")]
            has_path_traversal = any(".." in d for d in dest_dirs)
            nodes.append(make_node(uid, "OS_BuildConfig", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "strategy_type": strategy_type,
                "source_type": source_type,
                "has_path_traversal_risk": has_path_traversal,
                "secret_destination_dirs": json.dumps(dest_dirs) if dest_dirs else "",
            })))
        return nodes

    # ── ClusterImagePolicies ──
    def build_cluster_image_policies(self, policies):
        nodes = []
        for p in policies:
            name = _meta(p).get("name", "")
            spec = p.get("spec", {})
            scopes = spec.get("scopes", []) or []
            nodes.append(make_node(f"cip::{name}", "OS_ClusterImagePolicy", _filter_nulls({
                "name": name,
                "scopes": json.dumps(scopes),
                "scope_count": len(scopes),
            })))
        return nodes

    # ── ImageStreams ──
    def build_imagestreams(self, imagestreams):
        nodes = []
        for i in imagestreams:
            uid = _meta(i).get("uid")
            name = _meta(i).get("name", "")
            ns = _meta(i).get("namespace", "")
            spec = i.get("spec", {})
            # Check for SSRF indicators: internal IPs in dockerImageRepository
            docker_repo = spec.get("dockerImageRepository", "")
            tags = spec.get("tags", []) or []
            tag_refs = []
            has_internal_ref = False
            for t in tags:
                from_ref = (t.get("from") or {})
                ref_name = from_ref.get("name", "")
                if ref_name:
                    tag_refs.append(ref_name)
                    # Check for internal/metadata IPs
                    for pattern in ["127.0.0.1", "169.254.169.254", "10.", "172.16.", "192.168.", "localhost"]:
                        if pattern in ref_name:
                            has_internal_ref = True
            nodes.append(make_node(uid, "OS_ImageStream", _filter_nulls({
                "name": f"{ns}/{name}",
                "short_name": name,
                "namespace": ns,
                "dockerImageRepository": docker_repo,
                "has_internal_reference": has_internal_ref,
                "tag_count": len(tags),
            })))
        return nodes
