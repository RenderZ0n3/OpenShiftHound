# OSHound Security Checks Reference

## Overview

OSHound is an OpenShift security auditing tool that collects cluster metadata, builds an attack graph, and exports it to BloodHound CE for visual analysis. It identifies dangerous RBAC configurations, privilege escalation paths, container escape risks, external attack surface, supply chain dependencies, and persistence mechanisms across the entire cluster.

The graph currently models **24 node types** and **44+ edge types** covering RBAC, SCC, workload identity, secrets, ConfigMaps, hostPath mounts, admission webhooks, routes/services, CronJobs/Jobs, ImageStreams, and aggregation relationships.

This document details every security check OSHound performs (55 saved queries), the rationale behind each check, the recommended remediation, and the exact BloodHound Cypher query used to detect it.

---

## Table of Contents

1. [Tier Zero Security Rules (T0-R01 to T0-R24)](#1-tier-zero-security-rules)
   - [RBAC & Privilege Escalation](#11-rbac--privilege-escalation)
   - [SCC & Container Escape](#12-scc--container-escape)
   - [Credential Access](#13-credential-access)
   - [Impersonation & Authentication](#14-impersonation--authentication)
   - [Admission Control](#15-admission-control)
   - [Infrastructure & Network](#16-infrastructure--network)
   - [Virtual Group Exposure](#17-virtual-group-exposure)
   - [Subresource Abuse](#18-subresource-abuse)
2. [Attack Path Queries](#2-attack-path-queries)
3. [Overview Queries](#3-overview-queries)
4. [RBAC Permission Verb Analysis](#4-rbac-permission-verb-analysis)
5. [Data Collection Scope](#5-data-collection-scope)
6. [Graph Node Types](#6-graph-node-types)
7. [Graph Edge Types](#7-graph-edge-types)
8. [Summary of Checks by Risk Level](#8-summary-of-checks-by-risk-level)
9. [Quick Reference: Audit Commands](#9-quick-reference-audit-commands)

---

## 1. Tier Zero Security Rules

### 1.1 RBAC & Privilege Escalation

---

#### T0-R01 — Cluster-Admin ClusterRole

| | |
|---|---|
| **What** | Identifies the built-in `cluster-admin` ClusterRole as a baseline Tier Zero asset. |
| **Why** | `cluster-admin` grants unrestricted access to every resource in the cluster. Any subject bound to this role has full control — it is the single most powerful role in OpenShift. Knowing it exists is the starting point for auditing who has it. |
| **Recommendation** | Treat `cluster-admin` as a Tier Zero asset. Audit all bindings to this role regularly. Never bind it to service accounts used by workloads. Prefer scoped roles with explicit permissions. |
| **Risk Level** | Baseline |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[:OS_WildcardVerb]->(c:OS_Cluster)
WHERE n.objectid = 'CLUSTER-ADMIN'
RETURN p
```

**What the graph shows:** The `cluster-admin` ClusterRole node connected via `OS_WildcardVerb` edge to the Cluster node. The edge confirms this role has `*` verbs on `*` resources across `*` API groups — full wildcard access.

---

#### T0-R02 — Subjects Bound to Cluster-Admin

| | |
|---|---|
| **What** | Detects any user, group, or service account that has a `ClusterRoleBinding` granting them `cluster-admin`. |
| **Why** | Every subject bound to `cluster-admin` is a full-compromise target. If an attacker gains access to any one of these subjects (e.g., stealing a service account token from a pod), they own the entire cluster. Excessive cluster-admin bindings dramatically increase attack surface. |
| **Recommendation** | Remove unnecessary cluster-admin bindings. Use namespace-scoped roles wherever possible. For operators that require broad access, create custom ClusterRoles with only the specific verbs and resources needed. Run: `oc get clusterrolebindings -o json \| jq '.items[] \| select(.roleRef.name=="cluster-admin") \| .subjects'` |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n)-[:OS_HasClusterRoleBinding]->(r:OS_ClusterRole)
WHERE r.objectid = 'CLUSTER-ADMIN'
RETURN p LIMIT 30
```

**What the graph shows:** All users (person icon), groups (group icon), and service accounts (robot icon) with a direct `OS_HasClusterRoleBinding` edge pointing to the `cluster-admin` ClusterRole. Each of these subjects has unrestricted cluster access.

---

#### T0-R05 — Privilege Escalation Roles

| | |
|---|---|
| **What** | Detects roles that grant the `escalate` or `bind` verb on `roles` or `clusterroles` resources, or `update` on `clusterrolebindings`. |
| **Why** | The `escalate` verb allows a subject to create roles with *more* permissions than they currently have — a direct privilege escalation path. The `bind` verb allows creating bindings to any role without needing those permissions. Combined with `create` on roles/rolebindings, this is equivalent to cluster-admin. These are the most dangerous non-wildcard permissions in Kubernetes RBAC. |
| **Recommendation** | Restrict `escalate` and `bind` verbs to cluster-admin only. Audit with: `oc get clusterroles -o json \| jq '.items[] \| select(.rules[]? \| .verbs[]? == "escalate" or .verbs[]? == "bind")'`. Remove these verbs from any role not explicitly requiring them. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e]->(target)
WHERE (type(e) = 'OS_CanEscalate' AND e.resource IN ['roles', 'clusterroles'])
   OR (type(e) = 'OS_CanBind' AND e.resource IN ['roles', 'clusterroles'])
   OR (type(e) = 'OS_CanUpdate' AND e.resource = 'clusterrolebindings')
RETURN p LIMIT 25
```

**What the graph shows:** ClusterRole nodes connected to the Cluster node via `OS_CanEscalate`, `OS_CanBind`, or `OS_CanUpdate` edges. Each edge's `resource` property shows which RBAC resource type can be escalated. Any subject bound to these roles can promote themselves to cluster-admin.

> **Official Docs Note (kubernetes.io):** The RBAC API has built-in privilege escalation prevention — a user can only create/update a role if they already possess all the permissions in that role at the same scope, **unless** they have been explicitly granted the `escalate` verb on `roles` or `clusterroles` in the `rbac.authorization.k8s.io` API group. The `escalate` verb is the explicit bypass for this protection. Similarly, a user can only create a RoleBinding/ClusterRoleBinding if they already have all permissions in the referenced role, **unless** they have the `bind` verb. This means `escalate` and `bind` are the only two verbs that allow a subject to grant themselves permissions they don't already have.
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping*

---

#### T0-R08 — Wildcard ClusterRoles

| | |
|---|---|
| **What** | Detects ClusterRoles that grant `*` (all verbs) on `*` (all resources) across `*` (all API groups). |
| **Why** | A wildcard-on-wildcard-on-wildcard rule is functionally equivalent to `cluster-admin`. These often appear in custom roles created during development or by operators that request overly broad permissions. Unlike cluster-admin, these custom roles may not be audited with the same rigor. |
| **Recommendation** | Replace all wildcard grants with explicit verb/resource/apiGroup combinations. If a role truly needs broad access, document why and restrict the binding to specific service accounts. Run: `oc get clusterroles -o json \| jq '.items[] \| select(.rules[]? \| (.verbs[]? == "*") and (.resources[]? == "*") and (.apiGroups[]? == "*")) \| .metadata.name'` |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_WildcardVerb]->(c)
WHERE e.isWildcardResource = true AND e.isWildcardApiGroup = true
RETURN p LIMIT 10
```

**What the graph shows:** ClusterRole nodes connected to the Cluster via `OS_WildcardVerb` edges where both `isWildcardResource` and `isWildcardApiGroup` are true. These are cluster-admin equivalents — any role shown here has full unrestricted access.

> **Official Docs Note (kubernetes.io):** A wildcard `*` in `verbs` means all verbs including future ones. A wildcard `*` in `resources` means all resources in the specified API groups. A wildcard `*` in `apiGroups` means all API groups including custom ones. The combination of all three is functionally identical to `cluster-admin`. Note that `resourceNames` cannot be used with wildcard resources — if `resources: ["*"]` is set, `resourceNames` restrictions are ignored. Also, a role with `verbs: ["*"]` implicitly includes the `escalate`, `bind`, and `impersonate` verbs, making it a superset of all individual verb checks.
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#role-and-clusterrole*

---

#### T0-R13 — RBAC Modifiers

| | |
|---|---|
| **What** | Detects roles granting `create`, `update`, or `patch` on `roles`, `clusterroles`, `rolebindings`, or `clusterrolebindings` at cluster scope (namespace=""). |
| **Why** | A subject that can modify RBAC objects at cluster scope can grant themselves any permission. This is an indirect but reliable privilege escalation path. Even without `escalate`, a subject that can `update` a ClusterRole can add new rules to it, then use that role's new permissions. |
| **Recommendation** | Restrict RBAC modification to break-glass admin accounts only. Use OpenShift's built-in audit logging to alert on RBAC changes: `oc adm audit --resource=clusterroles,clusterrolebindings,roles,rolebindings --verb=create,update,patch`. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanCreate|OS_CanUpdate|OS_CanPatch]->(target)
WHERE e.resource IN ['clusterrolebindings', 'rolebindings', 'clusterroles', 'roles']
  AND e.namespace = ''
RETURN p LIMIT 25
```

**What the graph shows:** ClusterRole nodes with `OS_CanCreate`, `OS_CanUpdate`, or `OS_CanPatch` edges to the Cluster. The edge `resource` property tells you which RBAC resource type can be modified. A subject bound to any of these roles can create or modify RBAC to escalate privileges.

> **Official Docs Note (kubernetes.io):** While the RBAC API has built-in escalation prevention (you can't create a role with permissions you don't have), this only applies to `create`/`update` on `roles`/`clusterroles`. There is **no equivalent protection for bindings** — if a subject can `create` a `ClusterRoleBinding`, they can bind themselves to any existing ClusterRole, including `cluster-admin`. The escalation prevention also does NOT apply to `patch` operations on roles in all Kubernetes versions. Additionally, `resourceNames` can limit which specific RBAC objects can be modified, reducing the blast radius — check the edge's `resourceNames` property in BloodHound.
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping*

---

### 1.2 SCC & Container Escape

---

#### T0-R06 — Privileged SCC

| | |
|---|---|
| **What** | Identifies the built-in `privileged` SecurityContextConstraint as a baseline Tier Zero asset. |
| **Why** | The `privileged` SCC allows containers to run as root, access all host namespaces (PID, network, IPC), mount host filesystems, and use all Linux capabilities. A pod running under this SCC can trivially escape to the underlying node and gain root access to the host. |
| **Recommendation** | Treat `privileged` SCC as Tier Zero. Audit all subjects with access to it. Default workloads should use `restricted-v2` SCC. Only infrastructure components (CNI plugins, storage drivers) should use `privileged`. |
| **Risk Level** | Baseline |

> **Official Docs Note (Red Hat OpenShift 4.15):** The `privileged` SCC definition includes: `allowHostDirVolumePlugin: true`, `allowHostIPC: true`, `allowHostNetwork: true`, `allowHostPID: true`, `allowHostPorts: true`, `allowPrivilegedContainer: true`, `allowedCapabilities: ['*']`, `volumes: ['*']`, `runAsUser: RunAsAny`. The official description states: *"privileged allows access to all privileged and host features and the ability to run as any user, any group, any fsGroup, and with any SELinux context. WARNING: this is the most relaxed SCC and should be used only for cluster administration. Grant with caution."* By default, it is assigned to `system:cluster-admins`, `system:nodes`, and specific infrastructure SAs (registry, router, build-controller).
>
> In contrast, the `restricted-v2` SCC enforces: `allowPrivilegedContainer: false`, `allowHostNetwork: false`, `allowHostPID: false`, `allowPrivilegeEscalation: false`, `requiredDropCapabilities: [ALL]`, `allowedCapabilities: [NET_BIND_SERVICE]`, `runAsUser: MustRunAsRange`, and limits volumes to `configMap, downwardAPI, emptyDir, persistentVolumeClaim, projected, secret`.
>
> **Important:** Setting `privileged: true` in a pod spec does NOT automatically select the `privileged` SCC. The SCC with `allowPrivilegedContainer: true` and the highest priority is chosen, only if the user has permissions to use it.
>
> *Source: https://docs.redhat.com/en/documentation/openshift_container_platform/4.15*

**BloodHound Query:**
```cypher
MATCH p = (n)-[:OS_CanUseSCC]->(scc:OS_SCC)
WHERE scc.objectid = 'PRIVILEGED'
RETURN p LIMIT 1
```

**What the graph shows:** A single subject connected via `OS_CanUseSCC` to the `privileged` SCC node. This confirms the SCC exists and is assigned. Use R07 to see all subjects with access.

---

#### T0-R07 — Subjects with Privileged SCC Access

| | |
|---|---|
| **What** | Detects any user, group, or service account that can use the `privileged` SCC when creating pods. |
| **Why** | If an attacker compromises a service account that can use the `privileged` SCC, they can create a pod that escapes to the host node. This is the primary container-to-host escape vector. Every subject with privileged SCC access represents a potential node compromise. |
| **Recommendation** | Never assign `privileged` SCC to workload service accounts. Use dedicated service accounts for infrastructure pods that genuinely need host access. Audit: `oc adm policy who-can use securitycontextconstraints privileged`. Remove unused SCC grants. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n)-[:OS_CanUseSCC]->(scc:OS_SCC)
WHERE scc.objectid = 'PRIVILEGED'
RETURN p LIMIT 25
```

**What the graph shows:** All subjects (SAs, users, groups) with `OS_CanUseSCC` edges to the `privileged` SCC. Each subject shown can create pods with full host access — root on the node, access to host PID/network/filesystem. Every one of these is a container escape risk.

> **Official Docs Note (Red Hat OpenShift 4.15):** SCC assignment works through RBAC — a subject needs the `use` verb on the specific SCC resource. SCCs have a `priority` field that determines selection order when multiple SCCs match. The `privileged` SCC has `priority: null` (lowest), meaning it is only selected when no other SCC satisfies the pod's requirements. However, if a pod explicitly requests `privileged: true` or `hostPID: true`, only SCCs that allow those features will match. OpenShift also supports Pod Security Admission (PSA) labels at the namespace level (`pod-security.kubernetes.io/enforce: privileged`), which is an additional layer on top of SCCs — a pod must satisfy both PSA and SCC requirements.
>
> *Source: https://docs.redhat.com/en/documentation/openshift_container_platform/4.15*

---

#### T0-R12 — Node Compromise Path

| | |
|---|---|
| **What** | Detects the complete attack chain: a pod that runs with `hostPID: true` or `hostNetwork: true` enabled, showing the service account it runs as and the node it runs on. |
| **Why** | This is the most direct container escape. With `hostPID`, an attacker can see all host processes via `/proc` and use `nsenter` to enter the host PID namespace, gaining root on the node. With `hostNetwork`, they bypass all network policies and can access the kubelet API, etcd, and other node-level services directly. |
| **Recommendation** | Disable `hostPID` and `hostNetwork` on all workload pods. Use `restricted-v2` SCC. If host access is required, isolate those pods to dedicated nodes with taints/tolerations and audit them separately. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_RunsOnNode]->(n:OS_Node)
WHERE pod.hostPID = true OR pod.hostNetwork = true
RETURN p LIMIT 25
```

**What the graph shows:** A three-node chain: `ServiceAccount <-- Pod --> Node`. The pod in the middle has `hostPID=true` or `hostNetwork=true`. The SA on the left is the identity the pod runs as (compromise vector). The Node on the right is the host that can be escaped to. Compromising the SA or the pod gives root on the node.

---

### 1.3 Credential Access

---

#### T0-R10 — Cluster-Wide Secret Readers

| | |
|---|---|
| **What** | Detects roles granting `get` or `list` on `secrets` at cluster scope (not limited to a specific namespace). |
| **Why** | Kubernetes secrets store passwords, API keys, TLS certificates, service account tokens, and database credentials. A role with cluster-wide secret read access can enumerate and retrieve every credential in the cluster. This is the single most impactful read-only permission — it turns any read-only compromise into full credential theft. |
| **Recommendation** | Never grant cluster-wide secret access. Scope secret read permissions to specific namespaces using `Roles` (not `ClusterRoles`). Use external secret managers (HashiCorp Vault, AWS Secrets Manager) to reduce the number of Kubernetes-native secrets. Audit: `oc auth can-i get secrets --all-namespaces --as=system:serviceaccount:<ns>:<sa>` |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e]->(target)
WHERE (type(e) = 'OS_CanGet' OR type(e) = 'OS_CanList')
  AND e.resource = 'secrets' AND e.namespace = ''
RETURN p LIMIT 25
```

**What the graph shows:** ClusterRole nodes connected to the Cluster via `OS_CanGet` or `OS_CanList` edges where `resource=secrets` and `namespace=''` (cluster-wide). Any subject bound to these roles can read every secret in every namespace.

> **Official Docs Note (kubernetes.io):** The `resourceNames` field can restrict `get` access to specific named secrets (e.g., `resourceNames: ["my-secret"]`). However, `resourceNames` **cannot be used with `list` or `watch` verbs** — these verbs always return all resources of the type within scope. This means a role with `list` on secrets at cluster scope can enumerate every secret name and value in the cluster, regardless of `resourceNames` restrictions. Check the edge's `resourceNames` property in BloodHound — if it's `[]` (empty), the access is unrestricted. Also note that `namespace=''` on a ClusterRole means the permission applies cluster-wide; the same permission on a Role would be scoped to a single namespace.
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources*

---

#### T0-R11 — Token Forgers

| | |
|---|---|
| **What** | Detects roles granting `create` on the `serviceaccounts/token` sub-resource (TokenRequest API). |
| **Why** | The TokenRequest API allows creating new service account tokens programmatically. A subject with this permission can forge tokens for ANY service account they have access to, creating persistent backdoor access. Unlike mounted tokens, these forged tokens are not automatically rotated and can be exfiltrated. |
| **Recommendation** | Restrict `serviceaccounts/token create` to the kube-controller-manager and specific CI/CD service accounts. Prefer short-lived bound service account tokens (projected volumes). Audit token creation events in the API server audit log. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanCreateSAToken]->(target)
RETURN p LIMIT 25
```

**What the graph shows:** ClusterRole nodes with dedicated `OS_CanCreateSAToken` edges to the Cluster. This is a specialized sub-resource edge for `serviceaccounts/token create`. Any subject bound to these roles can forge tokens for other service accounts — persistent, unrotated backdoor credentials.

> **Official Docs Note (kubernetes.io):** The `serviceaccounts/token` sub-resource uses the TokenRequest API (`POST /api/v1/namespaces/{namespace}/serviceaccounts/{name}/token`). Tokens can be created with a custom `expirationSeconds` (minimum 600 seconds / 10 minutes). The `resourceNames` field can restrict which specific service accounts tokens can be forged for — e.g., `resourceNames: ["my-sa"]` limits token creation to only `my-sa`. If `resourceNames` is empty, tokens can be forged for **any** service account in the permitted scope. Check the edge's `resourceNames` property in BloodHound. Also note that projected service account tokens (mounted via projected volumes) are **audience-bound** and auto-rotated, making them safer than tokens created via the TokenRequest API which can be exfiltrated.
>
> *Source: https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-request-v1/*

---

#### T0-R17 — etcd Secret Access

| | |
|---|---|
| **What** | Detects pods that mount secrets containing "etcd" in the name with type `kubernetes.io/tls`. |
| **Why** | etcd is the backing datastore for all Kubernetes state. Access to etcd TLS client certificates allows direct etcd access, bypassing the API server and all RBAC entirely. This is a full cluster compromise — an attacker with etcd certs can read and modify any object (secrets, RBAC, pods) without any audit trail. |
| **Recommendation** | Restrict etcd secret mounts to the `kube-apiserver` and `etcd` pods only. Ensure etcd is not exposed outside the control plane network. Use etcd encryption at rest. Monitor for any non-system pod mounting etcd-related secrets. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_MountsSecret]->(s:OS_Secret)
WHERE s.name CONTAINS 'ETCD' AND s.type = 'kubernetes.io/tls'
RETURN p LIMIT 25
```

**What the graph shows:** A three-node chain: `ServiceAccount <-- Pod --> Secret`. The pod mounts an etcd TLS secret (shown on the right). The SA on the left is the identity. If any non-system pod appears here, it has direct etcd access — full cluster compromise bypassing all RBAC and audit.

---

### 1.4 Impersonation & Authentication

---

#### T0-R09 — Impersonation Roles

| | |
|---|---|
| **What** | Detects roles granting the `impersonate` verb on `users`, `groups`, or `serviceaccounts`. |
| **Why** | The `impersonate` verb allows a subject to make API requests as a different user, group, or service account. This completely bypasses authentication — an attacker with impersonation rights can act as `system:admin`, `system:masters`, or any cluster-admin service account. This is one of the most dangerous permissions in Kubernetes and is frequently overlooked in RBAC audits. |
| **Recommendation** | Restrict `impersonate` to cluster-admin only. Remove from all operator and workload service accounts. Audit: `oc get clusterroles -o json \| jq '.items[] \| select(.rules[]? \| .verbs[]? == "impersonate") \| .metadata.name'`. Enable API server audit logging for impersonation events (`user.extra` headers). |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanImpersonate]->(target)
WHERE e.resource IN ['users', 'groups', 'serviceaccounts']
RETURN p LIMIT 25
```

**What the graph shows:** ClusterRole nodes with `OS_CanImpersonate` edges to the Cluster. The edge `resource` property shows what can be impersonated (users, groups, or serviceaccounts). A subject with impersonation on `users` can act as `system:admin`. Impersonation on `groups` can act as `system:masters` (bypasses all RBAC).

> **Official Docs Note (kubernetes.io):** Impersonation works via HTTP headers: `Impersonate-User`, `Impersonate-Group`, and `Impersonate-Extra-*`. The kubectl equivalent is `--as` and `--as-group`. The official docs show this example:
> ```bash
> kubectl drain mynode --as=superman --as-group=system:masters
> ```
> This confirms that impersonation of `system:masters` is possible and bypasses all RBAC.
>
> **`resourceNames` restriction:** The `impersonate` verb can be scoped to specific targets using `resourceNames`. For example:
> ```yaml
> apiVersion: rbac.authorization.k8s.io/v1
> kind: ClusterRole
> metadata:
>   name: limited-impersonator
> rules:
> - apiGroups: [""]
>   resources: ["users"]
>   verbs: ["impersonate"]
>   resourceNames: ["jane.doe@example.com"]   # Can ONLY impersonate this user
> - apiGroups: [""]
>   resources: ["groups"]
>   verbs: ["impersonate"]
>   resourceNames: ["developers", "admins"]    # Can ONLY impersonate these groups
> ```
> OSHound's R09 query flags roles with **unrestricted** impersonation (no `resourceNames` filter), which is the dangerous case. Roles with `resourceNames` restrictions are less risky because the impersonation scope is limited to specific identities. Check the edge's `resourceNames` property in BloodHound to determine if a role is scoped.
>
> Additionally, impersonation can also be granted on extra fields and UIDs via the `authentication.k8s.io` API group:
> ```yaml
> - apiGroups: ["authentication.k8s.io"]
>   resources: ["userextras/scopes", "uids"]
>   verbs: ["impersonate"]
> ```
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/user-impersonation*

---

#### T0-R14 — OAuth Infrastructure

| | |
|---|---|
| **What** | Inventories all `OAuthClient` objects in the cluster (e.g., `openshift-browser-client`, `openshift-challenging-client`). |
| **Why** | OAuthClients define how users authenticate to OpenShift. A malicious or misconfigured OAuthClient can be used for credential phishing (redirect URI manipulation), session hijacking, or creating persistent backdoor access tokens. Unauthorized OAuthClient creation is a Tier Zero event. |
| **Recommendation** | Audit all OAuthClients: `oc get oauthclients`. Verify redirect URIs are legitimate. Monitor for creation of new OAuthClients. Restrict `create`/`update` on `oauthclients` to cluster-admin. |
| **Risk Level** | Baseline |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_OAuthClient)-[]->(target)
RETURN p LIMIT 25
```

**What the graph shows:** OAuthClient nodes connected to the Cluster via `OS_HasOAuthClient` edges. Each node represents an authentication endpoint. Default OpenShift clusters have `openshift-browser-client` and `openshift-challenging-client`. Any additional or unknown OAuthClients warrant investigation.

---

### 1.5 Admission Control

---

#### T0-R15 — Webhook Modifiers

| | |
|---|---|
| **What** | Detects roles granting `create`, `update`, or `patch` on `mutatingwebhookconfigurations` or `validatingwebhookconfigurations`. |
| **Why** | Admission webhooks intercept every API request before it is persisted. A mutating webhook can silently inject malicious containers, modify security contexts, or add environment variables to every pod created in the cluster. A validating webhook can block legitimate operations (denial of service). Because webhooks operate at the admission layer, they bypass RBAC checks — the webhook itself runs as an external service. |
| **Recommendation** | Restrict webhook modification to cluster-admin and the OLM (Operator Lifecycle Manager). Audit existing webhooks: `oc get mutatingwebhookconfigurations,validatingwebhookconfigurations`. Monitor for webhooks with `failurePolicy: Ignore` (they fail open). |
| **Risk Level** | High |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanCreate|OS_CanUpdate|OS_CanPatch]->(target)
WHERE e.resource IN ['mutatingwebhookconfigurations', 'validatingwebhookconfigurations']
RETURN p LIMIT 25
```

**What the graph shows:** ClusterRole nodes with create/update/patch edges where `resource` is a webhook configuration type. A subject bound to any of these roles can create a mutating webhook that silently injects malicious sidecars into every pod, or a validating webhook that blocks all deployments.

> **Official Docs Note (kubernetes.io):** Admission webhooks have two key configuration fields that affect security:
> - `failurePolicy: Ignore` — if the webhook service is unreachable, the request is **allowed** (fail-open). An attacker can DoS the webhook service to bypass all validation.
> - `failurePolicy: Fail` — if the webhook service is unreachable, the request is **denied** (fail-closed). This is safer but can cause availability issues.
> - `namespaceSelector` — can exclude certain namespaces from webhook processing. Webhooks that exclude `kube-system` leave a gap for attackers to deploy in that namespace.
> - `objectSelector` — can filter which objects the webhook applies to based on labels.
>
> The `resourceNames` field can restrict which specific webhook configurations can be modified (e.g., `resourceNames: ["my-webhook"]`), but this is rarely used because webhook names are not predictable. Mutating webhooks run **before** validating webhooks, so a malicious mutating webhook can alter a request before validation.
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/*

---

### 1.6 Infrastructure & Network

---

#### T0-R16 — CSR Approvers

| | |
|---|---|
| **What** | Detects roles granting `update` on the `certificatesigningrequests/approval` sub-resource. |
| **Why** | CSR approval controls which TLS certificates are issued within the cluster. An attacker with CSR approval rights can issue certificates for any identity, enabling man-in-the-middle attacks, kubelet impersonation, or API server impersonation. After the initial node bootstrap phase, CSR approval should be tightly restricted. |
| **Recommendation** | Restrict CSR approval to the `kube-controller-manager`. After cluster bootstrap, audit and remove unnecessary CSR approval grants. Monitor for manual CSR approvals: `oc get csr`. |
| **Risk Level** | High |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanUpdate]->(target)
WHERE e.resource = 'certificatesigningrequests' AND e.subresource = 'approval'
RETURN p LIMIT 10
```

**What the graph shows:** ClusterRole nodes with `OS_CanUpdate` edges where `resource=certificatesigningrequests` and `subresource=approval`. These roles can approve any CSR — meaning they can issue cluster-trusted TLS certificates for any identity.

---

#### T0-R18 — kube-system Pod Creators

| | |
|---|---|
| **What** | Detects roles granting `create` on `pods` at cluster scope (namespace=""). |
| **Why** | Pod creation is code execution. A subject that can create pods cluster-wide can create pods in system namespaces (`kube-system`, `openshift-etcd`), where powerful service account tokens and secrets are available. Pods in `kube-system` often run with elevated SCCs and have access to control plane secrets. |
| **Recommendation** | Never grant cluster-wide pod creation. Scope pod creation to specific namespaces using `Roles`. For CI/CD pipelines, use dedicated namespaces with restricted SCCs. Audit: `oc auth can-i create pods --all-namespaces --as=<subject>`. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanCreate]->(target)
WHERE e.resource = 'pods' AND e.namespace = ''
RETURN p LIMIT 10
```

**What the graph shows:** ClusterRole nodes with `OS_CanCreate` edges where `resource=pods` and `namespace=''` (cluster-wide). Pod creation = code execution. Cluster-wide means they can create pods in `kube-system`, `openshift-etcd`, or any namespace — accessing control plane secrets and elevated SCCs.

> **Official Docs Note (kubernetes.io):** The `resourceNames` restriction **cannot be used with `create` verb** — you can't restrict pod creation to specific pod names because the name is not known at creation time. This means if a role has `create` on `pods` at cluster scope, there is no way to limit which pods can be created using RBAC alone. The only mitigations are: (1) scope the permission to a specific namespace using a Role instead of ClusterRole, (2) use admission webhooks (OPA/Gatekeeper, Kyverno) to restrict what pods can be created, or (3) use OpenShift's SCC to restrict the pod's security context.
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources*

---

#### T0-R20 — Kubelet Proxy Access

| | |
|---|---|
| **What** | Detects roles granting `get` or `create` on the `nodes/proxy` sub-resource. |
| **Why** | The `nodes/proxy` sub-resource provides direct access to the kubelet API on each node. The kubelet API allows running commands in containers, reading logs, and accessing container filesystems — all without going through the Kubernetes API server. This means **no RBAC enforcement and no audit logging**. It is the most stealthy privilege escalation vector in Kubernetes. |
| **Recommendation** | Only the `kube-apiserver` should have `nodes/proxy` access. Remove from all other roles. This permission is almost never needed for legitimate workloads. Audit: `oc get clusterroles -o json \| jq '.items[] \| select(.rules[]? \| .resources[]? == "nodes/proxy") \| .metadata.name'` |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanProxyNode]->(target)
RETURN p LIMIT 10
```

**What the graph shows:** ClusterRole nodes with dedicated `OS_CanProxyNode` edges to the Cluster. This is the most dangerous sub-resource permission — direct kubelet API access with zero RBAC enforcement and zero audit logging. Only `system:kube-apiserver` should appear here.

> **Official Docs Note (kubernetes.io):** The `nodes/proxy` sub-resource forwards requests directly to the kubelet's HTTPS endpoint on the node. The kubelet API exposes endpoints like `/run/{namespace}/{pod}/{container}` (execute commands), `/logs/` (read log files), and `/pods` (list pods on node). These requests bypass the Kubernetes API server's authorization layer entirely — the kubelet trusts any request forwarded via the proxy. The `resourceNames` field can restrict proxy access to specific node names (e.g., `resourceNames: ["node-1"]`), but this is rarely used. The audit log records the proxy request to the API server, but the kubelet's own actions (command execution, file access) are **not logged** in the Kubernetes audit log.
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/*

---

#### T0-R21 — Ephemeral Container Injection

| | |
|---|---|
| **What** | Detects roles granting `patch` or `update` on the `pods/ephemeralcontainers` sub-resource. |
| **Why** | Ephemeral containers can be injected into running pods without restarting them. This is equivalent to `exec` but bypasses exec-specific SIEM detection rules. An attacker with this permission can inject a debug container into any pod, gaining shell access to that pod's namespace, network, and mounted secrets. |
| **Recommendation** | Restrict to break-glass roles only. Monitor for ephemeral container creation events in the audit log. Most SIEM rules only watch for `pods/exec` — ensure your detection covers `pods/ephemeralcontainers` as well. |
| **Risk Level** | High |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanInjectEphemeral]->(target)
RETURN p LIMIT 10
```

**What the graph shows:** ClusterRole nodes with dedicated `OS_CanInjectEphemeral` edges. These roles can inject debug containers into any running pod — equivalent to exec but stealthier since most SIEM rules only monitor `pods/exec` events.

> **Official Docs Note (kubernetes.io):** Ephemeral containers are added via the `/api/v1/namespaces/{namespace}/pods/{name}/ephemeralcontainers` subresource using `PATCH` or `UPDATE`. They share the pod's namespaces (PID, network, IPC) and can target a specific container using `targetContainerName` for process namespace sharing. The `kubectl debug` command has a `--profile=sysadmin` flag that creates ephemeral containers with elevated privileges (all capabilities, host namespaces). Key differences from `exec`:
> - Ephemeral containers can specify their **own image** (e.g., `busybox` with full tooling), while exec runs within the existing container's filesystem
> - Ephemeral containers can set **custom security contexts**, including `capabilities.add: [NET_ADMIN, SYS_TIME]`
> - Ephemeral containers **cannot be removed** once added — they persist until the pod is deleted
> - The audit event is `pods/ephemeralcontainers PATCH`, not `pods/exec CREATE` — most SIEM rules don't cover this
>
> *Source: https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod*

---

### 1.7 Virtual Group Exposure

---

#### T0-R03 — system:masters Group

| | |
|---|---|
| **What** | Identifies the `system:masters` group as a Tier Zero asset. |
| **Why** | `system:masters` is hardcoded in the Kubernetes API server — it **bypasses all RBAC evaluation entirely**. Unlike cluster-admin (which is evaluated by RBAC and can theoretically be restricted), system:masters cannot be restricted by any policy. Members of this group have irrevocable, unconditional access to everything. |
| **Recommendation** | Never add human users or service accounts to `system:masters`. This group should only contain the `system:admin` bootstrap user. Membership cannot be audited via standard RBAC tools — check group membership directly: `oc get groups system:masters -o json`. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (g:OS_Group)-[:OS_HasClusterRoleBinding]->(r:OS_ClusterRole)
WHERE g.objectid = 'SYSTEM:MASTERS'
RETURN p
```

**What the graph shows:** The `system:masters` group node connected to `cluster-admin` ClusterRole via `OS_HasClusterRoleBinding`. This group is hardcoded in the API server — it bypasses ALL RBAC. Any member has irrevocable, unconditional access to everything.

---

#### T0-R04 — system:masters Members

| | |
|---|---|
| **What** | Detects any user with membership in the `system:masters` group. |
| **Why** | Each member of `system:masters` is a single point of full cluster compromise. Because this group bypasses RBAC, there is no way to limit what these users can do. Compromising any one of them gives an attacker unrestricted, unauditable access. |
| **Recommendation** | Audit membership immediately. Remove any non-essential users. Use dedicated admin accounts with `cluster-admin` ClusterRoleBinding instead — these are still audited by RBAC and can be revoked. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH (g:OS_Group) WHERE g.objectid = 'SYSTEM:MASTERS'
OPTIONAL MATCH p = (n)-[:OS_MemberOfGroup]->(g)
RETURN p, g
```

**What the graph shows:** User nodes connected to the `system:masters` group via `OS_MemberOfGroup` edges. If no users are connected, only the group node appears (which is the expected secure state). Any user node shown here has full, irrevocable cluster access.

---

#### T0-R19 — system:authenticated Non-Trivial Bindings

| | |
|---|---|
| **What** | Detects ClusterRoleBindings that grant roles to the `system:authenticated` group beyond the default safe set (`system:discovery`, `system:basic-user`, `system:public-info-viewer`, `system:scope-impersonation`). |
| **Why** | `system:authenticated` includes **every authenticated user in the cluster**, including all service accounts in all namespaces. Any ClusterRoleBinding to this group effectively grants that role to every pod in the cluster. If a powerful role (secret reader, pod creator) is bound to `system:authenticated`, every compromised pod inherits those permissions. |
| **Recommendation** | Remove all non-default bindings to `system:authenticated`. Audit: `oc get clusterrolebindings -o json \| jq '.items[] \| select(.subjects[]? \| .name == "system:authenticated") \| {name: .metadata.name, role: .roleRef.name}'`. If a role needs broad access, bind it to a specific group instead. |
| **Risk Level** | Critical |

**BloodHound Query:**
```cypher
MATCH p = (g)-[:OS_HasClusterRoleBinding]->(role:OS_ClusterRole)
WHERE g.objectid = 'SYSTEM:AUTHENTICATED'
  AND NOT role.objectid IN ['SYSTEM:DISCOVERY', 'SYSTEM:BASIC-USER',
    'SYSTEM:PUBLIC-INFO-VIEWER', 'SYSTEM:OPENSHIFT:DISCOVERY',
    'SYSTEM:OPENSHIFT:PUBLIC-INFO-VIEWER', 'SYSTEM:SCOPE-IMPERSONATION']
RETURN p LIMIT 25
```

**What the graph shows:** The `system:authenticated` group connected to ClusterRoles beyond the safe defaults. Every ClusterRole shown here is inherited by **every authenticated user and service account in the cluster**. If any powerful role appears (edit, admin, secret-reader), every pod in the cluster has those permissions.

> **Official Docs Note (kubernetes.io):** Kubernetes has several built-in virtual groups that are automatically populated:
> - `system:authenticated` — all authenticated users, including all service accounts
> - `system:unauthenticated` — all unauthenticated requests
> - `system:serviceaccounts` — all service accounts in all namespaces
> - `system:serviceaccounts:<namespace>` — all service accounts in a specific namespace
>
> The safe default bindings for `system:authenticated` are: `system:discovery` (API discovery), `system:basic-user` (self-access), `system:public-info-viewer` (non-sensitive info), and `system:scope-impersonation` (OpenShift scoping). Any binding beyond these defaults effectively grants that permission to **every pod in the cluster**, since every pod runs as a service account, and every service account is a member of `system:authenticated`. The `resourceNames` restriction does not help here — the issue is the binding scope (who), not the permission scope (what).
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#default-roles-and-role-bindings*

---

### 1.8 Subresource Abuse

---

#### T0-R22 — Pod Eviction Permissions

| | |
|---|---|
| **What** | Detects ClusterRoles that can create `pods/eviction` at cluster scope — the ability to evict pods from nodes without needing `delete` on pods. |
| **Why** | The `pods/eviction` subresource is the API behind `kubectl drain`. A subject with this permission can evict pods from any node, causing workload disruption and potentially triggering rescheduling to attacker-controlled nodes. This is a distinct permission from `delete pods` — many RBAC audits miss it. It enables node drain attacks and workload manipulation without standard pod deletion alerts. |
| **Recommendation** | Restrict `pods/eviction create` to cluster-admin and the node controller only. Audit: `oc get clusterroles -o json \| jq '.items[] \| select(.rules[]? \| (.resources[]? == "pods/eviction") and (.verbs[]? == "create")) \| .metadata.name'`. Monitor for unexpected eviction events in audit logs. |
| **Risk Level** | High |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanEvictPods]->(target)
WHERE e.namespace = ''
RETURN p LIMIT 15
```

**What the graph shows:** ClusterRole nodes with dedicated `OS_CanEvictPods` edges to the Cluster. These roles can evict any pod from any node — enabling node drain attacks and workload disruption without needing `delete` on pods.

> **Official Docs Note (kubernetes.io):** Pod eviction uses the Eviction API (`POST /api/v1/namespaces/{namespace}/pods/{name}/eviction`), which is a subresource of pods. Unlike `DELETE /pods`, eviction respects PodDisruptionBudgets (PDBs) — but if no PDB exists, the eviction proceeds immediately. The `kubectl drain` command uses the eviction API internally. An attacker with eviction rights can: (1) drain all pods from a node, (2) force rescheduling to nodes they control, (3) disrupt services without triggering `delete pods` audit alerts.
>
> *Source: https://kubernetes.io/docs/concepts/scheduling-eviction/api-eviction/*

---

#### T0-R23 — Workload Scaling Permissions

| | |
|---|---|
| **What** | Detects ClusterRoles that can update or patch `deployments/scale`, `replicasets/scale`, or `statefulsets/scale` at cluster scope. |
| **Why** | The `/scale` subresource controls replica count independently from the full resource. Scaling to 0 is a denial-of-service attack. Scaling up excessively causes resource exhaustion. This permission is distinct from full deployment update — a subject may only have scale access without being able to modify the pod template. Most RBAC audits check `update deployments` but miss `update deployments/scale`. |
| **Recommendation** | Restrict scale permissions to deployment controllers and HPA. Remove cluster-wide scale access from all non-admin roles. Scope to specific namespaces using Roles instead of ClusterRoles. |
| **Risk Level** | High |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanScaleWorkload]->(target)
WHERE e.namespace = ''
RETURN p LIMIT 15
```

**What the graph shows:** ClusterRole nodes with `OS_CanScaleWorkload` edges. These roles can scale any deployment, replicaset, or statefulset cluster-wide. Scale to 0 = denial of service. Scale up = resource exhaustion and potential noisy neighbor attacks.

> **Official Docs Note (kubernetes.io):** The `/scale` subresource is available on deployments, replicasets, and statefulsets. It uses the `autoscaling/v1` Scale object. The HorizontalPodAutoscaler (HPA) requires `update` on the `/scale` subresource to function. Scaling operations generate audit events on the subresource path (`deployments/scale`), not the parent resource — SIEM rules watching for `deployments update` will not catch scale changes.
>
> *Source: https://kubernetes.io/docs/tasks/access-kubernetes-api/custom-resources/custom-resource-definitions/#scale-subresource*

---

#### T0-R24 — Node Status Manipulation

| | |
|---|---|
| **What** | Detects ClusterRoles that can update or patch `nodes/status` at cluster scope. |
| **Why** | The `nodes/status` subresource controls a node's reported conditions (Ready, MemoryPressure, DiskPressure, etc.). A subject with this permission can mark nodes as `NotReady`, causing the scheduler to evict all pods from those nodes. This is a targeted disruption attack that bypasses pod-level protections. It can also be used to fake node health to prevent legitimate remediation. |
| **Recommendation** | Restrict `nodes/status update/patch` to the kubelet and node controller only. No workload SA should have this permission. Audit: `oc get clusterroles -o json \| jq '.items[] \| select(.rules[]? \| (.resources[]? == "nodes/status") and (.verbs[]? == ("update","patch"))) \| .metadata.name'` |
| **Risk Level** | High |

**BloodHound Query:**
```cypher
MATCH p = (n:OS_ClusterRole)-[e:OS_CanManageNodeStatus]->(target)
WHERE e.namespace = ''
RETURN p LIMIT 15
```

**What the graph shows:** ClusterRole nodes with `OS_CanManageNodeStatus` edges. These roles can manipulate node conditions — marking nodes NotReady to trigger mass pod eviction, or faking healthy status to prevent legitimate alerts. Only the kubelet and node controller should appear here.

---

## 2. Attack Path Queries

These queries discover multi-step attack chains that are invisible to traditional RBAC auditing tools.

---

#### RBAC Chain: Subject -> CRB -> ClusterRole -> Permission

| | |
|---|---|
| **What** | Shows the full RBAC binding chain from a subject through a ClusterRoleBinding to a ClusterRole to its wildcard permissions on the cluster. |
| **Why** | This reveals the complete privilege chain — how a subject (user, group, SA) actually gets its permissions. The intermediate `ClusterRoleBinding` node shows which binding object grants the access, making it auditable. You can see exactly which binding to delete to revoke access. |
| **Recommendation** | Review each chain. If the ClusterRole has wildcard permissions and the subject is a workload SA, the binding should be removed and replaced with a scoped Role. |

**BloodHound Query:**
```cypher
MATCH p = (s)-[:OS_BoundVia]->(crb:OS_ClusterRoleBinding)-[:OS_GrantsRole]->(cr:OS_ClusterRole)-[:OS_WildcardVerb]->(c:OS_Cluster)
RETURN p LIMIT 10
```

**What the graph shows:** A four-node chain: `Subject --> ClusterRoleBinding --> ClusterRole --> Cluster`. The `OS_BoundVia` edge shows which binding object connects the subject. The `OS_GrantsRole` edge shows which role is granted. The `OS_WildcardVerb` edge confirms the role has full wildcard access. This is the complete privilege escalation chain from identity to full cluster control.

---

#### ServiceAccount -> Pod -> Node

| | |
|---|---|
| **What** | Maps which service accounts run which pods on which nodes. Shows the lateral movement path from SA compromise to node access. |
| **Why** | When a service account is compromised, the attacker can access every pod running as that SA. This query shows which nodes those pods run on — revealing the physical infrastructure exposed. If the SA has privileged SCC access, this chain leads to node root. |
| **Recommendation** | Ensure each workload uses a dedicated SA with minimal permissions. Monitor for pods running as powerful SAs on nodes with sensitive workloads. |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_RunsOnNode]->(n:OS_Node)
RETURN p LIMIT 15
```

**What the graph shows:** A three-node chain: `ServiceAccount <-- Pod --> Node`. The SA on the left is the identity. The pod in the middle runs as that SA. The node on the right is where the pod executes. Compromising the SA gives access to the pod, which gives access to the node (especially if the pod has privileged SCC or hostPID).

---

#### Secret Exposure: SA -> Pod -> Secret

| | |
|---|---|
| **What** | Maps which secrets are mounted by which pods and accessible via which service accounts. |
| **Why** | Mounted secrets are readable by any process inside the container as plain files. If a pod mounts a TLS certificate, database password, or another service account's token, a compromised container can read these credentials. This query reveals the credential exposure surface — every secret reachable from every compromised pod. |
| **Recommendation** | Mount only necessary secrets. Use projected volumes with audience-bound tokens. For sensitive credentials, use external secret managers. Audit: check for pods mounting secrets they don't need. |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_MountsSecret]->(sec:OS_Secret)
RETURN p LIMIT 15
```

**What the graph shows:** A three-node chain: `ServiceAccount <-- Pod --> Secret`. The SA on the left is the pod's identity. The secret on the right is what the pod can read. Every secret shown is readable as a plain file inside the container — passwords, tokens, TLS certs. Focus on pods that mount secrets from other namespaces or etcd-related secrets.

---

#### Shortest Path: Any SA to Cluster

| | |
|---|---|
| **What** | Finds the shortest attack path from any service account to the cluster node (i.e., cluster-admin equivalent access). This is the fastest privilege escalation chain. |
| **Why** | This query answers the critical question: "What is the minimum number of steps an attacker needs to go from a compromised service account to full cluster control?" Shorter paths are more dangerous because they require fewer pivots and are harder to detect. |
| **Recommendation** | Investigate every short path (1-3 hops). Each hop represents a security boundary that should be hardened. The most dangerous pattern is a direct 1-hop path: SA -> HasClusterRoleBinding -> cluster-admin. |

**BloodHound Query:**
```cypher
MATCH (sa:OS_ServiceAccount), (c:OS_Cluster)
MATCH p = shortestPath((sa)-[*1..6]->(c))
RETURN p LIMIT 5
```

**What the graph shows:** The shortest chain from any SA to the Cluster node, traversing any combination of edges (RBAC bindings, SCC grants, permissions). A 2-hop path means the SA is one step from cluster-admin. A 6-hop path means the attacker needs multiple pivots. Focus on the shortest paths first.

---

#### Privileged Pods on Nodes

| | |
|---|---|
| **What** | Shows pods with `hostPID` or `hostNetwork` enabled and which nodes they run on. These are direct container escape risks. |
| **Why** | A pod with `hostPID: true` can see all host processes and use `nsenter` to escape to the node. A pod with `hostNetwork: true` shares the node's network stack, bypassing all network policies and accessing services like the kubelet API and etcd directly. This query shows exactly which nodes are at risk. |
| **Recommendation** | Audit every pod shown. If it's not a core infrastructure component (CNI plugin, kube-proxy, storage driver), remove hostPID/hostNetwork. Isolate necessary privileged pods on dedicated nodes. |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_RunsOnNode]->(n:OS_Node)
WHERE pod.hostPID = true OR pod.hostNetwork = true
RETURN p LIMIT 25
```

**What the graph shows:** Same three-node chain as "ServiceAccount -> Pod -> Node" but filtered to only show pods with `hostPID=true` or `hostNetwork=true`. Every pod shown here can escape to the node. The SA it runs as is the identity that enables this escape.

---

#### All SCC Assignments

| | |
|---|---|
| **What** | Shows all subjects mapped to their SecurityContextConstraints. Highlights overly permissive SCC grants across the entire cluster. |
| **Why** | SCCs control what kernel capabilities, host resources, and security contexts a pod can use. This query provides a complete map of who can use which SCCs. Look for workload service accounts assigned to `privileged`, `hostaccess`, or `hostnetwork` SCCs — these should only be used by infrastructure components. |
| **Recommendation** | Default all workloads to `restricted-v2`. Review every non-restricted SCC assignment. Remove SCC grants that were created during development and never cleaned up. |

**BloodHound Query:**
```cypher
MATCH p = (n)-[:OS_CanUseSCC]->(scc:OS_SCC)
RETURN p LIMIT 25
```

**What the graph shows:** Subject nodes (SAs, users, groups) connected to SCC nodes via `OS_CanUseSCC` edges. Each connection means that subject can create pods with that SCC's capabilities. Focus on connections to `privileged`, `hostaccess`, `hostnetwork`, and `anyuid` SCCs from non-system service accounts.

---

#### Group -> ClusterRole Permissions

| | |
|---|---|
| **What** | Shows which groups have ClusterRoleBindings and what roles they grant. Useful for auditing AD/LDAP group-based access. |
| **Why** | In enterprise OpenShift clusters, access is often managed via group membership (Active Directory, LDAP). A single group binding to a powerful role affects every member. This query reveals which groups have cluster-wide power — critical for understanding the blast radius of a compromised AD group. |
| **Recommendation** | Audit group bindings to powerful roles (admin, edit, cluster-admin). Prefer namespace-scoped RoleBindings over ClusterRoleBindings for groups. Verify group membership in your identity provider matches expected access levels. |

**BloodHound Query:**
```cypher
MATCH p = (g:OS_Group)-[:OS_HasClusterRoleBinding]->(role:OS_ClusterRole)
RETURN p LIMIT 25
```

**What the graph shows:** Group nodes connected to ClusterRole nodes via `OS_HasClusterRoleBinding`. Each group shown has cluster-wide permissions through the connected role. Virtual groups like `system:authenticated` and `system:serviceaccounts:*` are especially dangerous because their membership is automatic.

---

#### User -> Group Memberships

| | |
|---|---|
| **What** | Shows all users and their group memberships. Reveals which users inherit permissions via group bindings. |
| **Why** | Users inherit all RBAC permissions of their groups. A user in the `system:masters` group has irrevocable cluster-admin access. A user in a group bound to `edit` can modify resources in every namespace the group has access to. This query reveals the inheritance chain from user to group to permissions. |
| **Recommendation** | Verify each user's group membership is intentional. Remove users from groups they no longer need. Pay special attention to membership in `system:masters`, `system:cluster-admins`, and any group with cluster-wide bindings. |

**BloodHound Query:**
```cypher
MATCH (g:OS_Group) OPTIONAL MATCH p = (u)-[:OS_MemberOfGroup]->(g)
RETURN p, g LIMIT 25
```

**What the graph shows:** User nodes connected to Group nodes via `OS_MemberOfGroup` edges. Groups without any members appear as isolated nodes. Users connected to multiple groups inherit permissions from all of them — the effective permission set is the union of all group permissions.

---

#### Aggregation Escalation - Full Chain

| | |
|---|---|
| **What** | Shows the complete aggregation privilege escalation chain: source ClusterRoles that feed rules into aggregate ClusterRoles (admin/edit/view) via label selectors, and all subjects bound to those aggregate roles who would inherit injected rules. |
| **Why** | Kubernetes aggregate ClusterRoles (admin, edit, view) automatically inherit rules from other ClusterRoles based on label selectors (e.g., `rbac.authorization.k8s.io/aggregate-to-admin: "true"`). If an attacker can create a ClusterRole with the right label, the API server automatically merges its rules into the aggregate role. Every subject already bound to that aggregate role immediately inherits the injected permissions — no binding changes required. This is stealthy because no ClusterRoleBinding events are generated. |
| **Recommendation** | Restrict ClusterRole creation to cluster-admin only. Audit existing aggregate roles: `oc get clusterroles -o json \| jq '.items[] \| select(.aggregationRule) \| {name: .metadata.name, selectors: .aggregationRule}'`. Monitor for new ClusterRoles with aggregation labels. |

**BloodHound Query:**
```cypher
MATCH p = (source:OS_ClusterRole)-[:OS_AggregatesInto]->(agg:OS_ClusterRole {isAggregate: true})
  <-[:OS_HasClusterRoleBinding|OS_HasRoleBindingToClusterRole]-(victim)
RETURN p LIMIT 25
```

**What the graph shows:** A connected three-node chain: `Source ClusterRole --[OS_AggregatesInto]--> Aggregate ClusterRole (admin/edit/view) <--[HasClusterRoleBinding]-- Victim Subject`. The source role on the left feeds its rules into the aggregate role in the middle. The victims on the right automatically inherit those rules. If an attacker creates a new source role with the right label, all victims instantly gain the injected permissions.

> **Official Docs Note (kubernetes.io):** Aggregated ClusterRoles use `aggregationRule.clusterRoleSelectors` with `matchLabels` to automatically combine rules. The control plane controller continuously reconciles the `rules` field of aggregate ClusterRoles — the `rules` field is **automatically overwritten** and should not be manually edited. The built-in aggregate roles and their selector labels are:
> - `admin` — selects `rbac.authorization.k8s.io/aggregate-to-admin: "true"`
> - `edit` — selects `rbac.authorization.k8s.io/aggregate-to-edit: "true"`
> - `view` — selects `rbac.authorization.k8s.io/aggregate-to-view: "true"`
>
> The official docs provide this example of a custom resource aggregating into default roles:
> ```yaml
> apiVersion: rbac.authorization.k8s.io/v1
> kind: ClusterRole
> metadata:
>   name: aggregate-cron-tabs-edit
>   labels:
>     rbac.authorization.k8s.io/aggregate-to-admin: "true"
>     rbac.authorization.k8s.io/aggregate-to-edit: "true"
> rules:
> - apiGroups: ["stable.example.com"]
>   resources: ["crontabs"]
>   verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
> ```
> This is the legitimate use case. The attack scenario is identical in mechanism — the attacker just includes dangerous rules (e.g., `secrets get/list`) instead of custom resource permissions.
>
> Custom aggregate roles can also be created with arbitrary selector labels:
> ```yaml
> apiVersion: rbac.authorization.k8s.io/v1
> kind: ClusterRole
> metadata:
>   name: monitoring
> aggregationRule:
>   clusterRoleSelectors:
>   - matchLabels:
>       rbac.example.com/aggregate-to-monitoring: "true"
> rules: []   # The control plane automatically fills in the rules
> ```
>
> *Source: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#aggregated-clusterroles*

---

#### Aggregation Escalation - Injectors

| | |
|---|---|
| **What** | Identifies subjects who can create ClusterRoles cluster-wide — the potential injectors who could exploit the aggregation mechanism. |
| **Why** | A subject with `create` on `clusterroles` at cluster scope can create a new ClusterRole with a label like `rbac.authorization.k8s.io/aggregate-to-admin: "true"`. The API server automatically merges this role's rules into the `admin` aggregate role. This is the entry point of the aggregation attack — identifying who can inject is the first step in assessing risk. |
| **Recommendation** | Remove ClusterRole creation rights from all non-admin subjects. If operators need to create ClusterRoles, scope their creation to specific API groups or resource names using `resourceNames` restrictions. |

**BloodHound Query:**
```cypher
MATCH p = (creator)-[:OS_HasClusterRoleBinding]->(cr:OS_ClusterRole)-[e:OS_CanCreate]->(target)
WHERE e.resource = 'clusterroles' AND e.namespace = ''
RETURN p LIMIT 20
```

**What the graph shows:** A three-node chain: `Subject --> ClusterRole --> Cluster`. The subject on the left is the potential attacker. The ClusterRole in the middle grants them `create` on `clusterroles`. The Cluster on the right confirms this is cluster-wide (not namespace-scoped). Each subject shown can inject rules into any aggregate role.

---

#### Aggregation Escalation - Victims

| | |
|---|---|
| **What** | Shows all subjects bound to aggregate ClusterRoles (admin/edit/view) — the downstream victims who would inherit any injected rules. |
| **Why** | When an attacker injects rules into an aggregate role via label selectors, every subject bound to that aggregate role inherits the new permissions. This query shows the blast radius — how many subjects would be affected by an aggregation attack. A single injected rule into the `edit` role could affect hundreds of service accounts. |
| **Recommendation** | Minimize bindings to aggregate roles. Prefer custom roles with explicit permissions over the built-in admin/edit/view roles. This reduces the blast radius of an aggregation attack. |

**BloodHound Query:**
```cypher
MATCH p = (victim)-[:OS_HasClusterRoleBinding|OS_HasRoleBindingToClusterRole]->(aggRole:OS_ClusterRole {isAggregate: true})
RETURN p LIMIT 25
```

**What the graph shows:** Subject nodes (SAs, users, groups) connected to aggregate ClusterRole nodes (admin, edit, view). Every subject shown would automatically inherit any rules injected into the aggregate role via label selectors. The more subjects connected, the higher the blast radius of an aggregation attack.

---

#### HostPath - Critical Writable Mounts

| | |
|---|---|
| **What** | Pods with writable `hostPath` volume mounts to critical host paths (`/`, `/etc`, `/var/run/docker.sock`, `/var/run/crio/crio.sock`, `/var/lib/kubelet`, `/root`, `/home`, `/proc`, `/sys`). |
| **Why** | This is Bishop Fox Bad Pod #4. A pod with a writable hostPath mount to the host root (`/`) can modify any file on the node — write SSH keys, modify systemd units, or access kubelet credentials. Mounting container runtime sockets (`crio.sock`, `docker.sock`) enables container escape by creating new privileged containers on the host. This is a direct container-to-host escape that requires zero RBAC permissions beyond what the pod already has. |
| **Recommendation** | Remove all writable hostPath mounts to critical paths. If host filesystem access is required, mount the minimum path needed with `readOnly: true`. Never mount `/` or container runtime sockets. Use `restricted-v2` SCC which blocks hostPath entirely. |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[hp:OS_MountsHostPath]->(n:OS_Node)
WHERE hp.readOnly = false AND hp.isCriticalPath = true
RETURN p LIMIT 25
```

**What the graph shows:** A three-node chain: `ServiceAccount <-- Pod --[OS_MountsHostPath]--> Node`. The edge properties show `hostPath` (host directory), `mountPath` (container mount point), `readOnly` (false = writable), and `isCriticalPath` (true = dangerous path). Every pod shown has direct writable access to sensitive host filesystem locations.

---

#### HostPath - All Mounts

| | |
|---|---|
| **What** | All pods with any `hostPath` volume mount, regardless of path or read-only status. |
| **Why** | Even non-critical hostPath mounts represent a deviation from container isolation. A read-only mount to `/var/log` can leak sensitive log data. A mount to an application directory may expose configuration files. This query provides the complete hostPath inventory for audit. |
| **Recommendation** | Audit every hostPath mount. Replace with `emptyDir`, `configMap`, or `persistentVolumeClaim` where possible. |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[hp:OS_MountsHostPath]->(n:OS_Node)
RETURN p LIMIT 25
```

**What the graph shows:** All pods with `OS_MountsHostPath` edges to their nodes. The edge `hostPath` property shows which host directory is mounted. Review each mount path — even seemingly innocuous paths may expose sensitive data.

---

#### Privileged Pods with SA Tokens

| | |
|---|---|
| **What** | Pods running with `privileged: true` in their security context AND `automountServiceAccountToken: true` (or default). |
| **Why** | A privileged pod can escape to the host node. If it also has an auto-mounted service account token, the attacker gets both node root access AND API server access via the SA token. This combination enables lateral movement: escape to node, then use the SA token to pivot to other namespaces or escalate via RBAC. Without the SA token, a container escape is limited to the local node. |
| **Recommendation** | Set `automountServiceAccountToken: false` on all pods that don't need API access. For privileged infrastructure pods, use dedicated SAs with minimal RBAC permissions. |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_RunsOnNode]->(n:OS_Node)
WHERE pod.privileged = true AND pod.automountServiceAccountToken = true
RETURN p LIMIT 25
```

**What the graph shows:** Privileged pods with SA tokens — the worst combination. The SA on the left provides API access. The pod in the middle has `privileged=true` (container escape). The node on the right is the escape target. Compromise this pod = node root + API access.

---

#### Pods with SYS_ADMIN Capability

| | |
|---|---|
| **What** | Pods with `SYS_ADMIN` added to their container capabilities. |
| **Why** | `SYS_ADMIN` is the most dangerous Linux capability — it enables cgroup escape, mount namespace manipulation, and BPF program loading. A container with `SYS_ADMIN` can escape to the host even without `privileged: true`. This is a subtler container escape vector that many security tools miss because they only check the `privileged` boolean. |
| **Recommendation** | Never add `SYS_ADMIN` to workload containers. Use `restricted-v2` SCC which drops all capabilities. If a specific capability is needed, add only that capability — never `SYS_ADMIN` or `ALL`. |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_RunsOnNode]->(n:OS_Node)
WHERE pod.capabilities_add CONTAINS 'SYS_ADMIN'
RETURN p LIMIT 25
```

**What the graph shows:** Pods with `SYS_ADMIN` capability — container escape without `privileged: true`. Check the pod's `capabilities_add` property for the full list of added capabilities.

---

#### ConfigMap Credential Exposure

| | |
|---|---|
| **What** | Pods mounting ConfigMaps whose data key names suggest credential content (`password`, `token`, `kubeconfig`, `credentials`). |
| **Why** | Developers frequently store sensitive data in ConfigMaps instead of Secrets, assuming ConfigMaps are "non-sensitive." But ConfigMaps have weaker access controls — they're not encrypted at rest, not masked in `kubectl get`, and often have broader read access than Secrets. A ConfigMap containing a database password or kubeconfig is just as dangerous as a Secret. |
| **Recommendation** | Migrate all credential data from ConfigMaps to Secrets. Use external secret managers for highly sensitive credentials. Audit ConfigMap contents: `oc get configmaps -A -o json \| jq '.items[] \| select(.data \| keys[] \| test("password\|token\|kubeconfig\|credentials")) \| {ns: .metadata.namespace, name: .metadata.name}'` |

**BloodHound Query:**
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_MountsConfigMap]->(cm:OS_ConfigMap)
WHERE cm.data_keys CONTAINS 'password' OR cm.data_keys CONTAINS 'token'
  OR cm.data_keys CONTAINS 'kubeconfig' OR cm.data_keys CONTAINS 'credentials'
RETURN p LIMIT 25
```

**What the graph shows:** A three-node chain: `ServiceAccount <-- Pod --[OS_MountsConfigMap]--> ConfigMap`. The ConfigMap's `data_keys` property lists the key names (never values). Keys containing `password`, `token`, or `kubeconfig` indicate credentials stored outside of Secrets.

> **Note:** OSHound intentionally strips all ConfigMap values during extraction. Only key names are stored — the tool identifies *potential* credential exposure by key naming patterns without exfiltrating actual credentials.

---

#### CronJob Persistence - Privileged SAs

| | |
|---|---|
| **What** | CronJobs whose service account has ClusterRoleBindings — persistent scheduled execution under a privileged identity. |
| **Why** | CronJobs are the primary persistence mechanism in Kubernetes. An attacker who creates a CronJob running as a privileged SA gets recurring code execution that survives pod deletion, node restarts, and even cluster upgrades. The CronJob runs on schedule without any user interaction. This query shows existing CronJobs that already have this dangerous combination — they may be legitimate (cluster pruners) or planted backdoors. |
| **Recommendation** | Audit all CronJobs running as SAs with ClusterRoleBindings. Verify each CronJob's purpose and schedule. Monitor for new CronJob creation in system namespaces. |

**BloodHound Query:**
```cypher
MATCH p = (cj:OS_CronJob)-[:OS_SchedulesAs]->(sa:OS_ServiceAccount)-[:OS_HasClusterRoleBinding]->(role)
RETURN p LIMIT 25
```

**What the graph shows:** A three-node chain: `CronJob --[OS_SchedulesAs]--> ServiceAccount --[OS_HasClusterRoleBinding]--> ClusterRole`. The CronJob on the left executes on its schedule. The SA in the middle is the execution identity. The ClusterRole on the right shows what permissions the scheduled execution has.

---

#### CronJob - Privileged SCC Chain

| | |
|---|---|
| **What** | CronJobs whose service account can use the `privileged` SCC — scheduled container escape. |
| **Why** | If a CronJob's SA has privileged SCC access, every scheduled execution creates a pod that can escape to the host node. This is the most dangerous persistence pattern: recurring, automated container escape under a service account identity. |
| **Recommendation** | Remove privileged SCC access from all CronJob service accounts. CronJobs should use `restricted-v2` SCC. |

**BloodHound Query:**
```cypher
MATCH p = (cj:OS_CronJob)-[:OS_SchedulesAs]->(sa:OS_ServiceAccount)-[:OS_CanUseSCC]->(scc:OS_SCC)
WHERE scc.objectid = 'PRIVILEGED'
RETURN p LIMIT 25
```

**What the graph shows:** CronJob → SA → privileged SCC chain. If any CronJob appears here, it has scheduled container escape capability.

---

#### External Attack Surface - Route to SA

| | |
|---|---|
| **What** | The complete inbound attack chain: `Route --> Service --> Pod --> ServiceAccount`. Shows what an external attacker can reach and what identity they compromise. |
| **Why** | Routes are the cluster's external attack surface — they define what is reachable from outside the cluster. This query traces the full path from external exposure to internal identity: which Route exposes which Service, which Pods back that Service, and which ServiceAccount those Pods run as. An attacker who exploits a vulnerability in an externally-exposed application immediately gains the Pod's SA identity and all its RBAC permissions. |
| **Recommendation** | Review all Routes for unnecessary external exposure. Ensure externally-exposed Pods run as dedicated SAs with minimal permissions. Apply network policies to limit Pod-to-Pod communication from internet-facing workloads. Use TLS termination on all Routes. |

**BloodHound Query:**
```cypher
MATCH p = (r:OS_Route)-[:OS_RoutesTo]->(svc:OS_Service)-[:OS_SelectsPod]->(pod:OS_Pod)-[:OS_RunsAs]->(sa:OS_ServiceAccount)
RETURN p LIMIT 25
```

**What the graph shows:** A four-node chain: `Route --> Service --> Pod --> ServiceAccount`. The Route on the left is the external entry point (its `host` property shows the FQDN). The Service routes traffic to matching Pods. The SA on the right is the identity an attacker gains upon exploiting the application. Follow the SA further to see what RBAC permissions, SCC access, and secrets are reachable.

---

#### Jobs in System Namespaces

| | |
|---|---|
| **What** | Jobs running in system namespaces (`kube-*`, `openshift-*`) whose service account has ClusterRoleBindings. |
| **Why** | Jobs in system namespaces often run as highly privileged service accounts (e.g., cluster pruner, certificate rotation). CVE-2025-10725 specifically exploits job creation in `kube-system` to run code under system SAs. This query identifies existing Jobs that match this pattern — they may be legitimate system operations or planted backdoors. |
| **Recommendation** | Audit all Jobs in system namespaces. Verify each Job was created by a legitimate system controller. Monitor for manual Job creation in system namespaces — this is almost always suspicious. |

**BloodHound Query:**
```cypher
MATCH p = (j:OS_Job)-[:OS_RunsAs]->(sa:OS_ServiceAccount)-[:OS_HasClusterRoleBinding]->(role)
WHERE j.namespace STARTS WITH 'kube-' OR j.namespace STARTS WITH 'openshift-'
RETURN p LIMIT 25
```

**What the graph shows:** Jobs in system namespaces with their SA and ClusterRole chain. The Job's `namespace` property confirms it's in a system namespace. The SA and ClusterRole show the effective permissions. Any unexpected Job here warrants immediate investigation.

---

## 3. Overview Queries

These queries provide situational awareness of the cluster's security posture.

---

#### Node Counts by Type

| | |
|---|---|
| **What** | Summary of all OS_ node types in the graph with counts. Provides a high-level inventory of the cluster's security-relevant objects. |
| **Why** | Understanding the scale of the cluster is the first step in security assessment. A cluster with 500+ service accounts has a very different attack surface than one with 20. High secret counts indicate heavy credential usage. High pod counts may indicate sprawl. |

**BloodHound Query:**
```cypher
MATCH (n) WHERE any(l IN labels(n) WHERE l STARTS WITH 'OS_')
RETURN labels(n) AS type, count(n) AS count ORDER BY count DESC
```

**What the output shows:** A tabular count of every node type in the graph (ServiceAccounts, Secrets, Pods, ClusterRoles, etc.). Use this as a baseline — significant increases between runs may indicate unauthorized resource creation.

---

#### Edge Type Counts

| | |
|---|---|
| **What** | All OS_ relationship types with counts. Shows the distribution of bindings, permissions, and workload edges. |
| **Why** | Edge distribution reveals the cluster's permission structure. A high count of `OS_CanCreate` edges suggests many roles with write access. A high count of `OS_HasClusterRoleBinding` edges suggests extensive cluster-wide bindings. Comparing runs reveals permission drift. |

**BloodHound Query:**
```cypher
MATCH ()-[r]->() WHERE type(r) STARTS WITH 'OS_'
RETURN type(r) AS edge_type, count(r) AS count ORDER BY count DESC
```

**What the output shows:** A tabular count of every edge type. Look for: high `OS_WildcardVerb` counts (too many wildcard roles), high `OS_CanUseSCC` counts (too many SCC grants), and new edge types like `OS_AggregatesInto` (aggregation relationships).

---

#### All Namespaces

| | |
|---|---|
| **What** | Lists all namespaces in the cluster connected to the cluster node. |
| **Why** | Namespaces are the primary isolation boundary in Kubernetes. This query provides the complete namespace inventory. Look for unexpected namespaces (attacker-created), orphaned namespaces (from deleted projects), and system namespaces that may have been modified. |

**BloodHound Query:**
```cypher
MATCH p = (ns:OS_Namespace)-[]->(c:OS_Cluster)
RETURN p LIMIT 100
```

**What the graph shows:** All namespace nodes connected to the cluster node. System namespaces (`openshift-*`, `kube-*`) should be present. Any unexpected namespace (especially outside your naming convention) warrants investigation — attackers often create namespaces to deploy persistent workloads.

---

#### ClusterRoles with Binding Counts

| | |
|---|---|
| **What** | All ClusterRoles and how many subjects are bound to each. Identifies over-provisioned roles that are shared by many subjects. |
| **Why** | A ClusterRole bound to many subjects is a high-value target. If an attacker can modify that role (add rules), every bound subject inherits the new permissions. This query identifies roles with the largest blast radius. Roles bound to 50+ subjects should be reviewed for least-privilege compliance. |

**BloodHound Query:**
```cypher
MATCH p = (s)-[:OS_HasClusterRoleBinding]->(cr:OS_ClusterRole)
RETURN p LIMIT 50
```

**What the graph shows:** Subject nodes connected to ClusterRole nodes. Roles with many inbound edges (many subjects) are over-provisioned. Focus on ClusterRoles with powerful permissions (`admin`, `edit`, `cluster-admin`) that have many bindings — reducing these bindings reduces blast radius.

---

#### SCCs with Dangerous Capabilities

| | |
|---|---|
| **What** | SCCs that allow dangerous Linux capabilities (`*`, `SYS_ADMIN`, `ALL`, `NET_ADMIN`) and all subjects assigned to them. |
| **Why** | The `allowedCapabilities` field in an SCC determines which Linux capabilities pods can request. `*` or `ALL` means any capability — equivalent to full root. `SYS_ADMIN` enables cgroup escape. `NET_ADMIN` enables network manipulation. SCCs with these capabilities should be limited to infrastructure components only. |

**BloodHound Query:**
```cypher
MATCH p = (n)-[:OS_CanUseSCC]->(scc:OS_SCC)
WHERE scc.allowedCapabilities CONTAINS '*' OR scc.allowedCapabilities CONTAINS 'SYS_ADMIN'
  OR scc.allowedCapabilities CONTAINS 'ALL' OR scc.allowedCapabilities CONTAINS 'NET_ADMIN'
RETURN p LIMIT 25
```

**What the output shows:** Subjects assigned to SCCs that allow dangerous capabilities. The SCC's `allowedCapabilities` property lists the permitted capabilities. Focus on non-system subjects assigned to SCCs with `*` or `ALL`.

---

#### Namespaces Without PSA Enforcement

| | |
|---|---|
| **What** | Namespaces with no Pod Security Admission enforcement label or set to `privileged` — unrestricted pod creation. |
| **Why** | Pod Security Admission (PSA) is the successor to PodSecurityPolicy. Namespaces without the `pod-security.kubernetes.io/enforce` label or with it set to `privileged` allow any pod security context. This means pods can request `privileged: true`, `hostPID: true`, or any capability without PSA blocking them. SCC still applies, but PSA is an additional defense layer. |

**BloodHound Query:**
```cypher
MATCH p = (ns:OS_Namespace)-[]->(c:OS_Cluster)
WHERE ns.psa_enforce = '' OR ns.psa_enforce = 'privileged'
RETURN p LIMIT 50
```

**What the output shows:** Namespaces without PSA enforcement. The `psa_enforce` property shows the enforcement level (empty = no PSA label, `privileged` = unrestricted). Namespaces with `baseline` or `restricted` are safer. Focus on non-system namespaces with no enforcement — these are the easiest targets for deploying malicious pods.

---

#### Namespaces with Run-Level (SCC Bypass)

| | |
|---|---|
| **What** | Namespaces with the `openshift.io/run-level` label set. Pods in these namespaces bypass SCC and quota enforcement. |
| **Why** | The `openshift.io/run-level` label is an OpenShift-specific mechanism that marks namespaces as critical infrastructure. Pods in these namespaces bypass SCC admission and resource quota enforcement. This is intended for control plane components that start before SCC is available, but if a non-system namespace has this label, all security constraints are bypassed. |

**BloodHound Query:**
```cypher
MATCH p = (ns:OS_Namespace)-[]->(c:OS_Cluster)
WHERE ns.runLevel <> ''
RETURN p LIMIT 25
```

**What the output shows:** Namespaces with `runLevel` set (values 0 or 1). System namespaces (`openshift-kube-apiserver`, `openshift-etcd`) legitimately have run-level. Any non-system namespace with run-level is a critical finding — all SCCs are bypassed for pods in that namespace.

---

#### All Routes (External Attack Surface)

| | |
|---|---|
| **What** | All OpenShift Routes and the Services they expose. The complete external attack surface of the cluster. |
| **Why** | Routes define what is reachable from outside the cluster. Each Route has a hostname, optional TLS termination, and targets a Service. Routes without TLS expose traffic to interception. Routes with `insecureEdgeTerminationPolicy: Allow` permit HTTP access alongside HTTPS. This query provides the complete external exposure inventory. |

**BloodHound Query:**
```cypher
MATCH p = (r:OS_Route)-[:OS_RoutesTo]->(svc:OS_Service)
RETURN p LIMIT 50
```

**What the graph shows:** Route nodes connected to Service nodes via `OS_RoutesTo` edges. The Route's `host` property shows the external FQDN. The `tls_termination` property shows TLS mode (edge, passthrough, reencrypt, or empty for no TLS). Routes without TLS are immediate findings.

---

#### ImageStreams from External Registries

| | |
|---|---|
| **What** | ImageStreams importing images from external registries (docker.io, quay.io, etc.). Supply chain risk from external image sources. |
| **Why** | ImageStreams are OpenShift's image supply chain abstraction. They track which external registries images come from, and tag updates can trigger automatic redeployments. A compromised ImageStream tag = silent supply chain attack on all Deployments referencing it. This query shows all external image dependencies. |

**BloodHound Query:**
```cypher
MATCH p = (img:OS_ImageStream)-[:OS_ImportsImage]->(c:OS_Cluster)
RETURN p LIMIT 25
```

**What the graph shows:** ImageStream nodes connected to the Cluster via `OS_ImportsImage` edges. The `dockerImageRepository` property shows the source registry. The `tags` property lists available tags. Focus on ImageStreams from public registries (`docker.io`, `quay.io`) — these are external dependencies that could be compromised.

---

#### All CronJobs and Their SAs

| | |
|---|---|
| **What** | All CronJobs mapped to their service accounts. Complete inventory of scheduled execution identities. |
| **Why** | CronJobs represent persistent, scheduled execution. Each CronJob runs as a service account — this query shows the complete mapping. Compare against expected scheduled tasks. Any unknown CronJob, especially in non-system namespaces, may be an attacker's persistence mechanism. |

**BloodHound Query:**
```cypher
MATCH p = (cj:OS_CronJob)-[:OS_SchedulesAs]->(sa:OS_ServiceAccount)
RETURN p LIMIT 25
```

**What the graph shows:** CronJob nodes connected to ServiceAccount nodes via `OS_SchedulesAs`. The CronJob's `schedule` property shows the cron expression. The `suspend` property indicates if it's paused. Follow the SA to see what permissions the scheduled execution has.

---

#### Webhooks with failurePolicy Ignore

| | |
|---|---|
| **What** | Admission webhooks configured with `failurePolicy: Ignore` — they fail open when the webhook service is unreachable. |
| **Why** | A webhook with `failurePolicy: Ignore` allows all requests through when the webhook service is down. An attacker who can DoS the webhook service (or simply wait for it to be unreachable) bypasses all validation that webhook enforces. This is particularly dangerous for security-enforcing webhooks (OPA/Gatekeeper, Kyverno, custom admission controllers). |

**BloodHound Query:**
```cypher
MATCH (w)
WHERE (w:OS_MutatingWebhookConfig OR w:OS_ValidatingWebhookConfig)
  AND w.failurePolicy_ignore = true
RETURN w LIMIT 25
```

**What the output shows:** Webhook configurations where at least one webhook has `failurePolicy: Ignore`. These webhooks fail open — if the webhook service goes down (intentionally or not), all requests that would have been validated/mutated by that webhook are allowed through unchecked.

---

## 4. RBAC Permission Verb Analysis

OSHound creates dedicated edge types for each RBAC verb, enabling granular attack path analysis. Here is why each verb matters:

### Critical Verbs

| Verb | Edge Type | Risk | Why It Matters |
|------|-----------|------|----------------|
| `impersonate` | OS_CanImpersonate | **Critical** | Bypass authentication entirely — act as any user/group/SA |
| `escalate` | OS_CanEscalate | **Critical** | Create roles with MORE permissions than you currently have |
| `bind` | OS_CanBind | **Critical** | Bind yourself to any role without needing its permissions |
| `*` (wildcard) | OS_WildcardVerb | **Critical** | All verbs on all resources = cluster-admin equivalent |

### Write Verbs

| Verb | Edge Type | Risk | Why It Matters |
|------|-----------|------|----------------|
| `create` | OS_CanCreate | **High** | Create pods = code execution; create rolebindings = privilege escalation |
| `update` | OS_CanUpdate | **High** | Modify roles to add permissions; modify pods to inject containers |
| `patch` | OS_CanPatch | **High** | Surgical modification — harder to detect in audit logs than full updates |
| `delete` | OS_CanDelete | **Medium** | Service disruption; delete RBAC objects to disable access controls |
| `deletecollection` | OS_CanDeleteCollection | **Medium** | Bulk delete entire resource types — rarely needed operationally |

### Read Verbs

| Verb | Edge Type | Risk | Why It Matters |
|------|-----------|------|----------------|
| `get` | OS_CanGet | **High** (on secrets) | Read specific secrets by name — credential theft |
| `list` | OS_CanList | **High** (on secrets) | Enumerate all resources of a type — discovery + credential theft |
| `watch` | OS_CanWatch | **Medium** | Real-time stream of changes — monitor for new credentials as they're created |

### Sub-Resource Verbs

| Sub-Resource | Edge Type | Risk | Why It Matters |
|---|---|---|---|
| `pods/exec` | OS_CanExec | **Critical** | Remote code execution inside any container — direct shell access |
| `pods/attach` | OS_CanAttach | **High** | Attach to container stdin/stdout — intercept running processes |
| `pods/portforward` | OS_CanPortForward | **High** | Tunnel to pod ports, bypassing all network policies |
| `pods/log` | OS_CanReadLogs | **Medium** | Read container logs — may contain leaked secrets or credentials |
| `serviceaccounts/token` | OS_CanCreateSAToken | **Critical** | Forge new SA tokens — persistent backdoor access |
| `nodes/proxy` | OS_CanProxyNode | **Critical** | Direct kubelet API access — bypasses RBAC and audit logging entirely |
| `pods/ephemeralcontainers` | OS_CanInjectEphemeral | **High** | Inject debug containers into running pods — stealthy code execution |
| `pods/eviction` | OS_CanEvictPods | **High** | Evict pods from nodes — workload disruption without `delete` on pods |
| `deployments/scale` | OS_CanScaleWorkload | **High** | Scale workloads to 0 (DoS) or up (resource exhaustion) without full update access |
| `nodes/status` | OS_CanManageNodeStatus | **High** | Manipulate node conditions — mark NotReady to trigger mass eviction |

### Workload & Network Edges

| Edge Type | Risk | Why It Matters |
|---|---|---|
| OS_MountsHostPath | **Critical** | Pod mounts host filesystem — container escape via hostPath (Bishop Fox Bad Pod #4) |
| OS_MountsConfigMap | **Medium** | Pod mounts ConfigMap — may contain credentials developers misclassified as non-sensitive |
| OS_MountsSecret | **High** | Pod mounts Secret — credential exposure via volume mount |
| OS_RunsAs | **High** | Pod/Job/CronJob runs as a ServiceAccount — identity chain |
| OS_RunsOnNode | **Medium** | Pod runs on a specific Node — physical infrastructure mapping |
| OS_SchedulesAs | **High** | CronJob schedules execution as a ServiceAccount — persistence via scheduled execution |
| OS_RoutesTo | **Medium** | Route exposes a Service externally — external attack surface |
| OS_SelectsPod | **Medium** | Service selects Pods via label matching — network topology mapping |
| OS_ImportsImage | **Medium** | ImageStream imports from external registry — supply chain dependency |

### Aggregation Edge

| Edge Type | Risk | Why It Matters |
|---|---|---|
| OS_AggregatesInto | **High** | ClusterRole rules automatically merged into aggregate roles (admin/edit/view) via label selectors. Enables stealthy privilege injection without modifying any bindings. |

---

## 5. Data Collection Scope

> **Total API calls:** 14 resource types extracted across RBAC, identity, security, workloads, networking, and supply chain categories.

| Category | Resources Collected | Scope |
|----------|-------------------|-------|
| **RBAC** | ClusterRoles, Roles, ClusterRoleBindings, RoleBindings | Cluster-wide |
| **Identity** | Users, Groups, Identities, ServiceAccounts | Cluster-wide |
| **Security** | SecurityContextConstraints | Cluster-wide |
| **Workloads** | Pods, Deployments, DaemonSets, StatefulSets, CronJobs, Jobs | All namespaces |
| **Secrets** | Secret metadata only (type, name, namespace) | All namespaces |
| **ConfigMaps** | ConfigMap metadata + key names only (values stripped) | All namespaces |
| **Infrastructure** | Nodes, Namespaces | Cluster-wide |
| **Networking** | Routes, Services | All namespaces |
| **Auth** | OAuthClients | Cluster-wide |
| **Admission** | MutatingWebhookConfigurations, ValidatingWebhookConfigurations | Cluster-wide |
| **Supply Chain** | ImageStreams | All namespaces |

> **Important**: OSHound intentionally does NOT collect secret values or ConfigMap data values. Only metadata and key names are extracted. This ensures the tool can identify dangerous access patterns without itself becoming a credential exfiltration risk.

---

## 6. Graph Node Types

OSHound creates the following node types in the BloodHound CE graph. Each node type represents a distinct Kubernetes/OpenShift object class.

| Node Type | Description | Key Properties |
|-----------|-------------|---------------|
| `OS_Cluster` | The cluster itself — root node | `name` |
| `OS_Namespace` | Namespace isolation boundary | `status`, `psa_enforce`, `psa_audit`, `psa_warn`, `runLevel`, `isSystemNamespace` |
| `OS_Node` | Worker/control plane node | `unschedulable`, `taints`, `allocatable_cpu`, `allocatable_memory` |
| `OS_ServiceAccount` | Workload identity | `name`, `namespace` |
| `OS_User` | Human or system user | `name` |
| `OS_Group` | User group (LDAP, virtual) | `name` |
| `OS_ClusterRole` | Cluster-scoped role | `name`, `isAggregate` |
| `OS_Role` | Namespace-scoped role | `name`, `namespace` |
| `OS_ClusterRoleBinding` | Cluster-scoped binding | `name` |
| `OS_RoleBinding` | Namespace-scoped binding | `name`, `namespace` |
| `OS_Pod` | Running container workload | `hostPID`, `hostNetwork`, `hostIPC`, `privileged`, `allowPrivilegeEscalation`, `runAsRoot`, `capabilities_add`, `automountServiceAccountToken`, `readOnlyRootFilesystem` |
| `OS_Secret` | Secret metadata (no values) | `name`, `namespace`, `type` |
| `OS_ConfigMap` | ConfigMap metadata (key names only) | `name`, `namespace`, `data_keys` |
| `OS_Identity` | User identity provider mapping | `name`, `providerName`, `providerUserName`, `user_ref` |
| `OS_Deployment` | Deployment workload | `name`, `short_name`, `namespace`, `replicas`, `serviceAccountName` |
| `OS_SCC` | SecurityContextConstraint | `allowPrivileged`, `allowHostNetwork`, `allowHostPID`, `allowHostIPC`, `runAsUser`, `volumes`, `allowedCapabilities`, `requiredDropCapabilities`, `allowPrivilegeEscalation`, `seLinuxContext_type`, `fsGroup_type`, `supplementalGroups_type`, `readOnlyRootFilesystem`, `allowedUnsafeSysctls`, `priority` |
| `OS_OAuthClient` | OpenShift OAuth client | `name` |
| `OS_MutatingWebhookConfig` | Mutating admission webhook | `name`, `failurePolicy_ignore`, `webhook_count` |
| `OS_ValidatingWebhookConfig` | Validating admission webhook | `name`, `failurePolicy_ignore`, `webhook_count` |
| `OS_CronJob` | Scheduled workload | `name`, `namespace`, `schedule`, `suspend`, `lastScheduleTime` |
| `OS_Job` | One-shot workload | `name`, `namespace`, `completions`, `backoffLimit` |
| `OS_Route` | External ingress route | `name`, `namespace`, `host`, `tls_termination`, `insecureEdgeTerminationPolicy` |
| `OS_Service` | Internal service endpoint | `name`, `namespace`, `type`, `selector` |
| `OS_ImageStream` | Image supply chain tracker | `name`, `namespace`, `dockerImageRepository`, `tag_count`, `tags` |

---

## 7. Graph Edge Types

All relationship types in the OSHound graph, organized by category.

### RBAC Binding Edges

| Edge Type | Source | Target | Description |
|-----------|--------|--------|-------------|
| `OS_HasClusterRoleBinding` | Subject | ClusterRole | Subject has a ClusterRoleBinding to this role |
| `OS_HasRoleBinding` | Subject | Role | Subject has a namespace-scoped RoleBinding |
| `OS_HasRoleBindingToClusterRole` | Subject | ClusterRole | Subject has a RoleBinding to a ClusterRole (namespace-scoped) |
| `OS_BoundVia` | Subject | ClusterRoleBinding | Subject is bound through this binding object |
| `OS_GrantsRole` | ClusterRoleBinding | ClusterRole | Binding grants this role |
| `OS_MemberOfGroup` | User | Group | User membership in group |
| `OS_AggregatesInto` | ClusterRole | ClusterRole | Role rules auto-merged into aggregate role |

### RBAC Permission Edges

| Edge Type | Description |
|-----------|-------------|
| `OS_WildcardVerb` | All verbs on target resources |
| `OS_CanCreate`, `OS_CanUpdate`, `OS_CanPatch`, `OS_CanDelete`, `OS_CanDeleteCollection` | Write verbs |
| `OS_CanGet`, `OS_CanList`, `OS_CanWatch` | Read verbs |
| `OS_CanImpersonate`, `OS_CanEscalate`, `OS_CanBind` | Critical privilege verbs |
| `OS_CanExec`, `OS_CanAttach`, `OS_CanPortForward`, `OS_CanReadLogs` | Pod subresource verbs |
| `OS_CanCreateSAToken` | ServiceAccount token creation |
| `OS_CanProxyNode` | Direct kubelet proxy access |
| `OS_CanInjectEphemeral` | Ephemeral container injection |
| `OS_CanEvictPods` | Pod eviction via pods/eviction |
| `OS_CanScaleWorkload` | Workload scaling via /scale subresource |
| `OS_CanManageNodeStatus` | Node status manipulation via nodes/status |

### Workload & Infrastructure Edges

| Edge Type | Source | Target | Description |
|-----------|--------|--------|-------------|
| `OS_RunsAs` | Pod/Job | ServiceAccount | Workload runs as this identity |
| `OS_RunsOnNode` | Pod | Node | Pod scheduled on this node |
| `OS_MountsSecret` | Pod | Secret | Pod mounts this secret |
| `OS_MountsConfigMap` | Pod | ConfigMap | Pod mounts this ConfigMap |
| `OS_MountsHostPath` | Pod | Node | Pod mounts host filesystem (props: `hostPath`, `mountPath`, `readOnly`, `isCriticalPath`) |
| `OS_CanUseSCC` | Subject | SCC | Subject can use this SecurityContextConstraint |
| `OS_SchedulesAs` | CronJob | ServiceAccount | CronJob schedules execution as this SA |

### Network & Supply Chain Edges

| Edge Type | Source | Target | Description |
|-----------|--------|--------|-------------|
| `OS_RoutesTo` | Route | Service | Route forwards external traffic to this service |
| `OS_SelectsPod` | Service | Pod | Service selects this pod via label matching |
| `OS_ImportsImage` | ImageStream | Cluster | ImageStream imports from external registry |
| `OS_HasOAuthClient` | OAuthClient | Cluster | Cluster has this OAuth client |
| `OS_InNamespace` | Various | Namespace | Object belongs to this namespace |
| `OS_BelongsToCluster` | Namespace | Cluster | Namespace belongs to cluster |
| `OS_HasIdentity` | User | Identity | User has this identity provider mapping |
| `OS_RoleBindingScope` | RoleBinding | Namespace | RoleBinding scoped to this namespace |

---

## 8. Summary of Checks by Risk Level

### Critical (Immediate Action Required)

| Check | Description |
|-------|-------------|
| T0-R02 | Subjects with cluster-admin ClusterRoleBinding |
| T0-R04 | Users in system:masters group |
| T0-R05 | Roles with escalate/bind verbs |
| T0-R07 | Subjects with privileged SCC access |
| T0-R08 | Wildcard ClusterRoles (*/*/* ) |
| T0-R09 | Roles with impersonate verb |
| T0-R10 | Cluster-wide secret readers |
| T0-R11 | Token forgers (serviceaccounts/token create) |
| T0-R12 | Privileged pods with hostPID/hostNetwork |
| T0-R13 | Cluster-wide RBAC modifiers |
| T0-R17 | Pods mounting etcd TLS secrets |
| T0-R18 | Cluster-wide pod creators |
| T0-R19 | Non-default system:authenticated bindings |
| T0-R20 | Kubelet proxy access (nodes/proxy) |
| HostPath | Critical writable hostPath mounts (/, container runtime sockets) |
| External Surface | Route → Service → Pod → SA chain (externally reachable identities) |

### High (Review and Remediate)

| Check | Description |
|-------|-------------|
| T0-R15 | Webhook configuration modifiers |
| T0-R16 | CSR approval rights |
| T0-R21 | Ephemeral container injection rights |
| T0-R22 | Pod eviction permissions (pods/eviction) |
| T0-R23 | Workload scaling permissions (deployments/scale) |
| T0-R24 | Node status manipulation (nodes/status) |
| Aggregation | ClusterRole aggregation escalation chain |
| CronJob Persistence | CronJobs running as privileged SAs |
| ConfigMap Credentials | ConfigMaps with credential-like key names mounted by pods |
| SCC Capabilities | SCCs allowing dangerous capabilities (*, SYS_ADMIN, ALL) |

### Medium (Monitor and Audit)

| Check | Description |
|-------|-------------|
| PSA Enforcement | Namespaces without Pod Security Admission enforcement |
| Run-Level | Namespaces with openshift.io/run-level (SCC bypass) |
| ImageStreams | External registry dependencies via ImageStreams |
| Webhooks Fail-Open | Admission webhooks with failurePolicy: Ignore |
| Jobs System NS | Jobs in system namespaces with elevated SAs |

### Baseline (Inventory and Monitor)

| Check | Description |
|-------|-------------|
| T0-R01 | cluster-admin ClusterRole exists |
| T0-R03 | system:masters group exists |
| T0-R06 | privileged SCC exists |
| T0-R14 | OAuthClient inventory |
| Routes | All Routes (external attack surface inventory) |
| CronJobs | All CronJobs and their scheduled execution identities |

---

## 9. Quick Reference: Audit Commands

```bash
# Who has cluster-admin?
oc get clusterrolebindings -o json | jq '.items[] | select(.roleRef.name=="cluster-admin") | .subjects[]'

# Who can use privileged SCC?
oc adm policy who-can use securitycontextconstraints privileged

# Who can read secrets cluster-wide?
oc auth can-i list secrets --all-namespaces --as=system:serviceaccount:<ns>:<sa>

# What roles have escalate/bind/impersonate?
oc get clusterroles -o json | jq '.items[] | select(.rules[]? | .verbs[]? as $v | $v == "escalate" or $v == "bind" or $v == "impersonate") | .metadata.name'

# What pods have hostPID or hostNetwork?
oc get pods -A -o json | jq '.items[] | select(.spec.hostPID == true or .spec.hostNetwork == true) | {ns: .metadata.namespace, name: .metadata.name}'

# What pods mount etcd secrets?
oc get pods -A -o json | jq '.items[] | select(.spec.volumes[]?.secret.secretName | strings | test("etcd")) | {ns: .metadata.namespace, pod: .metadata.name}'

# Who can modify webhooks?
oc get clusterroles -o json | jq '.items[] | select(.rules[]? | (.resources[]? | test("webhookconfigurations")) and (.verbs[]? == ("create","update","patch"))) | .metadata.name'

# What ClusterRoles are aggregated?
oc get clusterroles -o json | jq '.items[] | select(.aggregationRule) | {name: .metadata.name, selectors: .aggregationRule}'

# Who can create ClusterRoles (aggregation injectors)?
oc auth can-i create clusterroles --all-namespaces --as=system:serviceaccount:<ns>:<sa>

# What pods have hostPath mounts?
oc get pods -A -o json | jq '.items[] | select(.spec.volumes[]?.hostPath) | {ns: .metadata.namespace, name: .metadata.name, paths: [.spec.volumes[] | select(.hostPath) | .hostPath.path]}'

# What pods run as privileged?
oc get pods -A -o json | jq '.items[] | select(.spec.containers[]?.securityContext.privileged == true) | {ns: .metadata.namespace, name: .metadata.name}'

# What CronJobs exist?
oc get cronjobs -A -o json | jq '.items[] | {ns: .metadata.namespace, name: .metadata.name, schedule: .spec.schedule, sa: .spec.jobTemplate.spec.template.spec.serviceAccountName}'

# What Routes exist (external attack surface)?
oc get routes -A -o json | jq '.items[] | {ns: .metadata.namespace, name: .metadata.name, host: .spec.host, tls: .spec.tls.termination}'

# Namespaces with run-level (SCC bypass)?
oc get namespaces -o json | jq '.items[] | select(.metadata.labels["openshift.io/run-level"]) | {name: .metadata.name, runLevel: .metadata.labels["openshift.io/run-level"]}'

# ConfigMaps with credential-like keys?
oc get configmaps -A -o json | jq '.items[] | select(.data | keys[] | test("password|token|kubeconfig|credentials")) | {ns: .metadata.namespace, name: .metadata.name}'

# What SCCs allow dangerous capabilities?
oc get scc -o json | jq '.items[] | select(.allowedCapabilities[]? | test("\\*|SYS_ADMIN|ALL|NET_ADMIN")) | {name: .metadata.name, caps: .allowedCapabilities}'

# Webhooks with failurePolicy: Ignore?
oc get mutatingwebhookconfigurations,validatingwebhookconfigurations -o json | jq '.items[] | select(.webhooks[]?.failurePolicy == "Ignore") | .metadata.name'
```
