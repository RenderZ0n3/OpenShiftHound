# OpenShiftHound

**OpenShift BloodHound Collector** — Map attack paths in Red Hat OpenShift and Kubernetes clusters using [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound).

OSHound collects RBAC, workload, and configuration data from OpenShift/Kubernetes clusters and produces a [BloodHound OpenGraph](https://github.com/SpecterOps/BloodHound/wiki/OpenGraph) JSON file for attack path analysis.

## What It Does

OSHound extracts identity, RBAC, workload, and infrastructure data from OpenShift clusters and builds a graph showing:

- **Who has access to what** — Users, Groups, ServiceAccounts and their role bindings
- **Privilege escalation paths** — Escalate/bind verbs, wildcard roles, impersonation, ClusterRole aggregation abuse
- **Container escape routes** — Privileged SCCs, hostPID, hostNetwork, hostPath mounts to critical paths
- **Secret exposure** — Which pods mount which secrets, who can read secrets cluster-wide
- **ConfigMap credential leaks** — Pods mounting ConfigMaps with password/kubeconfig keys
- **Lateral movement** — ServiceAccount token theft, pod creation in sensitive namespaces
- **External attack surface** — Route → Service → Pod → ServiceAccount inbound chains
- **Persistence mechanisms** — CronJobs running as privileged service accounts
- **Network segmentation gaps** — Namespaces without NetworkPolicies
- **Insecure routes** — Routes without TLS termination
- **OAuth misconfigurations** — Token lifetime and inactivity timeout issues
- **Supply chain risks** — BuildConfigs, ImageStream external registry imports, ClusterImagePolicy coverage
- **Subresource abuse** — Pod eviction, workload scaling, node status manipulation

## Quick Start

### Prerequisites

- Python 3.10+
- Access to an OpenShift/Kubernetes cluster
- BloodHound Community Edition (for visualization)

### Install

```bash
git clone https://github.com/RenderZ0n3/OSHound.git
cd OSHound
pip install -r requirements.txt
```

### Collect

```bash
# Bearer token
python openshifthound.py --api-url https://api.cluster.example:6443 --token $(oc whoami -t)

# Username/password (OAuth)
python openshifthound.py --api-url https://api.cluster.example:6443 -u admin -p PASSWORD

# Kubeconfig
python openshifthound.py --kubeconfig ~/.kube/config
```

Output: `./opengraph_output/oshound_<host>_<timestamp>.json`

### Import into BloodHound CE

1. Register custom node icons (one-time):
```bash
python register_custom_nodes.py --url http://localhost:8080 -u admin -p <bh-password>
```

2. Upload the JSON file via BloodHound CE file upload

3. Import the 55 pre-built detection queries:
```bash
python import_queries.py --url http://localhost:8080 -u admin -p <bh-password>
```

4. Query with Cypher:
```cypher
// Who has cluster-admin?
MATCH p = (s)-[:OS_HasClusterRoleBinding]->(crb:OS_ClusterRoleBinding)-[:OS_GrantsRole]->(cr:OS_ClusterRole)
WHERE cr.objectid = 'CLUSTER-ADMIN'
RETURN p

// Privileged SCC users
MATCH p = (s)-[:OS_CanUseSCC]->(scc:OS_SCC)
WHERE scc.objectid = 'PRIVILEGED'
RETURN p

// Insecure routes (no TLS)
MATCH p = (ns:OS_Namespace)-[:OS_HasRoute]->(r:OS_Route)
WHERE r.has_tls = false
RETURN p

// Attack path: SA -> Pod -> Secret
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_MountsSecret]->(sec:OS_Secret)
RETURN p LIMIT 20

// HostPath escape: Pods with writable critical host mounts
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[hp:OS_MountsHostPath]->(n:OS_Node)
WHERE hp.readOnly = false AND hp.isCriticalPath = true
RETURN p LIMIT 25

// External attack surface: Route -> Service -> Pod -> SA
MATCH p = (r:OS_Route)-[:OS_RoutesTo]->(svc:OS_Service)-[:OS_SelectsPod]->(pod:OS_Pod)-[:OS_RunsAs]->(sa:OS_ServiceAccount)
RETURN p LIMIT 25
```

## Architecture

```
openshifthound.py              Main orchestrator (4 phases: auth -> extract -> build -> export)

extractor/
    auth.py                    OpenShift authentication (bearer token / kubeconfig / OAuth)
    client.py                  K8s REST client with continue-token pagination
    metadata.py                Extract ClusterRoles, Roles, SCCs, Namespaces, Nodes, Webhooks,
                               Routes, OAuthConfig, BuildConfigs, ImageStreams,
                               ClusterImagePolicies, NetworkPolicies, aggregation labels
    assignments.py             Extract Users, Groups, SAs, Pods, Secrets, Deployments,
                               ConfigMaps, CronJobs, Jobs, Services

graph/
    nodes.py                   24 node types (Cluster, User, Group, SA, ClusterRole, Pod,
                               Route, Service, ConfigMap, CronJob, Job, ImageStream, etc.)
    edges.py                   44 edge types with structural properties
    security_context.py        AbuseInfo, OPSEC, MITRE ATT&CK reference documentation
    osgraph.py                 OSGraph(OpenGraph) with deduplication and summary

oshound_queries.json           55 Cypher detection queries for BloodHound CE
import_queries.py              Upload queries to BloodHound CE saved queries
register_custom_nodes.py       Register OS_* node icons in BloodHound CE
bh-oshound-custom-nodes.json   Font Awesome icon definitions for 24 node types
```

## Node Types

| Kind | Description |
|------|-------------|
| `OS_Cluster` | OpenShift/K8s cluster |
| `OS_User` | OpenShift user |
| `OS_Group` | User group (including virtual groups like system:authenticated) |
| `OS_ServiceAccount` | Kubernetes service account |
| `OS_Identity` | OpenShift identity provider mapping |
| `OS_ClusterRole` | Cluster-scoped RBAC role |
| `OS_Role` | Namespace-scoped RBAC role |
| `OS_ClusterRoleBinding` | Cluster-scoped role binding |
| `OS_RoleBinding` | Namespace-scoped role binding |
| `OS_Namespace` | Kubernetes namespace |
| `OS_Node` | Cluster worker/master node |
| `OS_SCC` | SecurityContextConstraints |
| `OS_Pod` | Running pod |
| `OS_Deployment` | Deployment/DaemonSet/StatefulSet |
| `OS_Secret` | Secret (metadata only, no values collected) |
| `OS_ConfigMap` | ConfigMap (key names only, no values collected) |
| `OS_CronJob` | Scheduled pod execution (persistence vector) |
| `OS_Job` | One-shot pod execution |
| `OS_Service` | Kubernetes service (ClusterIP/NodePort/LoadBalancer) |
| `OS_OAuthClient` | OpenShift OAuth client |
| `OS_MutatingWebhookConfig` | Mutating admission webhook |
| `OS_ValidatingWebhookConfig` | Validating admission webhook |
| `OS_Route` | OpenShift route (with TLS status) |
| `OS_OAuthConfig` | OAuth server configuration |
| `OS_BuildConfig` | Build configuration (Docker/S2I/Custom) |
| `OS_ClusterImagePolicy` | Cluster image signature policy |
| `OS_ImageStream` | Image stream (with SSRF risk indicators) |

## Detection Queries (55 Total)

OSHound ships with 55 pre-built Cypher queries organized into three categories:

### Tier Zero Detections (T0-R01 through T0-R32)

| # | Rule | What It Detects |
|---|------|----------------|
| 1 | Cluster-Admin ClusterRole | The `cluster-admin` role itself |
| 2 | Cluster-Admin Subjects | All subjects bound to cluster-admin |
| 3-4 | System:Masters | The bypass-all-RBAC group and its members |
| 5 | Privilege Escalation | Roles with escalate/bind verbs |
| 6-7 | Privileged SCC | The privileged SCC and who can use it |
| 8 | Wildcard Roles | Roles granting `*` on `*` |
| 9 | Impersonation | Roles that can impersonate users/groups/SAs |
| 10 | Secret Readers | Cluster-wide secret read access |
| 11 | Token Forgers | SA token creation capability |
| 12 | Node Compromise | Pods with host-level access |
| 13 | RBAC Modifiers | Roles that can modify RBAC |
| 14 | OAuth Infrastructure | OAuth clients and server components |
| 15 | Webhook Modifiers | Roles that can modify admission webhooks |
| 16 | CSR Approvers | Certificate signing request approval |
| 17 | etcd Access | Pods mounting etcd TLS certificates |
| 18 | kube-system Admins | Pod creation in kube-system |
| 19 | system:authenticated | Non-trivial bindings to all authenticated users |
| 20 | Kubelet Proxy | Direct kubelet API access (bypasses RBAC) |
| 21 | Ephemeral Injection | Debug container injection into running pods |
| 22 | Aggregation Injection | ClusterRoles that auto-inject into admin/edit/view |
| 23 | Aggregation Abuse | Subjects who can create aggregated ClusterRoles |
| 24 | Webhook Bypass | Admission webhooks with failurePolicy:Ignore |
| 25 | Insecure Routes | Routes without TLS termination |
| 26-27 | NetworkPolicy Gaps | Namespaces without NetworkPolicies |
| 28 | OAuth Token Misconfiguration | Token lifetime and inactivity timeout issues |
| 29 | ImageStream SSRF | ImageStreams with internal/external URL references |
| 30 | BuildConfig Attack Surface | Docker/S2I/Custom build configurations |
| 31 | ClusterImagePolicy | Image signature verification coverage |
| 32 | Secret Env Vars | Pods leaking secrets via environment variables |

### Attack Path Queries (17)

- RBAC Chain: Subject -> ClusterRoleBinding -> ClusterRole -> Permissions
- ServiceAccount -> Pod -> Node mapping
- Secret Exposure: SA -> Pod -> Secret
- Shortest Path: Any SA to Cluster resources
- Privileged Pods on Nodes
- All SCC Assignments
- Group -> ClusterRole Permissions
- Aggregation Privilege Escalation chains
- Route -> Secret Exposure via plaintext
- Webhook Bypass -> Unrestricted API access
- HostPath Critical Mounts (writable /, /etc, docker.sock)
- HostPath All Mounts
- Privileged Pods with SA Token Automount
- SYS_ADMIN Capability Pods
- ConfigMap Credential Exposure (password/kubeconfig keys)
- CronJob Persistence (privileged SA + SCC chains)
- External Attack Surface (Route -> Service -> Pod -> SA)

### Overview Queries (14)

- Graph Statistics (node/edge type counts)
- Security Posture Dashboard (OAuth + routes + aggregation)
- SCC Dangerous Capabilities (SYS_ADMIN/ALL)
- Namespace PSA Enforcement Gaps
- Namespaces with run-level (SCC/quota bypass)
- Routes and TLS Status
- ImageStreams from External Registries
- CronJob Schedule Overview
- Webhooks with failurePolicy:Ignore
- Jobs in System Namespaces
- Pod Eviction Permissions
- Workload Scaling Permissions
- Node Status Manipulation Permissions

## Minimum Permissions

| Level | What You Get |
|-------|-------------|
| **Authenticated** | Whoami, Projects, ClusterRoles |
| **namespace reader** | + Pods, Deployments, RoleBindings in your namespaces |
| **cluster-reader** | + ALL resources cluster-wide (recommended minimum) |
| **cluster-admin** | + Everything including secret values (not collected) |

**Recommended: `cluster-reader`** for full graph visibility without write access.

## Useful Links

- [BloodHound CE](https://github.com/SpecterOps/BloodHound) — Graph-based identity attack path analysis
- [BloodHound OpenGraph](https://github.com/SpecterOps/BloodHound/wiki/OpenGraph) — Custom graph data format
- [bhopengraph](https://pypi.org/project/bhopengraph/) — Python library for OpenGraph format

## License

Apache License 2.0 — see [LICENSE](LICENSE).
