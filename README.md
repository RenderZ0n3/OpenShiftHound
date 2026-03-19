# OSHound

**OpenShift BloodHound Collector** — Map attack paths in Red Hat OpenShift and Kubernetes clusters using [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound).

OSHound collects RBAC data from OpenShift/Kubernetes clusters and produces a [BloodHound OpenGraph](https://github.com/SpecterOps/BloodHound/wiki/OpenGraph) JSON file for attack path analysis.

## What It Does

OSHound extracts identity, RBAC, and workload data from OpenShift clusters and builds a graph showing:

- **Who has access to what** — Users, Groups, ServiceAccounts and their role bindings
- **Privilege escalation paths** — Escalate/bind verbs, wildcard roles, impersonation
- **Container escape routes** — Privileged SCCs, hostPID, hostNetwork, hostPath
- **Secret exposure** — Which pods mount which secrets, who can read secrets cluster-wide
- **Lateral movement** — ServiceAccount token theft, pod creation in sensitive namespaces

Every edge includes security context (AbuseInfo, OPSEC, MITRE ATT&CK references) displayed directly in BloodHound CE.

## Quick Start

### Prerequisites

- Python 3.10+
- Access to an OpenShift/Kubernetes cluster
- BloodHound Community Edition (for visualization)

### Install

```bash
git clone https://github.com/<your-username>/OSHound.git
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

3. Query with Cypher:
```cypher
// Who has cluster-admin?
MATCH (s)-[:OS_HasClusterRoleBinding]->(cr:OS_ClusterRole)
WHERE cr.objectid = 'CLUSTER-ADMIN'
RETURN s

// Privileged SCC users
MATCH (s)-[:OS_CanUseSCC]->(scc:OS_SCC)
WHERE scc.objectid = 'PRIVILEGED'
RETURN s

// Attack path: SA -> Pod -> Secret
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_MountsSecret]->(sec:OS_Secret)
RETURN p LIMIT 20
```

## Architecture

```
openshifthound.py              Main orchestrator (4 phases: auth -> extract -> build -> export)

extractor/
    auth.py                    OpenShift authentication (bearer token / kubeconfig / OAuth)
    client.py                  K8s REST client with continue-token pagination
    metadata.py                Extract ClusterRoles, Roles, SCCs, Namespaces, Nodes, Webhooks
    assignments.py             Extract Users, Groups, SAs, Pods, Secrets, Deployments

graph/
    nodes.py                   17 node types (Cluster, User, Group, SA, ClusterRole, Pod, etc.)
    edges.py                   30+ edge types with auto-injected security context
    security_context.py        AbuseInfo, OPSEC, MITRE ATT&CK dictionaries
    osgraph.py                 OSGraph(OpenGraph) with deduplication and summary

register_custom_nodes.py       Register OS_* node icons in BloodHound CE
bh-oshound-custom-nodes.json   Font Awesome icon definitions for 18 node types

lab/
    oshound_lab.py             Red team lab: plant 21 Tier Zero misconfigs on OpenShift
    oshound_lab_manifests.yaml Declarative YAML for all lab resources
    oshound_lab_mapping.md     Rule -> Resource -> Detection mapping with Cypher queries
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
| `OS_OAuthClient` | OpenShift OAuth client |
| `OS_MutatingWebhookConfig` | Mutating admission webhook |
| `OS_ValidatingWebhookConfig` | Validating admission webhook |

## Tier Zero Detection

OSHound includes 21 Tier Zero detection rules covering:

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

See [lab/oshound_lab_mapping.md](lab/oshound_lab_mapping.md) for all Cypher queries.

## Minimum Permissions

| Level | What You Get |
|-------|-------------|
| **Authenticated** | Whoami, Projects, ClusterRoles |
| **namespace reader** | + Pods, Deployments, RoleBindings in your namespaces |
| **cluster-reader** | + ALL resources cluster-wide (recommended minimum) |
| **cluster-admin** | + Everything including secret values (not collected) |

**Recommended: `cluster-reader`** for full graph visibility without write access.

## Red Team Lab

Plant deliberate RBAC misconfigurations on a test cluster to validate detection:

```bash
# Plant all 21 Tier Zero misconfigs
python lab/oshound_lab.py --local

# Cleanup
python lab/oshound_lab.py --local --cleanup
```

## Useful Links

- [BloodHound CE](https://github.com/SpecterOps/BloodHound) — Graph-based identity attack path analysis
- [BloodHound OpenGraph](https://github.com/SpecterOps/BloodHound/wiki/OpenGraph) — Custom graph data format
- [bhopengraph](https://pypi.org/project/bhopengraph/) — Python library for OpenGraph format
- [SFHound](https://github.com/SpecterOps/SFHound) — Salesforce collector (architecture reference)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
