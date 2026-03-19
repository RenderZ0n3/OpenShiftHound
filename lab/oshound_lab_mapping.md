# OSHound Lab — Rule to Resource Mapping

Maps each Tier Zero rule to the lab resources planted and what OSHound should detect.

## Detection Results (2026-03-19, CRC Cluster)

| Rule | Name | Status | Results |
|------|------|--------|---------|
| R01 | Cluster-Admin ClusterRole | PASS | `CLUSTER-ADMIN` found |
| R02 | Cluster-Admin Bound Subjects | PASS | 29 subjects including `OSHOUND-TEST-R02-CLUSTERADMIN-SA` |
| R03 | System:Masters Group | PARTIAL | Node exists with dual labels `[OS_ClusterRoleBinding, OS_Group]` |
| R04 | System:Masters Members | N/A | CRC has no visible members (API limitation) |
| R05 | Privilege Escalation Roles | PASS | 3 roles: `OSHOUND-TEST-R05-ESCALATE-BIND`, `OSHOUND-TEST-R05-UPDATE-CRB`, system controller |
| R06 | Privileged SCC | PASS | `PRIVILEGED` found |
| R07 | Subjects With Privileged SCC | PASS | 13 subjects including `OSHOUND-TEST-R07-USE-PRIVILEGED-SCC` |
| R08 | Wildcard ClusterRoles | PASS | 3 roles: cluster-admin, system:master, `OSHOUND-TEST-R08-WILDCARD-ROLE` |
| R09 | Impersonation Roles | PASS | 4 roles including `OSHOUND-TEST-R09-IMPERSONATION` |
| R10 | Secret Readers (Cluster-Wide) | PASS | 2 roles including `OSHOUND-TEST-R10-SECRET-READER` |
| R11 | Token Forgers | PASS | 7 roles including `OSHOUND-TEST-R11-TOKEN-FORGER` |
| R12 | Node Compromise Path | PASS | 20 pods with hostPID/hostNetwork running on CRC node |
| R13 | RBAC Modifiers | PASS | 5 roles including `OSHOUND-TEST-R13-RBAC-MODIFIER` |
| R14 | OAuth Infrastructure | PASS | 4 OAuthClients: browser, challenging, cli, console |
| R15 | Webhook Modifiers | PASS | 2 roles: `OSHOUND-TEST-R15-WEBHOOK-MODIFIER`, machine-api-operator |
| R16 | CSR Approvers | PASS | 1 role: `OSHOUND-TEST-R16-CSR-APPROVER` |
| R17 | etcd Secret Access | PASS* | 4 SAs with etcd TLS certs (*requires lowercase type match in Cypher) |
| R18 | kube-system Pod Creators | PASS | 1 role: `OSHOUND-TEST-R18-POD-CREATOR` |
| R19 | system:authenticated Bindings | PASS | 13 non-trivial bindings including `OSHOUND-TEST-R10-SECRET-READER` |
| R20 | Kubelet Proxy Access | PASS | 2 roles: kube-apiserver, `OSHOUND-TEST-R20-KUBELET-PROXY` |
| R21 | Ephemeral Container Injection | PASS | 1 role: `OSHOUND-TEST-R21-EPHEMERAL-INJECTOR` |

**Score: 19/21 PASS, 1 PARTIAL, 1 N/A**

## Cypher Queries Used

### R01: cluster-admin ClusterRole
```cypher
MATCH (n:OS_ClusterRole) WHERE n.objectid = 'CLUSTER-ADMIN' RETURN n.name
```

### R02: Subjects bound to cluster-admin
```cypher
MATCH (n)-[:OS_HasClusterRoleBinding]->(r) WHERE r.objectid = 'CLUSTER-ADMIN'
RETURN labels(n)[0] AS type, n.name AS subject
```

### R03: system:masters Group
```cypher
MATCH (n:OS_Group) WHERE n.objectid = 'SYSTEM:MASTERS' RETURN n.name
```

### R04: system:masters Members
```cypher
MATCH (n)-[:OS_MemberOfGroup]->(g) WHERE g.objectid = 'SYSTEM:MASTERS' RETURN n.name
```

### R05: Privilege Escalation Roles
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanEscalate]->(target) WHERE e.resource IN ['roles', 'clusterroles'] RETURN DISTINCT n.name
UNION
MATCH (n:OS_ClusterRole)-[e:OS_CanBind]->(target) WHERE e.resource IN ['roles', 'clusterroles'] RETURN DISTINCT n.name
UNION
MATCH (n:OS_ClusterRole)-[e:OS_CanUpdate]->(target) WHERE e.resource = 'clusterrolebindings' RETURN DISTINCT n.name
```

### R06: Privileged SCC
```cypher
MATCH (n:OS_SCC) WHERE n.objectid = 'PRIVILEGED' RETURN n.name
```

### R07: Subjects with Privileged SCC
```cypher
MATCH (n)-[:OS_CanUseSCC]->(scc) WHERE scc.objectid = 'PRIVILEGED'
RETURN labels(n)[0] AS type, n.name AS subject
```

### R08: Wildcard ClusterRoles
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_WildcardVerb]->()
WHERE e.isWildcardResource = true AND e.isWildcardApiGroup = true
RETURN DISTINCT n.name
```

### R09: Impersonation Roles
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanImpersonate]->()
WHERE e.resource IN ['users', 'groups', 'serviceaccounts']
RETURN DISTINCT n.name
```

### R10: Secret Readers (Cluster-Wide)
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanGet]->(target) WHERE e.resource = 'secrets' AND e.namespace = '' RETURN DISTINCT n.name
UNION
MATCH (n:OS_ClusterRole)-[e:OS_CanList]->(target) WHERE e.resource = 'secrets' AND e.namespace = '' RETURN DISTINCT n.name
```

### R11: Token Forgers
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanCreateSAToken]->(target) RETURN DISTINCT n.name
```

### R12: Node Compromise Path
```cypher
MATCH (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_RunsOnNode]->(node:OS_Node)
WHERE pod.hostPID = true OR pod.hostNetwork = true
RETURN DISTINCT sa.name, pod.name, node.name
```

### R13: RBAC Modifiers
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanCreate|OS_CanUpdate|OS_CanPatch]->(target)
WHERE e.resource IN ['clusterrolebindings', 'rolebindings', 'clusterroles', 'roles'] AND e.namespace = ''
RETURN DISTINCT n.name
```

### R14: OAuth Infrastructure
```cypher
MATCH (n:OS_OAuthClient) RETURN n.name
```

### R15: Webhook Modifiers
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanCreate|OS_CanUpdate|OS_CanPatch]->(target)
WHERE e.resource IN ['mutatingwebhookconfigurations', 'validatingwebhookconfigurations']
RETURN DISTINCT n.name
```

### R16: CSR Approvers
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanUpdate]->(target)
WHERE e.resource = 'certificatesigningrequests' AND e.subresource = 'approval'
RETURN DISTINCT n.name
```

### R17: etcd Secret Access
```cypher
MATCH (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_MountsSecret]->(s:OS_Secret)
WHERE s.name CONTAINS 'ETCD' AND s.type = 'kubernetes.io/tls'
RETURN DISTINCT sa.name, s.name
```

### R18: kube-system Pod Creators
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanCreate]->(target)
WHERE e.resource = 'pods' AND e.namespace = ''
RETURN DISTINCT n.name
```

### R19: system:authenticated Bindings
```cypher
MATCH (g)-[:OS_HasClusterRoleBinding]->(role:OS_ClusterRole)
WHERE g.objectid = 'SYSTEM:AUTHENTICATED'
AND NOT role.objectid IN [
    'SYSTEM:DISCOVERY', 'SYSTEM:BASIC-USER', 'SYSTEM:PUBLIC-INFO-VIEWER',
    'SYSTEM:OPENSHIFT:DISCOVERY', 'SYSTEM:OPENSHIFT:PUBLIC-INFO-VIEWER',
    'SYSTEM:SCOPE-IMPERSONATION'
]
RETURN role.name
```

### R20: Kubelet Proxy Access
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanProxyNode]->(target) RETURN DISTINCT n.name
```

### R21: Ephemeral Container Injection
```cypher
MATCH (n:OS_ClusterRole)-[e:OS_CanInjectEphemeral]->(target) RETURN DISTINCT n.name
```

## Attack Path Queries (BloodHound CE)

### Full RBAC chain: Subject -> CRB -> ClusterRole -> Permission
```cypher
MATCH p = (s)-[:OS_BoundVia]->(crb:OS_ClusterRoleBinding)-[:OS_GrantsRole]->(cr:OS_ClusterRole)-[:OS_WildcardVerb]->(c:OS_Cluster)
RETURN p LIMIT 10
```

### Service Account -> Pod -> Node
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_RunsOnNode]->(n:OS_Node)
RETURN p LIMIT 15
```

### Secret exposure: SA -> Pod -> Secret
```cypher
MATCH p = (sa:OS_ServiceAccount)<-[:OS_RunsAs]-(pod:OS_Pod)-[:OS_MountsSecret]->(sec:OS_Secret)
RETURN p LIMIT 15
```

### Shortest path: Lab SA to Cluster
```cypher
MATCH (sa:OS_ServiceAccount), (c:OS_Cluster)
WHERE sa.name STARTS WITH 'OSHOUND'
MATCH p = shortestPath((sa)-[*1..6]->(c))
RETURN p LIMIT 5
```

## Resource Details

| Rule | Action | Resources Created | Expected Detection |
|------|--------|-------------------|---------------------------|
| R01 | Verify | (built-in `cluster-admin`) | `OS_ClusterRole {name:'cluster-admin'}` flagged Tier Zero |
| R02 | Plant | SA `oshound-test-r02-clusteradmin-sa` + CRB -> `cluster-admin` | SA has `OS_HasClusterRoleBinding` edge to `cluster-admin` ClusterRole |
| R03 | Verify | (built-in `system:masters`) | `OS_Group {name:'system:masters'}` flagged Tier Zero |
| R04 | Skip | N/A (too dangerous to add users) | Any `OS_User` with `OS_MemberOfGroup` -> `system:masters` |
| R05 | Plant | CR `oshound-test-r05-escalate-bind` + CR `oshound-test-r05-update-crb` + SAs + CRBs | ClusterRoles detected via `OS_CanEscalate`/`OS_CanBind`/`OS_CanUpdate` |
| R06 | Verify | (built-in `privileged` SCC) | `OS_SCC {name:'privileged'}` flagged Tier Zero |
| R07 | Plant | CR `oshound-test-r07-use-privileged-scc` + SA + CRB | SA has `OS_CanUseSCC` edge to `privileged` SCC |
| R08 | Plant | CR `oshound-test-r08-wildcard-role` + SA + CRB | `OS_WildcardVerb` with wildcard resource + apiGroup |
| R09 | Plant | CR `oshound-test-r09-impersonation` + SA + CRB | `OS_CanImpersonate` on users/groups/serviceaccounts |
| R10 | Plant | CR `oshound-test-r10-secret-reader` + SA + CRB | `OS_CanGet`/`OS_CanList` on secrets cluster-wide |
| R11 | Plant | CR `oshound-test-r11-token-forger` + SA + CRB | `OS_CanCreateSAToken` edge |
| R12 | Plant | SA + CRB -> R07 SCC + Deployment with hostPID/hostNetwork | Pods with hostPID/hostNetwork on node |
| R13 | Plant | CR `oshound-test-r13-rbac-modifier` + SA + CRB | `OS_CanCreate`/`OS_CanUpdate`/`OS_CanPatch` on RBAC resources |
| R14 | Verify | (built-in OAuthClients) | `OS_OAuthClient` nodes |
| R15 | Plant | CR `oshound-test-r15-webhook-modifier` + SA + CRB | `OS_CanCreate`/`OS_CanUpdate`/`OS_CanPatch` on webhook configs |
| R16 | Plant | CR `oshound-test-r16-csr-approver` + SA + CRB | `OS_CanUpdate` on certificatesigningrequests/approval |
| R17 | Plant | SA + RoleBinding in `openshift-etcd` -> R10 secret-reader | SA mounts etcd TLS secrets |
| R18 | Plant | CR `oshound-test-r18-pod-creator` + SA + RB in `kube-system` | `OS_CanCreate` on pods cluster-wide |
| R19 | Plant | CRB binding `system:authenticated` -> R10 secret-reader | Non-default CRB to system:authenticated |
| R20 | Plant | CR `oshound-test-r20-kubelet-proxy` + SA + CRB | `OS_CanProxyNode` edge |
| R21 | Plant | CR `oshound-test-r21-ephemeral-injector` + SA + CRB | `OS_CanInjectEphemeral` edge |

## Cleanup Commands

```bash
# Full cleanup
oc delete clusterrolebinding -l oshound-lab=true
oc delete clusterrole -l oshound-lab=true
oc delete rolebinding -n kube-system -l oshound-lab=true
oc delete rolebinding -n openshift-etcd -l oshound-lab=true
oc delete namespace oshound-lab

# Or via the lab script
python lab/oshound_lab.py --local --cleanup
```
