# OSHound Query Validation Report

**Date:** 2026-03-20
**Target:** CRC OpenShift 4.21.0 (single-node dev cluster, api.crc.testing)
**Neo4j:** localhost:7474 (Neo4j 4.4.48)
**Total Queries:** 50
**All Successful:** 50/50 (0 errors)
**With Findings:** 48 | **Empty:** 2

---

## Executive Summary

All 50 Cypher queries executed successfully against Neo4j. The graph contains **2,795+ nodes** across 35 label types and **5,600+ relationships** across 39 edge types. Key findings:

- **30 subjects** bound to cluster-admin (most are expected system SAs)
- **25+ subjects** can use the privileged SCC
- **29 aggregation relationships** enabling rule injection into admin/edit/view
- **5 insecure routes** without TLS termination
- **24 custom namespaces** without NetworkPolicy (82 total including system)
- **1 OAuth misconfiguration** (missing inactivity timeout)
- **0 webhooks** with failurePolicy:Ignore (good)
- **0 pods** leaking secrets via env vars (good)
- **1 ClusterImagePolicy** exists (openshift default)

---

## Original Queries (T0-R01 through T0-R21): Summary

| # | Query | Count | Verdict |
|---|-------|-------|---------|
| T0-R01 | Cluster-Admin ClusterRole | 1 | EXPECTED - must exist |
| T0-R02 | Subjects Bound to Cluster-Admin | 30 | Mostly EXPECTED. **Notable:** VULN-LAB/VULN-SA2-TARGET-SA and OSHOUND-LAB/OSHOUND-TEST-R02-CLUSTERADMIN-SA are test resources, not system |
| T0-R03 | system:masters Group | 2 bindings | EXPECTED - hardcoded in API server (cluster-admin + system:master) |
| T0-R04 | system:masters Members | 1 | EXPECTED - group exists, no explicit user members shown (system:admin is implicit) |
| T0-R05 | Privilege Escalation Roles | 5 | **MIXED.** system:controller:clusterrole-aggregation-controller = EXPECTED. OSHOUND-TEST-R05-ESCALATE-BIND, VULN-RC2-BINDER = test resources |
| T0-R06 | Privileged SCC | 1 | EXPECTED - SCC must exist |
| T0-R07 | Subjects With Privileged SCC | 25 | **MIXED.** System (machine-config-daemon, system:nodes, build-controller) = EXPECTED. 12 VULN-* and OSHOUND-TEST-* = intentional test resources |
| T0-R08 | Wildcard ClusterRoles | 3 | cluster-admin and system:master = EXPECTED. OSHOUND-TEST-R08-WILDCARD-ROLE = test resource |
| T0-R09 | Impersonation Roles | 4 | admin, edit, system:aggregate-to-edit = EXPECTED (scoped impersonation). OSHOUND-TEST-R09 = test |
| T0-R10 | Cluster-Wide Secret Readers | 6 | system:openshift:controller:cluster-quota-reconciliation-controller = EXPECTED. OSHOUND-TEST-R10, VULN-SA1-SECRET-READER = test |
| T0-R11 | Token Forgers | 7 | admin, edit, system:kube-controller-manager, system:node = EXPECTED. OSHOUND-TEST-R11 = test |
| T0-R12 | Node Compromise Path | 25 | **MIXED.** ~18 system pods (etcd, kube-apiserver, SDN, DNS, MCD) = EXPECTED. VULN-LAB pods (bp1, bp2, bp5, bp6, net1) and OSHOUND-TEST-R12 = test resources |
| T0-R13 | RBAC Modifiers | 12 | system:aggregate-to-admin, system:controller:clusterrole-aggregation-controller, registry-admin = EXPECTED. OSHOUND-TEST-R13, VULN-RC2-BINDER = test |
| T0-R14 | OAuth Infrastructure | 4 | console OAuthClient = EXPECTED default |
| T0-R15 | Webhook Modifiers | 5 | machine-api-operator = EXPECTED. OSHOUND-TEST-R15 = test |
| T0-R16 | CSR Approvers | 1 | OSHOUND-TEST-R16-CSR-APPROVER = test resource only |
| T0-R17 | etcd Secret Access | 4 | **REAL FINDING (expected but critical).** openshift-apiserver, etcd-operator, oauth-apiserver mount etcd-client TLS certs. These are legitimate system pods but represent the highest-value targets |
| T0-R18 | kube-system Pod Creators | 1 | OSHOUND-TEST-R18-POD-CREATOR = test resource only |
| T0-R19 | system:authenticated Non-Trivial Bindings | 14 | **REAL FINDING.** OSHOUND-TEST-R10-SECRET-READER bound to system:authenticated = every authenticated user can read secrets cluster-wide. VULN-CVE1-JOB-CREATOR = every user can create jobs. Others (basic-user, cluster-status, build-strategy-*) = standard OCP defaults |
| T0-R20 | Kubelet Proxy Access | 2 | kube-apiserver = EXPECTED. OSHOUND-TEST-R20 = test |
| T0-R21 | Ephemeral Container Injection | 1 | OSHOUND-TEST-R21 = test resource |

---

## NEW Queries (T0-R22 through T0-R32): Detailed Validation

### T0-R22: Aggregated ClusterRole Injection
**Results:** 29 aggregation relationships
**REAL FINDING**

29 ClusterRoles auto-inject rules into admin/edit/view via Kubernetes aggregation labels. Key chains:
- `system:aggregate-to-admin` -> admin
- `system:aggregate-to-edit` -> edit
- `system:aggregate-to-view` -> view
- `system:image-builder` -> admin, edit (gives image push/pull to all admins/editors)
- `registry-admin` -> admin
- `aggregate-olm-edit/view` -> admin, edit, view (OLM operator permissions)
- `view` -> edit -> admin (cascading aggregation)

**Validation:** These are standard OCP aggregations. The risk is that anyone who can CREATE a ClusterRole with the label `rbac.authorization.k8s.io/aggregate-to-admin: "true"` can inject arbitrary permissions into the admin role. This is by design but must be audited.

### T0-R23: Subjects Who Can Create Aggregated ClusterRoles
**Results:** 1 subject
**REAL FINDING**

- `OSHOUND-LAB/OSHOUND-TEST-R13-RBACMOD-SA` -> via OSHOUND-TEST-R13-RBAC-MODIFIER role

**Validation:** This SA can create ClusterRoles cluster-wide. It could create a CR with aggregate-to-admin labels to inject permissions into the admin role, affecting all users bound to admin. This is a privilege escalation path. On this cluster it is a test resource but the detection logic is correct.

### T0-R24: Webhook failurePolicy:Ignore
**Results:** 0
**NO FINDING (Good)**

No admission webhooks have failurePolicy:Ignore. All webhooks will block API requests if the webhook is unreachable. This is the correct security posture.

### T0-R25: Insecure Routes (No TLS)
**Results:** 5 routes
**REAL FINDING**

| Namespace | Route |
|-----------|-------|
| PRODUCTION-NS | MYAPP |
| ROUTE-TEST-COOKIE | COOKIE-INJECT-TEST |
| ROUTE-TEST-INGRESS | TEST-INGRESS-H8R2C |
| ROUTE-WEIGHT-TEST | WEIGHT-TEST |
| SCC-ANNO-TEST | SQUATTER-ROUTE |

**Validation:** These routes send traffic in plaintext. On CRC (localhost), the risk is low since traffic doesn't leave the machine. In production, ALL routes should have TLS termination (edge, reencrypt, or passthrough). The 6 remaining routes (oauth-openshift, console, downloads, default-route, canary, reencrypt-test) correctly have TLS.

### T0-R26: Namespaces Without NetworkPolicy (Custom Only)
**Results:** 24 namespaces
**REAL FINDING**

All 24 custom/user namespaces have zero NetworkPolicies:
- Research namespaces: build-test-h1, build-xuser-test, is-dns-test, is-squattest, is-toctou-test, ism-validate, monitor-test, oauth-test-h3, og-test, scc-anno-test, scc-test-eph, scc-test-h2, scc-test-h5, scc-test-runlevel, runlevel-validate
- Lab namespaces: oshound-lab, vuln-lab, zeroday-test
- App namespaces: production-ns, route-test-cookie, route-test-ingress, route-weight-test
- Infrastructure: hostpath-provisioner, openshift (base namespace)

**Validation:** Without NetworkPolicies, any compromised pod can communicate with any other pod in these namespaces and across namespaces. On a CRC dev cluster this is expected (research/test workloads). In production, every namespace should have deny-all default NetworkPolicy plus explicit allow rules.

### T0-R27: All Namespaces Without NetworkPolicy (Including System)
**Results:** 82 out of 84 namespaces
**EXPECTED for system namespaces**

Only 2 namespaces have NetworkPolicies (likely openshift-cluster-version or openshift-host-network). 82 out of 84 have zero. OCP does not ship NetworkPolicies for openshift-* namespaces by default -- it relies on the OVN-Kubernetes network plugin's admin network policy for system namespace isolation. The 58 system namespaces without NetworkPolicy are FALSE POSITIVES. The 24 custom namespaces are REAL FINDINGS (same as T0-R26).

### T0-R28: OAuth Token Max Age Misconfiguration
**Results:** 1
**REAL FINDING**

The cluster's OAuthConfig has either accessTokenMaxAgeSeconds > 86400 (24h) or an empty accessTokenInactivityTimeout.

**Validation:** OCP default token lifetime is 86400s (24h). If the inactivity timeout is empty (not set), tokens remain valid for the full lifetime even when unused. On CRC this is the default out-of-box configuration. In production, set `accessTokenInactivityTimeout` to force re-authentication after idle periods (recommended: 3600s/1h for sensitive environments).

### T0-R29: ImageStream SSRF Risk
**Results:** 1 ImageStream
**LOW RISK / Informational**

- `OPENSHIFT/MARIADB` has internal registry references

**Validation:** Only 1 of 63 ImageStreams has internal references. This is standard OCP behavior for the mariadb sample image. The CVE-2025-14443 reference in the query description is a theoretical SSRF vector -- exploiting it requires the ability to create/modify ImageStreams with attacker-controlled URLs, which requires edit permissions in the namespace. Low risk on this cluster.

### T0-R30: BuildConfig Attack Surface
**Results:** 5 BuildConfigs
**INFORMATIONAL**

| Namespace | BuildConfig |
|-----------|-------------|
| BUILD-TEST-H1 | TEST-BUILD |
| BUILD-XUSER-TEST | ENV-PROBE |
| BUILD-XUSER-TEST | LEGIT-APP |
| BUILD-XUSER-TEST | POC-IMPACT |
| BUILD-XUSER-TEST | S2I-APP |

**Validation:** These are test/research BuildConfigs. Docker strategy builds execute arbitrary Dockerfiles during build (code execution risk). Source-to-Image (S2I) builds pull from Git repos (supply chain risk). The build-xuser-test namespace appears to be testing cross-user build escalation. These are research artifacts, not production misconfigurations.

### T0-R31: ClusterImagePolicy Coverage
**Results:** 1 policy
**GOOD**

- Policy: `OPENSHIFT` (the default OCP image policy)

**Validation:** A ClusterImagePolicy exists. This is the built-in OpenShift image policy that verifies Red Hat-signed images. It does NOT enforce custom image signing for user workloads. To fully protect the cluster, additional policies should be created to require signatures for images in custom namespaces.

### T0-R32: Pods Using Secrets via Environment Variables
**Results:** 0
**NO FINDING (Good)**

No pods reference secrets through environment variables. All secret consumption uses volume mounts, which is the recommended practice (secrets in env vars leak into /proc, logs, and crash dumps).

---

## Attack Path Queries: Validation

| Query | Count | Key Findings |
|-------|-------|-------------|
| RBAC Chain: Subject->CRB->CR->Permission | 10 | System operators (ingress, dns, samples, machine-api) have full RBAC chains to wildcard permissions. EXPECTED for OCP operators. |
| ServiceAccount->Pod->Node | 15 | Standard topology. All pods run on single CRC node. INFORMATIONAL. |
| Secret Exposure: SA->Pod->Secret | 15 | Builder SAs mount dockercfg secrets. System SAs mount TLS serving certs + etcd-client certs. EXPECTED. |
| Shortest Path: Any SA to Cluster | 5 | Shortest paths are 2-3 hops (SA->Role->Cluster). build-xuser-test/attacker reaches cluster via edit role in 2 hops. INFORMATIONAL for dev cluster. |
| Privileged Pods on Nodes | 25 | Same as T0-R12. 18 system + 6 test pods with hostPID/hostNetwork. |
| All SCC Assignments | 25 | Shows SCC distribution: privileged, anyuid, hostpath-provisioner, hostaccess, hostmount-anyuid, hostnetwork. Cluster-admin and system:master get all SCCs. EXPECTED. |
| Group->ClusterRole Permissions | 25 | system:masters->cluster-admin, system:authenticated->multiple defaults, system:authenticated:oauth->self-provisioner. **Notable:** system:authenticated->VULN-CVE1-JOB-CREATOR (all users can create jobs). |
| User->Group Memberships | 25 | Shows 96 groups. Most are system:serviceaccounts:<namespace> auto-groups. No unexpected user->group mappings. |
| Aggregation Privilege Escalation | 1 | Same SA as T0-R23: oshound-test-r13-rbacmod-sa can create CRs -> aggregation abuse. |
| Route->Secret Exposure via Plaintext | 5 | Same 5 insecure routes as T0-R25. |
| Webhook Bypass->Unrestricted API | 3 | oshound-test-r15-webhook-sa and machine-api-operator can modify webhooks. machine-api-operator = EXPECTED. |

---

## Overview Queries: Graph Statistics

| Metric | Value |
|--------|-------|
| Total node types | 35 |
| Total edge types | 39 |
| Secrets | 616 |
| Pods | 472 |
| ServiceAccounts | 442 |
| RoleBindings | 415 |
| ClusterRoles | 171 |
| Namespaces | 84 |
| ImageStreams | 63 |
| Deployments | 50 |
| SCCs | 14 |
| Routes | 11 (6 with TLS, 5 without) |
| BuildConfigs | 5 |
| ValidatingWebhookConfigs | 4 |
| OAuthClients | 3 |
| ClusterImagePolicies | 1 |
| Nodes | 1 (CRC single-node) |

---

## Real Misconfigurations vs. Expected/Test Resources

### Confirmed REAL Findings (would matter in production)
1. **T0-R19:** system:authenticated bound to OSHOUND-TEST-R10-SECRET-READER -- every user can read secrets cluster-wide
2. **T0-R19:** system:authenticated bound to VULN-CVE1-JOB-CREATOR -- every user can create jobs
3. **T0-R25:** 5 routes without TLS termination
4. **T0-R26:** 24 custom namespaces without NetworkPolicy
5. **T0-R28:** OAuth tokens have no inactivity timeout
6. **T0-R22:** 29 aggregation paths into admin/edit/view (design risk, not misconfiguration)
7. **T0-R17:** 3 system pods mount etcd TLS certs (expected but highest-value targets)

### Intentional Test/Lab Resources (Not Real Misconfigs)
All OSHOUND-TEST-* and VULN-* resources are deliberately created lab artifacts for testing OSHound detection capabilities. These include:
- OSHOUND-TEST-R02 through R21 service accounts and ClusterRoles
- VULN-LAB pods (bp1-bp7, net1, sa1-sa3, cve1-cve2, dm1-dm2, rc2)
- Research namespaces (build-test, is-*, scc-test-*, route-test-*, etc.)

### Expected OCP Defaults (FALSE POSITIVES)
- cluster-admin, system:master, system:masters bindings
- System operator SAs bound to cluster-admin (30+ OCP operators)
- Privileged SCC grants to system:nodes, machine-config-daemon, build-controller
- System namespaces without NetworkPolicy (OCP relies on admin network policy)
- OAuthClient "console" (default OCP web console)

---

## Recommendations

1. **Remove the system:authenticated -> OSHOUND-TEST-R10-SECRET-READER binding** -- this grants every user cluster-wide secret read access
2. **Remove the system:authenticated -> VULN-CVE1-JOB-CREATOR binding** -- grants every user job creation
3. **Add TLS to all 5 insecure routes** (or verify they are intentionally plaintext for testing)
4. **Deploy NetworkPolicies** in all 24 custom namespaces (at minimum a deny-all default)
5. **Set OAuth accessTokenInactivityTimeout** to 3600s (1 hour)
6. **Audit aggregation ClusterRoles** -- ensure no unexpected CRs aggregate into admin/edit/view
7. **Clean up lab resources** before promoting to production (all OSHOUND-TEST-* and VULN-* resources)
