"""
graph/security_context.py — Security context dictionaries for OSHound edges.

Each traversable/security-relevant edge type carries 5 properties:
  General, AbuseInfo, References, RemediationInfo, OPSEC

These are displayed in BloodHound CE's edge information panel.
"""

RBAC_BINDING_CONTEXT = {
    "OS_HasClusterRoleBinding": {
        "General": (
            "Subject is bound to a ClusterRole via a ClusterRoleBinding, granting the role's "
            "permissions cluster-wide across all namespaces. This is the most powerful binding "
            "type — it applies everywhere, including system namespaces."
        ),
        "AbuseInfo": (
            "An attacker who controls a subject with a ClusterRoleBinding to a powerful role "
            "(admin, edit, cluster-admin) has cluster-wide access. They can read secrets from "
            "any namespace, create pods with hostPath mounts, or escalate via service account "
            "token generation. The blast radius is the entire cluster."
        ),
        "References": (
            "MITRE ATT&CK: T1078.004 - Valid Accounts: Cloud Accounts | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#clusterrolebinding-example | "
            "MITRE: Container Orchestration - T1609"
        ),
        "RemediationInfo": (
            "Review all ClusterRoleBindings with: oc get clusterrolebindings -o wide. "
            "Replace cluster-wide bindings with namespace-scoped RoleBindings where possible. "
            "Remove ClusterRoleBindings to cluster-admin for non-essential accounts. "
            "Implement RBAC audit logging to detect new binding creation."
        ),
        "OPSEC": (
            "ClusterRoleBinding creation and modification is logged in the Kubernetes audit log "
            "at Metadata level minimum on OpenShift. Creating or modifying a CRB is highly "
            "visible. However, USING the permissions granted by the CRB generates normal API "
            "server logs that may blend in with legitimate traffic."
        ),
    },
    "OS_HasRoleBinding": {
        "General": (
            "Subject is bound to a Role via a namespace-scoped RoleBinding. Permissions are "
            "limited to the namespace where the RoleBinding exists."
        ),
        "AbuseInfo": (
            "An attacker with a RoleBinding to a powerful Role can operate within that namespace — "
            "reading secrets, creating pods, modifying deployments. While scoped, compromising "
            "a namespace with sensitive workloads (e.g., kube-system, openshift-etcd) can lead "
            "to full cluster compromise."
        ),
        "References": (
            "MITRE ATT&CK: T1078.004 - Valid Accounts: Cloud Accounts | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#rolebinding-example"
        ),
        "RemediationInfo": (
            "Audit RoleBindings per namespace: oc get rolebindings -n <ns> -o wide. "
            "Ensure no RoleBindings grant admin/edit in system namespaces to non-operator accounts."
        ),
        "OPSEC": (
            "RoleBinding creation is logged in the audit log. The namespace scope limits "
            "the blast radius but operations within that namespace appear as normal API calls."
        ),
    },
    "OS_HasRoleBindingToClusterRole": {
        "General": (
            "Subject is bound to a ClusterRole via a namespace-scoped RoleBinding. The ClusterRole's "
            "permissions are restricted to the RoleBinding's namespace. This is common for granting "
            "standard roles (admin, edit, view) at the namespace level."
        ),
        "AbuseInfo": (
            "The ClusterRole may have broad permissions, but the RoleBinding scopes them to one "
            "namespace. However, if the ClusterRole grants create on pods or secrets in that namespace, "
            "it can still be abused for lateral movement or secret exfiltration within the namespace."
        ),
        "References": (
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#rolebinding-example"
        ),
        "RemediationInfo": (
            "Review with: oc get rolebindings -A -o json | jq '.items[] | select(.roleRef.kind==\"ClusterRole\")'. "
            "Prefer namespace-scoped Roles over ClusterRoles for namespace-level access."
        ),
        "OPSEC": (
            "Same audit visibility as RoleBindings. The fact that it references a ClusterRole "
            "is visible in the audit event."
        ),
    },
}

PERMISSION_VERB_CONTEXT = {
    "OS_CanImpersonate": {
        "General": (
            "Grants the ability to impersonate other users, groups, or service accounts via "
            "the Impersonate-User, Impersonate-Group, or Impersonate-Extra-* HTTP headers. "
            "Any API request can be made as the impersonated identity without needing their credentials."
        ),
        "AbuseInfo": (
            "Critical privilege escalation vector. An attacker with impersonate rights on users "
            "can act as cluster-admin or any other user. Impersonating 'system:admin' gives full "
            "access since system:masters bypasses all RBAC. "
            "Example: curl -H 'Impersonate-User: system:admin' -H 'Authorization: Bearer <token>' ..."
        ),
        "References": (
            "MITRE ATT&CK: T1550.001 - Application Access Token | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/authentication/#user-impersonation"
        ),
        "RemediationInfo": (
            "Restrict impersonate to cluster-admin only. Audit with: "
            "oc get clusterroles -o json | jq '.items[] | select(.rules[]?.verbs[]? == \"impersonate\")'. "
            "Never grant impersonate to workload service accounts."
        ),
        "OPSEC": (
            "Impersonation IS logged in the audit log — both the original and impersonated identity "
            "appear. Downstream actions appear as the impersonated user, requiring correlation."
        ),
    },
    "OS_CanEscalate": {
        "General": (
            "Grants the ability to create or modify Roles/ClusterRoles with permissions exceeding "
            "the caller's own. Without this verb, users can only create roles with permissions they "
            "already hold. Note: escalate alone is insufficient — also needs create/update on roles."
        ),
        "AbuseInfo": (
            "Direct path to cluster-admin. An attacker with escalate + create on clusterroles can "
            "create a ClusterRole with '*' on '*' and bind it to themselves. Bypasses Kubernetes' "
            "built-in privilege escalation prevention entirely. Full cluster takeover in two API calls."
        ),
        "References": (
            "MITRE ATT&CK: T1548 - Abuse Elevation Control Mechanism | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping"
        ),
        "RemediationInfo": (
            "The escalate verb should only exist on cluster-admin. Audit with: "
            "oc get clusterroles -o json | jq '.items[] | select(.rules[]?.verbs[]? == \"escalate\")'."
        ),
        "OPSEC": (
            "Role creation is logged in the audit log but does not specifically flag escalate usage — "
            "it appears as a normal create/update on a Role or ClusterRole."
        ),
    },
    "OS_CanBind": {
        "General": (
            "Grants the ability to create RoleBindings/ClusterRoleBindings referencing a specific "
            "Role/ClusterRole, even without holding that role's permissions. The bind verb applies "
            "to the TARGET role resource, not to bindings. Still needs create on bindings separately."
        ),
        "AbuseInfo": (
            "Privilege escalation enabler. An attacker with bind on clusterroles (without resourceNames "
            "restriction) can create a CRB referencing cluster-admin and assign it to themselves. "
            "Combined with escalate, provides full cluster takeover."
        ),
        "References": (
            "MITRE ATT&CK: T1548 - Abuse Elevation Control Mechanism | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping"
        ),
        "RemediationInfo": (
            "Restrict bind verb to cluster-admin only. Bind without resourceNames is far more "
            "dangerous than bind on specific roles."
        ),
        "OPSEC": (
            "RoleBinding creation is logged in the audit log. The binding target is visible — "
            "this is a high-signal event that security monitoring should alert on."
        ),
    },
    "OS_CanCreate": {
        "General": (
            "Grants the ability to create new resources of the specified type. Security impact "
            "depends on which resource type can be created."
        ),
        "AbuseInfo": (
            "Impact varies by resource. Creating pods = code execution. Creating rolebindings = "
            "privilege escalation. Creating secrets = credential injection. Creating "
            "serviceaccounts = identity creation."
        ),
        "References": (
            "MITRE ATT&CK: T1610 - Deploy Container | T1609 - Container Administration Command | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
        ),
        "RemediationInfo": (
            "Apply least privilege. Review which resource types can be created and restrict "
            "to only those needed for the workload or operational role."
        ),
        "OPSEC": (
            "Resource creation is logged in the audit log with the full resource spec. "
            "Detail level depends on the audit policy."
        ),
    },
    "OS_CanUpdate": {
        "General": (
            "Grants the ability to modify existing resources. Allows changing spec, metadata, "
            "and status of the target resource type."
        ),
        "AbuseInfo": (
            "Updating deployments can inject malicious containers. Updating roles can add "
            "permissions. Updating configmaps can alter application behavior. Updating "
            "secrets can replace credentials."
        ),
        "References": (
            "MITRE ATT&CK: T1609 - Container Administration Command | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
        ),
        "RemediationInfo": "Apply least privilege. Restrict update to necessary resource types only.",
        "OPSEC": "Update operations are logged with the modified resource spec in the audit log.",
    },
    "OS_CanPatch": {
        "General": (
            "Grants the ability to partially modify resources via JSON or strategic merge patch. "
            "Functionally similar to update but allows surgical changes to specific fields."
        ),
        "AbuseInfo": (
            "Patching is often more stealthy than full updates — only changed fields appear in "
            "the audit log. Can be used to inject sidecars, modify labels for SCC matching, or "
            "add environment variables with secrets."
        ),
        "References": "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
        "RemediationInfo": "Same as update — apply least privilege on resource types.",
        "OPSEC": "Patch operations show only the patch body, not the full resource, in audit logs.",
    },
    "OS_CanDelete": {
        "General": "Grants the ability to delete individual resources of the specified type.",
        "AbuseInfo": (
            "Deleting pods causes service disruption. Deleting rolebindings removes access controls. "
            "Deleting secrets removes credentials. Deleting namespaces cascades all resources within."
        ),
        "References": "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
        "RemediationInfo": "Restrict delete permissions. Use RBAC to separate read and write access.",
        "OPSEC": "Deletion events are logged in the audit log and are highly visible.",
    },
    "OS_CanDeleteCollection": {
        "General": "Grants the ability to bulk delete all resources of a type in a namespace.",
        "AbuseInfo": (
            "Mass deletion can cause widespread service disruption. Deleting all secrets in a "
            "namespace removes all credentials simultaneously."
        ),
        "References": "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
        "RemediationInfo": "Avoid granting deletecollection — it is rarely needed for normal operations.",
        "OPSEC": "Bulk deletion generates one audit event but affects many resources.",
    },
    "OS_CanGet": {
        "General": "Grants read access to a specific resource by name.",
        "AbuseInfo": (
            "Reading secrets exposes credentials. Reading configmaps may reveal connection strings "
            "or API keys. Reading pods reveals running workloads and service account assignments."
        ),
        "References": "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
        "RemediationInfo": "Use namespace-scoped access. Avoid cluster-wide get on secrets.",
        "OPSEC": "Get operations are logged at Metadata level in the audit log.",
    },
    "OS_CanList": {
        "General": "Grants the ability to list all resources of a type, enabling enumeration.",
        "AbuseInfo": (
            "Listing secrets reveals all secret names and metadata. Listing pods shows all running "
            "workloads. Listing rolebindings reveals the full RBAC structure. Combined with get, "
            "allows full data exfiltration."
        ),
        "References": "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
        "RemediationInfo": "Restrict list permissions to necessary namespaces only.",
        "OPSEC": "List operations generate audit events and may return large datasets.",
    },
    "OS_CanWatch": {
        "General": (
            "Grants real-time streaming access to resource changes. Equivalent to list + "
            "continuous updates via watch API."
        ),
        "AbuseInfo": (
            "Watch on secrets provides real-time notification of new credentials. Watch on pods "
            "reveals deployment changes. Long-lived watch connections are efficient for persistent "
            "monitoring of cluster state."
        ),
        "References": "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
        "RemediationInfo": "Same as list — restrict to necessary resource types and namespaces.",
        "OPSEC": "Watch connections are logged when established but subsequent events are streamed.",
    },
    "OS_WildcardVerb": {
        "General": (
            "Grants ALL verbs (*) on a resource type. This is functionally equivalent to "
            "cluster-admin for the target resource. If both resource and apiGroup are wildcards, "
            "this grants full cluster-admin equivalent access."
        ),
        "AbuseInfo": (
            "Wildcard verbs on wildcard resources = cluster-admin. Even wildcard verbs on specific "
            "resources is dangerous: * on pods = create + exec + delete. * on secrets = full "
            "credential access. * on roles + rolebindings = full RBAC control."
        ),
        "References": (
            "MITRE ATT&CK: T1078.004 - Valid Accounts: Cloud Accounts | "
            "K8s Docs: https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
        ),
        "RemediationInfo": (
            "Eliminate wildcard verb grants outside of cluster-admin. Replace with explicit verbs. "
            "Audit with: oc get clusterroles -o json | jq '.items[] | select(.rules[]?.verbs[]? == \"*\")'."
        ),
        "OPSEC": (
            "Individual API calls using wildcard-granted permissions appear as normal operations — "
            "the wildcard itself is not visible in audit logs, only the specific action taken."
        ),
    },
}

SUBRESOURCE_CONTEXT = {
    "OS_CanExec": {
        "General": (
            "Grants the ability to exec into running containers — remote code execution within "
            "any matched pod. Equivalent to SSH access to the container."
        ),
        "AbuseInfo": (
            "Direct code execution. An attacker can exec into any pod they have access to, "
            "read service account tokens from /var/run/secrets, access mounted secrets, and "
            "pivot to other services on the pod network. If the pod runs with a privileged SCC, "
            "exec provides root access to the host node."
        ),
        "References": (
            "MITRE ATT&CK: T1609 - Container Administration Command | "
            "K8s Docs: https://kubernetes.io/docs/tasks/debug/debug-application/get-shell-running-container/"
        ),
        "RemediationInfo": (
            "Restrict pods/exec to break-glass accounts only. Use oc debug instead of direct exec. "
            "Monitor audit logs for exec events — they are high-signal indicators."
        ),
        "OPSEC": (
            "Exec events are logged in the audit log and generate a distinct API call "
            "(POST /api/v1/namespaces/{ns}/pods/{name}/exec). Highly visible to monitoring."
        ),
    },
    "OS_CanAttach": {
        "General": "Grants the ability to attach to a running container's primary process stdin/stdout.",
        "AbuseInfo": (
            "Functionally similar to exec for interactive processes. Allows intercepting I/O of "
            "running containers."
        ),
        "References": "MITRE ATT&CK: T1609 - Container Administration Command",
        "RemediationInfo": "Restrict like pods/exec. Rarely needed for normal operations.",
        "OPSEC": "Attach events are logged similarly to exec in the audit log.",
    },
    "OS_CanPortForward": {
        "General": (
            "Grants the ability to create network tunnels from the client to pod ports, bypassing "
            "Kubernetes Service/Route networking and NetworkPolicies."
        ),
        "AbuseInfo": (
            "Port-forward bypasses all network controls — NetworkPolicies, Routes, firewalls. "
            "An attacker can directly access databases, internal APIs, or admin interfaces that "
            "should not be exposed. This is a network-level bypass."
        ),
        "References": (
            "MITRE ATT&CK: T1572 - Protocol Tunneling | "
            "K8s Docs: https://kubernetes.io/docs/tasks/access-application-cluster/port-forward-access-application-cluster/"
        ),
        "RemediationInfo": "Restrict port-forward to developer/debug roles only. Monitor audit logs.",
        "OPSEC": "Port-forward establishment is logged but the tunneled traffic is not audited.",
    },
    "OS_CanReadLogs": {
        "General": "Grants the ability to read container stdout/stderr logs.",
        "AbuseInfo": (
            "Logs may contain secrets, API keys, database credentials, or internal URLs that "
            "applications accidentally log. Information disclosure vector."
        ),
        "References": "K8s Docs: https://kubernetes.io/docs/concepts/cluster-administration/logging/",
        "RemediationInfo": "Ensure applications do not log sensitive data. Restrict log access.",
        "OPSEC": "Log read operations are logged in the audit log at Metadata level.",
    },
    "OS_CanCreateSAToken": {
        "General": (
            "Grants the ability to create ServiceAccount tokens via the TokenRequest API. "
            "This allows generating short-lived or long-lived tokens for any service account "
            "the caller has access to."
        ),
        "AbuseInfo": (
            "Token forgery — an attacker can generate tokens for highly privileged service "
            "accounts and use those tokens to authenticate. Also, creating Secrets of type "
            "kubernetes.io/service-account-token produces non-expiring tokens (legacy path). "
            "Both paths allow persistent access and lateral movement."
        ),
        "References": (
            "MITRE ATT&CK: T1550.001 - Application Access Token | "
            "K8s Docs: https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-request-v1/"
        ),
        "RemediationInfo": (
            "Restrict serviceaccounts/token creation to controllers only. Audit token creation "
            "events. Prefer short-lived bound tokens over long-lived secret-based tokens."
        ),
        "OPSEC": "Token creation is logged in the audit log with the target SA visible.",
    },
    "OS_CanProxyNode": {
        "General": (
            "Grants direct access to the kubelet API on nodes, bypassing the API server's "
            "RBAC and audit trail entirely."
        ),
        "AbuseInfo": (
            "Direct kubelet access allows: running commands in any container on the node, "
            "reading pod logs, listing all pods, and accessing container filesystems. "
            "All actions bypass Kubernetes RBAC — the kubelet does not enforce RBAC. "
            "This is equivalent to root access on the node for container operations."
        ),
        "References": (
            "MITRE ATT&CK: T1609 - Container Administration Command | "
            "K8s Docs: https://kubernetes.io/docs/concepts/architecture/nodes/#node-to-control-plane"
        ),
        "RemediationInfo": (
            "Only kube-apiserver should have nodes/proxy access. Audit with: "
            "oc get clusterroles -o json | jq '.items[] | select(.rules[]? | "
            "select(.resources[]? == \"nodes/proxy\"))'. Remove from all non-system roles."
        ),
        "OPSEC": (
            "Kubelet proxy requests are logged at the API server level, but the proxied "
            "kubelet operations are NOT logged in the Kubernetes audit log. This is a "
            "significant audit gap."
        ),
    },
    "OS_CanInjectEphemeral": {
        "General": (
            "Grants the ability to inject ephemeral debug containers into running pods via "
            "patch/update on pods/ephemeralcontainers. Available in K8s 1.25+."
        ),
        "AbuseInfo": (
            "Functionally equivalent to pods/exec but may bypass exec-specific detection rules. "
            "Injected containers can share process namespaces with existing containers, "
            "access their filesystem, and read mounted secrets. This is a stealth execution vector."
        ),
        "References": (
            "MITRE ATT&CK: T1609 - Container Administration Command | "
            "K8s Docs: https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/#ephemeral-container"
        ),
        "RemediationInfo": (
            "Restrict pods/ephemeralcontainers to break-glass debug roles only. Monitor for "
            "ephemeral container creation events in the audit log."
        ),
        "OPSEC": (
            "Ephemeral container injection appears as a PATCH to the pod object. Many SIEM "
            "rules do not yet detect this — it is a relatively new feature and a detection gap."
        ),
    },
}

SCC_CONTEXT = {
    "OS_CanUseSCC": {
        "General": (
            "Subject is permitted to use this SecurityContextConstraint when creating pods. "
            "SCCs define what kernel-level capabilities, host resources, and security settings "
            "a pod is allowed to use. SCCs are the OpenShift equivalent of Pod Security Standards."
        ),
        "AbuseInfo": (
            "If the SCC allows privileged containers, hostPID, hostNetwork, or hostPath, "
            "an attacker who can create pods under this SCC can escape the container to the "
            "host node. Privileged SCC = full node compromise. "
            "Even without privileged: true, SYS_ADMIN capability enables cgroup escape. "
            "hostIPC: true enables shared memory access for process injection. "
            "Writable hostPath to / gives full node filesystem access."
        ),
        "References": (
            "MITRE ATT&CK: T1611 - Escape to Host | T1610 - Deploy Container | "
            "OpenShift Docs: https://docs.openshift.com/container-platform/latest/authentication/managing-security-context-constraints.html"
        ),
        "RemediationInfo": (
            "Use the most restrictive SCC possible (restricted-v2 is default). "
            "Audit SCC assignments with: oc get scc -o json | jq. "
            "Never assign privileged or anyuid SCC to workload service accounts."
        ),
        "OPSEC": (
            "SCC admission is not directly logged. The pod creation event shows the pod spec, "
            "and the SCC annotation (openshift.io/scc) on the pod reveals which SCC was used. "
            "Monitor for pods using privileged or anyuid SCCs."
        ),
    },
}

WORKLOAD_CONTEXT = {
    "OS_RunsAs": {
        "General": (
            "Pod or workload runs under this ServiceAccount's identity. All API calls from "
            "within the pod use the SA's token and permissions."
        ),
        "AbuseInfo": (
            "Compromising a pod gives access to the SA's token at "
            "/var/run/secrets/kubernetes.io/serviceaccount/token. If the SA has powerful "
            "permissions (e.g., cluster-admin CRB), the attacker inherits those permissions. "
            "This is the primary lateral movement vector in Kubernetes."
        ),
        "References": (
            "MITRE ATT&CK: T1528 - Steal Application Access Token | "
            "K8s Docs: https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"
        ),
        "RemediationInfo": (
            "Set automountServiceAccountToken: false on pods that don't need API access. "
            "Use dedicated SAs with minimal permissions instead of the default SA."
        ),
        "OPSEC": (
            "SA token usage from within pods appears as normal API server traffic. "
            "Unusual API calls from a pod's SA may indicate compromise."
        ),
    },
    "OS_MountsSecret": {
        "General": (
            "Pod mounts this Secret as a volume or environment variable. The secret's data "
            "is available inside the container."
        ),
        "AbuseInfo": (
            "Compromising the pod exposes the mounted secret's contents. Secrets may contain "
            "database passwords, API keys, TLS certificates, or service account tokens. "
            "etcd TLS certificates are particularly dangerous — they allow direct etcd access "
            "bypassing all RBAC."
        ),
        "References": (
            "MITRE ATT&CK: T1552.007 - Container API | "
            "K8s Docs: https://kubernetes.io/docs/concepts/configuration/secret/"
        ),
        "RemediationInfo": (
            "Mount only necessary secrets. Use CSI secret stores for dynamic secret injection. "
            "Rotate secrets regularly. Monitor for unexpected secret mounts."
        ),
        "OPSEC": (
            "Secret reads via mounted volumes are NOT logged in the audit log — they are "
            "filesystem reads inside the container. Only the initial pod creation (with the "
            "volume spec) is logged."
        ),
    },
}


MISCONFIGURATION_CONTEXT = {
    "OS_HasRoute": {
        "General": "Namespace exposes an OpenShift Route for external ingress.",
        "AbuseInfo": (
            "Routes without TLS serve traffic over plaintext HTTP, exposing credentials, "
            "session tokens, and data to eavesdropping. Routes with insecureEdgeTerminationPolicy: "
            "Allow serve HTTP alongside HTTPS, enabling downgrade attacks."
        ),
        "References": (
            "Red Hat: https://www.redhat.com/en/blog/encryption-secure-routes-openshift | "
            "CIS OpenShift Benchmark"
        ),
        "RemediationInfo": (
            "Configure TLS on all routes. Use insecureEdgeTerminationPolicy: Redirect. "
            "Prefer re-encrypt or passthrough termination for end-to-end encryption."
        ),
        "OPSEC": "Route creation is logged in the audit log.",
    },
    "OS_UsesSecretEnv": {
        "General": (
            "Pod references a Kubernetes Secret via environment variable (secretKeyRef/envFrom). "
            "CIS Benchmark 5.4.1 recommends volume mounts instead."
        ),
        "AbuseInfo": (
            "Secrets in env vars are exposed via /proc/PID/environ, application crash dumps, "
            "and error logs. Any RCE in the container immediately reveals all env var secrets. "
            "Volume-mounted secrets avoid most of these exposure vectors."
        ),
        "References": (
            "CIS Kubernetes Benchmark 5.4.1 | "
            "OWASP Kubernetes Security Cheat Sheet"
        ),
        "RemediationInfo": (
            "Migrate secret references from env vars to volume mounts. Use CSI secret stores "
            "for dynamic secret injection."
        ),
        "OPSEC": "Secret access via env vars is NOT logged — secrets are injected at pod creation.",
    },
    "OS_AggregatesTo": {
        "General": (
            "ClusterRole carries an aggregate label that causes its rules to be automatically "
            "merged into a built-in role (admin/edit/view) by the aggregation controller."
        ),
        "AbuseInfo": (
            "Creating a ClusterRole with aggregate-to-admin label injects arbitrary permissions "
            "into the admin role cluster-wide. All project admins inherit these permissions. "
            "The escalate verb check does NOT cover label-based aggregation. "
            "GKE GCP-2023-047 exploited this exact mechanism."
        ),
        "References": (
            "MITRE ATT&CK: T1548 | "
            "SentinelOne: Climbing The Ladder Part 2 | "
            "K8s PR #81199: Escalate verb for aggregation controller"
        ),
        "RemediationInfo": (
            "Audit ClusterRoles with aggregate labels: "
            "oc get clusterroles -l rbac.authorization.k8s.io/aggregate-to-admin=true. "
            "Restrict create/update on ClusterRoles to trusted operators."
        ),
        "OPSEC": "ClusterRole creation is logged but the aggregation effect is not separately audited.",
    },
    "OS_HasOAuthConfig": {
        "General": "Cluster-level OAuth configuration controlling token lifetimes and identity providers.",
        "AbuseInfo": (
            "Excessive token lifetimes (e.g. 365 days) and missing inactivity timeouts create "
            "large windows for stolen token reuse. NIST AC-2(5) and SC-10 require idle session "
            "termination."
        ),
        "References": (
            "ComplianceAsCode: oauth_inactivity_timeout | "
            "CIS OpenShift Benchmark | NIST 800-53 AC-2(5), SC-10"
        ),
        "RemediationInfo": (
            "Set accessTokenInactivityTimeout (minimum 300s). Reduce accessTokenMaxAgeSeconds "
            "to 86400 (24h) or less. Configure per-OAuthClient timeouts."
        ),
        "OPSEC": "OAuth config changes are logged in the audit log.",
    },
    "OS_HasBuildConfig": {
        "General": "Namespace contains an OpenShift BuildConfig definition.",
        "AbuseInfo": (
            "BuildConfigs using Docker strategy with Git source are attack surface for "
            "CVE-2024-7387 (path traversal via destinationDir) and CVE-2024-45496 "
            "(env injection via .gitconfig). Both are CVSS 9.1+ Critical."
        ),
        "References": (
            "CVE-2024-7387 (CVSS 9.1) | CVE-2024-45496 (CVSS 9.9) | "
            "RHSA-2024:6705"
        ),
        "RemediationInfo": (
            "Patch to OCP 4.17+. Restrict Docker build strategy. Audit BuildConfig "
            "source.secrets[].destinationDir for path traversal patterns."
        ),
        "OPSEC": "Build creation is logged in the audit log.",
    },
    "OS_HasImageStream": {
        "General": "Namespace contains an OpenShift ImageStream.",
        "AbuseInfo": (
            "ImageStreams can be used for SSRF (CVE-2025-14443) by pointing image references "
            "at internal IPs (127.0.0.1, 169.254.169.254, cluster services). The API server "
            "makes HTTP requests on the user's behalf without IP validation."
        ),
        "References": (
            "CVE-2025-14443 | "
            "https://github.com/tuxerrante/openshift-ssrf"
        ),
        "RemediationInfo": (
            "Configure allowedRegistriesForImport in image policy. Apply latest OpenShift patches."
        ),
        "OPSEC": "ImageStreamImport requests are logged in the audit log.",
    },
    "OS_HasImagePolicy": {
        "General": "Cluster enforces image signature verification via ClusterImagePolicy.",
        "AbuseInfo": (
            "Without ClusterImagePolicy covering all registries, unsigned and potentially "
            "tampered images can run in the cluster — supply chain attack vector."
        ),
        "References": (
            "NIST 800-190 | Red Hat Sigstore documentation"
        ),
        "RemediationInfo": (
            "Create ClusterImagePolicy objects covering all allowed registries. "
            "Use cosign/sigstore for image signing."
        ),
        "OPSEC": "Image policy violations are logged by the admission controller.",
    },
}


def get_edge_context(edge_kind):
    """Return the security context dict for an edge kind, or None."""
    for ctx_dict in (RBAC_BINDING_CONTEXT, PERMISSION_VERB_CONTEXT,
                     SUBRESOURCE_CONTEXT, SCC_CONTEXT, WORKLOAD_CONTEXT,
                     MISCONFIGURATION_CONTEXT):
        if edge_kind in ctx_dict:
            return ctx_dict[edge_kind]
    return None
