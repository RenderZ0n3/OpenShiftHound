"""
extractor/metadata.py — Extract cluster metadata (non-identity objects).

Pulls: ClusterRoles, Roles, SCCs, Namespaces, Nodes, OAuthClients,
       MutatingWebhookConfigs, ValidatingWebhookConfigs, CRDs.
"""


class MetadataExtractor:
    """Extract RBAC and infrastructure metadata from K8s/OpenShift APIs."""

    def __init__(self, client):
        self.client = client

    def extract_clusterroles(self):
        print("[*] Extracting ClusterRoles...")
        items = self.client.list_resource("/apis/rbac.authorization.k8s.io/v1/clusterroles")
        print(f"    [+] {len(items)} ClusterRoles")
        return items

    def extract_roles(self):
        print("[*] Extracting Roles (all namespaces)...")
        items = self.client.list_resource("/apis/rbac.authorization.k8s.io/v1/roles")
        print(f"    [+] {len(items)} Roles")
        return items

    def extract_clusterrolebindings(self):
        print("[*] Extracting ClusterRoleBindings...")
        items = self.client.list_resource("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings")
        print(f"    [+] {len(items)} ClusterRoleBindings")
        return items

    def extract_rolebindings(self):
        print("[*] Extracting RoleBindings (all namespaces)...")
        items = self.client.list_resource("/apis/rbac.authorization.k8s.io/v1/rolebindings")
        print(f"    [+] {len(items)} RoleBindings")
        return items

    def extract_sccs(self):
        print("[*] Extracting SecurityContextConstraints...")
        items = self.client.list_resource("/apis/security.openshift.io/v1/securitycontextconstraints")
        print(f"    [+] {len(items)} SCCs")
        return items

    def extract_namespaces(self):
        print("[*] Extracting Namespaces...")
        items = self.client.list_resource("/api/v1/namespaces")
        print(f"    [+] {len(items)} Namespaces")
        return items

    def extract_nodes(self):
        print("[*] Extracting Nodes...")
        items = self.client.list_resource("/api/v1/nodes")
        print(f"    [+] {len(items)} Nodes")
        return items

    def extract_oauthclients(self):
        print("[*] Extracting OAuthClients...")
        items = self.client.list_resource("/apis/oauth.openshift.io/v1/oauthclients")
        print(f"    [+] {len(items)} OAuthClients")
        return items

    def extract_mutating_webhooks(self):
        print("[*] Extracting MutatingWebhookConfigurations...")
        items = self.client.list_resource(
            "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations"
        )
        print(f"    [+] {len(items)} MutatingWebhookConfigs")
        return items

    def extract_validating_webhooks(self):
        print("[*] Extracting ValidatingWebhookConfigurations...")
        items = self.client.list_resource(
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations"
        )
        print(f"    [+] {len(items)} ValidatingWebhookConfigs")
        return items

    def extract_routes(self):
        print("[*] Extracting Routes (all namespaces)...")
        items = self.client.list_resource("/apis/route.openshift.io/v1/routes")
        print(f"    [+] {len(items)} Routes")
        return items

    def extract_services(self):
        print("[*] Extracting Services (all namespaces)...")
        items = self.client.list_resource("/api/v1/services")
        print(f"    [+] {len(items)} Services")
        return items

    def extract_imagestreams(self):
        print("[*] Extracting ImageStreams (all namespaces)...")
        items = self.client.list_resource("/apis/image.openshift.io/v1/imagestreams")
        print(f"    [+] {len(items)} ImageStreams")
        return items

    def extract_all(self):
        """Extract all metadata in one call. Returns a dict of resource lists."""
        return {
            "clusterroles": self.extract_clusterroles(),
            "roles": self.extract_roles(),
            "clusterrolebindings": self.extract_clusterrolebindings(),
            "rolebindings": self.extract_rolebindings(),
            "sccs": self.extract_sccs(),
            "namespaces": self.extract_namespaces(),
            "nodes": self.extract_nodes(),
            "oauthclients": self.extract_oauthclients(),
            "mutating_webhooks": self.extract_mutating_webhooks(),
            "validating_webhooks": self.extract_validating_webhooks(),
            "routes": self.extract_routes(),
            "services": self.extract_services(),
            "imagestreams": self.extract_imagestreams(),
        }
