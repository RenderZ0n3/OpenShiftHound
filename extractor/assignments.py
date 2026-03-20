"""
extractor/assignments.py — Extract identity and assignment data.

Pulls: Users, Groups, ServiceAccounts, Identities, Pods, Deployments, Secrets.
"""


class AssignmentExtractor:
    """Extract identity objects and workload assignments."""

    def __init__(self, client):
        self.client = client

    def extract_users(self):
        print("[*] Extracting OpenShift Users...")
        items = self.client.list_resource("/apis/user.openshift.io/v1/users")
        print(f"    [+] {len(items)} Users")
        return items

    def extract_groups(self):
        print("[*] Extracting OpenShift Groups...")
        items = self.client.list_resource("/apis/user.openshift.io/v1/groups")
        print(f"    [+] {len(items)} Groups")
        return items

    def extract_identities(self):
        print("[*] Extracting OpenShift Identities...")
        items = self.client.list_resource("/apis/user.openshift.io/v1/identities")
        print(f"    [+] {len(items)} Identities")
        return items

    def extract_serviceaccounts(self):
        print("[*] Extracting ServiceAccounts (all namespaces)...")
        items = self.client.list_resource("/api/v1/serviceaccounts")
        print(f"    [+] {len(items)} ServiceAccounts")
        return items

    def extract_pods(self):
        print("[*] Extracting Pods (all namespaces)...")
        items = self.client.list_resource("/api/v1/pods")
        print(f"    [+] {len(items)} Pods")
        return items

    def extract_secrets_metadata(self):
        """Extract secret metadata only — no secret data is collected."""
        print("[*] Extracting Secrets (metadata only, all namespaces)...")
        items = self.client.list_resource("/api/v1/secrets")
        # Strip data field for safety
        for item in items:
            item.pop("data", None)
            item.pop("stringData", None)
        print(f"    [+] {len(items)} Secrets (metadata only)")
        return items

    def extract_deployments(self):
        print("[*] Extracting Deployments (all namespaces)...")
        items = self.client.list_resource("/apis/apps/v1/deployments")
        print(f"    [+] {len(items)} Deployments")
        return items

    def extract_daemonsets(self):
        print("[*] Extracting DaemonSets (all namespaces)...")
        items = self.client.list_resource("/apis/apps/v1/daemonsets")
        print(f"    [+] {len(items)} DaemonSets")
        return items

    def extract_statefulsets(self):
        print("[*] Extracting StatefulSets (all namespaces)...")
        items = self.client.list_resource("/apis/apps/v1/statefulsets")
        print(f"    [+] {len(items)} StatefulSets")
        return items

    def extract_imagestreams(self):
        print("[*] Extracting ImageStreams (all namespaces)...")
        items = self.client.list_resource("/apis/image.openshift.io/v1/imagestreams")
        print(f"    [+] {len(items)} ImageStreams")
        return items

    def extract_all(self):
        """Extract all assignment data. Returns a dict."""
        return {
            "users": self.extract_users(),
            "groups": self.extract_groups(),
            "identities": self.extract_identities(),
            "serviceaccounts": self.extract_serviceaccounts(),
            "pods": self.extract_pods(),
            "secrets": self.extract_secrets_metadata(),
            "deployments": self.extract_deployments(),
            "daemonsets": self.extract_daemonsets(),
            "statefulsets": self.extract_statefulsets(),
            "imagestreams": self.extract_imagestreams(),
        }
