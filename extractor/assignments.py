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

    def extract_configmaps_metadata(self):
        """Extract ConfigMap metadata only — key names, NEVER values."""
        print("[*] Extracting ConfigMaps (metadata only, all namespaces)...")
        items = self.client.list_resource("/api/v1/configmaps")
        # Strip data values, keep only key names
        for item in items:
            data = item.get("data", {}) or {}
            item["_data_keys"] = list(data.keys())
            item.pop("data", None)
            item.pop("binaryData", None)
        print(f"    [+] {len(items)} ConfigMaps (metadata only)")
        return items

    def extract_cronjobs(self):
        print("[*] Extracting CronJobs (all namespaces)...")
        items = self.client.list_resource("/apis/batch/v1/cronjobs")
        print(f"    [+] {len(items)} CronJobs")
        return items

    def extract_jobs(self):
        print("[*] Extracting Jobs (all namespaces)...")
        items = self.client.list_resource("/apis/batch/v1/jobs")
        print(f"    [+] {len(items)} Jobs")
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

    def extract_all(self):
        """Extract all assignment data. Returns a dict."""
        return {
            "users": self.extract_users(),
            "groups": self.extract_groups(),
            "identities": self.extract_identities(),
            "serviceaccounts": self.extract_serviceaccounts(),
            "pods": self.extract_pods(),
            "secrets": self.extract_secrets_metadata(),
            "configmaps": self.extract_configmaps_metadata(),
            "cronjobs": self.extract_cronjobs(),
            "jobs": self.extract_jobs(),
            "deployments": self.extract_deployments(),
            "daemonsets": self.extract_daemonsets(),
            "statefulsets": self.extract_statefulsets(),
        }
