"""
extractor/client.py — Kubernetes REST API client with continue-token pagination.

Provides paginated list operations against K8s/OpenShift APIs.
Gracefully handles 403 (permission denied) by returning empty results.
"""

import requests
from urllib.parse import urlparse


class K8sClient:
    """REST client for Kubernetes/OpenShift APIs."""

    def __init__(self, auth):
        """
        Args:
            auth: OpenShiftAuth instance with access_token, api_url, verify_ssl, proxies
        """
        self.auth = auth
        self.base_url = auth.api_url.rstrip("/")
        self.verify_ssl = auth.verify_ssl
        self.proxies = auth.proxies
        self.page_size = 500

    def _headers(self):
        return {"Authorization": f"Bearer {self.auth.access_token}"}

    def get(self, path, params=None):
        """Single GET request. Returns parsed JSON or None on error."""
        url = f"{self.base_url}{path}"
        try:
            resp = requests.get(
                url, headers=self._headers(), params=params,
                verify=self.verify_ssl, timeout=30, proxies=self.proxies,
            )
        except requests.exceptions.ConnectionError as e:
            print(f"    [-] Connection error: {path} — {e}")
            return None

        if resp.status_code == 200:
            return resp.json()
        elif resp.status_code == 403:
            print(f"    [!] 403 Forbidden: {path} — skipping")
            return None
        elif resp.status_code == 404:
            print(f"    [!] 404 Not Found: {path} — API may not exist on this cluster")
            return None
        else:
            print(f"    [-] HTTP {resp.status_code}: {path}")
            return None

    def list_resource(self, path):
        """
        Paginated list of a K8s resource.
        Uses continue-token pagination.
        Returns: list of items (dicts), or empty list on error.
        """
        all_items = []
        params = {"limit": self.page_size}

        while True:
            data = self.get(path, params=params)
            if data is None:
                return all_items

            items = data.get("items", [])
            all_items.extend(items)

            continue_token = data.get("metadata", {}).get("continue")
            if not continue_token:
                break

            params = {"limit": self.page_size, "continue": continue_token}

        return all_items

    def post(self, path, body):
        """POST request (for SelfSubjectAccessReview etc.)."""
        url = f"{self.base_url}{path}"
        try:
            resp = requests.post(
                url, headers=self._headers(), json=body,
                verify=self.verify_ssl, timeout=15, proxies=self.proxies,
            )
            if resp.status_code in (200, 201):
                return resp.json()
            return None
        except Exception:
            return None
