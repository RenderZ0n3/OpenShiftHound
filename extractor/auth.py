"""
extractor/auth.py — OpenShift authentication.

Supports three methods:
  1. Bearer token (from `oc whoami -t` or ServiceAccount token)
  2. Kubeconfig file parsing
  3. OAuth flow (reused from auth_test.py)

Provides: access_token, api_url, verify_ssl
"""

import os
import sys
import warnings
from urllib.parse import urlparse, parse_qs

import requests

warnings.filterwarnings("ignore", message="Unverified HTTPS request")
try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    pass


class OpenShiftAuth:
    """Authenticate to an OpenShift cluster and provide a bearer token."""

    def __init__(self, config):
        """
        Args:
            config: dict with 'openshift' key containing:
                - api_url: K8s API server URL
                - token: (optional) bearer token
                - kubeconfig: (optional) path to kubeconfig
                - oauth_url: (optional) OAuth server URL
                - username: (optional) for OAuth
                - password: (optional) for OAuth
                - verify_ssl: (optional, default False)
                - proxy: (optional) HTTP proxy URL
        """
        if isinstance(config, dict):
            self.config = config.get("openshift", config)
        else:
            raise ValueError("config must be a dict")

        self.access_token = None
        self.api_url = self.config.get("api_url", "")
        self.verify_ssl = self.config.get("verify_ssl", False)
        self.proxies = None
        if self.config.get("proxy"):
            self.proxies = {"http": self.config["proxy"], "https": self.config["proxy"]}

    def authenticate(self):
        """Authenticate using the best available method."""
        # Method 1: Direct bearer token
        if self.config.get("token"):
            self.access_token = self.config["token"]
            print(f"[+] Using bearer token (first 20 chars): {self.access_token[:20]}...")
            self._validate_token()
            return self.access_token

        # Method 2: Kubeconfig
        if self.config.get("kubeconfig"):
            return self._auth_kubeconfig()

        # Method 3: OAuth flow
        if self.config.get("username") and self.config.get("password"):
            return self._auth_oauth()

        print("[-] No authentication method available. Provide token, kubeconfig, or username+password.")
        sys.exit(1)

    def _validate_token(self):
        """Verify the token works by calling /apis."""
        resp = requests.get(
            f"{self.api_url}/apis",
            headers={"Authorization": f"Bearer {self.access_token}"},
            verify=self.verify_ssl,
            timeout=10,
            proxies=self.proxies,
        )
        if resp.status_code == 200:
            print(f"[+] Token validated against {self.api_url}")
        else:
            print(f"[!] Token validation returned HTTP {resp.status_code} — proceeding anyway")

    def _auth_kubeconfig(self):
        """Parse kubeconfig and extract token/cert for current context."""
        try:
            import yaml
        except ImportError:
            print("[-] PyYAML required for kubeconfig auth. pip install pyyaml")
            sys.exit(1)

        kube_path = os.path.expanduser(self.config["kubeconfig"])
        with open(kube_path, "r", encoding="utf-8") as f:
            kube = yaml.safe_load(f)

        # Find current context
        current = kube.get("current-context")
        if not current:
            print("[-] No current-context in kubeconfig")
            sys.exit(1)

        ctx = next((c for c in kube.get("contexts", []) if c["name"] == current), None)
        if not ctx:
            print(f"[-] Context '{current}' not found in kubeconfig")
            sys.exit(1)

        cluster_name = ctx["context"]["cluster"]
        user_name = ctx["context"]["user"]

        # Extract cluster URL
        cluster = next((c for c in kube.get("clusters", []) if c["name"] == cluster_name), None)
        if cluster and not self.api_url:
            self.api_url = cluster["cluster"]["server"]

        # Extract user token
        user = next((u for u in kube.get("users", []) if u["name"] == user_name), None)
        if user:
            token = user.get("user", {}).get("token")
            if token:
                self.access_token = token
                print(f"[+] Loaded token from kubeconfig context '{current}'")
                self._validate_token()
                return self.access_token

        print(f"[-] No token found in kubeconfig user '{user_name}'")
        sys.exit(1)

    def _auth_oauth(self):
        """Authenticate via OpenShift OAuth challenging client."""
        oauth_url = self.config.get("oauth_url") or self.api_url
        username = self.config["username"]
        password = self.config["password"]

        parsed = urlparse(oauth_url)
        base = f"{parsed.scheme}://{parsed.hostname}"
        if parsed.port:
            base += f":{parsed.port}"

        # Discover authorize endpoint
        well_known = f"{base}/.well-known/oauth-authorization-server"
        authorize_url = None
        try:
            resp = requests.get(well_known, verify=self.verify_ssl, timeout=10, proxies=self.proxies)
            if resp.status_code == 200:
                authorize_url = resp.json().get("authorization_endpoint")
        except Exception:
            pass

        if not authorize_url:
            authorize_url = f"{base}/oauth/authorize"

        params = {"response_type": "token", "client_id": "openshift-challenging-client"}
        print(f"[*] OAuth: Authenticating as '{username}'...")

        for attempt in range(10):
            resp = requests.get(
                authorize_url, params=params,
                auth=(username, password),
                verify=self.verify_ssl, allow_redirects=False,
                timeout=15, proxies=self.proxies,
            )
            if resp.status_code in (301, 302):
                location = resp.headers.get("Location", "")
                if "access_token=" in location:
                    fragment = location.split("#")[-1] if "#" in location else location.split("?")[-1]
                    token_params = parse_qs(fragment)
                    token = token_params.get("access_token", [None])[0]
                    if token:
                        self.access_token = token
                        print(f"[+] OAuth authentication successful")
                        return self.access_token
                authorize_url = location
                params = None
                continue
            elif resp.status_code == 401:
                print("[-] OAuth: Invalid username or password")
                sys.exit(1)
            else:
                print(f"[-] OAuth: Unexpected HTTP {resp.status_code}")
                sys.exit(1)

        print("[-] OAuth: Too many redirects")
        sys.exit(1)
