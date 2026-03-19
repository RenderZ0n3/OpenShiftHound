"""
register_custom_nodes.py — Register OSHound custom node icons with BloodHound CE.

Usage:
    python register_custom_nodes.py --url http://localhost:8080 --username admin --password <password>
"""
import argparse
import json
import sys

import requests


def main():
    parser = argparse.ArgumentParser(description="Register OSHound custom node icons in BloodHound CE")
    parser.add_argument("--url", default="http://localhost:8080", help="BloodHound CE URL")
    parser.add_argument("--username", "-u", default="admin", help="BH CE username")
    parser.add_argument("--password", "-p", required=True, help="BH CE password")
    parser.add_argument("--config", default="bh-oshound-custom-nodes.json", help="Custom nodes JSON file")
    args = parser.parse_args()

    base_url = args.url.rstrip("/")
    session = requests.Session()
    session.verify = False

    # Authenticate
    print(f"[*] Authenticating to {base_url}...")
    r = session.post(f"{base_url}/api/v2/login", json={
        "login_method": "secret",
        "username": args.username,
        "secret": args.password,
    })
    if r.status_code != 200:
        print(f"[-] Login failed: {r.status_code} {r.text}")
        sys.exit(1)

    token = r.json().get("data", {}).get("session_token") or r.json().get("session_token")
    if not token:
        print(f"[-] No session token in response: {r.json()}")
        sys.exit(1)

    session.headers["Authorization"] = f"Bearer {token}"
    print("[+] Authenticated")

    # Load config
    with open(args.config) as f:
        config = json.load(f)

    custom_types = config.get("custom_types", {})
    print(f"[*] Registering {len(custom_types)} custom node types...")

    # Register all at once
    r = session.post(f"{base_url}/api/v2/custom-nodes", json=config)
    if r.status_code in (200, 201):
        print(f"[+] All {len(custom_types)} node types registered successfully")
    elif r.status_code == 409:
        # Some already exist — register one by one, updating existing
        print("[*] Some types already exist, updating individually...")
        for kind, icon_config in custom_types.items():
            payload = {"custom_types": {kind: icon_config}}
            r2 = session.post(f"{base_url}/api/v2/custom-nodes", json=payload)
            if r2.status_code in (200, 201):
                print(f"  [+] {kind} registered")
            elif r2.status_code == 409:
                # Update existing
                r3 = session.put(f"{base_url}/api/v2/custom-nodes/{kind}", json=icon_config)
                if r3.status_code in (200, 204):
                    print(f"  [+] {kind} updated")
                else:
                    print(f"  [-] {kind} update failed: {r3.status_code} {r3.text}")
            else:
                print(f"  [-] {kind} failed: {r2.status_code} {r2.text}")
    else:
        print(f"[-] Registration failed: {r.status_code} {r.text}")
        sys.exit(1)

    print("\n[+] Done! Refresh BloodHound CE to see the new icons.")


if __name__ == "__main__":
    main()
