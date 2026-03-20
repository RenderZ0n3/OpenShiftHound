"""Import OSHound saved queries into BloodHound CE."""

import argparse
import json
import sys
import requests

def main():
    parser = argparse.ArgumentParser(description="Import OSHound queries into BloodHound CE")
    parser.add_argument("--url", default="http://localhost:8080", help="BH CE URL (default: http://localhost:8080)")
    parser.add_argument("-u", "--username", default="admin", help="BH CE username (default: admin)")
    parser.add_argument("-p", "--password", required=True, help="BH CE password")
    parser.add_argument("-f", "--file", default="oshound_queries.json", help="Queries JSON file (default: oshound_queries.json)")
    args = parser.parse_args()

    # Login
    resp = requests.post(f"{args.url}/api/v2/login", json={
        "login_method": "secret",
        "secret": args.password,
        "username": args.username,
    })
    if resp.status_code != 200:
        print(f"[-] Login failed: {resp.status_code} {resp.text[:200]}")
        sys.exit(1)

    token = resp.json()["data"]["session_token"]
    headers = {"Authorization": f"Bearer {token}"}
    print(f"[+] Logged in as {args.username}")

    # Load queries
    with open(args.file) as f:
        queries = json.load(f)

    # Import each query
    imported = 0
    skipped = 0
    for q in queries:
        resp = requests.post(
            f"{args.url}/api/v2/saved-queries",
            json={"name": q["name"], "query": q["query"], "description": q.get("description", "")},
            headers=headers,
        )
        if resp.status_code in (200, 201):
            imported += 1
            print(f"  [+] {q['name']}")
        elif resp.status_code == 409:
            skipped += 1
            print(f"  [=] {q['name']} (already exists)")
        else:
            print(f"  [-] {q['name']}: {resp.status_code} {resp.text[:100]}")

    print(f"\n[+] Done: {imported} imported, {skipped} skipped (already exist)")

if __name__ == "__main__":
    main()
