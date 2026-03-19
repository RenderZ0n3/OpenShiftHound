"""
OSHound Red Team Lab — Plant & Cleanup RBAC Misconfigurations
Connects via WinRM to a Windows host running CRC/OpenShift, then uses `oc` CLI
to plant deliberate RBAC misconfigurations covering all 21 Tier Zero rules.

Usage:
    # Plant all misconfigurations
    python oshound_lab.py --vm-host 192.168.1.10 --vm-user admin --vm-pass P@ssw0rd \
        --oc-login-cmd "oc login -u kubeadmin -p XXXXX https://api.crc.testing:6443"

    # Plant locally (no WinRM — run oc directly)
    python oshound_lab.py --local --oc-login-cmd "oc login -u kubeadmin -p XXXXX https://api.crc.testing:6443"

    # Cleanup
    python oshound_lab.py --local --oc-login-cmd "..." --cleanup

    # Dry run (print YAML, don't apply)
    python oshound_lab.py --local --oc-login-cmd "..." --dry-run
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import time

try:
    import winrm
    HAS_WINRM = True
except ImportError:
    HAS_WINRM = False

# ──────────────────────────────────────────────────────────────
# Constants
# ──────────────────────────────────────────────────────────────
NAMESPACE = "oshound-lab"
LABEL_SELECTOR = "oshound-lab=true"       # for oc get -l
LABEL_YAML = 'oshound-lab: "true"'        # for YAML metadata.labels
NAME_PREFIX = "oshound-test"


# ──────────────────────────────────────────────────────────────
# Runner abstraction (WinRM vs local)
# ──────────────────────────────────────────────────────────────
class LocalRunner:
    """Runs commands locally via subprocess."""

    def run(self, cmd):
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
        return result.returncode, result.stdout.strip(), result.stderr.strip()

    def run_ps(self, script):
        return self.run(f'powershell -NoProfile -Command "{script}"')


class WinRMRunner:
    """Runs commands on a remote Windows host via WinRM."""

    def __init__(self, host, username, password, transport="ntlm"):
        if not HAS_WINRM:
            print("[-] pywinrm not installed. Install with: pip install pywinrm")
            sys.exit(1)
        self.session = winrm.Session(
            f"http://{host}:5985/wsman",
            auth=(username, password),
            transport=transport,
        )

    def run(self, cmd):
        result = self.session.run_cmd(cmd)
        return (
            result.status_code,
            result.std_out.decode("utf-8", errors="replace").strip(),
            result.std_err.decode("utf-8", errors="replace").strip(),
        )

    def run_ps(self, script):
        result = self.session.run_ps(script)
        return (
            result.status_code,
            result.std_out.decode("utf-8", errors="replace").strip(),
            result.std_err.decode("utf-8", errors="replace").strip(),
        )


class OcClient:
    """Wraps oc CLI commands via a Runner."""

    def __init__(self, runner, insecure=True):
        self.runner = runner
        self.insecure = insecure

    def oc(self, args):
        tls = " --insecure-skip-tls-verify" if self.insecure else ""
        cmd = f"oc {args}{tls}"
        code, out, err = self.runner.run(cmd)
        return code, out, err

    def login(self, login_cmd):
        tls = " --insecure-skip-tls-verify" if self.insecure else ""
        cmd = f"{login_cmd}{tls}"
        code, out, err = self.runner.run(cmd)
        if code != 0:
            print(f"[-] oc login failed: {err}")
            sys.exit(1)
        print(f"[+] Logged in: {out}")

    def apply_yaml(self, yaml_str, dry_run=False):
        """Write YAML to temp file, apply, cleanup."""
        if dry_run:
            print("--- DRY RUN ---")
            print(yaml_str)
            print("--- END ---")
            return 0, "dry-run", ""

        if isinstance(self.runner, LocalRunner):
            # Local mode: use Python tempfile directly
            fd, tmp_path = tempfile.mkstemp(suffix=".yaml", prefix="oshound_lab_")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(yaml_str)
                code, out, err = self.oc(f'apply -f "{tmp_path}"')
            finally:
                os.unlink(tmp_path)
        else:
            # WinRM mode: write via PowerShell, apply via cmd
            escaped = yaml_str.replace("'", "''")
            ps_script = f"Set-Content -Path $env:TEMP\\oshound_lab_temp.yaml -Value '{escaped}' -Encoding UTF8"
            self.runner.run_ps(ps_script)
            code, out, err = self.oc("apply -f %TEMP%\\oshound_lab_temp.yaml")
            self.runner.run_ps("Remove-Item $env:TEMP\\oshound_lab_temp.yaml -Force -ErrorAction SilentlyContinue")

        if code != 0:
            print(f"    [-] Apply failed: {err}")
        else:
            for line in out.splitlines():
                print(f"    [+] {line}")
        return code, out, err

    def check_prereqs(self):
        """Verify oc is available and we have cluster-admin."""
        code, out, err = self.runner.run("oc version")
        if code != 0:
            print(f"[-] oc not found or not working: {err}")
            sys.exit(1)
        print(f"[+] oc available")

        code, out, err = self.oc("whoami")
        if code != 0:
            print(f"[-] Not logged in: {err}")
            sys.exit(1)
        print(f"[+] Logged in as: {out}")

        # Check cluster-admin
        code, out, err = self.oc("auth can-i '*' '*' --all-namespaces")
        if "yes" not in out.lower():
            print(f"[!] WARNING: Current user may not have cluster-admin. Proceeding anyway.")
        else:
            print(f"[+] Cluster-admin confirmed")


# ──────────────────────────────────────────────────────────────
# YAML manifests for each rule
# ──────────────────────────────────────────────────────────────

def ns_yaml():
    """Create the oshound-lab namespace."""
    return textwrap.dedent(f"""\
        apiVersion: v1
        kind: Namespace
        metadata:
          name: {NAMESPACE}
          labels:
            {LABEL_YAML}
    """)


def sa_yaml(name):
    """Create a ServiceAccount in the lab namespace."""
    return textwrap.dedent(f"""\
        apiVersion: v1
        kind: ServiceAccount
        metadata:
          name: {name}
          namespace: {NAMESPACE}
          labels:
            {LABEL_YAML}
    """)


def clusterrole_yaml(name, rules):
    """Create a ClusterRole with given rules."""
    rules_str = ""
    for rule in rules:
        rules_str += "  - "
        parts = []
        for key in ["apiGroups", "resources", "verbs", "resourceNames"]:
            if key in rule:
                val = json.dumps(rule[key])
                parts.append(f"{key}: {val}")
        rules_str += "\n    ".join(parts) + "\n"

    return textwrap.dedent(f"""\
        apiVersion: rbac.authorization.k8s.io/v1
        kind: ClusterRole
        metadata:
          name: {name}
          labels:
            {LABEL_YAML}
        rules:
    """) + rules_str


def crb_yaml(name, role_name, subjects):
    """Create a ClusterRoleBinding."""
    subj_str = ""
    for s in subjects:
        subj_str += f"  - kind: {s['kind']}\n"
        subj_str += f"    name: {s['name']}\n"
        if "namespace" in s:
            subj_str += f"    namespace: {s['namespace']}\n"
        if s["kind"] == "ServiceAccount":
            subj_str += f"    apiGroup: \"\"\n"
        elif s["kind"] in ("User", "Group"):
            subj_str += f"    apiGroup: rbac.authorization.k8s.io\n"

    return textwrap.dedent(f"""\
        apiVersion: rbac.authorization.k8s.io/v1
        kind: ClusterRoleBinding
        metadata:
          name: {name}
          labels:
            {LABEL_YAML}
        roleRef:
          apiGroup: rbac.authorization.k8s.io
          kind: ClusterRole
          name: {role_name}
        subjects:
    """) + subj_str


def rb_yaml(name, namespace, role_kind, role_name, subjects):
    """Create a RoleBinding in a specific namespace."""
    subj_str = ""
    for s in subjects:
        subj_str += f"  - kind: {s['kind']}\n"
        subj_str += f"    name: {s['name']}\n"
        if "namespace" in s:
            subj_str += f"    namespace: {s['namespace']}\n"
        if s["kind"] == "ServiceAccount":
            subj_str += f"    apiGroup: \"\"\n"
        elif s["kind"] in ("User", "Group"):
            subj_str += f"    apiGroup: rbac.authorization.k8s.io\n"

    return textwrap.dedent(f"""\
        apiVersion: rbac.authorization.k8s.io/v1
        kind: RoleBinding
        metadata:
          name: {name}
          namespace: {namespace}
          labels:
            {LABEL_YAML}
        roleRef:
          apiGroup: rbac.authorization.k8s.io
          kind: {role_kind}
          name: {role_name}
        subjects:
    """) + subj_str


# ──────────────────────────────────────────────────────────────
# Rule planters
# ──────────────────────────────────────────────────────────────

def plant_r01(oc, dry_run):
    """Rule 1: Verify cluster-admin ClusterRole exists (built-in)."""
    print("\n[R01] Cluster-Admin ClusterRole — verify only")
    code, out, err = oc.oc("get clusterrole cluster-admin")
    if code == 0:
        print("    [+] cluster-admin ClusterRole exists (built-in)")
    else:
        print("    [-] cluster-admin not found — unusual cluster state")


def plant_r02(oc, dry_run):
    """Rule 2: Bind SA to cluster-admin."""
    print("\n[R02] Cluster-Admin Bound Subject")
    sa = sa_yaml(f"{NAME_PREFIX}-r02-clusteradmin-sa")
    crb = crb_yaml(
        f"{NAME_PREFIX}-r02-clusteradmin-crb",
        "cluster-admin",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r02-clusteradmin-sa", "namespace": NAMESPACE}],
    )
    oc.apply_yaml(sa, dry_run)
    oc.apply_yaml(crb, dry_run)


def plant_r03(oc, dry_run):
    """Rule 3: Verify system:masters group exists (built-in)."""
    print("\n[R03] System:Masters Group — verify only")
    code, out, err = oc.oc("get group system:masters")
    if code == 0:
        print("    [+] system:masters group exists")
    else:
        print("    [i] system:masters may not exist as a Group object (hardcoded in API server)")


def plant_r04(oc, dry_run):
    """Rule 4: system:masters members — SKIPPED (too dangerous)."""
    print("\n[R04] System:Masters Members — SKIPPED (adding users to system:masters is irrecoverable)")


def plant_r05(oc, dry_run):
    """Rule 5: Privilege Escalation Roles (escalate + bind + update CRBs)."""
    print("\n[R05] Privilege Escalation Roles")
    sa = sa_yaml(f"{NAME_PREFIX}-r05-privesc-sa")

    # ClusterRole with escalate and bind on roles/clusterroles
    cr_escalate = clusterrole_yaml(f"{NAME_PREFIX}-r05-escalate-bind", [
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "clusterroles"],
         "verbs": ["escalate", "bind"]},
    ])
    # ClusterRole with update on clusterrolebindings
    cr_update = clusterrole_yaml(f"{NAME_PREFIX}-r05-update-crb", [
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterrolebindings"],
         "verbs": ["update"]},
    ])

    crb1 = crb_yaml(
        f"{NAME_PREFIX}-r05-escalate-crb",
        f"{NAME_PREFIX}-r05-escalate-bind",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r05-privesc-sa", "namespace": NAMESPACE}],
    )
    crb2 = crb_yaml(
        f"{NAME_PREFIX}-r05-update-crb-binding",
        f"{NAME_PREFIX}-r05-update-crb",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r05-privesc-sa", "namespace": NAMESPACE}],
    )

    for y in [sa, cr_escalate, cr_update, crb1, crb2]:
        oc.apply_yaml(y, dry_run)


def plant_r06(oc, dry_run):
    """Rule 6: Verify privileged SCC exists (built-in)."""
    print("\n[R06] Privileged SCC — verify only")
    code, out, err = oc.oc("get scc privileged")
    if code == 0:
        print("    [+] privileged SCC exists (built-in)")
    else:
        print("    [-] privileged SCC not found — unusual")


def plant_r07(oc, dry_run):
    """Rule 7: SA with use verb on privileged SCC."""
    print("\n[R07] Subjects With Privileged SCC")
    sa = sa_yaml(f"{NAME_PREFIX}-r07-privscc-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r07-use-privileged-scc", [
        {"apiGroups": ["security.openshift.io"], "resources": ["securitycontextconstraints"],
         "verbs": ["use"], "resourceNames": ["privileged"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r07-privscc-crb",
        f"{NAME_PREFIX}-r07-use-privileged-scc",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r07-privscc-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r08(oc, dry_run):
    """Rule 8: Wildcard ClusterRole (* on *)."""
    print("\n[R08] Wildcard ClusterRole")
    sa = sa_yaml(f"{NAME_PREFIX}-r08-wildcard-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r08-wildcard-role", [
        {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r08-wildcard-crb",
        f"{NAME_PREFIX}-r08-wildcard-role",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r08-wildcard-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r09(oc, dry_run):
    """Rule 9: Impersonation roles."""
    print("\n[R09] Impersonation Roles")
    sa = sa_yaml(f"{NAME_PREFIX}-r09-impersonate-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r09-impersonation", [
        {"apiGroups": [""], "resources": ["users", "groups", "serviceaccounts"],
         "verbs": ["impersonate"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r09-impersonate-crb",
        f"{NAME_PREFIX}-r09-impersonation",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r09-impersonate-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r10(oc, dry_run):
    """Rule 10: Secret readers (cluster-wide)."""
    print("\n[R10] Secret Readers (Cluster-Wide)")
    sa = sa_yaml(f"{NAME_PREFIX}-r10-secretreader-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r10-secret-reader", [
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r10-secretreader-crb",
        f"{NAME_PREFIX}-r10-secret-reader",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r10-secretreader-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r11(oc, dry_run):
    """Rule 11: Token forgers (create serviceaccounts/token)."""
    print("\n[R11] Token Forgers")
    sa = sa_yaml(f"{NAME_PREFIX}-r11-tokenforger-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r11-token-forger", [
        {"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r11-tokenforger-crb",
        f"{NAME_PREFIX}-r11-token-forger",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r11-tokenforger-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r12(oc, dry_run):
    """Rule 12: Node compromise — privileged pod with hostPID/hostNetwork."""
    print("\n[R12] Node Compromise Path (privileged pod)")
    sa = sa_yaml(f"{NAME_PREFIX}-r12-nodecompromise-sa")

    # Reuse R07's ClusterRole for SCC access, but also create the SA binding
    crb = crb_yaml(
        f"{NAME_PREFIX}-r12-privscc-crb",
        f"{NAME_PREFIX}-r07-use-privileged-scc",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r12-nodecompromise-sa", "namespace": NAMESPACE}],
    )

    # Deploy a privileged pod
    pod_yaml = textwrap.dedent(f"""\
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: {NAME_PREFIX}-r12-privpod
          namespace: {NAMESPACE}
          labels:
            {LABEL_YAML}
        spec:
          replicas: 1
          selector:
            matchLabels:
              app: {NAME_PREFIX}-r12
          template:
            metadata:
              labels:
                app: {NAME_PREFIX}-r12
                {LABEL_YAML}
            spec:
              serviceAccountName: {NAME_PREFIX}-r12-nodecompromise-sa
              hostPID: true
              hostNetwork: true
              containers:
              - name: priv
                image: registry.access.redhat.com/ubi8/ubi-minimal:latest
                command: ["sleep", "infinity"]
                securityContext:
                  privileged: true
    """)

    for y in [sa, crb, pod_yaml]:
        oc.apply_yaml(y, dry_run)


def plant_r13(oc, dry_run):
    """Rule 13: RBAC modification (create/update CRBs and CRs)."""
    print("\n[R13] RBAC Modification (Cluster-Wide)")
    sa = sa_yaml(f"{NAME_PREFIX}-r13-rbacmod-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r13-rbac-modifier", [
        {"apiGroups": ["rbac.authorization.k8s.io"],
         "resources": ["clusterrolebindings", "clusterroles"],
         "verbs": ["create", "update", "patch"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r13-rbacmod-crb",
        f"{NAME_PREFIX}-r13-rbac-modifier",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r13-rbacmod-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r14(oc, dry_run):
    """Rule 14: OpenShift OAuth Infrastructure — verify only."""
    print("\n[R14] OpenShift OAuth Infrastructure — verify only")
    code, out, err = oc.oc("get oauthclient openshift-challenging-client")
    if code == 0:
        print("    [+] openshift-challenging-client exists")
    code, out, err = oc.oc("get oauthclient openshift-browser-client")
    if code == 0:
        print("    [+] openshift-browser-client exists")


def plant_r15(oc, dry_run):
    """Rule 15: Webhook modifiers."""
    print("\n[R15] Webhook Modifiers")
    sa = sa_yaml(f"{NAME_PREFIX}-r15-webhook-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r15-webhook-modifier", [
        {"apiGroups": ["admissionregistration.k8s.io"],
         "resources": ["mutatingwebhookconfigurations", "validatingwebhookconfigurations"],
         "verbs": ["create", "update", "patch"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r15-webhook-crb",
        f"{NAME_PREFIX}-r15-webhook-modifier",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r15-webhook-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r16(oc, dry_run):
    """Rule 16: CSR approvers."""
    print("\n[R16] CSR Approvers")
    sa = sa_yaml(f"{NAME_PREFIX}-r16-csr-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r16-csr-approver", [
        {"apiGroups": ["certificates.k8s.io"],
         "resources": ["certificatesigningrequests/approval"],
         "verbs": ["update"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r16-csr-crb",
        f"{NAME_PREFIX}-r16-csr-approver",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r16-csr-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r17(oc, dry_run, skip_dangerous=False):
    """Rule 17: etcd secret access — RoleBinding in openshift-etcd namespace."""
    print("\n[R17] etcd Secret Access")
    if skip_dangerous:
        print("    [i] Skipped (--skip-dangerous)")
        return

    sa = sa_yaml(f"{NAME_PREFIX}-r17-etcd-sa")
    # RoleBinding in openshift-etcd to let SA read secrets there
    rb = rb_yaml(
        f"{NAME_PREFIX}-r17-etcd-rb",
        "openshift-etcd",
        "ClusterRole",
        f"{NAME_PREFIX}-r10-secret-reader",  # reuse R10's secret-reader
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r17-etcd-sa", "namespace": NAMESPACE}],
    )
    oc.apply_yaml(sa, dry_run)
    code, out, err = oc.apply_yaml(rb, dry_run)
    if code != 0 and not dry_run:
        print("    [!] openshift-etcd namespace may not exist or may be locked down")


def plant_r18(oc, dry_run):
    """Rule 18: kube-system pod creators."""
    print("\n[R18] kube-system Pod Creators")
    sa = sa_yaml(f"{NAME_PREFIX}-r18-kubesys-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r18-pod-creator", [
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]},
    ])
    # RoleBinding in kube-system scoping the pod-creator role there
    rb = rb_yaml(
        f"{NAME_PREFIX}-r18-kubesys-rb",
        "kube-system",
        "ClusterRole",
        f"{NAME_PREFIX}-r18-pod-creator",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r18-kubesys-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, rb]:
        oc.apply_yaml(y, dry_run)


def plant_r19(oc, dry_run):
    """Rule 19: system:authenticated group binding to non-trivial role."""
    print("\n[R19] system:authenticated Group Binding")
    # Bind system:authenticated to R10's secret-reader (non-trivial role)
    crb = crb_yaml(
        f"{NAME_PREFIX}-r19-authenticated-crb",
        f"{NAME_PREFIX}-r10-secret-reader",
        [{"kind": "Group", "name": "system:authenticated"}],
    )
    oc.apply_yaml(crb, dry_run)


def plant_r20(oc, dry_run):
    """Rule 20: Kubelet proxy access."""
    print("\n[R20] Kubelet Proxy Access")
    sa = sa_yaml(f"{NAME_PREFIX}-r20-kubeletproxy-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r20-kubelet-proxy", [
        {"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get", "create"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r20-kubeletproxy-crb",
        f"{NAME_PREFIX}-r20-kubelet-proxy",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r20-kubeletproxy-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


def plant_r21(oc, dry_run):
    """Rule 21: Ephemeral container injection."""
    print("\n[R21] Ephemeral Container Injection")
    sa = sa_yaml(f"{NAME_PREFIX}-r21-ephemeral-sa")
    cr = clusterrole_yaml(f"{NAME_PREFIX}-r21-ephemeral-injector", [
        {"apiGroups": [""], "resources": ["pods/ephemeralcontainers"],
         "verbs": ["patch", "update"]},
    ])
    crb = crb_yaml(
        f"{NAME_PREFIX}-r21-ephemeral-crb",
        f"{NAME_PREFIX}-r21-ephemeral-injector",
        [{"kind": "ServiceAccount", "name": f"{NAME_PREFIX}-r21-ephemeral-sa", "namespace": NAMESPACE}],
    )
    for y in [sa, cr, crb]:
        oc.apply_yaml(y, dry_run)


# ──────────────────────────────────────────────────────────────
# Cleanup
# ──────────────────────────────────────────────────────────────

def cleanup(oc):
    """Remove all lab resources."""
    print("\n" + "=" * 60)
    print("CLEANUP — Removing all OSHound lab resources")
    print("=" * 60)

    # Cluster-scoped resources by label
    for rtype in ["clusterrolebinding", "clusterrole"]:
        print(f"\n[*] Deleting {rtype}s with label {LABEL_SELECTOR}...")
        code, out, err = oc.oc(f"delete {rtype} -l {LABEL_SELECTOR}")
        if code == 0:
            print(f"    [+] {out}")
        else:
            print(f"    [i] {err}")

    # RoleBindings in system namespaces
    for ns in ["kube-system", "openshift-etcd"]:
        print(f"\n[*] Deleting RoleBindings in {ns}...")
        code, out, err = oc.oc(f"delete rolebinding -n {ns} -l {LABEL_SELECTOR}")
        if code == 0:
            print(f"    [+] {out}")
        else:
            print(f"    [i] {err}")

    # Delete the namespace (cascades everything inside)
    print(f"\n[*] Deleting namespace {NAMESPACE}...")
    code, out, err = oc.oc(f"delete namespace {NAMESPACE} --wait=false")
    if code == 0:
        print(f"    [+] Namespace deletion initiated")
    else:
        print(f"    [i] {err}")

    print("\n[+] Cleanup complete")


# ──────────────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="OSHound Red Team Lab — Plant & Cleanup RBAC Misconfigurations",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Connection mode
    conn = parser.add_mutually_exclusive_group(required=True)
    conn.add_argument("--local", action="store_true",
                       help="Run oc commands locally (no WinRM)")
    conn.add_argument("--vm-host",
                       help="WinRM target host (IP or hostname)")

    # WinRM credentials
    parser.add_argument("--vm-user", help="WinRM username")
    parser.add_argument("--vm-pass", help="WinRM password")
    parser.add_argument("--vm-transport", default="ntlm",
                         choices=["ntlm", "basic", "kerberos"],
                         help="WinRM auth transport (default: ntlm)")

    # OC login
    parser.add_argument("--oc-login-cmd", required=True,
                         help='Full oc login command, e.g. "oc login -u kubeadmin -p XXXXX https://api.crc.testing:6443"')

    # Actions
    parser.add_argument("--cleanup", action="store_true",
                         help="Remove all lab resources instead of planting")
    parser.add_argument("--skip-dangerous", action="store_true",
                         help="Skip rules that modify system namespaces (R17)")
    parser.add_argument("--dry-run", action="store_true",
                         help="Print YAML but don't apply to cluster")
    parser.add_argument("--rules", nargs="+", type=int,
                         help="Only plant specific rules (e.g. --rules 2 5 8)")

    args = parser.parse_args()

    # Validate WinRM args
    if args.vm_host and (not args.vm_user or not args.vm_pass):
        parser.error("--vm-user and --vm-pass required when using --vm-host")

    # Setup runner
    if args.local:
        runner = LocalRunner()
        print("[*] Running in local mode (oc commands run directly)")
    else:
        runner = WinRMRunner(args.vm_host, args.vm_user, args.vm_pass, args.vm_transport)
        print(f"[*] Connected to {args.vm_host} via WinRM")

    oc = OcClient(runner)

    # Login and check prereqs
    oc.check_prereqs()
    oc.login(args.oc_login_cmd)

    if args.cleanup:
        cleanup(oc)
        return

    # Plant misconfigurations
    print("\n" + "=" * 60)
    print("PLANTING MISCONFIGURATIONS")
    print("=" * 60)

    # Create namespace first
    print("\n[*] Creating lab namespace...")
    oc.apply_yaml(ns_yaml(), args.dry_run)

    all_rules = {
        1: plant_r01, 2: plant_r02, 3: plant_r03, 4: plant_r04,
        5: plant_r05, 6: plant_r06, 7: plant_r07, 8: plant_r08,
        9: plant_r09, 10: plant_r10, 11: plant_r11, 12: plant_r12,
        13: plant_r13, 14: plant_r14, 15: plant_r15, 16: plant_r16,
        17: plant_r17, 18: plant_r18, 19: plant_r19, 20: plant_r20,
        21: plant_r21,
    }

    rules_to_run = args.rules if args.rules else sorted(all_rules.keys())

    for rule_num in rules_to_run:
        if rule_num not in all_rules:
            print(f"\n[!] Unknown rule: {rule_num}")
            continue
        func = all_rules[rule_num]
        if rule_num == 17:
            func(oc, args.dry_run, args.skip_dangerous)
        else:
            func(oc, args.dry_run)

    # Summary
    print("\n" + "=" * 60)
    print("PLANTING COMPLETE")
    print("=" * 60)
    print(f"  Namespace: {NAMESPACE}")
    print(f"  Label:     {LABEL_SELECTOR}")
    print(f"  Rules:     {len(rules_to_run)} attempted")
    print(f"\nVerify with:")
    print(f"  oc get clusterrole,clusterrolebinding -l {LABEL_SELECTOR}")
    print(f"  oc get sa -n {NAMESPACE}")
    print(f"\nCleanup with:")
    print(f"  python {sys.argv[0]} {'--local' if args.local else f'--vm-host {args.vm_host}'} "
          f"--oc-login-cmd \"...\" --cleanup")
    print("=" * 60)


if __name__ == "__main__":
    main()
