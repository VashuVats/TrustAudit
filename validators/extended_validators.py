"""
validators/extended_validators.py
Validators for CocoaPods, Helm, Ansible Galaxy, pub.dev, Gradle Plugin Portal.
"""

import requests
from typing import Tuple

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "TrustAudit-SecurityScanner/1.0"})
_cache = {}


def _get(url: str) -> requests.Response:
    if url not in _cache:
        try:
            from rate_limiter import get_with_ratelimit
            _cache[url] = get_with_ratelimit(SESSION, url, timeout=10)
        except requests.RequestException:
            _cache[url] = None
    return _cache[url]


# ─── CocoaPods ────────────────────────────────────────────────────────────────

def check_cocoapods(pod_name: str) -> Tuple[str, str]:
    """Check CocoaPods trunk for a pod."""
    name = pod_name.strip().strip("'\"")
    if not name or len(name) < 2:
        return "UNKNOWN", "Pod name too short"
    url = f"https://trunk.cocoapods.org/api/v1/pods/{name}"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "CocoaPods trunk unreachable"
    if resp.status_code == 200:
        data = resp.json()
        ver = data.get("versions", [{}])[-1].get("name", "unknown") if data.get("versions") else "unknown"
        return "ACTIVE", f"Pod '{name}' exists (latest: {ver})"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — CocoaPods pod '{name}' not found on trunk"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── Helm ─────────────────────────────────────────────────────────────────────

def check_helm_repo(repo_url: str) -> Tuple[str, str]:
    """Check if a Helm chart repository is alive."""
    from validators.domain_validator import check_url
    url = repo_url.rstrip("/")
    # Check index.yaml which every valid Helm repo must have
    index_url = f"{url}/index.yaml"
    resp = _get(index_url)
    if resp is None:
        return "UNKNOWN", "Helm repo unreachable"
    if resp.status_code == 200:
        return "ACTIVE", f"Helm repo alive and index.yaml accessible"
    if resp.status_code == 404:
        # Fallback: check if base URL is alive
        return check_url(repo_url)
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_helm_oci(oci_ref: str) -> Tuple[str, str]:
    """Check OCI-based Helm chart reference (oci://registry/chart)."""
    # Strip oci:// prefix and check as container image
    ref = oci_ref.replace("oci://", "")
    from validators.docker_validator import check_docker_image
    return check_docker_image(ref)


# ─── Ansible Galaxy ───────────────────────────────────────────────────────────

def check_ansible_galaxy_role(role_ref: str) -> Tuple[str, str]:
    """
    Check Ansible Galaxy role. Formats:
      namespace.role_name
      username.role_name
    """
    ref = role_ref.strip().strip("'\"")
    parts = ref.replace("-", ".").split(".")
    if len(parts) < 2:
        return "UNKNOWN", "Cannot parse Galaxy role reference"

    namespace = parts[0]
    name = ".".join(parts[1:])

    url = f"https://galaxy.ansible.com/api/v1/roles/?namespace={namespace}&name={name}"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Ansible Galaxy API unreachable"
    if resp.status_code == 200:
        data = resp.json()
        count = data.get("count", 0)
        if count > 0:
            return "ACTIVE", f"Galaxy role '{ref}' exists ({count} result(s))"
        # Check if namespace exists
        ns_url = f"https://galaxy.ansible.com/api/v1/namespaces/?name={namespace}"
        ns_resp = _get(ns_url)
        if ns_resp and ns_resp.status_code == 200:
            ns_data = ns_resp.json()
            if ns_data.get("count", 0) == 0:
                return "DEAD", f"CLAIMABLE — Galaxy namespace '{namespace}' does not exist"
        return "DEAD", f"CLAIMABLE — Galaxy role '{ref}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_ansible_galaxy_collection(collection_ref: str) -> Tuple[str, str]:
    """Check Ansible Galaxy collection. Format: namespace.collection"""
    ref = collection_ref.strip().strip("'\"")
    parts = ref.split(".")
    if len(parts) < 2:
        return "UNKNOWN", "Cannot parse collection reference"
    namespace, name = parts[0], parts[1]
    url = f"https://galaxy.ansible.com/api/v3/collections/{namespace}/{name}/"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Galaxy API unreachable"
    if resp.status_code == 200:
        return "ACTIVE", f"Collection '{namespace}.{name}' exists on Galaxy"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — Galaxy collection '{namespace}.{name}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── pub.dev ──────────────────────────────────────────────────────────────────

def check_pub_dev(package: str) -> Tuple[str, str]:
    """Check pub.dev for a Dart/Flutter package."""
    name = package.strip().strip("'\"")
    if not name:
        return "UNKNOWN", "Empty package name"
    url = f"https://pub.dev/api/packages/{name}"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "pub.dev unreachable"
    if resp.status_code == 200:
        data = resp.json()
        ver = data.get("latest", {}).get("version", "unknown")
        return "ACTIVE", f"pub.dev package '{name}' exists (latest: {ver})"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — pub.dev package '{name}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── Gradle Plugin Portal ─────────────────────────────────────────────────────

def check_gradle_plugin(plugin_id: str) -> Tuple[str, str]:
    """Check Gradle Plugin Portal for a plugin."""
    pid = plugin_id.strip().strip("'\"")
    if not pid or len(pid) < 3:
        return "UNKNOWN", "Plugin ID too short"
    # Convert plugin ID to Maven coordinates: com.example.plugin -> com/example/plugin
    path = pid.replace(".", "/")
    url = f"https://plugins.gradle.org/m2/{path}/{pid}.gradle.plugin/maven-metadata.xml"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Gradle Plugin Portal unreachable"
    if resp.status_code == 200:
        return "ACTIVE", f"Gradle plugin '{pid}' exists on Plugin Portal"
    if resp.status_code == 404:
        return "DEAD", f"POTENTIALLY CLAIMABLE — Gradle plugin '{pid}' not found on Plugin Portal"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── OAuth / SAML / OIDC domain checks ───────────────────────────────────────

def check_auth_endpoint(url: str) -> Tuple[str, str]:
    """
    Check OAuth redirect URI / SAML metadata / OIDC discovery URL.
    We only check the domain — actual token interception requires domain registration.
    """
    from validators.domain_validator import extract_domain, check_domain_only
    domain = extract_domain(url)
    if not domain:
        return "UNKNOWN", "Cannot extract domain from auth endpoint"

    # Well-known auth providers — never flag these
    safe_auth_domains = {
        "accounts.google.com", "login.microsoftonline.com",
        "auth.microsoft.com", "login.live.com",
        "github.com", "gitlab.com",
        "auth0.com", "okta.com", "onelogin.com",
        "ping.fm", "pingone.com",
        "cognito-idp.amazonaws.com",
        "appleid.apple.com",
        "facebook.com", "twitter.com", "linkedin.com",
    }
    for safe in safe_auth_domains:
        if domain.endswith(safe):
            return "ACTIVE", f"Well-known auth provider ({safe}) — always active"

    return check_domain_only(domain)


# ─── Electron update server ───────────────────────────────────────────────────

def check_electron_update(url: str) -> Tuple[str, str]:
    """Check if Electron auto-update server URL is alive."""
    from validators.domain_validator import check_url
    status, detail = check_url(url)
    if status == "DEAD":
        return "DEAD", f"CLAIMABLE — Electron update server URL is dead: {detail}. Attacker can serve malicious binaries to all app users"
    return status, detail
