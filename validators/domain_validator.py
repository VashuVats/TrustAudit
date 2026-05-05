"""
validators/domain_validator.py
Check domain and URL liveness via DNS + HTTP.
"""

import re
import socket
import requests
from typing import Tuple

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "TrustAudit-SecurityScanner/1.0"})
_cache = {}


def extract_domain(url: str) -> str:
    """Extract hostname from a URL."""
    match = re.search(r'https?://([a-zA-Z0-9._-]+)', url)
    if match:
        return match.group(1)
    # Bare domain
    if re.match(r'^[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}$', url):
        return url
    return None


def check_dns(domain: str) -> Tuple[bool, str]:
    """Check if domain resolves via DNS."""
    try:
        ip = socket.gethostbyname(domain)
        return True, ip
    except socket.gaierror:
        return False, "NXDOMAIN"


def check_url(url: str, timeout: int = 10) -> Tuple[str, str]:
    """
    Check if a URL is alive.
    Returns (status, detail)
    """
    if url in _cache:
        return _cache[url]

    domain = extract_domain(url)
    if not domain:
        result = ("UNKNOWN", "Cannot extract domain from URL")
        _cache[url] = result
        return result

    # Skip well-known always-active domains
    well_known = {
        'github.com', 'githubusercontent.com', 'npmjs.com', 'pypi.org',
        'registry.npmjs.org', 'golang.org', 'pkg.go.dev', 'docs.aws.amazon.com',
        'amazonaws.com', 'googleapis.com', 'google.com', 'microsoft.com',
        'azure.com', 'docker.com', 'hub.docker.com', 'registry.terraform.io',
        'huggingface.co', 'wandb.ai', 'mlflow.org'
    }
    for wk in well_known:
        if domain.endswith(wk):
            result = ("ACTIVE", f"Well-known domain ({wk}) — check specific path/resource instead")
            _cache[url] = result
            return result

    # DNS check first
    dns_ok, dns_detail = check_dns(domain)
    if not dns_ok:
        result = ("DEAD", f"DNS NXDOMAIN — domain '{domain}' does not resolve — POTENTIALLY CLAIMABLE")
        _cache[url] = result
        return result

    # HTTP check
    try:
        from rate_limiter import get_with_ratelimit
        resp = get_with_ratelimit(SESSION, url, timeout=timeout, allow_redirects=True)
        if resp is None:
            result = ("UNKNOWN", "Request failed after retries")
            _cache[url] = result
            return result
        if resp.status_code == 200:
            result = ("ACTIVE", f"URL returns 200 OK (DNS: {dns_detail})")
        elif resp.status_code in (301, 302, 307, 308):
            result = ("ACTIVE", f"URL redirects to {resp.headers.get('Location', '?')}")
        elif resp.status_code == 404:
            result = ("DEAD", f"HTTP 404 — resource not found (domain alive but path missing)")
        elif resp.status_code == 403:
            result = ("ACTIVE", f"HTTP 403 — domain alive, access denied")
        elif resp.status_code >= 500:
            result = ("UNKNOWN", f"HTTP {resp.status_code} — server error, domain alive")
        else:
            result = ("UNKNOWN", f"HTTP {resp.status_code}")
    except requests.exceptions.ConnectionError:
        result = ("DEAD", f"Connection refused — domain resolves but server unreachable")
    except requests.exceptions.Timeout:
        result = ("UNKNOWN", f"Timeout — domain resolves (DNS: {dns_detail})")
    except requests.RequestException as e:
        result = ("UNKNOWN", f"Request error: {str(e)[:80]}")

    _cache[url] = result
    return result


def check_domain_only(domain: str) -> Tuple[str, str]:
    """Check just the domain without a specific path."""
    return check_url(f"http://{domain}")
