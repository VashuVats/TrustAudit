"""
validators/package_validator.py
Check package existence across all major registries.
"""

import re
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


# ─── npm ─────────────────────────────────────────────────────────────────────

def check_npm(package: str) -> Tuple[str, str]:
    """Check npm package existence."""
    # Strip version specifiers
    name = re.split(r'[@>=<!~^]', package)[0].strip()
    if not name or len(name) < 2:
        return "UNKNOWN", "Package name too short to check"

    # Skip obviously internal names
    if name.startswith('@') and '/' in name:
        scope = name.split('/')[0][1:]
        url = f"https://registry.npmjs.org/{name}"
    else:
        url = f"https://registry.npmjs.org/{name}"

    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Registry unreachable"
    if resp.status_code == 200:
        data = resp.json()
        latest = data.get('dist-tags', {}).get('latest', 'unknown')
        maintainers = data.get('maintainers', [])
        m_names = [m.get('name', '?') for m in maintainers[:3]]
        return "ACTIVE", f"Package exists (latest: {latest}, maintainers: {', '.join(m_names)})"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — npm package '{name}' does not exist on registry"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_npm_scope(scope: str) -> Tuple[str, str]:
    """Check if an npm scope/org exists."""
    clean = scope.lstrip('@').rstrip('/')
    url = f"https://www.npmjs.com/~{clean}"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Request failed"
    if resp.status_code == 200:
        return "ACTIVE", f"npm scope/user '{clean}' exists"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — npm scope/user '{clean}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── PyPI ─────────────────────────────────────────────────────────────────────

def check_pypi(package: str) -> Tuple[str, str]:
    """Check PyPI package existence."""
    name = re.split(r'[>=<!~^[\s]', package)[0].strip()
    if not name or len(name) < 2:
        return "UNKNOWN", "Package name too short"

    url = f"https://pypi.org/pypi/{name}/json"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "PyPI unreachable"
    if resp.status_code == 200:
        data = resp.json()
        info = data.get('info', {})
        version = info.get('version', 'unknown')
        author = info.get('author', 'unknown')
        return "ACTIVE", f"Package exists (version: {version}, author: {author})"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — PyPI package '{name}' does not exist"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── Go Modules ──────────────────────────────────────────────────────────────

def check_go_module(module_path: str) -> Tuple[str, str]:
    """Check Go module via proxy.golang.org."""
    # Clean up the module path
    clean = module_path.strip().rstrip('/')
    url = f"https://proxy.golang.org/{clean}/@latest"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Go proxy unreachable"
    if resp.status_code == 200:
        data = resp.json() if resp.headers.get('content-type', '').startswith('application') else {}
        version = data.get('Version', 'unknown')
        return "ACTIVE", f"Module exists on Go proxy (latest: {version})"
    if resp.status_code == 404:
        return "DEAD", f"POTENTIALLY CLAIMABLE — Go module '{clean}' not found on proxy"
    if resp.status_code == 410:
        return "DEAD", f"GONE (410) — module was retracted or deleted"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── Maven ────────────────────────────────────────────────────────────────────

def check_maven(group_id: str, artifact_id: str) -> Tuple[str, str]:
    """Check Maven Central for an artifact."""
    # Convert groupId dots to path
    group_path = group_id.replace('.', '/')
    url = f"https://search.maven.org/solrsearch/select?q=g:{group_id}+AND+a:{artifact_id}&rows=1&wt=json"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Maven Central unreachable"
    if resp.status_code == 200:
        data = resp.json()
        num_found = data.get('response', {}).get('numFound', 0)
        if num_found > 0:
            docs = data.get('response', {}).get('docs', [])
            latest = docs[0].get('latestVersion', 'unknown') if docs else 'unknown'
            return "ACTIVE", f"Artifact exists on Maven Central (latest: {latest})"
        return "DEAD", f"POTENTIALLY CLAIMABLE — '{group_id}:{artifact_id}' not on Maven Central"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── NuGet ────────────────────────────────────────────────────────────────────

def check_nuget(package: str) -> Tuple[str, str]:
    """Check NuGet package existence."""
    name = re.split(r'[>=<!\s]', package)[0].strip().strip('"\'')
    if not name:
        return "UNKNOWN", "Empty package name"
    url = f"https://api.nuget.org/v3/registration5-semver1/{name.lower()}/index.json"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "NuGet API unreachable"
    if resp.status_code == 200:
        return "ACTIVE", f"NuGet package '{name}' exists"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — NuGet package '{name}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── Cargo (crates.io) ────────────────────────────────────────────────────────

def check_cargo(crate: str) -> Tuple[str, str]:
    """Check crates.io for a Rust crate."""
    name = re.split(r'[\s="\'>=<]', crate)[0].strip()
    if not name or len(name) < 2:
        return "UNKNOWN", "Crate name too short"
    url = f"https://crates.io/api/v1/crates/{name}"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "crates.io unreachable"
    if resp.status_code == 200:
        data = resp.json()
        version = data.get('crate', {}).get('newest_version', 'unknown')
        return "ACTIVE", f"Crate exists on crates.io (newest: {version})"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — crate '{name}' not found on crates.io"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── RubyGems ─────────────────────────────────────────────────────────────────

def check_rubygems(gem: str) -> Tuple[str, str]:
    """Check RubyGems.org for a gem."""
    name = re.split(r'[>=<!\s,\'"]', gem)[0].strip()
    if not name:
        return "UNKNOWN", "Gem name empty"
    url = f"https://rubygems.org/api/v1/gems/{name}.json"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "RubyGems unreachable"
    if resp.status_code == 200:
        data = resp.json()
        version = data.get('version', 'unknown')
        return "ACTIVE", f"Gem exists (version: {version})"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — gem '{name}' not found on RubyGems"
    return "UNKNOWN", f"HTTP {resp.status_code}"


# ─── Packagist ────────────────────────────────────────────────────────────────

def check_packagist(package: str) -> Tuple[str, str]:
    """Check Packagist (PHP) for a package."""
    name = package.strip().strip('"\'')
    if '/' not in name:
        return "UNKNOWN", "Not a valid Packagist package (needs vendor/name)"
    url = f"https://packagist.org/packages/{name}.json"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Packagist unreachable"
    if resp.status_code == 200:
        return "ACTIVE", f"Package exists on Packagist"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — Packagist package '{name}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"
