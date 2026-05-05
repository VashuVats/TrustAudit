"""
validators/docker_validator.py
Check Docker Hub and GHCR image existence.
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


def parse_image_ref(image_ref: str) -> Tuple[str, str, str, str]:
    """
    Parse a Docker image reference.
    Returns (registry, namespace, name, tag)
    Examples:
      ubuntu:22.04          → (dockerhub, library, ubuntu, 22.04)
      org/app:latest        → (dockerhub, org, app, latest)
      ghcr.io/org/app:v1    → (ghcr, org, app, v1)
    """
    image_ref = image_ref.strip()

    # Determine registry
    if image_ref.startswith('ghcr.io/'):
        registry = 'ghcr'
        rest = image_ref[len('ghcr.io/'):]
    elif image_ref.startswith('registry.hub.docker.com/'):
        registry = 'dockerhub'
        rest = image_ref[len('registry.hub.docker.com/'):]
    elif '.' in image_ref.split('/')[0] or ':' in image_ref.split('/')[0]:
        # Custom registry — skip
        return 'custom', '', '', ''
    else:
        registry = 'dockerhub'
        rest = image_ref

    # Split tag
    if ':' in rest:
        image_part, tag = rest.rsplit(':', 1)
    else:
        image_part, tag = rest, 'latest'

    # Split namespace/name
    parts = image_part.split('/')
    if len(parts) == 1:
        namespace, name = 'library', parts[0]
    elif len(parts) == 2:
        namespace, name = parts[0], parts[1]
    else:
        namespace, name = parts[0], '/'.join(parts[1:])

    return registry, namespace, name, tag


def check_dockerhub_image(namespace: str, name: str, tag: str = 'latest') -> Tuple[str, str]:
    """Check Docker Hub for an image."""
    if namespace == 'library':
        url = f"https://hub.docker.com/v2/repositories/library/{name}/"
    else:
        url = f"https://hub.docker.com/v2/repositories/{namespace}/{name}/"

    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Docker Hub unreachable"
    if resp.status_code == 200:
        data = resp.json()
        pulls = data.get('pull_count', 0)
        updated = data.get('last_updated', 'unknown')
        return "ACTIVE", f"Image exists (pulls: {pulls:,}, updated: {updated})"
    if resp.status_code == 404:
        # Check if namespace exists
        ns_url = f"https://hub.docker.com/v2/orgs/{namespace}/"
        ns_resp = _get(ns_url)
        if ns_resp and ns_resp.status_code == 404:
            user_url = f"https://hub.docker.com/v2/users/{namespace}/"
            user_resp = _get(user_url)
            if user_resp and user_resp.status_code == 404:
                return "DEAD", f"CLAIMABLE — Docker Hub namespace '{namespace}' does not exist"
        return "DEAD", f"CLAIMABLE — Image '{namespace}/{name}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_ghcr_image(namespace: str, name: str) -> Tuple[str, str]:
    """Check GitHub Container Registry."""
    # GHCR uses GitHub API to check packages
    url = f"https://ghcr.io/v2/{namespace}/{name}/tags/list"
    try:
        resp = SESSION.get(url, timeout=10)
        if resp.status_code == 200:
            return "ACTIVE", f"GHCR image '{namespace}/{name}' exists"
        if resp.status_code == 401:
            # Auth required — means namespace exists
            return "ACTIVE", f"GHCR image exists (auth required)"
        if resp.status_code == 404:
            return "DEAD", f"CLAIMABLE — GHCR image '{namespace}/{name}' not found"
    except requests.RequestException:
        pass
    return "UNKNOWN", "Could not check GHCR"


def check_docker_image(image_ref: str) -> Tuple[str, str]:
    """Main entry — auto-detect registry and check."""
    registry, namespace, name, tag = parse_image_ref(image_ref)

    if registry == 'custom':
        return "UNKNOWN", f"Custom registry — manual check required: {image_ref}"
    if not name:
        return "UNKNOWN", "Could not parse image reference"

    if registry == 'ghcr':
        return check_ghcr_image(namespace, name)
    else:
        return check_dockerhub_image(namespace, name, tag)
