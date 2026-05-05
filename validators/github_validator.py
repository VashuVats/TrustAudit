"""
validators/github_validator.py
Check if GitHub users, orgs, repos, and Actions still exist.
"""

import re
import requests
from typing import Tuple

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "TrustAudit-SecurityScanner/1.0"})

_cache = {}


def _gh_get(url: str, token: str = None) -> requests.Response:
    if token:
        SESSION.headers.update({"Authorization": f"token {token}"})
    if url in _cache:
        return _cache[url]
    try:
        from rate_limiter import get_with_ratelimit
        resp = get_with_ratelimit(SESSION, url, timeout=10)
        _cache[url] = resp
    except Exception:
        _cache[url] = None
    return _cache[url]


def check_github_action(action_ref: str, token: str = None) -> Tuple[str, str]:
    """
    Check a GitHub Action reference like owner/repo@v2
    Returns (status, detail)
    status: ACTIVE | DEAD | UNKNOWN
    """
    # Strip the @version
    repo_part = action_ref.split('@')[0]
    parts = repo_part.split('/')
    if len(parts) < 2:
        return "UNKNOWN", "Cannot parse action reference"

    owner, repo = parts[0], parts[1]
    url = f"https://api.github.com/repos/{owner}/{repo}"
    resp = _gh_get(url, token)

    if resp is None:
        return "UNKNOWN", "Request failed"
    if resp.status_code == 200:
        data = resp.json()
        archived = data.get('archived', False)
        if archived:
            return "DEAD", f"Repo is ARCHIVED — maintainer may have abandoned it"
        pushed = data.get('pushed_at', 'unknown')
        return "ACTIVE", f"Repo exists, last push: {pushed}"
    elif resp.status_code == 404:
        # Check if the user/org exists
        user_resp = _gh_get(f"https://api.github.com/users/{owner}", token)
        if user_resp and user_resp.status_code == 404:
            return "DEAD", f"CLAIMABLE — GitHub account '{owner}' does not exist"
        return "DEAD", f"CLAIMABLE — Repo '{owner}/{repo}' deleted but account exists"
    elif resp.status_code == 403:
        return "ACTIVE", "Access denied (private repo, likely still active)"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_github_repo_url(url: str, token: str = None) -> Tuple[str, str]:
    """Check a generic GitHub URL (submodule, terraform module, etc.)"""
    # Extract owner/repo from URL
    match = re.search(r'github\.com[/:]([^/]+)/([^/.]+)', url)
    if not match:
        return "UNKNOWN", "Not a GitHub URL"
    owner, repo = match.group(1), match.group(2)
    return check_github_action(f"{owner}/{repo}@HEAD", token)


def check_github_user(username: str, token: str = None) -> Tuple[str, str]:
    """Check if a GitHub user/org exists."""
    resp = _gh_get(f"https://api.github.com/users/{username}", token)
    if resp is None:
        return "UNKNOWN", "Request failed"
    if resp.status_code == 200:
        return "ACTIVE", f"Account exists (type: {resp.json().get('type', 'unknown')})"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — GitHub account '{username}' does not exist"
    return "UNKNOWN", f"HTTP {resp.status_code}"
