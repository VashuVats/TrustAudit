"""
validators/huggingface_validator.py
Check HuggingFace model and dataset repo existence.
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


def check_hf_model(repo_id: str) -> Tuple[str, str]:
    """
    Check if a HuggingFace model repo exists.
    repo_id format: "username/model-name"
    """
    url = f"https://huggingface.co/api/models/{repo_id}"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "HuggingFace API unreachable"
    if resp.status_code == 200:
        data = resp.json()
        downloads = data.get('downloads', 0)
        last_modified = data.get('lastModified', 'unknown')
        return "ACTIVE", f"Model exists (downloads: {downloads:,}, modified: {last_modified})"
    if resp.status_code == 404:
        # Check if the user/org exists
        parts = repo_id.split('/')
        if len(parts) >= 1:
            user = parts[0]
            user_resp = _get(f"https://huggingface.co/api/users/{user}")
            if user_resp and user_resp.status_code == 404:
                return "DEAD", f"CLAIMABLE — HuggingFace account '{user}' does not exist — model weights can be served to production"
        return "DEAD", f"CLAIMABLE — HF model repo '{repo_id}' deleted but account may exist"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_hf_dataset(repo_id: str) -> Tuple[str, str]:
    """Check if a HuggingFace dataset exists."""
    url = f"https://huggingface.co/api/datasets/{repo_id}"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "HuggingFace API unreachable"
    if resp.status_code == 200:
        data = resp.json()
        downloads = data.get('downloads', 0)
        return "ACTIVE", f"Dataset exists (downloads: {downloads:,})"
    if resp.status_code == 404:
        parts = repo_id.split('/')
        if len(parts) >= 1:
            user = parts[0]
            user_resp = _get(f"https://huggingface.co/api/users/{user}")
            if user_resp and user_resp.status_code == 404:
                return "DEAD", f"CLAIMABLE — HF account '{user}' gone — training data can be poisoned"
        return "DEAD", f"CLAIMABLE — HF dataset '{repo_id}' not found"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_hf_user(username: str) -> Tuple[str, str]:
    """Check if a HuggingFace user or org exists."""
    resp = _get(f"https://huggingface.co/api/users/{username}")
    if resp is None:
        return "UNKNOWN", "Request failed"
    if resp.status_code == 200:
        return "ACTIVE", f"HF account '{username}' exists"
    if resp.status_code == 404:
        return "DEAD", f"CLAIMABLE — HF account '{username}' does not exist"
    return "UNKNOWN", f"HTTP {resp.status_code}"
