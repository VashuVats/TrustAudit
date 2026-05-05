"""CircleCI Orb validator."""
import requests
from typing import Tuple
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "TrustAudit-SecurityScanner/1.0"})
_cache = {}

def check_circleci_orb(orb_ref: str) -> Tuple[str, str]:
    """Check if a CircleCI orb exists. orb_ref format: namespace/name@version"""
    slug = orb_ref.split("@")[0]
    if "/" not in slug:
        return "UNKNOWN", "Cannot parse orb reference"
    url = f"https://circleci.com/api/v1.1/orb/{slug}"
    if url not in _cache:
        try:
            from rate_limiter import get_with_ratelimit
            _cache[url] = get_with_ratelimit(SESSION, url, timeout=10)
        except requests.RequestException:
            _cache[url] = None
    resp = _cache[url]
    if resp is None:
        return "UNKNOWN", "CircleCI API unreachable"
    if resp.status_code == 200:
        return "ACTIVE", f"Orb '{slug}' exists on CircleCI"
    if resp.status_code == 404:
        ns = slug.split("/")[0]
        return "DEAD", f"CLAIMABLE — CircleCI orb '{slug}' not found. Namespace '{ns}' may be claimable"
    return "UNKNOWN", f"HTTP {resp.status_code}"
