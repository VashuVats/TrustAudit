"""
validators/bucket_validator.py
Check S3 and GCS bucket availability.

ACTIVE     = bucket exists and is owned/accessible
DEAD       = NoSuchBucket — name is CLAIMABLE
UNKNOWN    = network error or ambiguous response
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
            _cache[url] = get_with_ratelimit(SESSION, url, timeout=10, allow_redirects=True)
        except requests.RequestException:
            _cache[url] = None
    return _cache[url]


def check_s3_bucket(bucket_name: str) -> Tuple[str, str]:
    """
    Check S3 bucket status.
    NoSuchBucket  → DEAD (claimable)
    AccessDenied  → ACTIVE (owned by someone)
    200           → ACTIVE (public)
    """
    url = f"https://{bucket_name}.s3.amazonaws.com/"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Request failed"

    body = resp.text or ""
    if "NoSuchBucket" in body:
        return "DEAD", f"CLAIMABLE — S3 bucket '{bucket_name}' does not exist"
    if "AccessDenied" in body or resp.status_code == 403:
        return "ACTIVE", "Bucket exists (access denied — private)"
    if resp.status_code == 200:
        return "ACTIVE", "Bucket exists and is public"
    if resp.status_code == 404 and "NoSuchBucket" not in body:
        return "UNKNOWN", f"HTTP 404 but no NoSuchBucket error — ambiguous"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def check_gcs_bucket(bucket_name: str) -> Tuple[str, str]:
    """Check Google Cloud Storage bucket."""
    url = f"https://storage.googleapis.com/{bucket_name}/"
    resp = _get(url)
    if resp is None:
        return "UNKNOWN", "Request failed"

    body = resp.text or ""
    if "NoSuchBucket" in body or "The specified bucket does not exist" in body:
        return "DEAD", f"CLAIMABLE — GCS bucket '{bucket_name}' does not exist"
    if resp.status_code == 403 or "AccessDenied" in body:
        return "ACTIVE", "Bucket exists (access denied — private)"
    if resp.status_code == 200:
        return "ACTIVE", "Bucket exists and is public"
    return "UNKNOWN", f"HTTP {resp.status_code}"


def extract_bucket_name(resource: str) -> Tuple[str, str]:
    """
    Extract bucket name and type from an s3:// or GCS URL.
    Returns (bucket_name, cloud_type)
    """
    s3_match = re.match(r's3://([a-zA-Z0-9._-]+)', resource)
    if s3_match:
        return s3_match.group(1), "s3"

    gcs_match = re.match(r'gs://([a-zA-Z0-9._-]+)', resource)
    if gcs_match:
        return gcs_match.group(1), "gcs"

    # https://bucket.s3.amazonaws.com
    s3_url = re.search(r'([a-zA-Z0-9._-]+)\.s3(?:[.-][^/]+)?\.amazonaws\.com', resource)
    if s3_url:
        return s3_url.group(1), "s3"

    # https://storage.googleapis.com/bucket
    gcs_url = re.search(r'storage\.googleapis\.com/([a-zA-Z0-9._-]+)', resource)
    if gcs_url:
        return gcs_url.group(1), "gcs"

    return None, None


def check_bucket(resource: str) -> Tuple[str, str]:
    """Auto-detect bucket type and check."""
    name, cloud = extract_bucket_name(resource)
    if not name:
        return "UNKNOWN", "Could not extract bucket name"
    if cloud == "s3":
        return check_s3_bucket(name)
    if cloud == "gcs":
        return check_gcs_bucket(name)
    return "UNKNOWN", "Unknown bucket type"
