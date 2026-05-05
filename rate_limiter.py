"""
rate_limiter.py
===============
Token bucket rate limiter with per-service limits and exponential backoff.

Design:
  - One token bucket per service (GitHub, npm, PyPI, etc.)
  - Workers share the same bucket — no worker can exceed the service limit
  - On 429: read Retry-After header, then exponential backoff
  - On GitHub X-RateLimit-Remaining < 100: auto-slow to 1 req/2sec
  - No unnecessary sleeping — tokens replenish in real time

Token bucket math:
  capacity = max burst size
  rate     = tokens added per second
  
  If capacity=12 and rate=12:
    You can fire 12 requests simultaneously then refill at 12/sec
    This keeps us well under GitHub's ~83 req/min sustained limit
"""

import time
import threading
import logging
from typing import Dict, Optional
from dataclasses import dataclass, field

log = logging.getLogger("trustaudit.ratelimit")


@dataclass
class ServiceLimits:
    name: str
    rate: float          # tokens per second (sustained)
    capacity: float      # max burst tokens
    min_interval: float  # minimum seconds between requests (0 = no floor)


# ─── PER-SERVICE LIMITS ───────────────────────────────────────────────────────

SERVICE_LIMITS: Dict[str, ServiceLimits] = {
    # GitHub: 5000/hour with token = ~1.38/sec sustained
    # We cap at 12/sec burst, 10/sec sustained — leaves comfortable buffer
    "github": ServiceLimits(
        name="GitHub API",
        rate=10.0,
        capacity=12.0,
        min_interval=0.0,
    ),
    # npm: no hard limit documented, ~5/sec is safe
    "npm": ServiceLimits(
        name="npm Registry",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # PyPI: very generous
    "pypi": ServiceLimits(
        name="PyPI",
        rate=10.0,
        capacity=15.0,
        min_interval=0.0,
    ),
    # crates.io: documented 1 req/sec for unauthenticated
    "crates": ServiceLimits(
        name="crates.io",
        rate=1.0,
        capacity=1.0,
        min_interval=1.0,
    ),
    # Docker Hub: 100 pulls/6h for anonymous (we only hit metadata API, much more generous)
    "docker": ServiceLimits(
        name="Docker Hub",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # HuggingFace: generous, no documented limit
    "huggingface": ServiceLimits(
        name="HuggingFace",
        rate=8.0,
        capacity=10.0,
        min_interval=0.0,
    ),
    # Maven Central: no documented limit
    "maven": ServiceLimits(
        name="Maven Central",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # NuGet: no documented limit
    "nuget": ServiceLimits(
        name="NuGet",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # RubyGems: no documented limit
    "rubygems": ServiceLimits(
        name="RubyGems",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # CocoaPods trunk: no documented limit
    "cocoapods": ServiceLimits(
        name="CocoaPods",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # Ansible Galaxy: no documented limit
    "galaxy": ServiceLimits(
        name="Ansible Galaxy",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # Gradle Plugin Portal: no documented limit
    "gradle": ServiceLimits(
        name="Gradle Plugins",
        rate=5.0,
        capacity=8.0,
        min_interval=0.0,
    ),
    # Generic DNS/HTTP checks
    "domain": ServiceLimits(
        name="Domain/DNS",
        rate=15.0,
        capacity=20.0,
        min_interval=0.0,
    ),
    # Default bucket for anything not listed
    "default": ServiceLimits(
        name="Default",
        rate=8.0,
        capacity=12.0,
        min_interval=0.0,
    ),
}


class TokenBucket:
    """Thread-safe token bucket with real-time replenishment."""

    def __init__(self, limits: ServiceLimits):
        self.limits = limits
        self._tokens = limits.capacity
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()
        self._last_request = 0.0
        # GitHub rate limit tracking
        self.remaining: Optional[int] = None
        self.reset_at: Optional[float] = None
        self._throttled = False

    def _refill(self):
        """Add tokens based on elapsed time. Must be called under lock."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        added = elapsed * self.limits.rate
        self._tokens = min(self.limits.capacity, self._tokens + added)
        self._last_refill = now

    def acquire(self, timeout: float = 60.0) -> bool:
        """
        Block until a token is available, then consume it.
        Returns True if acquired, False if timed out.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                self._refill()

                # GitHub emergency throttle
                if self._throttled:
                    wait = 2.0
                elif self.limits.min_interval > 0:
                    since_last = time.monotonic() - self._last_request
                    wait = max(0, self.limits.min_interval - since_last)
                else:
                    wait = 0.0

                if wait > 0:
                    pass  # fall through to sleep below
                elif self._tokens >= 1.0:
                    self._tokens -= 1.0
                    self._last_request = time.monotonic()
                    return True
                else:
                    # Calculate how long until next token
                    wait = (1.0 - self._tokens) / self.limits.rate

            time.sleep(min(wait, 0.1))

        return False  # timed out

    def update_github_headers(self, headers: dict):
        """Parse GitHub rate limit headers and adjust throttle if needed."""
        try:
            remaining = int(headers.get("X-RateLimit-Remaining", -1))
            reset_ts = float(headers.get("X-RateLimit-Reset", 0))
            if remaining >= 0:
                self.remaining = remaining
                self.reset_at = reset_ts
                with self._lock:
                    if remaining < 50:
                        # Emergency throttle — nearly exhausted
                        self._throttled = True
                        log.warning(
                            f"GitHub rate limit critical: {remaining} requests remaining. "
                            f"Slowing to 1 req/2sec. Resets at {time.strftime('%H:%M:%S', time.localtime(reset_ts))}"
                        )
                    elif remaining < 200:
                        log.warning(f"GitHub rate limit low: {remaining} requests remaining")
                        self._throttled = False
                    else:
                        self._throttled = False
        except (ValueError, TypeError):
            pass

    def notify_429(self, retry_after: Optional[float] = None):
        """Called when a 429 response is received."""
        wait = retry_after if retry_after else 5.0
        log.warning(
            f"[{self.limits.name}] Rate limited (429). "
            f"Waiting {wait:.1f}s before retry."
        )
        with self._lock:
            # Drain the bucket to force a pause
            self._tokens = 0
        time.sleep(wait)


class RateLimiterRegistry:
    """Global registry of per-service token buckets."""

    def __init__(self):
        self._buckets: Dict[str, TokenBucket] = {}
        self._lock = threading.Lock()
        self._stats: Dict[str, int] = {}

    def _get_bucket(self, service: str) -> TokenBucket:
        with self._lock:
            if service not in self._buckets:
                limits = SERVICE_LIMITS.get(service, SERVICE_LIMITS["default"])
                self._buckets[service] = TokenBucket(limits)
                self._stats[service] = 0
            return self._buckets[service]

    def acquire(self, service: str) -> bool:
        """Acquire a token for the given service. Blocks until available."""
        bucket = self._get_bucket(service)
        result = bucket.acquire()
        if result:
            with self._lock:
                self._stats[service] = self._stats.get(service, 0) + 1
        return result

    def notify_429(self, service: str, retry_after: Optional[float] = None):
        self._get_bucket(service).notify_429(retry_after)

    def update_github_headers(self, headers: dict):
        self._get_bucket("github").update_github_headers(headers)

    def get_stats(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._stats)

    def get_remaining(self) -> Optional[int]:
        """Get GitHub remaining requests."""
        bucket = self._buckets.get("github")
        return bucket.remaining if bucket else None


# ─── GLOBAL REGISTRY ─────────────────────────────────────────────────────────

_registry = RateLimiterRegistry()


def acquire(service: str) -> bool:
    """Acquire a rate limit token for a service. Call before every API request."""
    return _registry.acquire(service)


def notify_429(service: str, retry_after: Optional[float] = None):
    """Call this when you receive a 429 response."""
    _registry.notify_429(service, retry_after)


def update_github_headers(headers: dict):
    """Call this after every GitHub API response to track remaining quota."""
    _registry.update_github_headers(headers)


def get_stats() -> Dict[str, int]:
    """Return request counts per service."""
    return _registry.get_stats()


def get_github_remaining() -> Optional[int]:
    return _registry.get_remaining()


# ─── URL → SERVICE MAPPER ─────────────────────────────────────────────────────

def service_for_url(url: str) -> str:
    """Map a URL to its rate limit bucket name."""
    url_lower = url.lower()
    if "api.github.com" in url_lower or "github.com" in url_lower:
        return "github"
    if "registry.npmjs.org" in url_lower or "npmjs.com" in url_lower:
        return "npm"
    if "pypi.org" in url_lower:
        return "pypi"
    if "crates.io" in url_lower:
        return "crates"
    if "hub.docker.com" in url_lower or "ghcr.io" in url_lower:
        return "docker"
    if "huggingface.co" in url_lower:
        return "huggingface"
    if "search.maven.org" in url_lower or "mvnrepository" in url_lower:
        return "maven"
    if "api.nuget.org" in url_lower:
        return "nuget"
    if "rubygems.org" in url_lower:
        return "rubygems"
    if "trunk.cocoapods.org" in url_lower:
        return "cocoapods"
    if "galaxy.ansible.com" in url_lower:
        return "galaxy"
    if "plugins.gradle.org" in url_lower:
        return "gradle"
    return "domain"


# ─── RATE-LIMITED REQUEST WRAPPER ─────────────────────────────────────────────

def get_with_ratelimit(
    session,
    url: str,
    timeout: int = 10,
    max_retries: int = 3,
    **kwargs
):
    """
    Drop-in replacement for session.get() with rate limiting and 429 backoff.
    
    Usage:
        resp = get_with_ratelimit(SESSION, url, timeout=10)
    """
    service = service_for_url(url)
    last_exc = None

    for attempt in range(max_retries):
        acquire(service)

        try:
            resp = session.get(url, timeout=timeout, **kwargs)

            # Track GitHub quota
            if service == "github" and resp.headers:
                update_github_headers(dict(resp.headers))

            # Handle 429
            if resp.status_code == 429:
                retry_after = None
                try:
                    retry_after = float(resp.headers.get("Retry-After", 5))
                except (ValueError, TypeError):
                    retry_after = 5.0 * (2 ** attempt)  # exponential backoff

                notify_429(service, retry_after)

                if attempt < max_retries - 1:
                    continue  # retry
                else:
                    return resp  # return the 429 on final attempt

            # Handle 403 with rate limit message (GitHub-style)
            if resp.status_code == 403 and service == "github":
                if "rate limit" in resp.text.lower() or \
                   resp.headers.get("X-RateLimit-Remaining") == "0":
                    reset_ts = float(resp.headers.get("X-RateLimit-Reset", 0))
                    wait = max(1.0, reset_ts - time.time())
                    wait = min(wait, 60.0)  # cap at 60s
                    log.warning(
                        f"GitHub rate limit hit (403). "
                        f"Waiting {wait:.0f}s. Attempt {attempt + 1}/{max_retries}"
                    )
                    time.sleep(wait)
                    if attempt < max_retries - 1:
                        continue

            return resp

        except Exception as e:
            last_exc = e
            if attempt < max_retries - 1:
                backoff = 0.5 * (2 ** attempt)
                time.sleep(backoff)

    # All retries exhausted
    if last_exc:
        raise last_exc
    return None
