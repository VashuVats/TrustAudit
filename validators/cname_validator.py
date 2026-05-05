"""
validators/cname_validator.py
==============================
Subdomain takeover detection via source-code CNAME extraction +
fingerprint matching from can-i-take-over-xyz.

Approach:
  1. Scanner extracts CNAME targets from source code (Terraform, zone files,
     GitHub Pages CNAME files, K8s manifests)
  2. This validator:
     a. Resolves the CNAME chain via DNS
     b. Matches the final target against the fingerprint database
     c. Fetches the URL and checks the response body for takeover fingerprints
     d. Returns DEAD if fingerprint matches (vulnerable) or ACTIVE if not

Source of fingerprints:
  https://github.com/EdOverflow/can-i-take-over-xyz/blob/master/fingerprints.json
  Hardcoded snapshot — only "Vulnerable" status entries included.
  Only includes status="Vulnerable" entries. "Not vulnerable" and "Edge case"
  are excluded to avoid false positives.
"""

import re
import socket
import requests
from typing import Tuple, Optional, List, Dict
from dataclasses import dataclass

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": "Mozilla/5.0 (compatible; TrustAudit-SecurityScanner/1.0)"
})
SESSION.max_redirects = 5

_dns_cache: Dict[str, Optional[str]] = {}
_http_cache: Dict[str, str] = {}


@dataclass
class FingerprintEntry:
    service: str
    cname_patterns: List[str]    # substrings to match in CNAME target
    fingerprint: str              # body text to match (empty = NXDOMAIN only)
    nxdomain: bool               # True if NXDOMAIN itself is the signal
    status: str                  # "Vulnerable" / "Edge case"
    documentation: str           # how to claim / PoC steps
    discussion: str              # GitHub issue link


# ─── FINGERPRINT DATABASE ─────────────────────────────────────────────────────
# Source: https://github.com/EdOverflow/can-i-take-over-xyz fingerprints.json
# Only "Vulnerable" status entries. Last synced: April 2026.
# Format: service, cname_patterns, fingerprint_text, nxdomain, documentation

FINGERPRINTS: List[FingerprintEntry] = [

    FingerprintEntry(
        service="AWS/Elastic Beanstalk",
        cname_patterns=["elasticbeanstalk.com"],
        fingerprint="",
        nxdomain=True,
        status="Vulnerable",
        documentation="Create an Elastic Beanstalk environment in the same region and add the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/194"
    ),
    FingerprintEntry(
        service="AWS/S3",
        cname_patterns=["s3.amazonaws.com", "s3-website", "s3-website-us", "s3-website-eu",
                        "s3-website-ap", "s3-website-sa"],
        fingerprint="NoSuchBucket",
        nxdomain=False,
        status="Vulnerable",
        documentation="Register the S3 bucket with the exact same name via AWS console or CLI",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/40"
    ),
    FingerprintEntry(
        service="Anima",
        cname_patterns=["animaapp.io"],
        fingerprint="The page you were looking for does not exist.",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://docs.animaapp.com/v1/launchpad/08-custom-domain.html",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/126"
    ),
    FingerprintEntry(
        service="Bitbucket",
        cname_patterns=["bitbucket.io"],
        fingerprint="Repository not found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Bitbucket repo with the matching username/project path and add a custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/97"
    ),
    FingerprintEntry(
        service="Cargo Collective",
        cname_patterns=["cargo.site", "cargocollective.com"],
        fingerprint="The page you were looking for does not exist.",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://support.2.cargocollective.com/Using-a-Third-Party-Domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/153"
    ),
    FingerprintEntry(
        service="Desk / Salesforce",
        cname_patterns=["desk.com"],
        fingerprint="Please try again or try Desk.com free for 14 days.",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Desk.com account and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/9"
    ),
    FingerprintEntry(
        service="Fastly",
        cname_patterns=["fastly.net"],
        fingerprint="Fastly error: unknown domain",
        nxdomain=False,
        status="Vulnerable",
        documentation="Sign up for Fastly and add the domain as a custom domain in your service config",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/22"
    ),
    FingerprintEntry(
        service="Feedpress",
        cname_patterns=["feedpress.me"],
        fingerprint="The feed has not been found.",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Feedpress account and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/1"
    ),
    FingerprintEntry(
        service="Fly.io",
        cname_patterns=["fly.dev", "fly.io"],
        fingerprint="App not found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Fly.io app and add the custom domain with: fly domains add <domain>",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/265"
    ),
    FingerprintEntry(
        service="Freshdesk",
        cname_patterns=["freshdesk.com", "freshservice.com"],
        fingerprint="We couldn't find",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://support.freshdesk.com/support/solutions/articles/37590",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/47"
    ),
    FingerprintEntry(
        service="Gemfury",
        cname_patterns=["gemfury.com", "fury.io"],
        fingerprint="404: This page could not be found.",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Gemfury account and configure custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/100"
    ),
    FingerprintEntry(
        service="Ghost",
        cname_patterns=["ghost.io"],
        fingerprint="The thing you were looking for is no longer here",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Ghost.io account and add the custom domain in publication settings",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/43"
    ),
    FingerprintEntry(
        service="GitHub Pages",
        cname_patterns=["github.io"],
        fingerprint="There isn't a GitHub Pages site here.",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a GitHub repo named <username>.github.io or use a CNAME file in gh-pages branch",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/4"
    ),
    FingerprintEntry(
        service="HelpJuice",
        cname_patterns=["helpjuice.com"],
        fingerprint="We could not find what you're looking for.",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://help.helpjuice.com/en_US/using-your-custom-domain/how-to-set-up-a-custom-domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/12"
    ),
    FingerprintEntry(
        service="HelpScout",
        cname_patterns=["helpscoutdocs.com"],
        fingerprint="No settings were found for this company",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a HelpScout Docs account and configure custom domain in Manage > Domains",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/26"
    ),
    FingerprintEntry(
        service="Heroku",
        cname_patterns=["herokuapp.com", "herokudns.com", "herokussl.com"],
        fingerprint="herokucdn.com/error-pages/no-such-app.html",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Heroku app, go to Settings > Domains and add the dangling domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/38"
    ),
    FingerprintEntry(
        service="JetBrains YouTrack",
        cname_patterns=["myjetbrains.com", "youtrack.cloud"],
        fingerprint="is not a registered InCloud YouTrack",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://www.jetbrains.com/help/youtrack/incloud/Domain-Settings.html",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/90"
    ),
    FingerprintEntry(
        service="Mailchimp",
        cname_patterns=["mcsv.net", "list-manage.com"],
        fingerprint="We can't find that page",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Mailchimp landing page and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/discussions/250"
    ),
    FingerprintEntry(
        service="Netlify",
        cname_patterns=["netlify.app", "netlify.com"],
        fingerprint="Not Found - Request ID:",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Netlify site, go to Domain management and add the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/40"
    ),
    FingerprintEntry(
        service="Pantheon",
        cname_patterns=["pantheonsite.io", "panth.io"],
        fingerprint="404 error unknown site",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://pantheon.io/docs/guides/domains/custom-domains",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/24"
    ),
    FingerprintEntry(
        service="Pingdom",
        cname_patterns=["stats.pingdom.com"],
        fingerprint="Sorry, couldn't find the status page",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://help.pingdom.com/hc/en-us/articles/205386171",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/46"
    ),
    FingerprintEntry(
        service="Railway",
        cname_patterns=["railway.app", "up.railway.app"],
        fingerprint="Application not found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Railway project and add the custom domain under Settings",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/266"
    ),
    FingerprintEntry(
        service="ReadMe.io",
        cname_patterns=["readme.io", "readmessl.com"],
        fingerprint="Project not found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a ReadMe.io project and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/31"
    ),
    FingerprintEntry(
        service="Render",
        cname_patterns=["onrender.com"],
        fingerprint="Service not found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Render service and add the custom domain in Settings",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/282"
    ),
    FingerprintEntry(
        service="Shopify",
        cname_patterns=["myshopify.com", "shops.myshopify.com"],
        fingerprint="Sorry, this shop is currently unavailable.",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Shopify store and add the dangling domain under Domains",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/32"
    ),
    FingerprintEntry(
        service="Statuspage.io / Atlassian",
        cname_patterns=["statuspage.io"],
        fingerprint="Better Status Communication",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create an Atlassian Statuspage and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/68"
    ),
    FingerprintEntry(
        service="Strikingly",
        cname_patterns=["strikingly.com", "s.strikinglydns.com"],
        fingerprint="But if you're looking to build your own website",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Strikingly account and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/58"
    ),
    FingerprintEntry(
        service="Surge.sh",
        cname_patterns=["surge.sh"],
        fingerprint="project not found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Run: surge --domain <dangling-domain> to claim the domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/21"
    ),
    FingerprintEntry(
        service="Tumblr",
        cname_patterns=["tumblr.com", "domains.tumblr.com"],
        fingerprint="Whatever you were looking for doesn't currently exist at this address.",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Tumblr blog and go to Settings > Custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/4"
    ),
    FingerprintEntry(
        service="Uberflip",
        cname_patterns=["uberflip.com"],
        fingerprint="The URL you've accessed does not provide a hub.",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://help.uberflip.com/hc/en-us/articles/360018786372",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/155"
    ),
    FingerprintEntry(
        service="Uptimerobot",
        cname_patterns=["uptimerobot.com", "stats.uptimerobot.com"],
        fingerprint="This public status page",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://exploit.linuxsec.org/uptimerobot-com-custom-domain-subdomain-takeover/",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/14"
    ),
    FingerprintEntry(
        service="Vercel",
        cname_patterns=["vercel.app", "vercel.com", "now.sh"],
        fingerprint="The deployment could not be found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Vercel project, go to Domains tab and add the dangling domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/183"
    ),
    FingerprintEntry(
        service="Webflow",
        cname_patterns=["proxy.webflow.com", "webflow.io"],
        fingerprint="The page you are looking for doesn't exist or has been moved.",
        nxdomain=False,
        status="Vulnerable",
        documentation="https://forum.webflow.com/t/hosting-a-subdomain-on-webflow/59201",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/89"
    ),
    FingerprintEntry(
        service="Wordpress.com",
        cname_patterns=["wordpress.com", "wp.com"],
        fingerprint="Do you want to register",
        nxdomain=False,
        status="Vulnerable",
        documentation="Register a WordPress.com blog and map the dangling domain under Upgrades > Domains",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/4"
    ),
    FingerprintEntry(
        service="Zendesk",
        cname_patterns=["zendesk.com"],
        fingerprint="Help Center Closed",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Zendesk account and configure the custom domain under Guide > Settings",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/23"
    ),
    # NXDOMAIN-based takeovers (domain must not resolve at all)
    FingerprintEntry(
        service="Azure / Microsoft (various)",
        cname_patterns=["azurewebsites.net", "cloudapp.net", "cloudapp.azure.com",
                        "trafficmanager.net", "blob.core.windows.net",
                        "azure-api.net", "azurehdinsight.net", "azureedge.net",
                        "azurecontainer.io", "database.windows.net",
                        "azuredatalakestore.net", "search.windows.net",
                        "azurecr.io", "redis.cache.windows.net",
                        "servicebus.windows.net", "visualstudio.com"],
        fingerprint="404 Web Site not found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create the corresponding Azure resource with the exact subdomain name and add the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/35"
    ),
    FingerprintEntry(
        service="DigitalOcean Spaces",
        cname_patterns=["digitaloceanspaces.com"],
        fingerprint="NoSuchBucket",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a DigitalOcean Space with the same bucket name",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/118"
    ),
    FingerprintEntry(
        service="LaunchRock",
        cname_patterns=["launchrock.com"],
        fingerprint="It looks like you may have taken a wrong turn somewhere.",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a LaunchRock account and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/74"
    ),
    FingerprintEntry(
        service="Airee.ru",
        cname_patterns=["airee.ru"],
        fingerprint="Ошибка 402",
        nxdomain=False,
        status="Vulnerable",
        documentation="Register at airee.ru and add the dangling domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/104"
    ),
    FingerprintEntry(
        service="Canny",
        cname_patterns=["canny.io"],
        fingerprint="Company Not Found",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Canny account and configure the custom domain in Settings",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/239"
    ),
    FingerprintEntry(
        service="Proposify",
        cname_patterns=["proposify.biz", "clearalias.com"],
        fingerprint="If you need immediate assistance",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a Proposify account and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/115"
    ),
    FingerprintEntry(
        service="Smartjob / SmartRecruiters",
        cname_patterns=["smartjob.com"],
        fingerprint="This job listing is not available",
        nxdomain=False,
        status="Vulnerable",
        documentation="Create a SmartRecruiters account and configure the custom domain",
        discussion="https://github.com/EdOverflow/can-i-take-over-xyz/issues/120"
    ),
]


# ─── LOOKUP HELPERS ───────────────────────────────────────────────────────────

def _resolve_cname_chain(hostname: str) -> Optional[str]:
    """
    Resolve a hostname to its final CNAME target (not the IP).
    Returns the last CNAME in the chain or None if NXDOMAIN.
    """
    if hostname in _dns_cache:
        return _dns_cache[hostname]

    try:
        import dns.resolver
        try:
            answers = dns.resolver.resolve(hostname, 'CNAME')
            target = str(answers[0].target).rstrip('.')
            _dns_cache[hostname] = target
            return target
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers, dns.exception.Timeout):
            _dns_cache[hostname] = None
            return None
    except ImportError:
        # Fallback without dnspython — just try socket
        try:
            socket.gethostbyname(hostname)
            _dns_cache[hostname] = hostname  # resolves, return as-is
            return hostname
        except socket.gaierror:
            _dns_cache[hostname] = None
            return None


def _fetch_body(url: str, timeout: int = 10) -> Optional[str]:
    """Fetch URL body for fingerprint matching."""
    if url in _http_cache:
        return _http_cache[url]
    try:
        from rate_limiter import get_with_ratelimit
        resp = get_with_ratelimit(SESSION, url, timeout=timeout,
                                   allow_redirects=True, verify=False)
        if resp is None:
            _http_cache[url] = None
            return None
        body = resp.text
        _http_cache[url] = body
        return body
    except Exception:
        _http_cache[url] = None
        return None


def _match_fingerprint(entry: FingerprintEntry, cname_target: str,
                        body: Optional[str]) -> bool:
    """Check if a CNAME target + response body matches a fingerprint entry."""
    # Check CNAME pattern match
    cname_matched = any(
        pattern.lower() in cname_target.lower()
        for pattern in entry.cname_patterns
    )
    if not cname_matched:
        return False

    # NXDOMAIN-only entries
    if entry.nxdomain and cname_target is None:
        return True

    # Fingerprint match in response body
    if entry.fingerprint and body:
        return entry.fingerprint.lower() in body.lower()

    # CNAME matched but no body to check — flag as potential
    if not entry.fingerprint:
        return True

    return False


# ─── MAIN VALIDATOR ───────────────────────────────────────────────────────────

def check_cname_takeover(
    cname_value: str,
    source_hostname: str = ""
) -> Tuple[str, str, Optional[FingerprintEntry]]:
    """
    Check if a CNAME value is vulnerable to subdomain takeover.

    Args:
        cname_value:     The CNAME target extracted from source code
                         e.g. "myapp.herokuapp.com" or "target.netlify.app"
        source_hostname: The subdomain that has the CNAME record
                         e.g. "app.company.com" (used for HTTP fetch)

    Returns:
        (status, detail, matched_entry)
        status: "DEAD" | "ACTIVE" | "UNKNOWN"
    """
    target = cname_value.rstrip('.').strip()

    # Find matching fingerprint entries before doing any network calls
    matching_entries = [
        e for e in FINGERPRINTS
        if any(p.lower() in target.lower() for p in e.cname_patterns)
        and e.status == "Vulnerable"
    ]

    if not matching_entries:
        return ("UNKNOWN",
                f"CNAME target '{target}' not in fingerprint database — manual check required",
                None)

    entry = matching_entries[0]

    # DNS resolution check
    resolved = _resolve_cname_chain(target)

    if resolved is None and entry.nxdomain:
        return (
            "DEAD",
            f"CLAIMABLE — NXDOMAIN confirmed for '{target}' ({entry.service}). "
            f"Subdomain takeover possible. How to claim: {entry.documentation}",
            entry
        )

    if resolved is None and not entry.nxdomain:
        # DNS fails but service needs fingerprint match — still suspicious
        return (
            "DEAD",
            f"POTENTIALLY CLAIMABLE — DNS failed for '{target}' ({entry.service}). "
            f"Fingerprint check not possible without DNS. Manual verification required.",
            entry
        )

    # HTTP fingerprint check
    # Try both http and https with the source hostname if available
    urls_to_check = []
    if source_hostname:
        urls_to_check.append(f"https://{source_hostname}")
        urls_to_check.append(f"http://{source_hostname}")
    urls_to_check.append(f"https://{target}")
    urls_to_check.append(f"http://{target}")

    for url in urls_to_check:
        body = _fetch_body(url)
        if body and entry.fingerprint:
            if entry.fingerprint.lower() in body.lower():
                return (
                    "DEAD",
                    f"CLAIMABLE — Takeover fingerprint confirmed for {entry.service}: "
                    f"'{entry.fingerprint[:60]}' found in response. "
                    f"Source: {entry.discussion}. "
                    f"How to claim: {entry.documentation}",
                    entry
                )

    # CNAME pattern matched but fingerprint not found — service is active
    return (
        "ACTIVE",
        f"CNAME points to {entry.service} ({target}) — service appears active, "
        f"fingerprint '{entry.fingerprint[:40]}' not found in response",
        entry
    )


def get_service_for_cname(cname_value: str) -> Optional[FingerprintEntry]:
    """Return the matching fingerprint entry for a CNAME target, if any."""
    target = cname_value.rstrip('.').strip().lower()
    for entry in FINGERPRINTS:
        if any(p.lower() in target for p in entry.cname_patterns):
            return entry
    return None


def list_vulnerable_services() -> List[str]:
    """Return list of all service names in the fingerprint database."""
    return [e.service for e in FINGERPRINTS]
