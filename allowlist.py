"""
allowlist.py
============
False-positive suppression system.

Supports:
  - Exact resource matches
  - Wildcard/glob matches  
  - Regex patterns
  - Per-category suppression
  - Expiry dates on suppressions
  - "verified safe" overrides with reason
"""

import re
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, date
from typing import List, Optional, Dict
from fnmatch import fnmatch


@dataclass
class AllowEntry:
    resource: str           # exact, glob (*), or regex (/pattern/)
    reason: str             # why this is suppressed
    added_by: str = ""
    expires: Optional[str] = None   # ISO date YYYY-MM-DD, None = never
    categories: List[str] = field(default_factory=list)   # empty = all categories
    ref_types: List[str] = field(default_factory=list)    # empty = all types


class Allowlist:
    def __init__(self):
        self.entries: List[AllowEntry] = []
        self._load_defaults()

    def _load_defaults(self):
        """
        Minimal built-in suppression — only entries where it is physically
        impossible for an attacker to register or claim the resource.

        Philosophy: Maximum attack surface coverage. The confidence engine
        handles noise via LOW/MEDIUM ratings. We never suppress a finding
        just because a resource is well-known — well-known resources have
        been exploited before (the original Helm GCS bucket was official).

        The only safe suppression is where the platform itself owns ALL
        paths and individual sub-resources cannot be independently registered.
        """

        # ── The only 6 entries that are truly unclaimable ────────────────────
        # These are platforms where the entire path namespace is managed by
        # a single vendor and no individual sub-path can be independently
        # registered by an attacker. Everything else gets checked.

        truly_unclaimable = [
            # Google manages every fonts.googleapis.com path centrally.
            # Individual font URLs are not independently registerable.
            ("fonts.googleapis.com",    "Google manages all paths — no individual path is registerable"),
            ("fonts.gstatic.com",       "Google manages all paths — no individual path is registerable"),
            ("ajax.googleapis.com",     "Google manages all paths — no individual path is registerable"),
            # Cloudflare manages cdnjs entirely — individual library entries
            # are submitted via PR and owned by Cloudflare, not individual users.
            ("cdnjs.cloudflare.com",    "Cloudflare manages all cdnjs paths — not individually registerable"),
            # Primary auth provider domains — these are identity services,
            # not CDNs or package registries. Sub-paths are not registerable.
            ("accounts.google.com",     "Google auth provider — sub-paths not independently registerable"),
            ("login.microsoftonline.com","Microsoft auth provider — sub-paths not independently registerable"),
        ]

        for domain, reason in truly_unclaimable:
            # Only suppress on patterns that check the domain itself,
            # not on patterns that check specific resources at that domain.
            self.entries.append(AllowEntry(
                resource=domain,
                reason=reason,
                ref_types=[
                    "generic_http_url",
                    "cdn_script_tag",
                    "css_import_external",
                    "css_link_external",
                    "cdn_script_no_sri",
                    "oauth_redirect_uri",
                    "saml_metadata_url",
                    "oidc_discovery_url",
                ]
            ))

        # ── Everything else: NOT suppressed ──────────────────────────────────
        #
        # This means the following WILL generate findings (with appropriate
        # confidence levels from the confidence engine):
        #
        # - numpy, torch, react, lodash etc.    → LOW confidence if 404
        # - ubuntu, python, alpine Docker bases → MEDIUM confidence if namespace gone
        # - actions/checkout, aws-actions/*     → HIGH confidence if account gone
        # - cdn.jsdelivr.net/{pkg}              → checked (specific pkg may be abandoned)
        # - charts.helm.sh/{chart}              → checked (the original exploit vector)
        # - storage.googleapis.com/{bucket}     → checked (the Helm GCS bucket was official)
        # - circleci/node orb                   → checked (CircleCI account could be deleted)
        # - Ansible community.* collections     → checked (community accounts can be abandoned)
        #
        # The confidence engine will rate these LOW/MEDIUM with a note like
        # "well-known package — verify before acting" rather than silently hiding them.
        # This ensures zero missed opportunities at the cost of more manual review.

    def load_file(self, path: str):
        """Load custom allowlist from a JSON file."""
        if not os.path.exists(path):
            return
        with open(path) as f:
            data = json.load(f)
        for entry in data.get("allowlist", []):
            self.entries.append(AllowEntry(
                resource=entry["resource"],
                reason=entry.get("reason", "No reason provided"),
                added_by=entry.get("added_by", ""),
                expires=entry.get("expires"),
                categories=entry.get("categories", []),
                ref_types=entry.get("ref_types", []),
            ))

    def load_yaml_file(self, path: str):
        """Load custom allowlist from YAML file."""
        try:
            import yaml
            if not os.path.exists(path):
                return
            with open(path) as f:
                data = yaml.safe_load(f)
            for entry in (data or {}).get("allowlist", []):
                self.entries.append(AllowEntry(
                    resource=entry["resource"],
                    reason=entry.get("reason", "No reason provided"),
                    added_by=entry.get("added_by", ""),
                    expires=entry.get("expires"),
                    categories=entry.get("categories", []),
                    ref_types=entry.get("ref_types", []),
                ))
        except ImportError:
            pass  # yaml not installed, skip

    def _is_expired(self, entry: AllowEntry) -> bool:
        if not entry.expires:
            return False
        try:
            expiry = date.fromisoformat(entry.expires)
            return date.today() > expiry
        except ValueError:
            return False

    def _matches_resource(self, entry: AllowEntry, resource: str) -> bool:
        pattern = entry.resource
        # Regex pattern
        if pattern.startswith("/") and pattern.endswith("/"):
            try:
                return bool(re.search(pattern[1:-1], resource, re.I))
            except re.error:
                return False
        # Glob pattern
        if "*" in pattern or "?" in pattern:
            return fnmatch(resource.lower(), pattern.lower())
        # Exact match (case-insensitive)
        return resource.lower() == pattern.lower()

    def is_suppressed(
        self,
        resource: str,
        ref_type: str = "",
        category: str = "",
    ) -> tuple:
        """
        Check if a finding should be suppressed.
        Returns (is_suppressed: bool, reason: str)
        """
        for entry in self.entries:
            # Skip expired entries
            if self._is_expired(entry):
                continue

            # Check ref_type filter
            if entry.ref_types and ref_type not in entry.ref_types:
                continue

            # Check category filter
            if entry.categories and category not in entry.categories:
                continue

            # Check resource match
            if self._matches_resource(entry, resource):
                return True, entry.reason

        return False, ""

    def generate_template(self, output_path: str = "trustaudit-allowlist.json"):
        """Generate a template allowlist file for users to customize."""
        template = {
            "_comment": "TrustAudit allowlist — add entries here to suppress false positives",
            "_docs": {
                "resource": "Exact name, glob pattern (use *), or /regex/ pattern",
                "ref_types": "Leave empty for all types, or specify: pypi_package, npm_package, github_action, etc.",
                "categories": "Leave empty for all: CI/CD, Container, Package Registry, Infrastructure, AI/ML, etc.",
                "expires": "ISO date YYYY-MM-DD after which suppression is removed. Null = never expires.",
            },
            "allowlist": [
                {
                    "resource": "my-internal-package",
                    "reason": "Internal package hosted on private PyPI, not published publicly",
                    "added_by": "security-team",
                    "expires": None,
                    "ref_types": ["pypi_package"],
                    "categories": []
                },
                {
                    "resource": "myorg/*",
                    "reason": "All packages under @myorg npm scope are internal",
                    "added_by": "security-team",
                    "expires": None,
                    "ref_types": ["npm_package"],
                    "categories": []
                },
                {
                    "resource": "/^my-company-.*/",
                    "reason": "All packages prefixed with my-company- are internal",
                    "added_by": "security-team",
                    "expires": "2026-12-31",
                    "ref_types": [],
                    "categories": ["Package Registry"]
                },
                {
                    "resource": "internal-dev/staging-action@v1",
                    "reason": "Our internal GitHub Action — account exists, just private",
                    "added_by": "devops-team",
                    "expires": None,
                    "ref_types": ["github_action"],
                    "categories": []
                },
            ]
        }
        with open(output_path, "w") as f:
            json.dump(template, f, indent=2)
        return output_path


# Global singleton
_allowlist_instance = None

def get_allowlist(custom_path: str = None) -> Allowlist:
    global _allowlist_instance
    if _allowlist_instance is None:
        _allowlist_instance = Allowlist()
        if custom_path and os.path.exists(custom_path):
            if custom_path.endswith(".json"):
                _allowlist_instance.load_file(custom_path)
            else:
                _allowlist_instance.load_yaml_file(custom_path)
        # Also check default locations
        for default in ["trustaudit-allowlist.json", "trustaudit-allowlist.yml",
                         ".trustaudit/allowlist.json"]:
            if os.path.exists(default):
                if default.endswith(".json"):
                    _allowlist_instance.load_file(default)
                else:
                    _allowlist_instance.load_yaml_file(default)
    return _allowlist_instance
