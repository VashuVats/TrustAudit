"""
risk_engine.py
==============
Computes Confidence and Risk Score for every finding.

Confidence  = how certain we are this is a real claimable resource (not a FP)
Severity    = how bad the impact is IF exploited
Risk Score  = weighted combination of impact + confidence + blast radius + exploitability

These are completely independent:
  HIGH severity + LOW confidence  → investigate but don't panic
  MEDIUM severity + HIGH confidence → definitely real, moderate impact
  CRITICAL severity + HIGH confidence → drop everything
"""

from dataclasses import dataclass, field
from typing import List, Optional
import re


# ─── CONFIDENCE LEVELS ───────────────────────────────────────────────────────

CONFIDENCE_HIGH   = "HIGH"    # API/DNS authoritatively confirms gone
CONFIDENCE_MEDIUM = "MEDIUM"  # Strong signal but some ambiguity
CONFIDENCE_LOW    = "LOW"     # Possible FP — needs manual verification
CONFIDENCE_NONE   = "NONE"    # Skip / suppress — definitely not claimable

CONFIDENCE_SCORE = {
    CONFIDENCE_HIGH:   1.0,
    CONFIDENCE_MEDIUM: 0.6,
    CONFIDENCE_LOW:    0.3,
    CONFIDENCE_NONE:   0.0,
}

# ─── IMPACT WEIGHTS (0–10) ────────────────────────────────────────────────────

IMPACT_WEIGHTS = {
    # Direct code execution
    "pickle_download":              10,
    "curl_bash":                    10,
    "wget_pipe":                    10,
    "install_script_url":           9,
    # Pre-commit / reusable workflows — RCE on every dev machine / full CI takeover
    "pre_commit_hook_repo":         10,
    "github_reusable_workflow":     9,
    # CI/CD — executes with secret access
    "github_action":                9,
    "github_actions_job_image":     8,
    "jenkins_agent_docker":         8,
    "circleci_orb":                 8,
    "gitlab_ci_include_remote":     9,
    "gitlab_ci_include_project":    8,
    "bitbucket_pipe":               8,
    "azure_devops_template":        8,
    # DNS / Subdomain Takeover
    "cname_terraform":              9,
    "cname_terraform_name":         9,
    "cname_zone_file":              9,
    "github_pages_cname":           8,
    "k8s_external_dns":             8,
    "cname_ansible":                8,
    "cname_pulumi":                 8,
    "ns_delegation":                10,  # controls entire zone — maximum impact
    # Frontend — instant XSS
    "cdn_script_tag":               9,
    "service_worker_import":        9,
    "cdn_script_no_sri":            7,
    "css_import_external":          5,
    "css_link_external":            4,
    # Authentication — account takeover
    "oauth_redirect_uri":           10,
    "saml_metadata_url":            9,
    "oidc_discovery_url":           9,
    "firebase_config":              5,
    # Desktop / Mobile
    "electron_update_url":          10,
    "react_native_codepush":        8,
    "android_gradle_repo":          5,
    # Kubernetes
    "argocd_app_source":            9,
    "kustomize_remote_base":        9,
    "k8s_image_ref":                8,
    "k8s_init_container":           7,
    # Infrastructure definition
    "terraform_module_git":         9,
    "terraform_module_registry":    8,
    "terraform_provider":           6,
    "cloudformation_template_url":  9,
    "cloudformation_s3_ref":        8,
    "ansible_galaxy_role":          8,
    "ansible_galaxy_git":           8,
    "puppet_forge_module":          7,
    "chef_cookbook":                7,
    # AI/ML — persistent poisoning
    "dvc_remote":                   8,
    "huggingface_from_pretrained":  8,
    "huggingface_pipeline":         8,
    "huggingface_dataset":          7,
    "model_file_download":          7,
    "mlflow_tracking_uri":          6,
    "mlflow_artifact":              6,
    "wandb_artifact":               6,
    "jupyter_wget":                 7,
    "jupyter_pip":                  7,
    "ollama_model":                 7,
    "gguf_model_download":          6,
    # Container images
    "dockerfile_from":              8,
    "docker_compose_image":         7,
    # Package registries
    "npm_private_registry":         9,
    "pypi_index_url":               9,
    "nuget_source":                 8,
    "npm_package":                  7,
    "pypi_package":                 7,
    "pip_install_inline":           7,
    "cargo_git_dep":                7,
    "rubygems_git":                 7,
    "go_replace":                   7,
    "helm_chart_repo":              8,
    "helm_repo_add":                7,
    "cocoapods_pod":                7,
    "cocoapods_git":                7,
    "swift_package":                7,
    "gradle_plugin":                6,
    "gradle_repo_url":              7,
    "bazel_http_archive":           7,
    "mix_dependency":               5,
    "sbt_plugin":                   5,
    "conda_channel":                4,
    "pub_package":                  4,
    "go_module":                    5,
    "maven_dependency":             5,
    "maven_repo":                   5,
    "nuget_package":                5,
    "cargo_dependency":             4,
    "rubygems_source":              4,
    "composer_package":             4,
    # Version control
    "git_submodule":                7,
    # Developer tooling
    "homebrew_tap":                 7,
    "renovate_config_preset":       7,
    "devcontainer_image":           7,
    "gitpod_config":                6,
    "github_codeowners":            5,
    "homebrew_install":             5,
    "vscode_extension":             4,
    # Webhooks
    "webhook_url":                  6,
    "slack_webhook":                4,
    "discord_webhook":              3,
    # SSH
    "ssh_known_hosts_scan":         5,
    "generic_http_url":             2,
}

# ─── EXPLOITABILITY WEIGHTS ───────────────────────────────────────────────────

# How automated is the execution path?
EXPLOITABILITY = {
    # Fully automatic — triggers on git push / every commit
    "pre_commit_hook_repo":         1.0,
    # DNS — every visitor to the subdomain
    "cname_terraform":              1.0,
    "cname_terraform_name":         1.0,
    "cname_zone_file":              1.0,
    "github_pages_cname":           0.9,
    "k8s_external_dns":             0.9,
    "cname_ansible":                0.9,
    "cname_pulumi":                 0.9,
    "ns_delegation":                1.0,
    "github_reusable_workflow":     1.0,
    "github_action":                1.0,
    "github_actions_job_image":     1.0,
    "gitlab_ci_include_remote":     1.0,
    "gitlab_ci_include_project":    0.9,
    "circleci_orb":                 0.9,
    "bitbucket_pipe":               0.9,
    "azure_devops_template":        0.8,
    "jenkins_agent_docker":         0.9,
    "curl_bash":                    0.9,
    "wget_pipe":                    0.9,
    "dockerfile_from":              0.9,
    "docker_compose_image":         0.8,
    # Kubernetes — auto-sync
    "argocd_app_source":            1.0,
    "kustomize_remote_base":        0.9,
    "k8s_image_ref":                0.8,
    "k8s_init_container":           0.8,
    # Frontend — every page load
    "cdn_script_tag":               1.0,
    "service_worker_import":        0.9,
    "cdn_script_no_sri":            0.8,
    "css_import_external":          0.7,
    "css_link_external":            0.6,
    # Auth — on every login
    "oauth_redirect_uri":           0.9,
    "saml_metadata_url":            0.8,
    "oidc_discovery_url":           0.8,
    "firebase_config":              0.4,
    # Desktop — auto-update
    "electron_update_url":          1.0,
    "react_native_codepush":        0.9,
    "android_gradle_repo":          0.5,
    # Packages
    "npm_package":                  0.9,
    "pypi_package":                 0.9,
    "pip_install_inline":           0.8,
    "npm_private_registry":         1.0,
    "pypi_index_url":               1.0,
    "go_module":                    0.8,
    "go_replace":                   0.9,
    "cargo_git_dep":                0.8,
    "rubygems_git":                 0.8,
    "helm_chart_repo":              0.8,
    "helm_repo_add":                0.7,
    "cocoapods_pod":                0.7,
    "cocoapods_git":                0.8,
    "swift_package":                0.8,
    "gradle_plugin":                0.7,
    "gradle_repo_url":              0.7,
    "bazel_http_archive":           0.7,
    "mix_dependency":               0.6,
    "sbt_plugin":                   0.6,
    "conda_channel":                0.5,
    "pub_package":                  0.5,
    "ansible_galaxy_role":          0.7,
    "ansible_galaxy_git":           0.8,
    "puppet_forge_module":          0.6,
    "chef_cookbook":                0.6,
    # Infrastructure
    "terraform_module_git":         0.8,
    "cloudformation_template_url":  0.8,
    "cloudformation_s3_ref":        0.8,
    "dvc_remote":                   0.7,
    "huggingface_from_pretrained":  0.8,
    "huggingface_pipeline":         0.8,
    "huggingface_dataset":          0.6,
    "jupyter_pip":                  0.6,
    "jupyter_wget":                 0.6,
    "model_file_download":          0.5,
    "pickle_download":              0.8,
    "ollama_model":                 0.6,
    "gguf_model_download":          0.5,
    "mlflow_tracking_uri":          0.6,
    "wandb_artifact":               0.5,
    "homebrew_tap":                 0.7,
    "renovate_config_preset":       0.7,
    "devcontainer_image":           0.6,
    "gitpod_config":                0.6,
    "webhook_url":                  0.7,
    "slack_webhook":                0.5,
    "discord_webhook":              0.4,
    "ssh_known_hosts_scan":         0.7,
    "install_script_url":           0.6,
    # Semi-manual
    "maven_dependency":             0.5,
    "nuget_package":                0.5,
    "rubygems_source":              0.5,
    "composer_package":             0.5,
    "vscode_extension":             0.4,
    "homebrew_install":             0.4,
    "github_codeowners":            0.3,
    "generic_http_url":             0.2,
}


@dataclass
class ConfidenceResult:
    level: str              # HIGH / MEDIUM / LOW / NONE
    score: float            # 0.0 – 1.0
    reason: str             # human-readable explanation
    is_likely_private: bool = False
    is_dep_confusion: bool  = False


@dataclass 
class RiskResult:
    score: int              # 0–100
    label: str              # CRITICAL / HIGH / MEDIUM / LOW / INFO
    impact: float
    confidence: float
    blast_radius: float
    exploitability: float
    breakdown: str          # human-readable formula result


def score_to_label(score: int) -> str:
    if score >= 80: return "CRITICAL"
    if score >= 60: return "HIGH"
    if score >= 40: return "MEDIUM"
    if score >= 20: return "LOW"
    return "INFO"


# ─── CONFIDENCE LOGIC PER SERVICE ─────────────────────────────────────────────

# Patterns that suggest a package/resource is intentionally internal
INTERNAL_NAME_PATTERNS = [
    re.compile(r'internal', re.I),
    re.compile(r'private', re.I),
    re.compile(r'corp', re.I),
    re.compile(r'enterprise', re.I),
    re.compile(r'^[a-z]+-(?:common|core|utils|lib|sdk|api|service|client|server)$', re.I),
]

VERY_SHORT_GENERIC = re.compile(r'^[a-z]{1,4}$')

WELL_KNOWN_DOMAINS = {
    'github.com', 'gitlab.com', 'bitbucket.org', 'npmjs.com',
    'pypi.org', 'golang.org', 'pkg.go.dev', 'hub.docker.com',
    'ghcr.io', 'registry.terraform.io', 'huggingface.co',
    'wandb.ai', 'mlflow.org', 'anaconda.com', 'conda.io',
}


def _looks_internal(name: str) -> bool:
    name_lower = name.lower()
    for pat in INTERNAL_NAME_PATTERNS:
        if pat.search(name_lower):
            return True
    return False


# Well-known packages that would be LOW confidence even if a 404 is returned —
# these are so widely used that a 404 is far more likely a transient error,
# rate limit, or API issue than a genuine abandonment.
# They are NOT suppressed (attacker could theoretically claim them eventually)
# but confidence is LOW so they don't crowd out real findings.
WELL_KNOWN_PYPI = {
    "numpy", "pandas", "scipy", "matplotlib", "seaborn", "tensorflow",
    "torch", "torchvision", "torchaudio", "keras", "sklearn", "scikit-learn",
    "flask", "django", "fastapi", "starlette", "uvicorn", "requests",
    "httpx", "aiohttp", "boto3", "botocore", "pydantic", "sqlalchemy",
    "celery", "redis", "pillow", "pytest", "black", "mypy", "setuptools",
    "pip", "wheel", "click", "cryptography", "jupyter", "ipython",
    "transformers", "datasets", "tokenizers", "accelerate", "langchain",
    "openai", "anthropic", "tqdm", "rich", "pyyaml", "python-dotenv",
}

WELL_KNOWN_NPM = {
    "react", "react-dom", "lodash", "axios", "express", "typescript",
    "webpack", "vite", "eslint", "prettier", "jest", "vue", "next",
    "nuxt", "tailwindcss", "moment", "dayjs", "uuid", "dotenv",
    "aws-sdk",
}

WELL_KNOWN_DOCKER = {
    "ubuntu", "debian", "alpine", "python", "node", "golang", "nginx",
    "redis", "postgres", "mysql", "mongo", "scratch", "busybox",
    "amazonlinux", "centos", "fedora",
}

WELL_KNOWN_ACTIONS = {
    "actions", "docker", "github", "aws-actions", "google-github-actions",
    "azure", "hashicorp", "codecov", "softprops",
}

WELL_KNOWN_HELM_ORGS = {
    "charts.helm.sh", "charts.bitnami.com", "kubernetes.github.io",
    "helm.nginx.com", "grafana.github.io", "prometheus-community.github.io",
    "charts.jetstack.io", "aws.github.io",
}

WELL_KNOWN_CIRCLECI_ORGS = {"circleci"}

WELL_KNOWN_ANSIBLE_ORGS = {
    "ansible", "community", "amazon", "google", "kubernetes", "redhat",
}

WELL_KNOWN_COCOAPODS = {
    "alamofire", "sdwebimage", "swiftyjson", "snapkit", "kingfisher",
    "rxswift", "rxcocoa", "moya", "lottie",
}

WELL_KNOWN_GRADLE_PREFIXES = (
    "com.android.", "org.jetbrains.", "org.springframework.",
    "io.spring.", "com.google.", "com.squareup.",
)

WELL_KNOWN_K8S_REGISTRIES = (
    "k8s.gcr.io/", "registry.k8s.io/", "gcr.io/google-containers/",
    "gcr.io/distroless/", "quay.io/coreos/", "quay.io/prometheus/",
    "quay.io/argoproj/", "prom/", "grafana/", "fluent/", "otel/",
)


def _is_well_known_resource(ref_type: str, resource: str) -> tuple:
    """
    Returns (is_well_known: bool, reason: str).
    Well-known resources get LOW confidence rather than HIGH even when DEAD —
    they are not suppressed but we flag that manual verification is needed
    because a 404 on numpy is almost certainly a transient API error.
    """
    r = resource.lower().strip().strip("'\"")

    if ref_type in ("pypi_package", "pip_install_inline", "jupyter_pip"):
        base = re.split(r'[\s>=<!~^\[]', r)[0]
        if base in WELL_KNOWN_PYPI:
            return True, f"'{base}' is a top-tier PyPI package — 404 is likely transient API error, not abandonment. Verify manually before acting."

    if ref_type == "npm_package":
        name = r.split("@")[0].lstrip('"').rstrip('"')
        if name in WELL_KNOWN_NPM:
            return True, f"'{name}' is a top-tier npm package — 404 likely transient. Verify manually."

    if ref_type in ("dockerfile_from", "docker_compose_image", "k8s_image_ref", "k8s_init_container"):
        base = r.split(":")[0].split("/")[-1]
        if base in WELL_KNOWN_DOCKER:
            return True, f"'{base}' is an official Docker Library image — 404 should not be possible. Check Docker Hub directly."
        for reg in WELL_KNOWN_K8S_REGISTRIES:
            if r.startswith(reg):
                return True, f"Official Kubernetes/CNCF registry prefix — verify namespace deletion directly on registry."

    if ref_type in ("github_action", "github_reusable_workflow"):
        owner = r.split("/")[0]
        if owner in WELL_KNOWN_ACTIONS:
            return True, f"'{owner}' is an official GitHub Actions org — 404 should not be possible. Verify account status directly on GitHub."

    if ref_type == "helm_chart_repo":
        for org in WELL_KNOWN_HELM_ORGS:
            if org in r:
                return True, f"Well-known Helm chart org '{org}' — verify repo is actually dead before acting."

    if ref_type == "circleci_orb":
        owner = r.split("/")[0]
        if owner in WELL_KNOWN_CIRCLECI_ORGS:
            return True, f"Official CircleCI org — verify orb deletion directly on CircleCI."

    if ref_type == "ansible_galaxy_role":
        ns = r.split(".")[0]
        if ns in WELL_KNOWN_ANSIBLE_ORGS:
            return True, f"Official Ansible Galaxy namespace '{ns}' — verify deletion directly on Galaxy."

    if ref_type == "cocoapods_pod":
        if r in WELL_KNOWN_COCOAPODS:
            return True, f"Well-known CocoaPod — verify on trunk.cocoapods.org before acting."

    if ref_type == "gradle_plugin":
        for prefix in WELL_KNOWN_GRADLE_PREFIXES:
            if r.startswith(prefix):
                return True, f"Well-known Gradle plugin namespace '{prefix}*' — verify on Plugin Portal."

    return False, ""


# Paths that suggest the reference is in test/example/docs context
# References here get confidence downgraded by one level — not skipped
TEST_PATH_PATTERNS = re.compile(
    r'(?:^|/)'
    r'(?:test|tests|spec|specs|__tests__|'
    r'example|examples|sample|samples|'
    r'docs|documentation|doc|'
    r'fixtures|fixture|testdata|test_data|'
    r'mock|mocks|stub|stubs|'
    r'demo|demos|tutorial|tutorials|'
    r'playground|sandbox|'
    r'vendor|third[_-]party|'
    r'changelog|history|'
    r'\.github/ISSUE_TEMPLATE|\.github/PULL_REQUEST_TEMPLATE)'
    r'(?:/|$)',
    re.IGNORECASE
)

CONFIDENCE_DOWNGRADE_REASON = (
    "Found in test/example/docs path — "
    "likely a fixture or documentation reference, not production. "
    "Verify this path is actually applied/executed before acting."
)


def _path_is_test_context(file_path: str) -> bool:
    """Return True if the file path suggests a test/example/docs context."""
    return bool(TEST_PATH_PATTERNS.search(file_path))


def compute_confidence(
    ref_type: str,
    resource: str,
    api_status: str,
    api_detail: str,
    has_private_index: bool = False,
    ref_count: int = 1,
    file_path: str = "",
) -> ConfidenceResult:
    """
    Compute confidence level. Wraps _compute_confidence_inner and applies
    path-context downgrade for test/example/docs files.
    """
    result = _compute_confidence_inner(
        ref_type, resource, api_status, api_detail,
        has_private_index, ref_count
    )

    # Post-process: downgrade confidence for test/example/docs paths
    # NONE stays NONE (active/suppressed), LOW stays LOW (already minimum)
    # HIGH → MEDIUM, MEDIUM → LOW for test paths
    if (result.level not in (CONFIDENCE_NONE,) and
            _path_is_test_context(file_path)):
        downgrade = {
            CONFIDENCE_HIGH:   CONFIDENCE_MEDIUM,
            CONFIDENCE_MEDIUM: CONFIDENCE_LOW,
            CONFIDENCE_LOW:    CONFIDENCE_LOW,
        }
        new_level = downgrade.get(result.level, result.level)
        new_score = max(0.0, result.score - 0.35)
        return ConfidenceResult(
            level=new_level,
            score=round(new_score, 2),
            reason=result.reason + f" | PATH CONTEXT: {CONFIDENCE_DOWNGRADE_REASON}",
            is_likely_private=result.is_likely_private,
            is_dep_confusion=result.is_dep_confusion,
        )

    return result


def _compute_confidence_inner(
    ref_type: str,
    resource: str,
    api_status: str,
    api_detail: str,
    has_private_index: bool = False,
    ref_count: int = 1,
) -> ConfidenceResult:
    """
    Compute confidence level for a finding based on service-specific logic.
    """

    # ── NONE cases — suppress entirely ───────────────────────────────────────
    if api_status == "ACTIVE":
        return ConfidenceResult(CONFIDENCE_NONE, 0.0, "Resource is active and reachable")

    if api_status == "UNKNOWN":
        return ConfidenceResult(CONFIDENCE_LOW, 0.3,
            "Could not verify — network error or rate limit. Manual check recommended.")

    # api_status == "DEAD" from here on

    # ── Well-known resource check ─────────────────────────────────────────────
    # These are not suppressed (attack surface preserved) but confidence is
    # capped at LOW because a 404 on e.g. numpy or ubuntu is almost certainly
    # a transient API error rather than genuine abandonment.
    is_wk, wk_reason = _is_well_known_resource(ref_type, resource)
    if is_wk:
        return ConfidenceResult(CONFIDENCE_LOW, 0.25,
            f"Well-known resource: {wk_reason}")
    if ref_type in ("github_action", "git_submodule", "terraform_module_git",
                     "cargo_git_dep", "rubygems_git", "go_replace", "go_module"):
        if "CLAIMABLE" in api_detail and "account" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 1.0,
                "GitHub API confirmed: account does not exist — username is claimable")
        if "CLAIMABLE" in api_detail and "repo" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "GitHub API confirmed: repo deleted. Account exists but repo is gone")
        if "ARCHIVED" in api_detail.upper():
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "Repo is archived — maintainer may have abandoned it")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
            "GitHub returned non-200 — likely deleted but could not confirm account status")

    # ── S3 / GCS Buckets ──────────────────────────────────────────────────────
    if ref_type in ("cloudformation_s3_ref", "dvc_remote") or \
       resource.startswith("s3://") or resource.startswith("gs://"):
        if "NoSuchBucket" in api_detail or "does not exist" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 1.0,
                "Cloud provider explicitly confirmed: bucket name is free to register")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "Bucket confirmed claimable by cloud provider response")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5,
            "Bucket appears gone but cloud provider response was ambiguous")

    # ── PyPI ──────────────────────────────────────────────────────────────────
    if ref_type in ("pypi_package", "pip_install_inline", "jupyter_pip"):
        pkg_name = resource.split("==")[0].split(">=")[0].split("<=")[0].strip()

        # Private index present → likely intentionally private
        if has_private_index:
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                "Private PyPI index detected in same repo — package may be intentionally "
                "private. Check if public fallback is enabled → dependency confusion risk",
                is_likely_private=True,
                is_dep_confusion=has_private_index)

        # Internal-looking name
        if _looks_internal(pkg_name):
            return ConfidenceResult(CONFIDENCE_LOW, 0.35,
                f"Package name '{pkg_name}' appears internal — may be a private package "
                "not published to public PyPI",
                is_likely_private=True)

        # Very short/generic name
        if VERY_SHORT_GENERIC.match(pkg_name):
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                f"Package name '{pkg_name}' is very short/generic — high false positive risk")

        # Normal abandoned package
        return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
            f"Package '{pkg_name}' confirmed absent from public PyPI — "
            "name is available to register. setup.py runs at install time → RCE risk")

    # ── PyPI private index (dependency confusion) ─────────────────────────────
    if ref_type == "pypi_index_url":
        return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
            "Custom PyPI index found. Verify if --extra-index-url is used "
            "(fallback to public) vs --index-url (exclusive). Former = dep confusion risk",
            is_dep_confusion=True)

    # ── npm ───────────────────────────────────────────────────────────────────
    if ref_type == "npm_package":
        pkg = resource.strip().strip('"\'').split("@")[0].lstrip('"')
        if _looks_internal(pkg):
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                f"npm package '{pkg}' appears internal — may not be on public registry",
                is_likely_private=True)
        if VERY_SHORT_GENERIC.match(pkg):
            return ConfidenceResult(CONFIDENCE_LOW, 0.25,
                "Very short package name — high false positive risk")
        # Scoped package
        if resource.startswith("@"):
            scope = resource.split("/")[0]
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                f"Scoped npm package missing. If scope {scope} is also unregistered → "
                "scope takeover is possible (worse than single package hijack)")
        return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
            f"npm package confirmed absent from public registry — name claimable")

    if ref_type == "npm_private_registry":
        return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
            "Custom npm registry found — verify if public registry is used as fallback. "
            "If yes → dependency confusion attack is possible",
            is_dep_confusion=True)

    # ── Docker ────────────────────────────────────────────────────────────────
    if ref_type in ("dockerfile_from", "docker_compose_image", "github_actions_job_image"):
        if "CLAIMABLE" in api_detail and "namespace" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "Container namespace confirmed deleted — claimable on registry")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "Container image confirmed absent — namespace or image name claimable")
        if ":latest" in resource:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "Image uses mutable :latest tag — even if currently active, "
                "tag can be overwritten silently")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.55,
            "Container image not found — may be private or recently deleted")

    # ── HuggingFace ───────────────────────────────────────────────────────────
    if ref_type in ("huggingface_from_pretrained", "huggingface_pipeline",
                     "huggingface_dataset"):
        if "account" in api_detail.lower() and "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "HuggingFace account confirmed deleted — username claimable. "
                "Backdoored weights would be served to production inference")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.65,
                "HF model/dataset deleted but account may still exist — "
                "repo name claimable by that user or anyone if account also deleted")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5,
            "HuggingFace resource not found — verify manually")

    # ── Domains / URLs (curl|bash, webhooks, install scripts) ─────────────────
    if ref_type in ("curl_bash", "wget_pipe", "install_script_url",
                     "webhook_url", "generic_http_url"):
        if "NXDOMAIN" in api_detail or "does not resolve" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "DNS NXDOMAIN confirmed — domain is not registered and is claimable")
        if "404" in api_detail and "domain alive" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_LOW, 0.35,
                "Domain is alive but specific path returns 404 — "
                "domain is not claimable, only the specific resource is missing")
        if "Connection refused" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.55,
                "Domain resolves but server is unreachable — may be expiring soon")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3,
            "Could not definitively confirm domain claimability — manual WHOIS check recommended")

    # ── SSH known_hosts ───────────────────────────────────────────────────────
    if ref_type == "ssh_known_hosts_scan":
        if "NXDOMAIN" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "Domain used in ssh-keyscan does not resolve — "
                "if registered by attacker, CI pipeline will trust their SSH server (MITM)")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5,
            "SSH keyscan domain status unclear — manual check recommended")

    # ── Pickle / model downloads ──────────────────────────────────────────────
    if ref_type in ("pickle_download", "model_file_download"):
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "Download URL points to a dead domain/bucket. "
                "Pickle files execute arbitrary Python on load → instant RCE if claimed")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5,
            "Download URL appears dead — verify the source domain/bucket status")

    # ── Homebrew ──────────────────────────────────────────────────────────────
    if ref_type in ("homebrew_tap", "homebrew_install"):
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "GitHub account backing this Homebrew tap is gone — "
                "tap is claimable → malicious formula would execute on developer machines")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5,
            "Homebrew tap account status unclear")

    # ── Terraform registry modules ────────────────────────────────────────────
    if ref_type in ("terraform_module_registry", "terraform_provider"):
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
            "Terraform registry module not found — verify if namespace is claimable")

    # ── CloudFormation ────────────────────────────────────────────────────────
    if ref_type == "cloudformation_template_url":
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "CloudFormation template S3 bucket is claimable — "
                "attacker-controlled template can define IAM roles and network rules")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.55,
            "CloudFormation template URL appears dead — verify bucket ownership")

    # ── Pre-commit hooks ──────────────────────────────────────────────────────
    if ref_type == "pre_commit_hook_repo":
        if "github.com" in resource:
            if "CLAIMABLE" in api_detail and "account" in api_detail.lower():
                return ConfidenceResult(CONFIDENCE_HIGH, 1.0,
                    "GitHub account backing pre-commit hook is gone — claimable. "
                    "Every developer running pre-commit install would execute attacker code")
            if "CLAIMABLE" in api_detail:
                return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                    "Pre-commit hook repo confirmed deleted")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
            "Pre-commit hook repo status unclear — manual check recommended")

    # ── GitHub reusable workflow ──────────────────────────────────────────────
    if ref_type == "github_reusable_workflow":
        if "CLAIMABLE" in api_detail and "account" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 1.0,
                "GitHub account hosting reusable workflow is gone — claimable. "
                "All calling workflows inherit caller secrets → full CI/CD secret exfiltration")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "Reusable workflow repo confirmed deleted")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6, "Workflow repo status unclear")

    # ── CircleCI Orb ─────────────────────────────────────────────────────────
    if ref_type == "circleci_orb":
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "CircleCI orb namespace/name confirmed not found — claimable on CircleCI registry")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "CircleCI orb status unclear")

    # ── GitLab CI ─────────────────────────────────────────────────────────────
    if ref_type in ("gitlab_ci_include_remote", "gitlab_ci_include_project"):
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "GitLab CI remote include URL is dead — attacker controls entire pipeline definition")
        if "404" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "GitLab CI include URL returns 404 — may be dead or private")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3, "Cannot confirm GitLab CI include status")

    # ── Bitbucket / Azure DevOps ──────────────────────────────────────────────
    if ref_type in ("bitbucket_pipe", "azure_devops_template"):
        if "CLAIMABLE" in api_detail or "NXDOMAIN" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.65,
                f"CI/CD resource appears gone — manual verification on platform required")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3, "Cannot auto-verify — check platform manually")

    # ── Kubernetes ────────────────────────────────────────────────────────────
    if ref_type in ("k8s_image_ref", "k8s_init_container"):
        if "CLAIMABLE" in api_detail and "namespace" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "Container namespace gone — claimable. Image is directly deployed to K8s cluster")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.65,
                "K8s image not found — may be private or abandoned")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "K8s image status unclear")

    if ref_type == "kustomize_remote_base":
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "Kustomize remote base repo is claimable — attacker can inject arbitrary "
                "K8s manifests into your cluster deployments")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "Kustomize base status unclear")

    if ref_type == "argocd_app_source":
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "ArgoCD source repo is claimable — ArgoCD will auto-sync malicious manifests to cluster")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "ArgoCD source status unclear")

    # ── Helm ──────────────────────────────────────────────────────────────────
    if ref_type in ("helm_chart_repo", "helm_repo_add"):
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "Helm chart repository is unreachable/dead — "
                "attacker can serve malicious charts deployed to Kubernetes")
        if "404" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.55,
                "Helm repo returns 404 — may be dead or moved")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3, "Helm repo status unclear")

    # ── CocoaPods ─────────────────────────────────────────────────────────────
    if ref_type == "cocoapods_pod":
        if _looks_internal(resource.strip("'\"")):
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                "CocoaPod name appears internal — may be a private pod", is_likely_private=True)
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "CocoaPods trunk confirmed: pod not found — claimable. "
                "CVE-2024-38368 class: thousands of pods were hijackable via orphaned accounts")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "CocoaPod status unclear")

    if ref_type == "cocoapods_git":
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "CocoaPods git source repo deleted — claimable")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.55, "CocoaPod git source unclear")

    # ── Swift Package ─────────────────────────────────────────────────────────
    if ref_type == "swift_package":
        if "CLAIMABLE" in api_detail and "account" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "Swift package repo account gone — claimable. "
                "SPM fetches and compiles code directly from this repo")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "Swift package repo deleted — claimable")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "Swift package repo status unclear")

    # ── Gradle ────────────────────────────────────────────────────────────────
    if ref_type in ("gradle_plugin", "gradle_repo_url", "android_gradle_repo"):
        if _looks_internal(resource):
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                "Gradle plugin/repo appears internal", is_likely_private=True)
        if "CLAIMABLE" in api_detail or "NXDOMAIN" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "Gradle plugin/repo not found — may be claimable on Plugin Portal or Maven")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3,
            "Gradle resource status unclear — manual check recommended")

    # ── Ansible Galaxy ────────────────────────────────────────────────────────
    if ref_type in ("ansible_galaxy_role", "ansible_galaxy_git"):
        if "CLAIMABLE" in api_detail and "namespace" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                "Ansible Galaxy namespace confirmed gone — claimable. "
                "Roles execute on all managed servers → RCE across infrastructure")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.8,
                "Ansible Galaxy role not found — claimable")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "Galaxy role status unclear")

    # ── Puppet / Chef ─────────────────────────────────────────────────────────
    if ref_type in ("puppet_forge_module", "chef_cookbook"):
        if "CLAIMABLE" in api_detail or "NXDOMAIN" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                f"Config management module/cookbook appears gone — manual verify on Forge/Supermarket")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3, "Cannot auto-verify — check platform manually")

    # ── Frontend / CDN ────────────────────────────────────────────────────────
    if ref_type == "cdn_script_tag":
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "Script src domain is dead/claimable — instant XSS on every page visitor "
                "with no user interaction required")
        if "404" in api_detail and "domain alive" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                "Domain alive but specific path missing — domain not claimable")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.55,
            "External script domain status unclear — check manually")

    if ref_type == "service_worker_import":
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "Service worker importScripts domain dead — claimable. "
                "Service workers intercept ALL network requests with full scope privileges")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "Service worker domain unclear")

    if ref_type in ("cdn_script_no_sri", "css_import_external", "css_link_external"):
        if "NXDOMAIN" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "External resource domain is dead — claimable for content injection")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "External resource status unclear")

    # ── Authentication ────────────────────────────────────────────────────────
    if ref_type in ("oauth_redirect_uri", "saml_metadata_url", "oidc_discovery_url"):
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "Auth endpoint domain is dead/claimable — "
                "expired OAuth redirect URI → attacker receives authorization codes → "
                "full account takeover for ALL users")
        if "Well-known auth provider" in api_detail:
            return ConfidenceResult(CONFIDENCE_NONE, 0.0,
                "Well-known auth provider — always active")
        if "404" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "Auth endpoint returns 404 — domain alive but endpoint missing")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3,
            "Auth endpoint status unclear — manual check critical for this finding type")

    if ref_type == "firebase_config":
        return ConfidenceResult(CONFIDENCE_LOW, 0.3,
            "Firebase project reference — project reclamation is complex, "
            "but exposed API keys are still a data exposure risk")

    # ── Desktop / Mobile ──────────────────────────────────────────────────────
    if ref_type == "electron_update_url":
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                "Electron update server domain is dead — claimable. "
                "Attacker serves malicious binaries to ALL application users automatically")
        if "Connection refused" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "Update server unreachable — domain resolves but server down, may be expiring")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3, "Update server status unclear")

    if ref_type == "react_native_codepush":
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "CodePush server domain dead — OTA update mechanism compromised")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "CodePush server status unclear")

    # ── Developer Tooling Extended ────────────────────────────────────────────
    if ref_type == "renovate_config_preset":
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "Renovate preset repo is claimable — attacker controls dependency update bot. "
                "Can configure auto-merge of malicious dependency updates")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "Renovate preset repo status unclear")

    if ref_type == "github_codeowners":
        if "CLAIMABLE" in api_detail and "account" in api_detail.lower():
            return ConfidenceResult(CONFIDENCE_HIGH, 0.8,
                "CODEOWNERS user account is gone — claimable. "
                "New account owner gets PR review/approval access for all protected paths")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "CODEOWNERS user status unclear")

    if ref_type in ("devcontainer_image", "gitpod_config"):
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "Dev container image namespace claimable — "
                "backdoored image runs in developer environment with full source code access")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "Dev container image status unclear")

    # ── AI/ML Extended ────────────────────────────────────────────────────────
    if ref_type in ("ollama_model", "gguf_model_download"):
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "LLM model download URL is dead — model files can contain executable hooks")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "LLM model source status unclear")

    # ── Webhooks (SaaS) ───────────────────────────────────────────────────────
    if ref_type in ("slack_webhook", "discord_webhook"):
        # These are about leaked credentials, not domain claimability
        return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
            "Webhook URL found in code — if still valid, allows message injection into "
            "internal channels. Rotate immediately if exposed in public repo")

    # ── pub.dev ───────────────────────────────────────────────────────────────
    if ref_type == "pub_package":
        if _looks_internal(resource.strip()):
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                "Dart package name appears internal", is_likely_private=True)
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "pub.dev package not found — name may be claimable")
        return ConfidenceResult(CONFIDENCE_LOW, 0.3, "pub.dev package status unclear")

    # ── Bazel ─────────────────────────────────────────────────────────────────
    if ref_type == "bazel_http_archive":
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.85,
                "Bazel external dependency URL is dead — executes at build time → RCE in build")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5, "Bazel dependency URL status unclear")

    # ── DNS / Subdomain Takeover ──────────────────────────────────────────────
    if ref_type in ("cname_terraform", "cname_terraform_name", "cname_zone_file",
                    "github_pages_cname", "k8s_external_dns", "cname_ansible",
                    "cname_pulumi"):
        if "Takeover fingerprint confirmed" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 1.0,
                f"Fingerprint match confirmed in HTTP response — subdomain takeover is verified. {api_detail}")
        if "NXDOMAIN confirmed" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.95,
                f"NXDOMAIN confirmed — target service deprovisioned, subdomain claimable. {api_detail}")
        if "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 0.9,
                f"Subdomain takeover confirmed claimable. {api_detail}")
        if "DNS failed" in api_detail:
            return ConfidenceResult(CONFIDENCE_MEDIUM, 0.6,
                "DNS resolution failed for CNAME target — likely abandoned but fingerprint unverified")
        if "not in fingerprint database" in api_detail:
            return ConfidenceResult(CONFIDENCE_LOW, 0.3,
                "CNAME target service not in takeover fingerprint DB — manual check with subzy/subjack recommended")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5,
            "CNAME target identified but takeover status uncertain — verify manually")

    if ref_type == "ns_delegation":
        if "NXDOMAIN" in api_detail or "CLAIMABLE" in api_detail:
            return ConfidenceResult(CONFIDENCE_HIGH, 1.0,
                "NS nameserver domain is dead — registering it gives full DNS control over the entire zone. MAXIMUM IMPACT.")
        if "Well-known nameserver" in api_detail:
            return ConfidenceResult(CONFIDENCE_NONE, 0.0, "Well-known nameserver provider — always active")
        return ConfidenceResult(CONFIDENCE_MEDIUM, 0.5,
            "NS delegation domain status unclear — verify WHOIS expiry manually")

    # ── Fallback ──────────────────────────────────────────────────────────────
    return ConfidenceResult(CONFIDENCE_LOW, 0.3,
        "Could not apply service-specific confidence logic — manual review required")


def compute_blast_radius(ref_count: int) -> float:
    """How many repos/files reference the same resource."""
    if ref_count >= 16: return 1.0
    if ref_count >= 6:  return 0.8
    if ref_count >= 2:  return 0.5
    return 0.2


def compute_risk_score(
    ref_type: str,
    confidence: ConfidenceResult,
    ref_count: int = 1,
) -> RiskResult:
    """
    Risk Score = (Impact × 0.40) + (Confidence × 0.25) + (BlastRadius × 0.25) + (Exploitability × 0.10)
    Normalized to 0–100.
    """
    if confidence.level == CONFIDENCE_NONE:
        return RiskResult(0, "INFO", 0, 0, 0, 0, "Suppressed — resource is active or unresolvable")

    impact_raw    = IMPACT_WEIGHTS.get(ref_type, 3) / 10.0
    conf_raw      = confidence.score
    blast_raw     = compute_blast_radius(ref_count)
    exploit_raw   = EXPLOITABILITY.get(ref_type, 0.3)

    weighted = (
        impact_raw  * 0.40 +
        conf_raw    * 0.25 +
        blast_raw   * 0.25 +
        exploit_raw * 0.10
    )

    score = min(100, int(weighted * 100))
    label = score_to_label(score)

    breakdown = (
        f"Impact {impact_raw*10:.0f}/10 × 0.40  +  "
        f"Confidence {conf_raw:.2f} × 0.25  +  "
        f"BlastRadius {blast_raw:.2f} × 0.25  +  "
        f"Exploitability {exploit_raw:.2f} × 0.10  =  {score}/100"
    )

    return RiskResult(
        score=score,
        label=label,
        impact=impact_raw,
        confidence=conf_raw,
        blast_radius=blast_raw,
        exploitability=exploit_raw,
        breakdown=breakdown,
    )
