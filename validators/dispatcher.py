"""
validators/dispatcher.py
Routes each Reference to the correct validator, then computes
confidence, risk score, applies allowlist suppression, and attaches
the PoC playbook.
"""

import re
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dataclasses import dataclass, field
from typing import Optional
from scanner import Reference

from validators.github_validator import (
    check_github_action, check_github_repo_url, check_github_user
)
from validators.bucket_validator import check_bucket, extract_bucket_name
from validators.package_validator import (
    check_npm, check_npm_scope, check_pypi, check_go_module,
    check_maven, check_nuget, check_cargo, check_rubygems, check_packagist
)
from validators.domain_validator import check_url, check_domain_only, extract_domain
from validators.docker_validator import check_docker_image
from validators.huggingface_validator import check_hf_model, check_hf_dataset
from validators.circleci_validator import check_circleci_orb
from validators.extended_validators import (
    check_cocoapods, check_helm_repo, check_helm_oci,
    check_ansible_galaxy_role, check_ansible_galaxy_collection,
    check_pub_dev, check_gradle_plugin, check_auth_endpoint, check_electron_update
)
from validators.cname_validator import check_cname_takeover, get_service_for_cname

from risk_engine import (
    compute_confidence, compute_risk_score,
    CONFIDENCE_NONE, ConfidenceResult, RiskResult
)
from playbook import get_playbook, format_playbook_text
from allowlist import get_allowlist


@dataclass
class ValidationResult:
    reference: Reference
    status: str
    detail: str
    final_severity: str
    impact_chain: str
    confidence: ConfidenceResult = None
    risk: RiskResult = None
    suppressed: bool = False
    suppression_reason: str = ""
    playbook_text: str = ""
    is_dep_confusion: bool = False
    is_likely_private: bool = False
    action_required: str = ""


def _legacy_severity(status: str, hint: str) -> str:
    if status == "DEAD":
        esc = {"LOW": "MEDIUM", "MEDIUM": "HIGH", "HIGH": "CRITICAL", "CRITICAL": "CRITICAL"}
        return esc.get(hint, hint)
    if status == "ACTIVE":
        return "INFO"
    return hint


def _impact_chain(ref: Reference, status: str) -> str:
    if status != "DEAD":
        return ""
    chains = {
        "github_action":                "Register GitHub account → push malicious action → RCE in CI with full secret access",
        "curl_bash":                    "Register domain/bucket → serve malicious script → RCE on any machine running this",
        "wget_pipe":                    "Register domain/bucket → serve malicious script → RCE",
        "dockerfile_from":              "Register container namespace → push backdoored base image → RCE in every container built",
        "docker_compose_image":         "Register container namespace → push malicious image → RCE in production service",
        "npm_package":                  "Register npm package → publish with malicious postinstall → RCE on npm install",
        "npm_private_registry":         "Dependency confusion → publish higher-versioned package to public → silently installed",
        "pypi_package":                 "Register PyPI package → malicious setup.py → RCE at pip install time",
        "pypi_index_url":               "Dependency confusion → publish to public PyPI → silently pulled over private package",
        "go_module":                    "Register GitHub account → push malicious module → compiled into Go binaries",
        "terraform_module_git":         "Register GitHub account → push malicious Terraform → control cloud IAM/network",
        "cloudformation_template_url":  "Take over S3 bucket → serve malicious CloudFormation → attacker-controlled IAM roles",
        "cloudformation_s3_ref":        "Take over S3 bucket → replace template/binary → infrastructure compromise or RCE",
        "git_submodule":                "Register GitHub account → push malicious code → executed on git clone --recursive",
        "dvc_remote":                   "Take over bucket → inject poisoned training data → persistent model backdoor",
        "huggingface_from_pretrained":  "Register HF account → push backdoored weights → model executes attacker code in production",
        "huggingface_pipeline":         "Register HF account → push backdoored model → production AI pipeline compromised",
        "huggingface_dataset":          "Register HF account → inject poisoned dataset → training data corruption → persistent model backdoor",
        "pickle_download":              "Register domain/bucket → serve malicious .pkl → arbitrary code execution on pickle.load()",
        "model_file_download":          "Register domain/bucket → serve backdoored weights → model compromise in production",
        "webhook_url":                  "Register domain → receive all webhook payloads (may contain tokens) → inject malicious responses",
        "homebrew_tap":                 "Register GitHub account → push malicious Homebrew formula → RCE on developer machines",
        "install_script_url":           "Register domain → serve malicious install.sh → RCE on every developer/CI running onboarding",
        "cargo_git_dep":                "Register GitHub account → push malicious Rust crate → compiled into production binaries",
        "rubygems_git":                 "Register GitHub account → push malicious gem code → executed in Ruby application",
        "ssh_known_hosts_scan":         "Register domain → run SSH server → MITM all SSH traffic from CI pipeline",
        "mlflow_tracking_uri":          "Take over bucket/domain → poison experiment artifacts → compromise model registry",
        "wandb_artifact":               "Register W&B account → serve malicious artifact → training pipeline poisoned",
        "jupyter_wget":                 "Register domain/bucket → serve malicious file → executed in Jupyter notebook environment",
        "jupyter_pip":                  "Register PyPI package → malicious setup.py → RCE when notebook is run",
    }
    return chains.get(ref.ref_type, f"Claimable resource → potential execution via {ref.category}")


def _action_required(ref_type: str, confidence: ConfidenceResult, is_dep_confusion: bool) -> str:
    if confidence.level == CONFIDENCE_NONE:
        return ""
    if is_dep_confusion:
        return "Verify pip/npm config for public fallback → dependency confusion attack possible"
    if confidence.is_likely_private:
        return "Verify if package is intentionally private — check registry config for public fallback"
    actions = {
        "github_action":               "Pin action to commit SHA immediately",
        "curl_bash":                   "Verify domain ownership + vendor the install script",
        "wget_pipe":                   "Verify domain ownership + vendor the install script",
        "dockerfile_from":             "Pin FROM to sha256 digest + use org-controlled base image",
        "pypi_package":                "Check if private — if public, register defensively or fork",
        "pypi_index_url":              "Audit pip config: replace --extra-index-url with --index-url",
        "npm_package":                 "Check if private — if public, register defensively or fork",
        "npm_private_registry":        "Audit .npmrc: ensure no public fallback",
        "terraform_module_git":        "Pin module to commit SHA + mirror to internal registry",
        "cloudformation_template_url": "Move template to org-owned S3 bucket immediately",
        "git_submodule":               "Vendor the submodule into the repo + remove external reference",
        "dvc_remote":                  "Migrate DVC remote to org-owned bucket immediately",
        "huggingface_from_pretrained": "Move model to org private HF repo or internal storage",
        "huggingface_dataset":         "Move dataset to org-controlled storage",
        "pickle_download":             "Replace pickle with safetensors/ONNX + verify all download URLs",
        "model_file_download":         "Move model files to org-controlled storage + add checksums",
        "webhook_url":                 "Update webhook to org-controlled domain immediately",
        "ssh_known_hosts_scan":        "Replace ssh-keyscan with hardcoded verified known_hosts",
        "homebrew_tap":                "Host tap under org GitHub account",
    }
    return actions.get(ref_type, "Replace external reference with org-controlled equivalent")


def _raw_validate(ref: Reference, gh_token: str = None) -> tuple:
    rt = ref.ref_type
    res = ref.resource
    try:
        if rt == "github_action":
            return check_github_action(res, gh_token)
        elif rt in ("curl_bash", "wget_pipe", "install_script_url"):
            url = res if res.startswith("http") else f"https://{res}"
            return check_url(url)
        elif rt in ("dockerfile_from", "docker_compose_image", "github_actions_job_image"):
            if res.startswith("$") or res.startswith("{"):
                return "UNKNOWN", "Variable reference"
            return check_docker_image(res)
        elif rt in ("cloudformation_s3_ref", "dvc_remote") or \
             res.startswith("s3://") or res.startswith("gs://"):
            return check_bucket(res)
        elif rt == "npm_package":
            name = res.split("@")[0].lstrip('"').rstrip('"')
            if not name or len(name) < 2:
                return "UNKNOWN", "Could not parse package name"
            return check_npm(res)
        elif rt == "npm_private_registry":
            return check_url(res)
        elif rt in ("pypi_package", "pip_install_inline"):
            name = re.split(r"[\s>=<!~^\[]", res)[0].strip()
            if not name or name.startswith("-") or name.startswith("#"):
                return "UNKNOWN", "Comment or flag"
            return check_pypi(res)
        elif rt == "pypi_index_url":
            return check_url(res)
        elif rt in ("go_module", "go_replace"):
            return check_go_module(res)
        elif rt == "maven_dependency":
            return "UNKNOWN", "Check pom.xml manually"
        elif rt == "maven_repo":
            return check_url(res)
        elif rt == "nuget_package":
            return check_nuget(res)
        elif rt == "nuget_source":
            if res.startswith("http"):
                return check_url(res)
            return "UNKNOWN", "Non-HTTP NuGet source"
        elif rt in ("cargo_dependency", "cargo_git_dep"):
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            elif res.startswith("http") or res.startswith("git"):
                return check_url(res)
            return check_cargo(res)
        elif rt in ("rubygems_source", "rubygems_git"):
            if rt == "rubygems_git" and "github.com" in res:
                return check_github_repo_url(res, gh_token)
            if rt == "rubygems_git":
                return check_url(res)
            return check_rubygems(res)
        elif rt == "composer_package":
            return check_packagist(res)
        elif rt in ("terraform_module_git", "terraform_module_registry", "terraform_provider"):
            if "github.com" in res or res.startswith("git"):
                return check_github_repo_url(res, gh_token)
            elif res.startswith("http"):
                return check_url(res)
            return "UNKNOWN", "Terraform registry module — manual check"
        elif rt == "cloudformation_template_url":
            if "s3.amazonaws.com" in res or "s3://" in res:
                return check_bucket(res)
            return check_url(res)
        elif rt == "git_submodule":
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)
        elif rt == "ssh_known_hosts_scan":
            return check_domain_only(res)
        elif rt == "huggingface_from_pretrained":
            return check_hf_model(res)
        elif rt == "huggingface_pipeline":
            return check_hf_model(res)
        elif rt == "huggingface_dataset":
            return check_hf_dataset(res)
        elif rt in ("pickle_download", "model_file_download"):
            return check_url(res)
        elif rt in ("mlflow_tracking_uri", "mlflow_artifact"):
            if res.startswith("s3://") or res.startswith("gs://"):
                return check_bucket(res)
            elif res.startswith("http"):
                return check_url(res)
            return "UNKNOWN", "Local path"
        elif rt == "wandb_artifact":
            parts = res.split("/")
            return "UNKNOWN", f"W&B artifact — check wandb.ai/{parts[0] if parts else '?'} manually"
        elif rt == "jupyter_wget":
            return check_url(res)
        elif rt == "jupyter_pip":
            name = re.split(r"[\s>=<!~^\[]", res)[0].strip()
            if not name:
                return "UNKNOWN", "Empty package name"
            return check_pypi(name)
        elif rt in ("homebrew_tap", "homebrew_install"):
            parts = res.split("/")
            if parts:
                return check_github_user(parts[0], gh_token)
            return "UNKNOWN", "Cannot parse tap"
        elif rt == "vscode_extension":
            publisher = res.split(".")[0] if "." in res else res
            return check_url(f"https://marketplace.visualstudio.com/publishers/{publisher}")
        elif rt == "webhook_url":
            return check_url(res)

        # ── New CI/CD ─────────────────────────────────────────────────────────
        elif rt in ("pre_commit_hook_repo", "github_reusable_workflow"):
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)

        elif rt == "circleci_orb":
            return check_circleci_orb(res)

        elif rt in ("gitlab_ci_include_remote",):
            return check_url(res)

        elif rt == "gitlab_ci_include_project":
            # GitLab project path — check via GitLab API
            return check_url(f"https://gitlab.com/{res}")

        elif rt in ("bitbucket_pipe",):
            # Bitbucket pipe namespace/name
            parts = res.split("/")
            if len(parts) >= 1:
                return check_url(f"https://bitbucket.org/{parts[0]}")
            return "UNKNOWN", "Cannot parse Bitbucket pipe"

        elif rt == "azure_devops_template":
            return "UNKNOWN", "Azure DevOps template — manual check required"

        # ── Kubernetes ────────────────────────────────────────────────────────
        elif rt in ("k8s_image_ref", "k8s_init_container"):
            if res.startswith("$") or res.startswith("{"):
                return "UNKNOWN", "Variable reference"
            return check_docker_image(res)

        elif rt in ("kustomize_remote_base", "argocd_app_source"):
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)

        # ── Package Registries Extended ───────────────────────────────────────
        elif rt == "helm_chart_repo":
            if res.startswith("oci://"):
                return check_helm_oci(res)
            return check_helm_repo(res)

        elif rt == "helm_repo_add":
            return check_helm_repo(res)

        elif rt == "gradle_plugin":
            return check_gradle_plugin(res)

        elif rt in ("gradle_repo_url", "android_gradle_repo"):
            return check_url(res)

        elif rt == "cocoapods_pod":
            return check_cocoapods(res)

        elif rt == "cocoapods_git":
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)

        elif rt == "swift_package":
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)

        elif rt == "conda_channel":
            # Conda channels: check if it's a known one or an Anaconda.org channel
            if res.strip() in ("defaults", "conda-forge", "bioconda", "pytorch", "nvidia", "anaconda"):
                return "ACTIVE", f"Official conda channel '{res.strip()}'"
            return check_url(f"https://anaconda.org/{res.strip()}")

        elif rt == "pub_package":
            return check_pub_dev(res)

        elif rt == "bazel_http_archive":
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)

        elif rt in ("mix_dependency",):
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)

        elif rt == "sbt_plugin":
            # sbt plugins are on Maven Central
            return "UNKNOWN", "sbt plugin — check Maven Central manually for groupId"

        # ── Infrastructure Extended ───────────────────────────────────────────
        elif rt in ("ansible_galaxy_role",):
            return check_ansible_galaxy_role(res)

        elif rt == "ansible_galaxy_git":
            if "github.com" in res:
                return check_github_repo_url(res, gh_token)
            return check_url(res)

        elif rt in ("puppet_forge_module",):
            module = res.strip("'\"").replace("-", "/")
            return check_url(f"https://forge.puppet.com/modules/{module}")

        elif rt == "chef_cookbook":
            name = res.strip("'\"")
            return check_url(f"https://supermarket.chef.io/api/v1/cookbooks/{name}")

        # ── Frontend / CDN ────────────────────────────────────────────────────
        elif rt in ("cdn_script_tag", "service_worker_import"):
            domain = extract_domain(res)
            if domain:
                return check_domain_only(domain)
            return "UNKNOWN", "Cannot extract domain"

        elif rt in ("cdn_script_no_sri", "css_import_external", "css_link_external"):
            domain = extract_domain(res)
            if domain:
                return check_domain_only(domain)
            return "UNKNOWN", "Cannot extract domain"

        # ── Authentication ────────────────────────────────────────────────────
        elif rt in ("oauth_redirect_uri", "saml_metadata_url", "oidc_discovery_url"):
            return check_auth_endpoint(res)

        elif rt == "firebase_config":
            return "UNKNOWN", "Firebase config — check Firebase console manually"

        # ── Desktop / Mobile ──────────────────────────────────────────────────
        elif rt == "electron_update_url":
            return check_electron_update(res)

        elif rt == "react_native_codepush":
            return check_url(res) if res.startswith("http") else ("UNKNOWN", "Not an HTTP URL")

        # ── Developer Tooling Extended ────────────────────────────────────────
        elif rt == "renovate_config_preset":
            if "github.com" in res or "/" in res:
                parts = res.split("/")
                if len(parts) >= 2:
                    return check_github_user(parts[0], gh_token)
            return "UNKNOWN", "Cannot parse Renovate preset reference"

        elif rt == "github_codeowners":
            user = res.split("/")[0]
            return check_github_user(user, gh_token)

        elif rt in ("devcontainer_image", "gitpod_config"):
            if res.startswith("$") or res.startswith("{"):
                return "UNKNOWN", "Variable reference"
            return check_docker_image(res)

        # ── AI/ML Extended ────────────────────────────────────────────────────
        elif rt in ("ollama_model", "gguf_model_download"):
            if res.startswith("http"):
                return check_url(res)
            return "UNKNOWN", f"Ollama model '{res}' — check registry.ollama.ai manually"

        # ── Webhooks (SaaS) ───────────────────────────────────────────────────
        elif rt in ("slack_webhook", "discord_webhook"):
            # These are credential leaks not domain claimability issues
            # Return DEAD to trigger the finding — the webhook itself is the issue
            return "DEAD", f"Leaked webhook URL found in code — rotate immediately if in public repo"
        elif rt == "generic_http_url":
            domain = extract_domain(res)
            if domain:
                return check_domain_only(domain)
            return "UNKNOWN", "Cannot extract domain"
        # ── DNS / Subdomain Takeover ──────────────────────────────────────────
        elif rt in ("cname_terraform", "cname_terraform_name", "cname_zone_file",
                    "github_pages_cname", "k8s_external_dns", "cname_ansible",
                    "cname_pulumi"):
            status, detail, _ = check_cname_takeover(res)
            return status, detail

        elif rt == "ns_delegation":
            # NS delegation — check if nameserver domain is alive
            ns_domain = res.rstrip('.')
            # Skip well-known nameserver providers
            well_known_ns = (
                "awsdns", "cloudflare.com", "googledomains.com",
                "domaincontrol.com", "registrar-servers.com",
                "name-services.com", "ns.cloudflare.com",
                "azure-dns.com", "azure-dns.net", "azure-dns.org",
                "nsone.net", "ultradns.net", "dnsimple.com",
            )
            if any(wk in ns_domain.lower() for wk in well_known_ns):
                return "ACTIVE", f"Well-known nameserver provider — always active"
            return check_domain_only(ns_domain)
    except Exception as e:
        return "UNKNOWN", f"Validator error: {str(e)[:100]}"


def validate(ref: Reference, gh_token: str = None,
             has_private_index: bool = False,
             ref_count: int = 1,
             allowlist_path: str = None) -> ValidationResult:

    al = get_allowlist(allowlist_path)
    suppressed, suppress_reason = al.is_suppressed(ref.resource, ref.ref_type, ref.category)

    if suppressed:
        dummy_conf = ConfidenceResult(CONFIDENCE_NONE, 0.0, suppress_reason)
        return ValidationResult(
            reference=ref, status="ACTIVE",
            detail=f"Suppressed: {suppress_reason}",
            final_severity="INFO", impact_chain="",
            confidence=dummy_conf, risk=None,
            suppressed=True, suppression_reason=suppress_reason,
        )

    status, detail = _raw_validate(ref, gh_token)

    confidence = compute_confidence(
        ref_type=ref.ref_type, resource=ref.resource,
        api_status=status, api_detail=detail,
        has_private_index=has_private_index, ref_count=ref_count,
        file_path=ref.file_path,
    )

    risk = compute_risk_score(ref_type=ref.ref_type, confidence=confidence, ref_count=ref_count)

    playbook_text = ""
    if status == "DEAD" and confidence.level != CONFIDENCE_NONE:
        pb = get_playbook(ref.ref_type)
        playbook_text = format_playbook_text(pb, ref.resource)

    return ValidationResult(
        reference=ref, status=status, detail=detail,
        final_severity=_legacy_severity(status, ref.severity_hint),
        impact_chain=_impact_chain(ref, status),
        confidence=confidence, risk=risk,
        suppressed=False, suppression_reason="",
        playbook_text=playbook_text,
        is_dep_confusion=confidence.is_dep_confusion,
        is_likely_private=confidence.is_likely_private,
        action_required=_action_required(ref.ref_type, confidence, confidence.is_dep_confusion),
    )
