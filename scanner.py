"""
scanner.py — Deep file scanner that extracts every external reference
from every file type described in the Dangling Trust research document.
"""

import os
import re
import json
import glob
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Reference:
    """A single external reference found in a file."""

    repo_name: str
    file_path: str
    line_number: int
    line_content: str
    ref_type: str  # e.g. "github_action", "npm_package", "s3_bucket"
    resource: str  # the actual URL / package name / bucket name
    category: str  # e.g. "CI/CD", "Package Registry", "AI/ML"
    severity_hint: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    notes: str = ""


# ─── REGEX PATTERNS ──────────────────────────────────────────────────────────

PATTERNS = {
    # ── CI / CD ──────────────────────────────────────────────────────────────
    "github_action": {
        "category": "CI/CD",
        "severity": "HIGH",
        "regex": re.compile(r'uses:\s+([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+@[^\s\'"]+)'),
        "files": [".github/workflows/*.yml", ".github/workflows/*.yaml"],
        "notes": "GitHub Action — if maintainer account deleted, claimable for RCE in CI",
    },
    "curl_bash": {
        "category": "CI/CD",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'curl\s+[^|]*https?://([^\s\'"<>|]+).*\|\s*(?:bash|sh|zsh)'
        ),
        "files": [
            "**/*.sh",
            "**/*.bash",
            "**/Makefile",
            "**/*.yml",
            "**/*.yaml",
            "**/Dockerfile",
            "**/*.md",
            "**/README*",
        ],
        "notes": "curl|bash pattern — direct RCE if URL is claimable",
    },
    "wget_pipe": {
        "category": "CI/CD",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'wget\s+[^|]*https?://([^\s\'"<>|]+).*\|\s*(?:bash|sh|zsh)'
        ),
        "files": ["**/*.sh", "**/*.yml", "**/*.yaml", "**/Dockerfile"],
        "notes": "wget|bash pattern — direct RCE if URL is claimable",
    },
    "github_actions_job_image": {
        "category": "CI/CD",
        "severity": "HIGH",
        "regex": re.compile(
            r'(?:container|image):\s*["\']?([a-zA-Z0-9._/-]+:[a-zA-Z0-9._-]+)["\']?'
        ),
        "files": [".github/workflows/*.yml", ".github/workflows/*.yaml"],
        "notes": "Container image used in CI job",
    },
    "jenkins_agent_docker": {
        "category": "CI/CD",
        "severity": "HIGH",
        "regex": re.compile(r'docker\.image\(["\']([^"\']+)["\']'),
        "files": ["**/Jenkinsfile", "**/Jenkinsfile.*"],
        "notes": "Jenkins Docker agent image",
    },
    # ── DOCKER ───────────────────────────────────────────────────────────────
    "dockerfile_from": {
        "category": "Container",
        "severity": "HIGH",
        "regex": re.compile(r"^FROM\s+([^\s]+)", re.MULTILINE),
        "files": ["**/Dockerfile", "**/Dockerfile.*", "**/docker-compose*.yml"],
        "notes": "Base image — if registry namespace abandoned, claimable",
    },
    "docker_compose_image": {
        "category": "Container",
        "severity": "HIGH",
        "regex": re.compile(
            r'^\s{0,6}image:\s*["\']?'
            r"([a-zA-Z0-9][a-zA-Z0-9._/-]*(?::[a-zA-Z0-9._-]+)?)"
            r'["\']?\s*(?:#.*)?$',
            re.MULTILINE,
        ),
        "files": ["**/docker-compose*.yml", "**/docker-compose*.yaml"],
        "notes": "Docker Compose service image",
    },
    # ── PACKAGE REGISTRIES ───────────────────────────────────────────────────
    "npm_package": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(r'"([a-zA-Z0-9@._/-]+)":\s*"[~^]?[\d*]+'),
        "files": ["**/package.json"],
        "notes": "npm dependency — check if package/scope still exists on registry",
    },
    "npm_private_registry": {
        "category": "Package Registry",
        "severity": "CRITICAL",
        "regex": re.compile(r"registry\s*=\s*(https?://[^\s\n]+)"),
        "files": ["**/.npmrc", "**/package.json"],
        "notes": "Custom npm registry — check if private with public fallback enabled",
    },
    "pypi_package": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(
            r"^([a-zA-Z0-9_.-]+)\s*(?:[>=<!~^]+[\d.]+)?$", re.MULTILINE
        ),
        "files": ["**/requirements*.txt", "**/constraints*.txt"],
        "notes": "PyPI package — setup.py runs arbitrary code at install time",
    },
    "pip_install_inline": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(r"pip\s+install\s+([a-zA-Z0-9_.,=<>!~\[\] -]+)"),
        "files": ["**/*.sh", "**/Makefile", "**/*.yml", "**/*.yaml", "**/Dockerfile"],
        "notes": "Inline pip install in scripts/CI — no lockfile, no hash pinning",
    },
    "pypi_index_url": {
        "category": "Package Registry",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"(?:index-url|extra-index-url|--index-url)\s*=?\s*(https?://[^\s\n]+)"
        ),
        "files": [
            "**/pip.conf",
            "**/pip.ini",
            "**/setup.cfg",
            "**/requirements*.txt",
            "**/Pipfile",
            "**/*.cfg",
        ],
        "notes": "Custom PyPI index — dependency confusion if public fallback enabled",
    },
    "go_module": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r"require\s+([a-zA-Z0-9._/-]+)\s+v[\d.]+"),
        "files": ["**/go.mod"],
        "notes": "Go module — check if source repo still exists",
    },
    "go_replace": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(r"replace\s+[^\s]+\s+=>\s+([a-zA-Z0-9._/:@-]+)"),
        "files": ["**/go.mod"],
        "notes": "Go replace directive — explicit redirect to external source",
    },
    "maven_repo": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r"<url>(https?://[^<]+)</url>"),
        "files": ["**/pom.xml"],
        "notes": "Maven repository URL — check if still active",
    },
    "maven_dependency": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(
            r"<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>"
        ),
        "files": ["**/pom.xml"],
        "notes": "Maven artifact dependency",
    },
    "nuget_package": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r'<PackageReference\s+Include=["\']([^"\']+)["\']'),
        "files": ["**/*.csproj", "**/*.fsproj", "**/packages.config"],
        "notes": "NuGet package reference",
    },
    "nuget_source": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(
            r'<add\s+key=["\'][^"\']*["\'][^/]*/>\s*value=["\']([^"\']+)["\']|packageSources.*?(https?://[^\s<"\']+)'
        ),
        "files": ["**/NuGet.Config", "**/nuget.config"],
        "notes": "Custom NuGet feed — dependency confusion risk",
    },
    "cargo_dependency": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r'^([a-zA-Z0-9_-]+)\s*=\s*(?:\{[^}]*\}|"[^"]+")'),
        "files": ["**/Cargo.toml"],
        "notes": "Rust crate dependency",
    },
    "cargo_git_dep": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(r'git\s*=\s*["\']([^"\']+)["\']'),
        "files": ["**/Cargo.toml"],
        "notes": "Cargo git dependency — direct GitHub/GitLab source",
    },
    "rubygems_source": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r'gem\s+["\']([^"\']+)["\']'),
        "files": ["**/Gemfile"],
        "notes": "RubyGem dependency",
    },
    "rubygems_git": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(
            r'gem\s+["\'][^"\']+["\'].*:git\s*=>\s*["\']([^"\']+)["\']'
        ),
        "files": ["**/Gemfile"],
        "notes": "RubyGem git source — direct repo reference",
    },
    "composer_package": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r'"([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)":\s*"[^"]*"'),
        "files": ["**/composer.json"],
        "notes": "PHP Composer package",
    },
    # ── INFRASTRUCTURE / IAC ─────────────────────────────────────────────────
    "terraform_module_git": {
        "category": "Infrastructure",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'source\s*=\s*["\'](?:git::)?(https?://[^"\']+|git@[^"\']+)["\']'
        ),
        "files": ["**/*.tf"],
        "notes": "Terraform module from git — controls cloud infrastructure definition",
    },
    "terraform_module_registry": {
        "category": "Infrastructure",
        "severity": "HIGH",
        "regex": re.compile(
            r'source\s*=\s*["\']([a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+)["\']'
        ),
        "files": ["**/*.tf"],
        "notes": "Terraform registry module — check if namespace still exists",
    },
    "terraform_provider": {
        "category": "Infrastructure",
        "severity": "MEDIUM",
        "regex": re.compile(
            r'source\s*=\s*["\']([a-zA-Z0-9._/-]+/[a-zA-Z0-9._-]+)["\']'
        ),
        "files": ["**/*.tf"],
        "notes": "Terraform provider source",
    },
    "cloudformation_template_url": {
        "category": "Infrastructure",
        "severity": "CRITICAL",
        "regex": re.compile(r"TemplateURL\s*:\s*(https?://[^\s\n]+)"),
        "files": ["**/*.yml", "**/*.yaml", "**/*.json", "**/*.template"],
        "notes": "CloudFormation external template — controls IAM/network/infra if claimable",
    },
    "cloudformation_s3_ref": {
        "category": "Infrastructure",
        "severity": "HIGH",
        "regex": re.compile(r"s3://([a-zA-Z0-9._-]+)/"),
        "files": [
            "**/*.yml",
            "**/*.yaml",
            "**/*.json",
            "**/*.template",
            "**/*.tf",
            "**/*.sh",
        ],
        "notes": "S3 bucket reference — check if bucket is claimable",
    },
    "git_submodule": {
        "category": "Version Control",
        "severity": "HIGH",
        "regex": re.compile(r"url\s*=\s*(https?://[^\s\n]+|git@[^\s\n]+)"),
        "files": ["**/.gitmodules"],
        "notes": "Git submodule — auto-executed on clone --recursive",
    },
    "dvc_remote": {
        "category": "AI/ML",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"url\s*=\s*(s3://[^\s\n]+|gs://[^\s\n]+|https?://[^\s\n]+)"
        ),
        "files": ["**/.dvc/config", "**/*.dvc"],
        "notes": "DVC remote store — controls training dataset versioning",
    },
    "ssh_known_hosts_scan": {
        "category": "Infrastructure",
        "severity": "MEDIUM",
        "regex": re.compile(r"ssh-keyscan\s+([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})"),
        "files": ["**/*.yml", "**/*.yaml", "**/*.sh", "**/Dockerfile"],
        "notes": "SSH known_hosts domain — if domain expires, MITM possible on CI",
    },
    # ── AI / ML ───────────────────────────────────────────────────────────────
    "huggingface_from_pretrained": {
        "category": "AI/ML",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'from_pretrained\s*\(\s*["\']([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)["\']'
        ),
        "files": ["**/*.py", "**/*.ipynb"],
        "notes": "HuggingFace model — if user account deleted, poisoned weights can be served",
    },
    "huggingface_pipeline": {
        "category": "AI/ML",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'pipeline\s*\([^)]*model\s*=\s*["\']([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)["\']'
        ),
        "files": ["**/*.py", "**/*.ipynb"],
        "notes": "HuggingFace pipeline model reference",
    },
    "huggingface_dataset": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(
            r'load_dataset\s*\(\s*["\']([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)["\']'
        ),
        "files": ["**/*.py", "**/*.ipynb"],
        "notes": "HuggingFace dataset — if abandoned, training data can be poisoned",
    },
    "pickle_download": {
        "category": "AI/ML",
        "severity": "CRITICAL",
        "regex": re.compile(r'(?:wget|curl)\s+["\']?(https?://[^\s\'"]+\.pkl)["\']?'),
        "files": ["**/*.py", "**/*.sh", "**/*.ipynb", "**/*.md"],
        "notes": "Downloading .pkl file — pickle deserialisation = arbitrary code execution",
    },
    "model_file_download": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(
            r'(?:wget|curl)\s+["\']?(https?://[^\s\'"]+\.(?:pt|pth|h5|ckpt|bin|safetensors))["\']?'
        ),
        "files": ["**/*.py", "**/*.sh", "**/*.ipynb", "**/*.md"],
        "notes": "Downloading model weights from external URL — no integrity verification",
    },
    "mlflow_tracking_uri": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(r'set_tracking_uri\s*\(\s*["\']([^"\']+)["\']'),
        "files": ["**/*.py", "**/*.ipynb"],
        "notes": "MLflow tracking URI — if S3/domain abandoned, experiment artifacts claimable",
    },
    "mlflow_artifact": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(r'load_model\s*\(\s*["\']([^"\']+)["\']'),
        "files": ["**/*.py", "**/*.ipynb"],
        "notes": "MLflow model artifact reference",
    },
    "wandb_artifact": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(r'use_artifact\s*\(\s*["\']([^"\']+)["\']'),
        "files": ["**/*.py", "**/*.ipynb"],
        "notes": "W&B artifact reference — if org deleted, artifact claimable",
    },
    "jupyter_wget": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(r'!(?:wget|curl)\s+["\']?(https?://[^\s\'"]+)["\']?'),
        "files": ["**/*.ipynb"],
        "notes": "Jupyter notebook inline download — no review, no lockfile",
    },
    "jupyter_pip": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(r'!pip\s+install\s+([^\n\'"]+)'),
        "files": ["**/*.ipynb"],
        "notes": "Jupyter notebook inline pip install — executes at notebook run time",
    },
    # ── DEVELOPER TOOLING ─────────────────────────────────────────────────────
    "homebrew_tap": {
        "category": "Developer Tooling",
        "severity": "HIGH",
        "regex": re.compile(r"brew\s+tap\s+([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)"),
        "files": ["**/*.sh", "**/Brewfile", "**/*.md", "**/Makefile"],
        "notes": "Homebrew tap — if GitHub account deleted, tap is claimable",
    },
    "homebrew_install": {
        "category": "Developer Tooling",
        "severity": "MEDIUM",
        "regex": re.compile(
            r"brew\s+install\s+([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)"
        ),
        "files": ["**/*.sh", "**/Brewfile", "**/*.md"],
        "notes": "Homebrew formula from tap — check if tap is still controlled",
    },
    "vscode_extension": {
        "category": "Developer Tooling",
        "severity": "MEDIUM",
        "regex": re.compile(r'"([a-zA-Z0-9_.-]+\.[a-zA-Z0-9_.-]+)"'),
        "files": ["**/.vscode/extensions.json"],
        "notes": "VS Code extension recommendation — check if publisher account still exists",
    },
    "install_script_url": {
        "category": "Developer Tooling",
        "severity": "HIGH",
        "regex": re.compile(
            r'(?:curl|wget)\s+["\']?(https?://[^\s\'"]+install[^\s\'"]*\.sh)["\']?'
        ),
        "files": ["**/*.sh", "**/*.md", "**/*.txt", "**/Makefile"],
        "notes": "Install script URL — direct execution vector if domain is claimable",
    },
    # ── WEBHOOKS ──────────────────────────────────────────────────────────────
    "webhook_url": {
        "category": "Webhook",
        "severity": "HIGH",
        "regex": re.compile(
            r'(?:webhook[_-]?url|webhook[_-]?endpoint|callback[_-]?url)\s*[=:]\s*["\']?(https?://[^\s\'"]+)["\']?',
            re.IGNORECASE,
        ),
        "files": [
            "**/*.yml",
            "**/*.yaml",
            "**/*.json",
            "**/*.env*",
            "**/*.conf",
            "**/*.config",
        ],
        "notes": "Webhook URL — if domain expires, attacker receives payloads and can inject responses",
    },
    "slack_webhook": {
        "category": "Webhook",
        "severity": "MEDIUM",
        "regex": re.compile(
            r"(https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[a-zA-Z0-9]+)"
        ),
        "files": [
            "**/*.yml",
            "**/*.yaml",
            "**/*.json",
            "**/*.py",
            "**/*.js",
            "**/*.env*",
            "**/*.sh",
        ],
        "notes": "Slack webhook URL — leaked webhook allows message injection into internal channels",
    },
    "discord_webhook": {
        "category": "Webhook",
        "severity": "MEDIUM",
        "regex": re.compile(
            r"(https://discord(?:app)?\.com/api/webhooks/\d+/[a-zA-Z0-9_-]+)"
        ),
        "files": [
            "**/*.yml",
            "**/*.yaml",
            "**/*.json",
            "**/*.py",
            "**/*.js",
            "**/*.env*",
        ],
        "notes": "Discord webhook URL — leaked webhook allows message injection",
    },
    # ── CI/CD EXTENDED ────────────────────────────────────────────────────────
    "pre_commit_hook_repo": {
        "category": "CI/CD",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'(?:^|\s)repo:\s*["\']?(https?://[^\s\'"]+|git@[^\s\'"]+)["\']?'
        ),
        "files": ["**/.pre-commit-config.yaml", "**/.pre-commit-config.yml"],
        "notes": "Pre-commit hook repo — executes on every developer machine before every commit. Abandoned account = RCE on all dev machines",
    },
    "github_reusable_workflow": {
        "category": "CI/CD",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'uses:\s+([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+)/\.github/workflows/[^@\s]+@([^\s\'"]+)'
        ),
        "files": [".github/workflows/*.yml", ".github/workflows/*.yaml"],
        "notes": "Reusable workflow — inherits caller secrets and GITHUB_TOKEN. Compromised upstream = full CI/CD takeover",
    },
    "circleci_orb": {
        "category": "CI/CD",
        "severity": "HIGH",
        "regex": re.compile(
            r'([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)@(?:[\d.]+|volatile|dev:[^\s\'"]+)'
        ),
        "files": ["**/.circleci/config.yml", "**/.circleci/config.yaml"],
        "notes": "CircleCI Orb — executes in CI with full secret access. Abandoned namespace = pipeline takeover",
    },
    "gitlab_ci_include_remote": {
        "category": "CI/CD",
        "severity": "CRITICAL",
        "regex": re.compile(r'remote:\s*["\']?(https?://[^\s\'"]+)["\']?'),
        "files": ["**/.gitlab-ci.yml", "**/.gitlab-ci.yaml", "**/gitlab-ci.yml"],
        "notes": "GitLab CI remote include — controls entire pipeline definition. Dead domain = attacker controls CI",
    },
    "gitlab_ci_include_project": {
        "category": "CI/CD",
        "severity": "HIGH",
        "regex": re.compile(r'project:\s*["\']?([a-zA-Z0-9_/-]+)["\']?'),
        "files": ["**/.gitlab-ci.yml", "**/.gitlab-ci.yaml"],
        "notes": "GitLab CI project include — references external GitLab project for pipeline config",
    },
    "bitbucket_pipe": {
        "category": "CI/CD",
        "severity": "HIGH",
        "regex": re.compile(r'pipe:\s+([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+:[^\s\'"]+)'),
        "files": ["**/bitbucket-pipelines.yml", "**/bitbucket-pipelines.yaml"],
        "notes": "Bitbucket pipe — executes in Bitbucket CI. Abandoned namespace claimable for RCE",
    },
    "azure_devops_template": {
        "category": "CI/CD",
        "severity": "HIGH",
        "regex": re.compile(r'template:\s+([^\s@\'"]+)@([^\s\'"]+)'),
        "files": [
            "**/azure-pipelines.yml",
            "**/azure-pipelines.yaml",
            "**/*.azure-pipelines.yml",
        ],
        "notes": "Azure DevOps pipeline template from external repo — compromised repo = pipeline takeover",
    },
    # ── KUBERNETES / CONTAINER ORCHESTRATION ─────────────────────────────────
    "k8s_image_ref": {
        "category": "Kubernetes",
        "severity": "HIGH",
        "regex": re.compile(
            r'^\s{4,12}[-\s]*image:\s*["\']?([a-zA-Z0-9][a-zA-Z0-9._/-]*(?::[a-zA-Z0-9._-]+)?)["\']?\s*$',
            re.MULTILINE,
        ),
        "files": [
            "**/k8s/**/*.yaml",
            "**/k8s/**/*.yml",
            "**/kubernetes/**/*.yaml",
            "**/kubernetes/**/*.yml",
            "**/manifests/**/*.yaml",
            "**/manifests/**/*.yml",
            "**/deploy/**/*.yaml",
            "**/deploy/**/*.yml",
            "**/deployment*.yaml",
            "**/deployment*.yml",
            "**/statefulset*.yaml",
            "**/statefulset*.yml",
            "**/daemonset*.yaml",
            "**/daemonset*.yml",
            "**/cronjob*.yaml",
            "**/cronjob*.yml",
            "**/pod*.yaml",
            "**/pod*.yml",
            "**/helm/**/*.yaml",
        ],
        "notes": "Kubernetes manifest image — directly deployed to production cluster. Abandoned namespace = cluster compromise",
    },
    "kustomize_remote_base": {
        "category": "Kubernetes",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"(?:resources|bases):\s*\n(?:\s*-\s*(https?://[^\s\n]+|github\.com/[^\s\n]+))+",
            re.MULTILINE,
        ),
        "files": ["**/kustomization.yaml", "**/kustomization.yml"],
        "notes": "Kustomize remote base — injects K8s manifests into cluster. Abandoned repo = production cluster compromise",
    },
    "argocd_app_source": {
        "category": "Kubernetes",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'repoURL:\s*["\']?(https?://[^\s\'"]+|git@[^\s\'"]+)["\']?'
        ),
        "files": [
            "**/argocd/**/*.yaml",
            "**/argocd/**/*.yml",
            "**/*argocd*.yaml",
            "**/*argocd*.yml",
            "**/applications/**/*.yaml",
            "**/applications/**/*.yml",
            "**/gitops/**/*.yaml",
            "**/gitops/**/*.yml",
        ],
        "notes": "ArgoCD Application source — auto-syncs to cluster. Compromised repo = automatic production cluster takeover",
    },
    "k8s_init_container": {
        "category": "Kubernetes",
        "severity": "HIGH",
        "regex": re.compile(
            r'initContainers:.*?image:\s*["\']?([^\s\'"]+)["\']?', re.DOTALL
        ),
        "files": ["**/*.yaml", "**/*.yml"],
        "notes": "K8s init container image — runs before main container with shared volume access",
    },
    # ── PACKAGE REGISTRIES EXTENDED ───────────────────────────────────────────
    "helm_chart_repo": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(
            r'repository:\s*["\']?(https?://[^\s\'"]+|oci://[^\s\'"]+)["\']?'
        ),
        "files": [
            "**/Chart.yaml",
            "**/Chart.yml",
            "**/requirements.yaml",
            "**/requirements.yml",
        ],
        "notes": "Helm chart repository URL — defines what runs in Kubernetes. Dead repo = cluster deployment compromise",
    },
    "helm_repo_add": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(r'helm\s+repo\s+add\s+\S+\s+(https?://[^\s\'"]+)'),
        "files": ["**/*.sh", "**/*.yml", "**/*.yaml", "**/Makefile"],
        "notes": "helm repo add URL — if dead, attacker can serve malicious Helm charts",
    },
    "gradle_plugin": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r'id\s*\(?\s*["\']([a-zA-Z0-9._-]+)["\']'),
        "files": [
            "**/build.gradle",
            "**/build.gradle.kts",
            "**/settings.gradle",
            "**/settings.gradle.kts",
        ],
        "notes": "Gradle plugin — executes at build time with full build classpath access",
    },
    "gradle_repo_url": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(
            r'url\s*(?:=|\.set\(|:)\s*(?:uri\()?\s*["\']?(https?://[^\s\'"()]+)["\']?'
        ),
        "files": ["**/build.gradle", "**/build.gradle.kts", "**/settings.gradle.kts"],
        "notes": "Gradle custom repository URL — dependency confusion risk if external",
    },
    "cocoapods_pod": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(r"pod\s+['\"]([^'\"]+)['\"](?!\s*,\s*:git)"),
        "files": ["**/Podfile"],
        "notes": "CocoaPods pod — CVE-2024-38368 class: thousands of pods were claimable via orphaned accounts",
    },
    "cocoapods_git": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(
            r"pod\s+['\"][^'\"]+['\"].*:git\s*=>\s*['\"]([^'\"]+)['\"]"
        ),
        "files": ["**/Podfile"],
        "notes": "CocoaPods git source — direct repo reference, claimable if account deleted",
    },
    "swift_package": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(r'\.package\s*\(\s*url:\s*["\']([^"\']+)["\']'),
        "files": ["**/Package.swift"],
        "notes": "Swift Package Manager dependency — fetches and compiles code from repo. Deleted repo = claimable",
    },
    "conda_channel": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r"^\s*-\s*([a-zA-Z0-9_-]+)\s*$", re.MULTILINE),
        "files": ["**/environment.yml", "**/environment.yaml", "**/.condarc"],
        "notes": "Conda channel reference — if Anaconda.org account deleted, channel is claimable",
    },
    "pub_package": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r"^\s+([a-zA-Z0-9_]+):\s*(?:\^|>=|~)?[\d.]+", re.MULTILINE),
        "files": ["**/pubspec.yaml", "**/pubspec.yml"],
        "notes": "Dart/Flutter pub.dev package dependency",
    },
    "bazel_http_archive": {
        "category": "Package Registry",
        "severity": "HIGH",
        "regex": re.compile(
            r'(?:http_archive|git_repository|http_file)\s*\([^)]*(?:url|urls|remote)\s*=\s*["\[\']*([^"\'\]\s,]+)'
        ),
        "files": ["**/WORKSPACE", "**/WORKSPACE.bazel", "**/MODULE.bazel"],
        "notes": "Bazel external dependency — executes at build time. Abandoned repo = RCE in build",
    },
    "mix_dependency": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r'\{:(\w+),\s*git:\s*["\']([^"\']+)["\']'),
        "files": ["**/mix.exs"],
        "notes": "Elixir Mix git dependency — direct repo source, claimable if account deleted",
    },
    "sbt_plugin": {
        "category": "Package Registry",
        "severity": "MEDIUM",
        "regex": re.compile(r'addSbtPlugin\s*\(\s*["\']([^"\']+)["\']'),
        "files": ["**/project/plugins.sbt", "**/project/*.sbt"],
        "notes": "sbt plugin — executes during Scala build. Abandoned Maven coordinates = RCE in build",
    },
    # ── INFRASTRUCTURE EXTENDED ───────────────────────────────────────────────
    "ansible_galaxy_role": {
        "category": "Infrastructure",
        "severity": "HIGH",
        "regex": re.compile(r'src:\s*["\']?([a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+)["\']?'),
        "files": [
            "**/requirements.yml",
            "**/requirements.yaml",
            "**/ansible/requirements.yml",
        ],
        "notes": "Ansible Galaxy role — executes on target infrastructure. Abandoned namespace = RCE on all managed servers",
    },
    "ansible_galaxy_git": {
        "category": "Infrastructure",
        "severity": "HIGH",
        "regex": re.compile(r'src:\s*["\']?(https?://[^\s\'"]+|git@[^\s\'"]+)["\']?'),
        "files": ["**/requirements.yml", "**/requirements.yaml"],
        "notes": "Ansible role from git — direct repo source. Deleted account = RCE on managed servers",
    },
    "puppet_forge_module": {
        "category": "Infrastructure",
        "severity": "HIGH",
        "regex": re.compile(r"mod\s+['\"]([a-zA-Z0-9_]+[-/][a-zA-Z0-9_]+)['\"]"),
        "files": ["**/Puppetfile"],
        "notes": "Puppet Forge module — executes on all Puppet-managed nodes. Abandoned module = RCE",
    },
    "chef_cookbook": {
        "category": "Infrastructure",
        "severity": "HIGH",
        "regex": re.compile(r"cookbook\s+['\"]([^'\"]+)['\"]"),
        "files": ["**/Berksfile", "**/metadata.rb"],
        "notes": "Chef cookbook dependency — executes on Chef-managed servers. Abandoned cookbook = RCE",
    },
    # ── FRONTEND / CDN ────────────────────────────────────────────────────────
    "cdn_script_tag": {
        "category": "Frontend",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'<script[^>]+src=["\']?(https?://([^"\'>\s]+))["\']?', re.IGNORECASE
        ),
        "files": [
            "**/*.html",
            "**/*.htm",
            "**/*.ejs",
            "**/*.hbs",
            "**/*.php",
            "**/*.erb",
        ],
        "notes": "External <script> tag — expired domain = instant XSS on every page visitor with no user interaction",
    },
    "cdn_script_no_sri": {
        "category": "Frontend",
        "severity": "HIGH",
        "regex": re.compile(
            r'<script[^>]+src=["\']?https?://[^"\']+["\']?(?![^>]*integrity=)[^>]*>',
            re.IGNORECASE,
        ),
        "files": ["**/*.html", "**/*.htm"],
        "notes": "External script without SRI integrity attribute — compromised CDN silently serves malicious JS",
    },
    "css_import_external": {
        "category": "Frontend",
        "severity": "MEDIUM",
        "regex": re.compile(
            r'@import\s+(?:url\()?\s*["\']?(https?://[^"\')\s]+)', re.IGNORECASE
        ),
        "files": ["**/*.css", "**/*.scss", "**/*.sass", "**/*.less"],
        "notes": "CSS external import — dead domain can be replaced for site defacement or CSS data exfiltration",
    },
    "css_link_external": {
        "category": "Frontend",
        "severity": "MEDIUM",
        "regex": re.compile(
            r'<link[^>]+href=["\']?(https?://[^"\'>\s]+\.css[^"\'>\s]*)["\']?',
            re.IGNORECASE,
        ),
        "files": ["**/*.html", "**/*.htm", "**/*.ejs", "**/*.php"],
        "notes": "External CSS link — dead domain claimable for site defacement",
    },
    "service_worker_import": {
        "category": "Frontend",
        "severity": "CRITICAL",
        "regex": re.compile(r'importScripts\s*\(\s*["\']?(https?://[^"\']+)["\']?\)'),
        "files": [
            "**/sw.js",
            "**/service-worker.js",
            "**/*-sw.js",
            "**/serviceworker.js",
        ],
        "notes": "Service worker importScripts — runs in privileged context, can intercept ALL network requests",
    },
    # ── AUTHENTICATION / IDENTITY ─────────────────────────────────────────────
    "oauth_redirect_uri": {
        "category": "Authentication",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'(?:redirect_uri|callback_url|redirect_url|callbackUrl|redirectUri)["\']?\s*[=:]\s*["\']?(https?://[^\s\'">,}]+)',
            re.IGNORECASE,
        ),
        "files": [
            "**/*.json",
            "**/*.yaml",
            "**/*.yml",
            "**/*.env",
            "**/*.env.*",
            "**/.env*",
            "**/*.config",
            "**/*.cfg",
            "**/auth*.py",
            "**/oauth*.py",
            "**/config*.py",
        ],
        "notes": "OAuth redirect URI — expired domain = attacker intercepts authorization codes/tokens",
    },
    "saml_metadata_url": {
        "category": "Authentication",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'(?:MetadataURL|metadataUrl|metadata_url|entityID|idp_metadata)\s*[=:]\s*["\']?(https?://[^\s\'"]+)["\']?',
            re.IGNORECASE,
        ),
        "files": [
            "**/*.xml",
            "**/*.yaml",
            "**/*.yml",
            "**/*.json",
            "**/*.py",
            "**/*.rb",
            "**/*.config",
        ],
        "notes": "SAML metadata URL — expired domain allows attacker to provide rogue IdP → forge authentication for any user",
    },
    "oidc_discovery_url": {
        "category": "Authentication",
        "severity": "CRITICAL",
        "regex": re.compile(r'(https?://[^\s\'"]+/\.well-known/openid-configuration)'),
        "files": [
            "**/*.json",
            "**/*.yaml",
            "**/*.yml",
            "**/*.py",
            "**/*.js",
            "**/*.ts",
            "**/*.rb",
        ],
        "notes": "OIDC discovery URL — expired domain allows attacker to serve rogue provider config → authentication bypass",
    },
    # firebase_config intentionally scoped to dedicated firebase files only
    "firebase_config": {
        "category": "Authentication",
        "severity": "MEDIUM",
        "regex": re.compile(
            r'(?:projectId|storageBucket)\s*[=:]\s*["\']?([a-zA-Z0-9_-]+-[a-zA-Z0-9_-]+)["\']?'
        ),
        "files": [
            "**/firebase.json",
            "**/.firebaserc",
            "**/google-services.json",
            "**/GoogleService-Info.plist",
            "**/firebase*.json",
        ],
        "notes": "Firebase project reference — abandoned projects leave API keys exposed",
    },
    # ── DESKTOP / MOBILE ──────────────────────────────────────────────────────
    "electron_update_url": {
        "category": "Desktop/Mobile",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'(?:feedURL|setFeedURL|updateURL|updateUrl|feed_url)["\']?\s*[=:,(]\s*["\']?(https?://[^\s\'">,)]+)',
            re.IGNORECASE,
        ),
        "files": [
            "**/package.json",
            "**/*.ts",
            "**/*.js",
            "**/electron-builder.yml",
            "**/electron-builder.yaml",
            "**/electron-builder.json",
        ],
        "notes": "Electron auto-update URL — expired domain = attacker serves malicious binaries to ALL app users automatically",
    },
    "react_native_codepush": {
        "category": "Desktop/Mobile",
        "severity": "HIGH",
        "regex": re.compile(
            r'(?:CodePush|codePush).*?(?:serverUrl|deploymentKey)\s*[=:]\s*["\']([^"\']+)["\']',
            re.DOTALL,
        ),
        "files": ["**/*.json", "**/*.ts", "**/*.js", "**/*.tsx"],
        "notes": "React Native CodePush server URL — OTA update mechanism, expired server = malicious app update",
    },
    "android_gradle_repo": {
        "category": "Desktop/Mobile",
        "severity": "MEDIUM",
        "regex": re.compile(r'maven\s*\{\s*url\s*["\']?(https?://[^\s\'"]+)["\']?'),
        "files": ["**/build.gradle", "**/build.gradle.kts"],
        "notes": "Android custom Maven repository — dependency confusion risk if external URL expires",
    },
    # ── DEVELOPER TOOLING EXTENDED ────────────────────────────────────────────
    "renovate_config_preset": {
        "category": "Developer Tooling",
        "severity": "HIGH",
        "regex": re.compile(
            r'"extends":\s*\[[^\]]*["\']([^"\']+/[^"\']+)["\'][^\]]*\]'
        ),
        "files": [
            "**/renovate.json",
            "**/renovate.json5",
            "**/.renovaterc",
            "**/.renovaterc.json",
        ],
        "notes": "Renovate preset from external repo — abandoned repo = attacker controls dependency update bot behavior",
    },
    "github_codeowners": {
        "category": "Developer Tooling",
        "severity": "MEDIUM",
        "regex": re.compile(r"@([a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)?)"),
        "files": ["**/.github/CODEOWNERS", "**/CODEOWNERS", "**/docs/CODEOWNERS"],
        "notes": "CODEOWNERS user/team — deleted account claimable → new owner gets PR review/approval access",
    },
    "devcontainer_image": {
        "category": "Developer Tooling",
        "severity": "HIGH",
        "regex": re.compile(r'"image":\s*"([^"]+)"'),
        "files": [
            "**/.devcontainer/devcontainer.json",
            "**/.devcontainer.json",
            "**/.devcontainer/devcontainer.jsonc",
        ],
        "notes": "Dev container image — runs in developer environment with full source code and credential access",
    },
    "gitpod_config": {
        "category": "Developer Tooling",
        "severity": "HIGH",
        "regex": re.compile(
            r'^image:\s*["\']?([a-zA-Z0-9][a-zA-Z0-9._/-]+(?::[a-zA-Z0-9._-]+)?)["\']?\s*$',
            re.MULTILINE,
        ),
        "files": ["**/.gitpod.yml", "**/.gitpod.yaml"],
        "notes": "Gitpod workspace image — executes in cloud developer environment with repo access",
    },
    # ── AI / ML EXTENDED ──────────────────────────────────────────────────────
    "ollama_model": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(
            r"(?:ollama\s+(?:pull|run)\s+|^FROM\s+)([^\s\n]+)", re.MULTILINE
        ),
        "files": ["**/*.py", "**/*.sh", "**/Modelfile", "**/*.yml", "**/*.yaml"],
        "notes": "Ollama model reference — LLM model files can contain executable hooks during loading",
    },
    "gguf_model_download": {
        "category": "AI/ML",
        "severity": "HIGH",
        "regex": re.compile(
            r'(?:wget|curl|hf_hub_download)[^\n]*?(https?://[^\s\'"]+\.(?:gguf|ggml|bin))'
        ),
        "files": ["**/*.py", "**/*.sh", "**/*.ipynb"],
        "notes": "GGUF/GGML model download — large model files from abandoned URLs, no integrity verification",
    },
    # ── DNS / SUBDOMAIN TAKEOVER ─────────────────────────────────────────────
    # Extract CNAME targets from source code — this is what subzy/subjack
    # can't do. We find CNAME definitions BEFORE they appear in DNS scanners.
    "cname_terraform": {
        "category": "DNS/Subdomain",
        "severity": "CRITICAL",
        "regex": re.compile(
            r'type\s*=\s*["\']CNAME["\']\s*.*?records\s*=\s*\[["\']([^"\']+)["\']',
            re.DOTALL | re.IGNORECASE,
        ),
        "files": ["**/*.tf"],
        "notes": "Terraform CNAME record — if target service is abandoned, subdomain is claimable",
    },
    "cname_terraform_name": {
        "category": "DNS/Subdomain",
        "severity": "CRITICAL",
        "regex": re.compile(r'"CNAME"[^}]*records\s*=\s*\["([^"]+)"\]', re.DOTALL),
        "files": ["**/*.tf"],
        "notes": "Terraform Route53 CNAME record target",
    },
    "cname_zone_file": {
        "category": "DNS/Subdomain",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"(?:^|\s)(?:\S+\s+)?(?:\d+\s+)?(?:IN\s+)?CNAME\s+([a-zA-Z0-9._-]+\.[a-zA-Z]{2,}\.?)",
            re.MULTILINE | re.IGNORECASE,
        ),
        "files": ["**/*.zone", "**/dns/*.txt", "**/zones/*", "**/dns-records*"],
        "notes": "DNS zone file CNAME record — if target service deprovisioned, subdomain is claimable",
    },
    "github_pages_cname": {
        "category": "DNS/Subdomain",
        "severity": "HIGH",
        "regex": re.compile(r"^([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})$", re.MULTILINE),
        "files": ["**/CNAME", "**/docs/CNAME", "**/public/CNAME"],
        "notes": "GitHub Pages CNAME file — domain may have expired and become claimable",
    },
    "k8s_external_dns": {
        "category": "DNS/Subdomain",
        "severity": "HIGH",
        "regex": re.compile(
            r'external-dns\.alpha\.kubernetes\.io/(?:hostname|target):\s*["\']?([^\s\'"]+)["\']?',
            re.IGNORECASE,
        ),
        "files": ["**/*.yaml", "**/*.yml"],
        "notes": "Kubernetes external-dns annotation — auto-creates DNS records that may point to abandoned services",
    },
    "cname_ansible": {
        "category": "DNS/Subdomain",
        "severity": "HIGH",
        "regex": re.compile(
            r'type:\s*CNAME[^}]*value:\s*["\']?([a-zA-Z0-9._-]+\.[a-zA-Z]{2,}\.?)["\']?',
            re.DOTALL | re.IGNORECASE,
        ),
        "files": ["**/*.yml", "**/*.yaml"],
        "notes": "Ansible DNS task CNAME record — verify target service is still active",
    },
    "cname_pulumi": {
        "category": "DNS/Subdomain",
        "severity": "HIGH",
        "regex": re.compile(
            r'CnameRecord\s*\([^)]*["\']([a-zA-Z0-9._-]+\.[a-zA-Z]{2,}\.?)["\']',
            re.DOTALL,
        ),
        "files": ["**/*.py", "**/*.ts", "**/*.go"],
        "notes": "Pulumi CNAME record definition — verify target service still exists",
    },
    "ns_delegation": {
        "category": "DNS/Subdomain",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"(?:^|\s)(?:\S+\s+)?(?:\d+\s+)?(?:IN\s+)?NS\s+([a-zA-Z0-9._-]+\.[a-zA-Z]{2,}\.?)",
            re.MULTILINE | re.IGNORECASE,
        ),
        "files": ["**/*.zone", "**/dns/*.txt", "**/zones/*"],
        "notes": "NS delegation record — if nameserver domain expires, attacker controls ALL DNS for this zone",
    },
    # generic_http_url intentionally removed — it generates thousands of LOW
    # severity entries that drown real findings. Specific high-value URL
    # patterns are covered by curl_bash, webhook_url, install_script_url etc.
}

# File extensions to skip entirely
SKIP_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".zip",
    ".tar",
    ".gz",
    ".lock",
    ".sum",
    ".mod",  # go.sum handled separately, go.mod by pattern
}

# Skip node_modules, .git, __pycache__ etc
SKIP_DIRS = {
    "node_modules",
    ".git",
    "__pycache__",
    ".tox",
    "venv",
    ".venv",
    "env",
    ".env",
    "dist",
    "build",
    ".cache",
    ".pytest_cache",
    "target",
    "vendor",
    "third_party",
    ".idea",
    ".vscode",
}


def _glob_matches(filepath: str, patterns: list) -> bool:
    """Check if filepath matches any glob pattern."""
    from fnmatch import fnmatch

    rel = filepath.replace("\\", "/")
    name = Path(rel).name
    for pat in patterns:
        pat_norm = pat.replace("\\", "/")
        # Match full relative path or basename depending on how pattern is written.
        if fnmatch(rel, pat_norm) or fnmatch(name, pat_norm.lstrip("**/")):
            return True
    return False


def _should_skip(filepath: str) -> bool:
    parts = Path(filepath).parts
    for part in parts:
        if part in SKIP_DIRS:
            return True
    ext = Path(filepath).suffix.lower()
    return ext in SKIP_EXTENSIONS


def _extract_notebook_cells(content: str) -> List[tuple]:
    """Extract source lines from Jupyter notebook JSON with line numbers."""
    lines = []
    try:
        nb = json.loads(content)
        line_num = 1
        for cell in nb.get("cells", []):
            source = cell.get("source", [])
            if isinstance(source, list):
                for src_line in source:
                    lines.append((line_num, src_line))
                    line_num += 1
            elif isinstance(source, str):
                for src_line in source.splitlines():
                    lines.append((line_num, src_line))
                    line_num += 1
    except (json.JSONDecodeError, KeyError):
        pass
    return lines


def scan_file(file_path: str, repo_name: str, repo_root: str) -> List[Reference]:
    """Scan a single file for all external references."""
    refs = []
    rel_path = os.path.relpath(file_path, repo_root)
    rel_path_norm = rel_path.replace("\\", "/")

    if _should_skip(file_path):
        return refs

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except (IOError, OSError):
        return refs

    is_notebook = file_path.endswith(".ipynb")

    if is_notebook:
        file_lines = _extract_notebook_cells(content)
    else:
        file_lines = list(enumerate(content.splitlines(), start=1))

    seen = set()  # deduplicate per file

    for pattern_name, pattern_info in PATTERNS.items():
        if not _glob_matches(rel_path_norm, pattern_info.get("files", [])):
            continue

        regex = pattern_info["regex"]

        for line_num, line in file_lines:
            matches = regex.finditer(line)
            for match in matches:
                resource = (
                    match.group(1)
                    if match.lastindex and match.lastindex >= 1
                    else match.group(0)
                )
                resource = resource.strip().rstrip("/")

                # ── Quality filters — skip junk extractions ──────────────────
                # Too short to be a real resource
                if not resource or len(resource) < 4:
                    continue
                # Local / internal references
                if resource.startswith("localhost") or resource.startswith("127."):
                    continue
                if resource.startswith("0.0.0.0"):
                    continue
                # Shell variable references — can't resolve
                if resource.startswith("${") or resource.startswith("$("):
                    continue
                if resource.startswith("$"):
                    continue
                # Template/interpolation placeholders
                if "{{" in resource or "{%" in resource:
                    continue
                # Pure CSS property values, JS identifiers, or code tokens
                # e.g. "css", "flex", "none", "auto", "true", "false", "null"
                SKIP_CODE_TOKENS = {
                    "css",
                    "flex",
                    "none",
                    "auto",
                    "true",
                    "false",
                    "null",
                    "undefined",
                    "block",
                    "grid",
                    "inherit",
                    "initial",
                    "absolute",
                    "relative",
                    "fixed",
                    "static",
                    "sticky",
                    "hidden",
                    "visible",
                    "center",
                    "left",
                    "right",
                    "normal",
                    "bold",
                    "italic",
                    "solid",
                    "dashed",
                    "transparent",
                    "default",
                    "pointer",
                    "span",
                    "div",
                    "latest",
                    "stable",
                    "main",
                    "master",
                    "head",
                    "version",
                    "name",
                    "type",
                    "id",
                    "key",
                    "value",
                    "path",
                    "url",
                    "host",
                    "port",
                    "user",
                    "pass",
                }
                if resource.lower() in SKIP_CODE_TOKENS:
                    continue
                # Single word without registry separator — too generic for container/npm
                # Real references need at minimum a / or : or .
                if pattern_name in (
                    "docker_compose_image",
                    "k8s_image_ref",
                    "k8s_init_container",
                    "dockerfile_from",
                ):
                    if (
                        "/" not in resource
                        and ":" not in resource
                        and "." not in resource
                    ):
                        continue
                    # Official single-name images are handled by allowlist
                    # but we still need to skip obvious non-image strings
                    if len(resource) < 3 or resource.isdigit():
                        continue
                # For npm packages — skip non-package strings
                if pattern_name == "npm_package":
                    if (
                        not resource.replace("-", "")
                        .replace("_", "")
                        .replace("@", "")
                        .replace("/", "")
                        .replace(".", "")
                        .isalnum()
                    ):
                        continue
                # For PyPI — skip obvious non-package strings
                if pattern_name in ("pypi_package", "pip_install_inline"):
                    if resource.startswith("-") or resource.startswith("#"):
                        continue
                    if len(resource) < 2:
                        continue
                # ──────────────────────────────────────────────────────────────

                dedup_key = (rel_path, pattern_name, resource)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                refs.append(
                    Reference(
                        repo_name=repo_name,
                        file_path=rel_path,
                        line_number=line_num,
                        line_content=line.strip()[:200],
                        ref_type=pattern_name,
                        resource=resource,
                        category=pattern_info["category"],
                        severity_hint=pattern_info["severity"],
                        notes=pattern_info["notes"],
                    )
                )

    return refs


def scan_repo(repo_path: str, repo_name: str) -> List[Reference]:
    """
    Scan all files in a cloned repo.
    Each file is scanned exactly once — patterns that don't match the file's
    extension/path are skipped, preventing duplicate refs from overlapping globs.
    """
    from fnmatch import fnmatch

    # Pre-build a map: file extension/name -> list of pattern names that could match
    # This avoids running every pattern on every file
    def patterns_for_file(fpath: str) -> List[str]:
        fname = os.path.basename(fpath)
        rel = os.path.relpath(fpath, repo_path).replace("\\", "/")
        matched = []
        for pname, pinfo in PATTERNS.items():
            file_globs = pinfo.get("files", [])
            for glob in file_globs:
                # Match against filename or relative path
                if fnmatch(fname, glob.lstrip("**/")) or fnmatch(rel, glob):
                    matched.append(pname)
                    break
        return matched

    all_refs = []
    seen_files = set()  # prevent scanning same file twice
    global_seen = set()  # (repo, file, resource) — dedup same resource across patterns

    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            fpath = os.path.join(root, fname)
            norm = os.path.normcase(os.path.abspath(fpath))
            if norm in seen_files:
                continue
            seen_files.add(norm)

            file_refs = scan_file(fpath, repo_name, repo_path)
            for ref in file_refs:
                # Global dedup: same resource in same file, even if from different patterns
                gkey = (ref.repo_name, ref.file_path, ref.resource)
                if gkey not in global_seen:
                    global_seen.add(gkey)
                    all_refs.append(ref)

    return all_refs
