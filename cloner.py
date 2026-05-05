"""
cloner.py — Clone all public repositories of a GitHub organisation.
Mirrors the approach of github-scanner-local but with progress tracking.
"""

import os
import shutil
import tempfile
from typing import List, Tuple, Optional
from pathlib import Path

try:
    from github import Github, GithubException
    PYGITHUB_AVAILABLE = True
except ImportError:
    PYGITHUB_AVAILABLE = False

try:
    import git as gitpython
    GIT_AVAILABLE = True
except ImportError:
    GIT_AVAILABLE = False

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

console = Console()


def get_org_repos(org_name: str, token: Optional[str] = None,
                  max_repos: int = 0) -> List[Tuple[str, str]]:
    """
    Fetch list of (repo_name, clone_url) for a GitHub org.
    max_repos=0 means no limit.
    """
    if not PYGITHUB_AVAILABLE:
        raise RuntimeError("PyGithub not installed. Run: pip install PyGithub")

    g = Github(token) if token else Github()
    repos = []

    try:
        org = g.get_organization(org_name)
        console.print(f"[bold blue]Found org:[/] {org.name or org_name} "
                      f"({org.public_repos} public repos)")

        all_repos = list(org.get_repos(type='public'))
        if max_repos > 0:
            all_repos = all_repos[:max_repos]

        for repo in all_repos:
            if not repo.fork:  # Skip forks by default
                repos.append((repo.name, repo.clone_url))
            else:
                repos.append((repo.name, repo.clone_url))  # Include forks too

    except GithubException as e:
        if e.status == 404:
            # Maybe it's a user, not an org
            try:
                user = g.get_user(org_name)
                console.print(f"[bold blue]Found user:[/] {user.login} "
                              f"({user.public_repos} public repos)")
                all_repos = list(user.get_repos(type='public'))
                if max_repos > 0:
                    all_repos = all_repos[:max_repos]
                for repo in all_repos:
                    repos.append((repo.name, repo.clone_url))
            except GithubException as e2:
                raise RuntimeError(f"Cannot find org or user '{org_name}': {e2}")
        else:
            raise RuntimeError(f"GitHub API error: {e}")

    return repos


def clone_repos(repos: List[Tuple[str, str]], base_dir: str,
                token: Optional[str] = None) -> List[Tuple[str, str]]:
    """
    Clone all repos into base_dir/repo_name.
    Returns list of (repo_name, local_path) for successfully cloned repos.
    """
    if not GIT_AVAILABLE:
        raise RuntimeError("GitPython not installed. Run: pip install gitpython")

    cloned = []
    os.makedirs(base_dir, exist_ok=True)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console
    ) as progress:
        task = progress.add_task("[cyan]Cloning repos...", total=len(repos))

        for repo_name, clone_url in repos:
            dest = os.path.join(base_dir, repo_name)

            # Inject token into URL if provided
            if token and clone_url.startswith('https://'):
                auth_url = clone_url.replace('https://', f'https://x-access-token:{token}@')
            else:
                auth_url = clone_url

            progress.update(task, description=f"[cyan]Cloning {repo_name}...")

            if os.path.exists(dest):
                # Already cloned — pull latest
                try:
                    repo = gitpython.Repo(dest)
                    repo.remotes.origin.pull()
                    cloned.append((repo_name, dest))
                except Exception:
                    # If pull fails, re-clone
                    shutil.rmtree(dest, ignore_errors=True)
                    try:
                        gitpython.Repo.clone_from(auth_url, dest, depth=1)
                        cloned.append((repo_name, dest))
                    except Exception as e:
                        console.print(f"[yellow]  Warning:[/] Could not clone {repo_name}: {e}")
            else:
                try:
                    gitpython.Repo.clone_from(auth_url, dest, depth=1)
                    cloned.append((repo_name, dest))
                except Exception as e:
                    console.print(f"[yellow]  Warning:[/] Could not clone {repo_name}: {e}")

            progress.advance(task)

    return cloned


def clone_single_repo(repo_url: str, base_dir: str,
                      token: Optional[str] = None) -> Optional[Tuple[str, str]]:
    """Clone a single repo by URL."""
    if not GIT_AVAILABLE:
        raise RuntimeError("GitPython not installed.")

    # Extract repo name from URL
    repo_name = repo_url.rstrip('/').split('/')[-1].replace('.git', '')
    dest = os.path.join(base_dir, repo_name)

    if token and repo_url.startswith('https://'):
        auth_url = repo_url.replace('https://', f'https://x-access-token:{token}@')
    else:
        auth_url = repo_url

    try:
        if os.path.exists(dest):
            shutil.rmtree(dest, ignore_errors=True)
        console.print(f"[cyan]Cloning[/] {repo_name}...")
        gitpython.Repo.clone_from(auth_url, dest, depth=1)
        return (repo_name, dest)
    except Exception as e:
        console.print(f"[red]Failed to clone {repo_name}:[/] {e}")
        return None


def scan_local_dir(local_path: str) -> Tuple[str, str]:
    """Use an already-cloned local directory (no cloning needed)."""
    name = Path(local_path).name
    return (name, local_path)
