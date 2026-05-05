#!/usr/bin/env python3
"""
TrustAudit — Dangling Trust Scanner
=====================================
A comprehensive supply chain security scanner that clones all repositories
of a GitHub organisation and scans them for dangling/abandoned external
resource references that could be hijacked by an attacker.

Covers:
  - GitHub Actions, CI/CD pipelines
  - Docker base images (Docker Hub, GHCR)
  - Package registries: npm, PyPI, Go, Maven, NuGet, Cargo, RubyGems, Packagist
  - Infrastructure: Terraform, CloudFormation, Git submodules, DVC
  - AI/ML: HuggingFace models/datasets, pickle downloads, MLflow, W&B, Jupyter
  - Developer tooling: Homebrew taps, VS Code extensions, curl|bash patterns
  - Webhooks, SSH known_hosts drift
  - Generic external URLs in scripts

Usage:
    python trustaudit.py --org <github-org> [options]
    python trustaudit.py --repo <github-repo-url> [options]
    python trustaudit.py --local <path-to-dir> [options]

Author: TrustAudit — For authorised security research only.
"""

import argparse
import os
import sys
import time
import tempfile
import shutil
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Optional

from rich.console import Console
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    BarColumn,
    TaskProgressColumn,
)

# Add current dir to path so imports work
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cloner import get_org_repos, clone_repos, clone_single_repo, scan_local_dir
from scanner import scan_repo, Reference
from validators.dispatcher import validate, ValidationResult
from reporters.reporters import (
    print_summary_banner,
    print_findings,
    print_category_breakdown,
    print_top10,
    to_json,
    to_markdown,
)
from allowlist import get_allowlist
from ai_analyzer import (
    analyze_reports_with_gemini,
    DEFAULT_ANALYSIS_SYSTEM_PROMPT,
)

console = Console()

BANNER = """
[bold blue]
╔════════════════════════════════════════════════════════════════╗
║          TrustAudit — Dangling Trust Security Scanner          ║
║   Supply Chain | AI/ML | Infrastructure | Package Registries   ║
║                For Authorised Security Research Only            ║
╚════════════════════════════════════════════════════════════════╝
[/]"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="TrustAudit — Dangling Trust Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan all repos of a GitHub org
  python trustaudit.py --org microsoft --token ghp_xxx

  # Scan a single repo
  python trustaudit.py --repo https://github.com/org/repo --token ghp_xxx

  # Scan a local directory
  python trustaudit.py --local /path/to/cloned/repo

  # Scan org, keep cloned repos, full output
  python trustaudit.py --org netflix --token ghp_xxx --keep --output ./results

  # Quick scan (no token, public repos, limit to 10 repos)
  python trustaudit.py --org kubernetes --max-repos 10

    # Large org scan in batches of 20 repos (lower disk usage)
    python trustaudit.py --org myorg --repo-batch-size 20 --token ghp_xxx

  # Show all findings including ACTIVE resources
  python trustaudit.py --org myorg --show-active --min-severity LOW
        """,
    )

    target = parser.add_mutually_exclusive_group(required=False)
    target.add_argument(
        "--org",
        metavar="ORG_NAME",
        help="GitHub organisation or user to scan (clones all public repos)",
    )
    target.add_argument(
        "--repo", metavar="REPO_URL", help="Single GitHub repo URL to scan"
    )
    target.add_argument(
        "--local", metavar="LOCAL_PATH", help="Path to already-cloned local directory"
    )

    parser.add_argument(
        "--token",
        metavar="GITHUB_TOKEN",
        default=os.environ.get("GITHUB_TOKEN"),
        help="GitHub personal access token (or set GITHUB_TOKEN env var). "
        "Increases rate limits and allows private repo access.",
    )
    parser.add_argument(
        "--max-repos",
        type=int,
        default=0,
        metavar="N",
        help="Limit scan to first N repos (0 = no limit)",
    )
    parser.add_argument(
        "--repo-batch-size",
        type=int,
        default=0,
        metavar="N",
        help="For --org scans: process repos in batches of N (clone/scan/validate/delete per batch). "
        "0 = process all repos in one batch (default).",
    )
    parser.add_argument(
        "--output",
        metavar="DIR",
        default="./trustaudit_output",
        help="Output directory for reports (default: ./trustaudit_output)",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="Keep cloned repos after scan (default: delete them)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=10,
        metavar="N",
        help="Number of parallel validation workers (default: 10)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default="HIGH",
        help="Minimum severity to show (default: HIGH). "
        "Only DEAD/claimable resources are ever shown.",
    )
    parser.add_argument(
        "--no-json", action="store_true", help="Skip JSON report generation"
    )
    parser.add_argument(
        "--no-markdown", action="store_true", help="Skip Markdown report generation"
    )
    parser.add_argument(
        "--categories",
        metavar="CAT",
        nargs="+",
        help="Only scan specific categories: "
        'CI/CD Container "Package Registry" Infrastructure AI/ML '
        '"Developer Tooling" Webhook "Version Control" Kubernetes '
        '"DNS/Subdomain" Authentication "Desktop/Mobile"',
    )
    parser.add_argument(
        "--min-confidence",
        choices=["HIGH", "MEDIUM", "LOW"],
        default="LOW",
        help="Minimum confidence level to show (default: LOW). "
        "Use HIGH to see only confirmed claimable findings.",
    )
    parser.add_argument(
        "--show-playbook",
        action="store_true",
        help="Show full PoC steps and remediation for each finding",
    )
    parser.add_argument(
        "--allowlist",
        metavar="FILE",
        default=None,
        help="Path to custom allowlist JSON/YAML to suppress false positives",
    )
    parser.add_argument(
        "--gen-allowlist",
        action="store_true",
        help="Generate a template allowlist file and exit",
    )
    parser.add_argument(
        "--analyze",
        choices=["gemini"],
        default=None,
        help="Analyze generated or provided report files with an LLM provider",
    )
    parser.add_argument(
        "--analyze-files",
        metavar="FILE",
        nargs="+",
        default=None,
        help="Report file path(s) (.json/.md) to analyze. If omitted, current run outputs are used.",
    )
    parser.add_argument(
        "--analyze-only",
        action="store_true",
        help="Run only LLM analysis on --analyze-files without performing a scan",
    )
    parser.add_argument(
        "--gemini-api-key",
        metavar="KEY",
        default=os.environ.get("GEMINI_API_KEY"),
        help="Gemini API key (or set GEMINI_API_KEY env var)",
    )
    parser.add_argument(
        "--gemini-model",
        metavar="MODEL",
        default="gemini-1.5-pro",
        help="Gemini model name (default: gemini-1.5-pro)",
    )
    parser.add_argument(
        "--analysis-system-prompt-file",
        metavar="FILE",
        default=None,
        help="Optional file containing custom system prompt for report analysis",
    )
    parser.add_argument(
        "--analysis-max-findings",
        type=int,
        default=200,
        metavar="N",
        help="Maximum JSON findings to include per report for LLM context (default: 200)",
    )

    return parser.parse_args()


def _chunked(items, chunk_size: int):
    """Yield fixed-size chunks from a list."""
    for i in range(0, len(items), chunk_size):
        yield items[i : i + chunk_size]


def detect_private_indexes(refs: List[Reference]) -> set:
    """
    Find repos that have a private registry configured.
    Returns set of repo_names that have private index config.
    """
    private_index_repos = set()
    private_types = {"npm_private_registry", "pypi_index_url", "nuget_source"}
    for ref in refs:
        if ref.ref_type in private_types:
            private_index_repos.add(ref.repo_name)
    return private_index_repos


def count_resource_refs(refs: List[Reference]) -> dict:
    """Count how many times each resource is referenced across all repos."""
    from collections import Counter

    counts = Counter(ref.resource for ref in refs)
    return dict(counts)


def run_validations(
    refs: List[Reference],
    workers: int,
    gh_token: str = None,
    allowlist_path: str = None,
) -> List[ValidationResult]:
    """
    Validate all references in parallel with full enrichment.

    Smart dedup: if the same resource string appears 50 times across repos,
    we validate it ONCE and replicate the result to all 50 references.
    This is the main driver of speed improvement on large orgs.
    """
    results = []

    private_index_repos = detect_private_indexes(refs)
    ref_counts = count_resource_refs(refs)

    # Group refs by (ref_type, resource) — validate each unique combo once
    from collections import defaultdict

    unique_map = defaultdict(list)  # (ref_type, resource) -> [ref, ref, ...]
    for ref in refs:
        key = (ref.ref_type, ref.resource)
        unique_map[key].append(ref)

    unique_refs = [group[0] for group in unique_map.values()]
    total_unique = len(unique_refs)
    total_refs = len(refs)
    skipped = total_refs - total_unique

    if skipped > 0:
        console.print(
            f"[dim]Smart dedup: {total_refs} refs -> {total_unique} unique validations "
            f"({skipped} duplicates skipped)[/]"
        )

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(
            f"[cyan]Validating {total_unique} unique resources...", total=total_unique
        )

        # Map from (ref_type, resource) -> ValidationResult for the canonical ref
        canonical_results = {}

        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_key = {
                executor.submit(
                    validate,
                    ref,
                    gh_token,
                    ref.repo_name in private_index_repos,
                    ref_counts.get(ref.resource, 1),
                    allowlist_path,
                ): (ref.ref_type, ref.resource)
                for ref in unique_refs
            }

            for future in as_completed(future_to_key):
                key = future_to_key[future]
                try:
                    canonical_result = future.result(timeout=30)
                    canonical_results[key] = canonical_result
                except Exception as e:
                    ref = unique_map[key][0]
                    from risk_engine import ConfidenceResult, CONFIDENCE_LOW
                    from risk_engine import compute_risk_score

                    c = ConfidenceResult(
                        CONFIDENCE_LOW, 0.3, f"Validation error: {str(e)[:80]}"
                    )
                    canonical_results[key] = ValidationResult(
                        reference=ref,
                        status="UNKNOWN",
                        detail=f"Timeout/error: {str(e)[:80]}",
                        final_severity=ref.severity_hint,
                        impact_chain="",
                        confidence=c,
                        risk=compute_risk_score(ref.ref_type, c, 1),
                    )
                progress.advance(task)

    # Fan out: replicate canonical result to all duplicate refs
    for key, group_refs in unique_map.items():
        canonical = canonical_results.get(key)
        if not canonical:
            continue
        # First ref uses the canonical result directly
        results.append(canonical)
        # Remaining refs get copies with their own file_path/repo context
        for ref in group_refs[1:]:
            import copy

            dup = copy.copy(canonical)
            dup.reference = ref
            results.append(dup)

    return results


def main():
    console.print(BANNER)
    args = parse_args()

    has_target = bool(args.org or args.repo or args.local)
    if not has_target and not args.analyze_only and not args.gen_allowlist:
        console.print(
            "[red]Error:[/] Provide a scan target (--org/--repo/--local) or use --analyze-only with --analyze-files"
        )
        sys.exit(2)

    if args.analyze_only and has_target:
        console.print(
            "[red]Error:[/] --analyze-only cannot be combined with --org/--repo/--local"
        )
        sys.exit(2)

    if args.analyze and args.analysis_max_findings < 1:
        console.print("[red]Error:[/] --analysis-max-findings must be >= 1")
        sys.exit(2)

    if args.analyze_only and not args.analyze:
        console.print("[red]Error:[/] --analyze-only requires --analyze gemini")
        sys.exit(2)

    if args.analyze and args.analyze_files:
        missing = [p for p in args.analyze_files if not os.path.exists(p)]
        if missing:
            console.print(f"[red]Error:[/] Missing report files: {', '.join(missing)}")
            sys.exit(2)

    if (
        args.analyze
        and args.analysis_system_prompt_file
        and not os.path.exists(args.analysis_system_prompt_file)
    ):
        console.print(
            f"[red]Error:[/] System prompt file not found: {args.analysis_system_prompt_file}"
        )
        sys.exit(2)

    if has_target and not args.token:
        console.print(
            "[yellow]⚠  No GitHub token provided. "
            "Rate limits will apply (60 req/hour). "
            "Use --token or set GITHUB_TOKEN env var.[/]"
        )

    # Generate allowlist template and exit
    if hasattr(args, "gen_allowlist") and args.gen_allowlist:
        from allowlist import Allowlist

        al = Allowlist()
        path = al.generate_template("trustaudit-allowlist.json")
        console.print(f"[green]Generated allowlist template:[/] {path}")
        console.print(
            "Edit this file to suppress false positives, then re-run with --allowlist trustaudit-allowlist.json"
        )
        sys.exit(0)

    os.makedirs(args.output, exist_ok=True)

    # Analyze-only mode: skip scanning entirely.
    if args.analyze_only:
        if not args.analyze_files:
            console.print("[red]Error:[/] --analyze-only requires --analyze-files")
            sys.exit(2)
        if args.analyze != "gemini":
            console.print("[red]Error:[/] Only --analyze gemini is currently supported")
            sys.exit(2)
        if not args.gemini_api_key:
            console.print(
                "[red]Error:[/] Gemini API key missing. Use --gemini-api-key or GEMINI_API_KEY"
            )
            sys.exit(2)

        system_prompt = DEFAULT_ANALYSIS_SYSTEM_PROMPT
        if args.analysis_system_prompt_file:
            with open(
                args.analysis_system_prompt_file, "r", encoding="utf-8", errors="ignore"
            ) as f:
                system_prompt = f.read()

        console.print(
            f"[bold]Analyzing {len(args.analyze_files)} report file(s) with Gemini...[/]"
        )
        analysis_text = analyze_reports_with_gemini(
            args.analyze_files,
            api_key=args.gemini_api_key,
            model=args.gemini_model,
            system_prompt=system_prompt,
            max_findings=args.analysis_max_findings,
        )

        ts = time.strftime("%Y%m%d_%H%M%S")
        out_path = os.path.join(args.output, f"trustaudit_analysis_{ts}.md")
        with open(out_path, "w", encoding="utf-8") as f:
            f.write("# TrustAudit AI Analysis\n\n")
            f.write(analysis_text)
            f.write("\n")

        console.print(f"[green]AI analysis saved:[/] {out_path}")
        console.print("\n[bold]AI triage output:[/]\n")
        console.print(analysis_text)
        sys.exit(0)

    start_time = time.time()

    if args.repo_batch_size < 0:
        console.print("[red]Error:[/] --repo-batch-size must be >= 0")
        sys.exit(1)

    # ── STEP 1: Get repos to scan ─────────────────────────────────────────────
    repos_to_scan = []  # list of (repo_name, local_path)
    repo_list = []  # list of (repo_name, clone_url) for org target
    temp_dir = None
    cleanup_temp = False

    if args.local:
        console.print(f"[bold]Scanning local directory:[/] {args.local}")
        name, path = scan_local_dir(args.local)
        repos_to_scan = [(name, path)]

    elif args.repo:
        temp_dir = tempfile.mkdtemp(prefix="trustaudit_")
        cleanup_temp = not args.keep
        console.print(f"[bold]Cloning single repo:[/] {args.repo}")
        result = clone_single_repo(args.repo, temp_dir, args.token)
        if result:
            repos_to_scan = [result]
        else:
            console.print("[red]Failed to clone repository. Exiting.[/]")
            sys.exit(1)

    elif args.org:
        temp_dir = tempfile.mkdtemp(prefix="trustaudit_")
        cleanup_temp = not args.keep
        console.print(f"[bold]Target organisation:[/] [cyan]{args.org}[/]")

        try:
            repo_list = get_org_repos(args.org, args.token, args.max_repos)
        except RuntimeError as e:
            console.print(f"[red]Error:[/] {e}")
            sys.exit(1)

        if not repo_list:
            console.print(
                "[red]No repositories found. Check org name and token permissions.[/]"
            )
            sys.exit(1)

        console.print(f"[green]Repos to clone:[/] {len(repo_list)}")
        # In batch mode, cloning is handled inside the batch loop.
        if args.repo_batch_size <= 0:
            repos_to_scan = clone_repos(repo_list, temp_dir, args.token)

    if not repos_to_scan:
        if not (args.org and repo_list and args.repo_batch_size > 0):
            console.print("[red]Nothing to scan. Exiting.[/]")
            sys.exit(1)

    target_name = args.org or args.repo or args.local

    # ── STEP 2+3: Scan + Validate ─────────────────────────────────────────────
    results: List[ValidationResult] = []
    total_scanned_repos = 0
    total_refs_found = 0

    if args.org and args.repo_batch_size > 0:
        batch_size = args.repo_batch_size
        total_repos = len(repo_list)
        total_batches = (total_repos + batch_size - 1) // batch_size
        console.print(
            f"\n[bold]Batch mode enabled:[/] {total_repos} repos in {total_batches} batch(es) "
            f"of up to {batch_size} repos"
        )

        for batch_idx, repo_batch in enumerate(
            _chunked(repo_list, batch_size), start=1
        ):
            console.print(
                f"\n[bold cyan]Batch {batch_idx}/{total_batches}[/] "
                f"Cloning/scanning/validating {len(repo_batch)} repos..."
            )

            batch_dir = tempfile.mkdtemp(prefix="trustaudit_batch_")
            batch_results: List[ValidationResult] = []
            cloned_batch = []

            try:
                cloned_batch = clone_repos(repo_batch, batch_dir, args.token)
                if not cloned_batch:
                    console.print(
                        f"[yellow]Batch {batch_idx}: no repositories cloned successfully.[/]"
                    )
                    continue

                total_scanned_repos += len(cloned_batch)

                batch_refs: List[Reference] = []
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(),
                    TaskProgressColumn(),
                    console=console,
                ) as progress:
                    task = progress.add_task(
                        f"[cyan]Scanning batch {batch_idx}/{total_batches}...",
                        total=len(cloned_batch),
                    )
                    for repo_name, repo_path in cloned_batch:
                        progress.update(
                            task, description=f"[cyan]Scanning {repo_name}..."
                        )
                        refs = scan_repo(repo_path, repo_name)
                        if args.categories:
                            refs = [r for r in refs if r.category in args.categories]
                        batch_refs.extend(refs)
                        progress.advance(task)

                total_refs_found += len(batch_refs)
                console.print(
                    f"[green]Batch {batch_idx}: found {len(batch_refs)} references across "
                    f"{len(cloned_batch)} repos[/]"
                )

                if batch_refs:
                    console.print(
                        f"[bold]Validating batch {batch_idx} references ({args.workers} parallel workers)...[/]"
                    )
                    batch_results = run_validations(
                        batch_refs,
                        args.workers,
                        args.token,
                        getattr(args, "allowlist", None),
                    )
                    results.extend(batch_results)
                    console.print(
                        f"[green]Batch {batch_idx}: appended {len(batch_results)} validated findings[/]"
                    )
                else:
                    console.print(
                        f"[yellow]Batch {batch_idx}: no references found, skipping validation.[/]"
                    )
            finally:
                if args.keep:
                    console.print(
                        f"[dim]Batch {batch_idx} clones kept at: {batch_dir}[/]"
                    )
                else:
                    shutil.rmtree(batch_dir, ignore_errors=True)
                    console.print(
                        f"[dim]Batch {batch_idx}: cleaned up cloned repos.[/]"
                    )

        console.print(
            f"\n[green]Batch scan complete:[/] scanned {total_scanned_repos} repos, "
            f"found {total_refs_found} references, produced {len(results)} results"
        )
    else:
        console.print(
            f"\n[bold]Scanning {len(repos_to_scan)} repo(s) for external references...[/]"
        )

        all_refs: List[Reference] = []
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            console=console,
        ) as progress:
            task = progress.add_task(
                "[cyan]Scanning files...", total=len(repos_to_scan)
            )
            for repo_name, repo_path in repos_to_scan:
                progress.update(task, description=f"[cyan]Scanning {repo_name}...")
                refs = scan_repo(repo_path, repo_name)

                # Filter by category if requested
                if args.categories:
                    refs = [r for r in refs if r.category in args.categories]

                all_refs.extend(refs)
                progress.advance(task)

        total_scanned_repos = len(repos_to_scan)
        total_refs_found = len(all_refs)
        console.print(
            f"[green]Found {total_refs_found} external references across {total_scanned_repos} repo(s)[/]"
        )

        if not all_refs:
            console.print("[yellow]No external references found to validate.[/]")
            sys.exit(0)

        # ── STEP 3: Validate ──────────────────────────────────────────────────
        console.print(
            f"\n[bold]Validating references ({args.workers} parallel workers)...[/]"
        )
        results = run_validations(
            all_refs, args.workers, args.token, getattr(args, "allowlist", None)
        )

    if not results:
        console.print("[yellow]No validated findings produced.[/]")
        sys.exit(0)

    duration = time.time() - start_time

    # ── STEP 4: Report ────────────────────────────────────────────────────────
    console.print()
    print_summary_banner(results, target_name, duration)
    print_top10(results)
    print_category_breakdown(results)
    print_findings(
        results,
        min_severity=args.min_severity,
        min_confidence=getattr(args, "min_confidence", "LOW"),
        show_playbook=getattr(args, "show_playbook", False),
    )

    # Write reports
    console.print()
    ts = time.strftime("%Y%m%d_%H%M%S")
    safe_name = (args.org or "scan").replace("/", "_").replace(" ", "_")
    generated_reports = []

    if not args.no_json:
        json_path = os.path.join(args.output, f"trustaudit_{safe_name}_{ts}.json")
        to_json(results, target_name, json_path, duration)
        generated_reports.append(json_path)

    if not args.no_markdown:
        md_path = os.path.join(args.output, f"trustaudit_{safe_name}_{ts}.md")
        to_markdown(results, target_name, md_path, duration)
        generated_reports.append(md_path)

    # Optional AI analysis
    if args.analyze:
        if args.analyze != "gemini":
            console.print("[red]Error:[/] Only --analyze gemini is currently supported")
            sys.exit(2)
        if not args.gemini_api_key:
            console.print(
                "[red]Error:[/] Gemini API key missing. Use --gemini-api-key or GEMINI_API_KEY"
            )
            sys.exit(2)

        report_inputs = args.analyze_files or generated_reports
        if not report_inputs:
            console.print(
                "[red]Error:[/] No report files available for analysis. Provide --analyze-files."
            )
            sys.exit(2)

        system_prompt = DEFAULT_ANALYSIS_SYSTEM_PROMPT
        if args.analysis_system_prompt_file:
            with open(
                args.analysis_system_prompt_file, "r", encoding="utf-8", errors="ignore"
            ) as f:
                system_prompt = f.read()

        console.print(
            f"\n[bold]Analyzing {len(report_inputs)} report file(s) with Gemini...[/]"
        )
        try:
            analysis_text = analyze_reports_with_gemini(
                report_inputs,
                api_key=args.gemini_api_key,
                model=args.gemini_model,
                system_prompt=system_prompt,
                max_findings=args.analysis_max_findings,
            )
            analysis_path = os.path.join(
                args.output, f"trustaudit_analysis_{safe_name}_{ts}.md"
            )
            with open(analysis_path, "w", encoding="utf-8") as f:
                f.write("# TrustAudit AI Analysis\n\n")
                f.write(analysis_text)
                f.write("\n")
            console.print(f"[green]AI analysis saved:[/] {analysis_path}")
        except Exception as e:
            console.print(f"[red]AI analysis failed:[/] {str(e)}")

    # ── STEP 5: Cleanup ───────────────────────────────────────────────────────
    if cleanup_temp and temp_dir and os.path.exists(temp_dir):
        shutil.rmtree(temp_dir, ignore_errors=True)
        console.print(f"[dim]Cleaned up temp directory.[/]")
    elif args.keep and temp_dir:
        console.print(f"[dim]Cloned repos kept at: {temp_dir}[/]")

    # Exit with non-zero if critical findings
    dead_critical = [
        r for r in results if r.status == "DEAD" and r.final_severity == "CRITICAL"
    ]
    if dead_critical:
        console.print(
            f"\n[bold red]⚠  {len(dead_critical)} CRITICAL findings require immediate attention.[/]"
        )
        sys.exit(2)

    dead_any = [r for r in results if r.status == "DEAD"]
    if dead_any:
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
