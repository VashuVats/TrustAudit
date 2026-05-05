"""
reporters/reporters.py
Console (rich), JSON, and Markdown output.

Changes in this version:
- DEAD-only output (ACTIVE findings never shown)
- Sort order: CRITICAL+HIGH confidence first, then by risk score descending
- Unicode-safe file writing (UTF-8 with BOM for Windows compatibility)
- Arrow/dash chars replaced with ASCII in markdown for Windows cp1252 safety
- Confidence filter: --min-confidence flag respected
"""

import json
import os
from datetime import datetime
from typing import List
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()

SEV_COLOR = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "cyan",
    "INFO":     "dim",
}

CONF_COLOR = {
    "HIGH":   "bold green",
    "MEDIUM": "yellow",
    "LOW":    "dim yellow",
    "NONE":   "dim",
}

STATUS_ICON = {
    "DEAD":    "[bold red]DEAD[/]",
    "ACTIVE":  "[green]ACTIVE[/]",
    "UNKNOWN": "[yellow]UNKNOWN[/]",
}

CONF_PRIORITY = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "NONE": 3}

RISK_LABELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _risk_bar(score: int) -> str:
    if score >= 80: return "████████████ CRITICAL"
    if score >= 60: return "█████████░░░ HIGH"
    if score >= 40: return "██████░░░░░░ MEDIUM"
    if score >= 20: return "███░░░░░░░░░ LOW"
    return              "░░░░░░░░░░░░ INFO"


def _sort_key(r):
    """
    Sort: CRITICAL+HIGH confidence first, then by risk score descending.
    Primary:   confidence priority (HIGH=0, MEDIUM=1, LOW=2)
    Secondary: risk label priority (CRITICAL=0 .. INFO=4)
    Tertiary:  risk score descending (negate)
    """
    conf = CONF_PRIORITY.get(r.confidence.level if r.confidence else "LOW", 2)
    label = r.risk.label if r.risk else "INFO"
    label_idx = RISK_LABELS.index(label) if label in RISK_LABELS else 4
    score = r.risk.score if r.risk else 0
    return (conf, label_idx, -score)


def _safe_ascii(text: str) -> str:
    """Replace unicode arrows/dashes with ASCII equivalents for Windows-safe markdown."""
    return (text
        .replace('\u2192', '->')   # →
        .replace('\u2190', '<-')   # ←
        .replace('\u2014', '--')   # —
        .replace('\u2013', '-')    # –
        .replace('\u2026', '...')  # …
        .replace('\u00d7', 'x')    # ×
        .replace('\u2714', '[x]')  # ✔
        .replace('\u2718', '[ ]')  # ✘
        .replace('\u25cf', '*')    # ●
        .replace('\u25e6', '-')    # ◦
    )


def _dead_findings(results, min_confidence="LOW"):
    """Return only DEAD non-suppressed findings, sorted correctly."""
    conf_levels = ["HIGH", "MEDIUM", "LOW"]
    min_conf_idx = conf_levels.index(min_confidence) if min_confidence in conf_levels else 2

    dead = [
        r for r in results
        if r.status == "DEAD"
        and not r.suppressed
        and r.confidence
        and r.confidence.level != "NONE"
        and conf_levels.index(r.confidence.level) <= min_conf_idx
        if r.confidence.level in conf_levels
    ]
    dead.sort(key=_sort_key)
    return dead


# ─── CONSOLE REPORTER ────────────────────────────────────────────────────────

def print_summary_banner(results, org_name: str, duration: float):
    dead = _dead_findings(results)
    suppressed = [r for r in results if r.suppressed]
    unknown = [r for r in results if r.status == "UNKNOWN" and not r.suppressed]

    crits  = [r for r in dead if r.risk and r.risk.label == "CRITICAL"]
    highs  = [r for r in dead if r.risk and r.risk.label == "HIGH"]
    meds   = [r for r in dead if r.risk and r.risk.label == "MEDIUM"]
    dep_cf = [r for r in dead if r.is_dep_confusion]

    try:
        from rate_limiter import get_stats, get_github_remaining
        rl_stats = get_stats()
        gh_remaining = get_github_remaining()
    except Exception:
        rl_stats = {}
        gh_remaining = None

    console.print()
    console.print(Panel.fit(
        f"[bold]TrustAudit v5[/] — Dangling Trust Scanner\n"
        f"Target: [bold cyan]{org_name}[/]   "
        f"Scan time: [bold]{duration:.1f}s[/]   "
        f"Refs checked: [bold]{len(results)}[/]",
        style="bold blue"
    ))
    console.print()
    console.print(f"  [bold red]DEAD / CLAIMABLE:[/]      {len(dead):>4}  "
                  f"([bold red]CRITICAL: {len(crits)}[/]  "
                  f"[red]HIGH: {len(highs)}[/]  "
                  f"[yellow]MEDIUM: {len(meds)}[/])")
    console.print(f"  [yellow]Dep confusion flags:[/]   {len(dep_cf):>4}")
    console.print(f"  [dim]Suppressed (allowlist):[/] {len(suppressed):>4}")
    console.print(f"  [yellow]UNKNOWN (manual check):[/] {len(unknown):>4}")

    if rl_stats:
        total = sum(rl_stats.values())
        svc_str = "  ".join(f"{k}:{v}" for k, v in sorted(rl_stats.items()) if v > 0)
        console.print(f"\n  [dim]API calls: {total}  ({svc_str})[/]")
        if gh_remaining is not None:
            color = "red" if gh_remaining < 200 else "yellow" if gh_remaining < 500 else "green"
            console.print(f"  [dim]GitHub quota: [{color}]{gh_remaining}[/{color}]/5000[/]")
    console.print()


def print_findings(results, min_severity="MEDIUM", min_confidence="LOW", show_playbook=False):
    """Print DEAD findings only — sorted by confidence priority then risk score."""
    dead = _dead_findings(results, min_confidence)

    # Apply severity filter
    sev_idx_map = {s: i for i, s in enumerate(RISK_LABELS)}
    min_sev_idx = sev_idx_map.get(min_severity, 2)
    dead = [r for r in dead if sev_idx_map.get(
        r.risk.label if r.risk else "INFO", 4) <= min_sev_idx]

    if not dead:
        console.print("[green]No claimable/dead resources found matching criteria.[/]")
        return

    console.print(f"[bold]FINDINGS — {len(dead)} claimable resources "
                  f"(CRITICAL+HIGH confidence first, then by risk score)[/]")
    console.print("=" * 80)

    current_group = None
    for r in dead:
        conf_level = r.confidence.level if r.confidence else "LOW"
        risk_label = r.risk.label if r.risk else "INFO"
        risk_score = r.risk.score if r.risk else 0

        # Group header when confidence tier changes
        group = f"{conf_level}_CONFIDENCE"
        if group != current_group:
            current_group = group
            conf_color = CONF_COLOR.get(conf_level, "dim")
            console.print(f"\n[{conf_color}]  {'─'*76}[/]")
            console.print(f"[{conf_color}]  {conf_level} CONFIDENCE FINDINGS[/]")
            console.print(f"[{conf_color}]  {'─'*76}[/]")

        sev_color = SEV_COLOR.get(risk_label, "white")
        conf_color = CONF_COLOR.get(conf_level, "dim")
        ref = r.reference

        console.print(f"\n  [{sev_color}]{risk_label}[/] "
                      f"[dim]score:[/] [bold]{risk_score}/100[/]  "
                      f"[{conf_color}]conf:{conf_level}[/]  "
                      f"{_risk_bar(risk_score)}")
        console.print(f"  [bold]{ref.resource}[/]")
        console.print(f"    [dim]File:[/]    {ref.repo_name}/{ref.file_path}:{ref.line_number}")
        console.print(f"    [dim]Code:[/]    [dim italic]{ref.line_content[:100]}[/]")
        console.print(f"    [dim]Detail:[/]  {r.detail}")

        if r.is_dep_confusion:
            console.print(f"    [bold yellow]DEP CONFUSION RISK[/] — verify public fallback")
        if r.is_likely_private:
            console.print(f"    [dim yellow]Possibly private[/] — verify before acting")

        if r.impact_chain:
            # ASCII-safe output for terminals
            safe_chain = r.impact_chain.replace('\u2192', '->').replace('\u2014', '--')
            console.print(f"    [dim]Impact:[/]  [italic]{safe_chain}[/]")

        if r.action_required:
            console.print(f"    [bold cyan]Action:[/]  {r.action_required}")

        if show_playbook and r.playbook_text:
            console.print()
            for line in r.playbook_text.split("\n"):
                console.print(f"    {line}")


def print_category_breakdown(results):
    dead = _dead_findings(results)
    if not dead:
        return

    from collections import Counter
    cats = Counter(r.reference.category for r in dead)

    console.print("\n[bold]BY CATEGORY[/]")
    table = Table(box=box.SIMPLE, show_header=True, header_style="bold blue")
    table.add_column("Category", style="cyan")
    table.add_column("Claimable", justify="right", style="red")
    table.add_column("Avg Risk", justify="right")
    table.add_column("Top Confidence", justify="left")

    for cat, count in cats.most_common():
        cat_results = [r for r in dead if r.reference.category == cat]
        avg = sum(r.risk.score for r in cat_results if r.risk) // max(len(cat_results), 1)
        top_conf = min(
            (r.confidence.level for r in cat_results if r.confidence),
            key=lambda c: CONF_PRIORITY.get(c, 9),
            default="?"
        )
        table.add_row(cat, str(count), f"{avg}/100", top_conf)

    console.print(table)


def print_top10(results):
    dead = _dead_findings(results)
    top = dead[:10]
    if not top:
        return

    console.print("\n[bold]TOP 10 — HIGHEST PRIORITY FINDINGS[/]")
    table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold red")
    table.add_column("#",    justify="right", width=3)
    table.add_column("Risk", justify="right", width=9)
    table.add_column("Conf", width=8)
    table.add_column("Resource", width=34)
    table.add_column("Action", width=40)

    for i, r in enumerate(top, 1):
        conf  = r.confidence.level if r.confidence else "?"
        label = r.risk.label if r.risk else "?"
        score = r.risk.score if r.risk else 0
        sev_c = SEV_COLOR.get(label, "white")
        conf_c = CONF_COLOR.get(conf, "dim")
        table.add_row(
            str(i),
            f"[{sev_c}]{score}/100 {label}[/]",
            f"[{conf_c}]{conf}[/]",
            r.reference.resource[:33],
            (r.action_required or "")[:39],
        )
    console.print(table)


# ─── JSON REPORTER ─────────────────────────────────────────────────────────────

def to_json(results, org_name: str, output_path: str, duration: float):
    """
    Write JSON report — DEAD only, sorted CRITICAL+HIGH confidence first
    then by risk score descending.
    """
    dead = _dead_findings(results, min_confidence="LOW")
    all_dead_unsorted = [r for r in results if r.status == "DEAD" and not r.suppressed]
    suppressed = [r for r in results if r.suppressed]
    unknown    = [r for r in results if r.status == "UNKNOWN" and not r.suppressed]

    data = {
        "metadata": {
            "tool":             "TrustAudit v5 — Dangling Trust Scanner",
            "version":          "5.0.0",
            "target":           org_name,
            "scan_date":        datetime.utcnow().isoformat() + "Z",
            "duration_seconds": round(duration, 2),
            "total_refs_scanned": len(results),
            "sort_order":       "CRITICAL+HIGH confidence first, then risk score descending",
        },
        "summary": {
            "dead_claimable":             len(all_dead_unsorted),
            "dead_shown_in_report":       len(dead),
            "suppressed_by_allowlist":    len(suppressed),
            "unknown_manual_check":       len(unknown),
            "dependency_confusion_flags": len([r for r in dead if r.is_dep_confusion]),
            "likely_private_fps":         len([r for r in dead if r.is_likely_private]),
            "by_confidence": {
                "HIGH":   len([r for r in dead if r.confidence and r.confidence.level == "HIGH"]),
                "MEDIUM": len([r for r in dead if r.confidence and r.confidence.level == "MEDIUM"]),
                "LOW":    len([r for r in dead if r.confidence and r.confidence.level == "LOW"]),
            },
            "by_risk_label": {
                "CRITICAL": len([r for r in dead if r.risk and r.risk.label == "CRITICAL"]),
                "HIGH":     len([r for r in dead if r.risk and r.risk.label == "HIGH"]),
                "MEDIUM":   len([r for r in dead if r.risk and r.risk.label == "MEDIUM"]),
                "LOW":      len([r for r in dead if r.risk and r.risk.label == "LOW"]),
            },
        },
        "findings": [
            {
                "status":             r.status,
                "risk_score":         r.risk.score if r.risk else 0,
                "risk_label":         r.risk.label if r.risk else "INFO",
                "risk_breakdown":     r.risk.breakdown if r.risk else "",
                "confidence_level":   r.confidence.level if r.confidence else "LOW",
                "confidence_score":   r.confidence.score if r.confidence else 0,
                "confidence_reason":  r.confidence.reason if r.confidence else "",
                "is_dep_confusion":   r.is_dep_confusion,
                "is_likely_private":  r.is_likely_private,
                "action_required":    r.action_required,
                "category":           r.reference.category,
                "type":               r.reference.ref_type,
                "resource":           r.reference.resource,
                "repo":               r.reference.repo_name,
                "file":               r.reference.file_path,
                "line":               r.reference.line_number,
                "line_content":       r.reference.line_content,
                "validator_detail":   r.detail,
                "impact_chain":       r.impact_chain,
                "notes":              r.reference.notes,
            }
            for r in dead
        ],
    }

    # Write UTF-8 explicitly — handles all unicode on Windows too
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    console.print(f"[green]JSON report:[/] {output_path}  "
                  f"[dim]({len(dead)} findings)[/]")
    return output_path


# ─── MARKDOWN REPORTER ─────────────────────────────────────────────────────────

def to_markdown(results, org_name: str, output_path: str, duration: float):
    """
    Write Markdown report — DEAD only, sorted correctly.
    All unicode arrows/dashes replaced with ASCII for Windows cp1252 safety.
    """
    dead = _dead_findings(results, min_confidence="LOW")

    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    lines = []

    lines.append(f"# TrustAudit Report -- {org_name}")
    lines.append(f"\n**Scan date:** {now}  ")
    lines.append(f"**Duration:** {duration:.1f}s  ")
    lines.append(f"**Refs scanned:** {len(results)}  ")
    lines.append(f"**Claimable findings:** {len(dead)}  \n")
    lines.append(f"> Sorted: CRITICAL+HIGH confidence first, then by risk score descending.\n")

    lines.append(f"## Summary\n")
    lines.append(f"| Metric | Count |")
    lines.append(f"|--------|-------|")
    lines.append(f"| Dead / Claimable | **{len(dead)}** |")
    lines.append(f"| Dep Confusion Flags | {len([r for r in dead if r.is_dep_confusion])} |")
    lines.append(f"| Likely Private (FP?) | {len([r for r in dead if r.is_likely_private])} |")
    lines.append(f"| UNKNOWN (manual check) | {len([r for r in results if r.status == 'UNKNOWN'])} |\n")

    lines.append(f"### By Confidence + Risk\n")
    lines.append(f"| Confidence | CRITICAL | HIGH | MEDIUM |")
    lines.append(f"|-----------|---------|------|--------|")
    for conf in ["HIGH", "MEDIUM", "LOW"]:
        c_findings = [r for r in dead if r.confidence and r.confidence.level == conf]
        crit = len([r for r in c_findings if r.risk and r.risk.label == "CRITICAL"])
        high = len([r for r in c_findings if r.risk and r.risk.label == "HIGH"])
        med  = len([r for r in c_findings if r.risk and r.risk.label == "MEDIUM"])
        if c_findings:
            lines.append(f"| {conf} | {crit} | {high} | {med} |")

    lines.append(f"\n---\n")
    lines.append(f"## Top 10 Priority Findings\n")
    lines.append(f"| # | Score | Conf | Resource | Action |")
    lines.append(f"|---|-------|------|----------|--------|")
    for i, r in enumerate(dead[:10], 1):
        label = r.risk.label if r.risk else "?"
        score = r.risk.score if r.risk else 0
        conf  = r.confidence.level if r.confidence else "?"
        action = _safe_ascii((r.action_required or "")[:55])
        lines.append(f"| {i} | {score}/100 {label} | {conf} | "
                     f"`{r.reference.resource[:38]}` | {action} |")

    lines.append(f"\n---\n")
    lines.append(f"## All Findings\n")

    current_conf = None
    for r in dead:
        conf_level = r.confidence.level if r.confidence else "LOW"
        risk_label = r.risk.label if r.risk else "INFO"
        risk_score = r.risk.score if r.risk else 0

        if conf_level != current_conf:
            current_conf = conf_level
            lines.append(f"\n### {conf_level} CONFIDENCE\n")

        ref = r.reference
        conf_reason = _safe_ascii(r.confidence.reason if r.confidence else "")
        impact      = _safe_ascii(r.impact_chain or "")
        breakdown   = _safe_ascii(r.risk.breakdown if r.risk else "")
        detail      = _safe_ascii(r.detail or "")

        lines.append(f"#### `{ref.resource}`\n")
        lines.append(f"| Field | Value |")
        lines.append(f"|-------|-------|")
        lines.append(f"| Status | DEAD / CLAIMABLE |")
        lines.append(f"| Risk Score | {risk_score}/100 ({risk_label}) |")
        lines.append(f"| Confidence | {conf_level} -- {conf_reason[:120]} |")
        if r.is_dep_confusion:
            lines.append(f"| Flag | DEPENDENCY CONFUSION RISK |")
        if r.is_likely_private:
            lines.append(f"| Flag | Possibly private package -- verify before acting |")
        lines.append(f"| Category | {ref.category} |")
        lines.append(f"| Type | `{ref.ref_type}` |")
        lines.append(f"| File | `{ref.repo_name}/{ref.file_path}` line {ref.line_number} |")
        lines.append(f"| Validator | {detail[:120]} |")
        lines.append(f"| Action | {_safe_ascii(r.action_required or '')} |")
        if breakdown:
            lines.append(f"| Risk calc | `{breakdown}` |")
        lines.append(f"\n**Code:**\n```\n{ref.line_content}\n```\n")
        if impact:
            lines.append(f"**Impact:** {impact}\n")
        if r.playbook_text:
            safe_pb = _safe_ascii(r.playbook_text)
            lines.append(f"<details>")
            lines.append(f"<summary>PoC Steps and Remediation</summary>\n")
            lines.append(f"```\n{safe_pb}\n```")
            lines.append(f"</details>\n")
        lines.append("")

    # Write with UTF-8 BOM for Windows compatibility in editors
    with open(output_path, 'w', encoding='utf-8-sig') as f:
        f.write('\n'.join(lines))

    console.print(f"[green]Markdown report:[/] {output_path}  "
                  f"[dim]({len(dead)} findings)[/]")
    return output_path
