"""
ai_analyzer.py
==============
LLM-based post-scan triage for TrustAudit reports.

Currently supported providers:
  - Gemini (Google Generative Language API)
"""

import json
import os
from typing import List

import requests


DEFAULT_ANALYSIS_SYSTEM_PROMPT = """You are a senior offensive security researcher specializing in software supply-chain attacks, dependency confusion, CI/CD compromise, and dangling trust/subdomain takeover risks.

Your task:
1) Analyze TrustAudit report data (JSON and/or Markdown).
2) Identify likely false positives and explain why they are likely false positives.
3) Identify high-value, likely-real findings worth immediate investigation.
4) Prioritize findings by exploitation realism and business impact.

Hard requirements:
- Be skeptical but practical: do not mark everything as false positive.
- Use evidence from finding fields (type, validator detail, confidence, risk score, file path, line content, category, action required).
- Distinguish these classes clearly:
  a) Confirmed/likely claimable resources
  b) Ambiguous findings requiring manual verification
  c) Likely false positives/noise
- Prefer production-impacting findings over docs/tests/examples unless clearly exploitable.
- If a finding is in test/example/docs paths, reduce priority unless explicitly used in real pipelines.
- Highlight chainable findings (for example CI/CD + secret access + auto-trigger path).

Output format:
1) Executive Summary (5-10 lines)
2) Top Findings Worth Investigating First (numbered list)
   - Include: finding id/resource, why it matters, confidence rationale, recommended next action.
3) Likely False Positives (numbered list)
   - Include: finding id/resource, why likely FP, what quick check can confirm dismissal.
4) Manual Verification Queue (numbered list)
   - Findings that are uncertain but potentially important.
5) Immediate Remediation Priorities (numbered list)

Keep the analysis concise, actionable, and evidence-based.
"""


def _read_text_file(path: str, max_chars: int = 300000) -> str:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()
    if len(text) > max_chars:
        return text[:max_chars] + "\n\n[TRUNCATED]\n"
    return text


def _summarize_json_report(path: str, max_findings: int = 200) -> str:
    text = _read_text_file(path, max_chars=2_000_000)
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return f"### REPORT: {os.path.basename(path)}\n\nInvalid JSON. Raw excerpt:\n{text[:5000]}"

    meta = data.get("metadata", {})
    summary = data.get("summary", {})
    findings = data.get("findings", [])

    selected = findings[:max_findings]

    lines = []
    lines.append(f"### REPORT: {os.path.basename(path)}")
    lines.append("\nMetadata:")
    lines.append(
        json.dumps(
            {
                "target": meta.get("target"),
                "scan_date": meta.get("scan_date"),
                "duration_seconds": meta.get("duration_seconds"),
                "total_refs_scanned": meta.get("total_refs_scanned"),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    lines.append("\nSummary:")
    lines.append(json.dumps(summary, ensure_ascii=False, indent=2))
    lines.append(f"\nFindings included for LLM: {len(selected)} of {len(findings)}")

    compact = []
    for idx, f in enumerate(selected, start=1):
        compact.append(
            {
                "id": idx,
                "resource": f.get("resource"),
                "type": f.get("type"),
                "category": f.get("category"),
                "status": f.get("status"),
                "risk_score": f.get("risk_score"),
                "risk_label": f.get("risk_label"),
                "confidence_level": f.get("confidence_level"),
                "confidence_reason": f.get("confidence_reason"),
                "validator_detail": f.get("validator_detail"),
                "file": f.get("file"),
                "line": f.get("line"),
                "line_content": f.get("line_content"),
                "action_required": f.get("action_required"),
                "is_dep_confusion": f.get("is_dep_confusion"),
                "is_likely_private": f.get("is_likely_private"),
            }
        )

    lines.append("\nCompact findings:\n")
    lines.append(json.dumps(compact, ensure_ascii=False, indent=2))
    return "\n".join(lines)


def build_analysis_input(report_paths: List[str], max_findings: int = 200) -> str:
    parts = []
    for path in report_paths:
        ext = os.path.splitext(path)[1].lower()
        if ext == ".json":
            parts.append(_summarize_json_report(path, max_findings=max_findings))
        else:
            raw = _read_text_file(path)
            parts.append(f"### REPORT: {os.path.basename(path)}\n\n{raw}")
    return "\n\n".join(parts)


def analyze_reports_with_gemini(
    report_paths: List[str],
    api_key: str,
    model: str,
    system_prompt: str = DEFAULT_ANALYSIS_SYSTEM_PROMPT,
    max_findings: int = 200,
    timeout: int = 120,
) -> str:
    if not api_key:
        raise ValueError("Gemini API key is required")
    if not report_paths:
        raise ValueError("No report paths provided for analysis")

    missing = [p for p in report_paths if not os.path.exists(p)]
    if missing:
        raise FileNotFoundError(f"Report file(s) not found: {', '.join(missing)}")

    analysis_input = build_analysis_input(report_paths, max_findings=max_findings)

    prompt = (
        "Analyze the TrustAudit report data below and produce the requested triage output.\n\n"
        "Report data:\n"
        f"{analysis_input}"
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload = {
        "system_instruction": {"parts": [{"text": system_prompt}]},
        "contents": [
            {
                "role": "user",
                "parts": [{"text": prompt}],
            }
        ],
        "generationConfig": {
            "temperature": 0.2,
            "topP": 0.8,
            "maxOutputTokens": 8192,
        },
    }

    resp = requests.post(url, json=payload, timeout=timeout)
    if resp.status_code != 200:
        detail = resp.text[:500]
        raise RuntimeError(f"Gemini API error HTTP {resp.status_code}: {detail}")

    data = resp.json()
    candidates = data.get("candidates", [])
    if not candidates:
        raise RuntimeError("Gemini API returned no candidates")

    content = candidates[0].get("content", {})
    parts = content.get("parts", [])
    text_parts = [p.get("text", "") for p in parts if p.get("text")]
    if not text_parts:
        raise RuntimeError("Gemini API returned empty analysis text")
    return "\n".join(text_parts).strip()
