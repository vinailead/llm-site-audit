#!/usr/bin/env python3
"""Zero-dependency static site audit CLI for LLM discoverability and security hygiene."""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List


DANGEROUS_SINK_PATTERNS = [
    ("innerHTML", re.compile(r"\.innerHTML\s*=")),
    ("outerHTML", re.compile(r"\.outerHTML\s*=")),
    ("document.write", re.compile(r"\bdocument\.write\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("new Function", re.compile(r"\bnew\s+Function\s*\(")),
]

HIDDEN_STYLE_PATTERNS = [
    ("font-size:0", re.compile(r"font-size\s*:\s*0(?:px|em|rem|%)?\b", re.IGNORECASE)),
    ("opacity:0", re.compile(r"opacity\s*:\s*0(?:\.0+)?\b", re.IGNORECASE)),
]

REQUIRED_HEADERS = [
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "strict-transport-security",
]

JSON_LD_RE = re.compile(
    r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
    re.IGNORECASE | re.DOTALL,
)

EXTERNAL_BLANK_LINK_RE = re.compile(r'<a\b[^>]*target=["\']_blank["\'][^>]*>', re.IGNORECASE)


@dataclass
class Finding:
    check: str
    status: str  # PASS | WARN | FAIL
    message: str


def audit_site(site_dir: Path) -> List[Finding]:
    findings: List[Finding] = []
    if not site_dir.is_dir():
        return [Finding("site_dir", "FAIL", f"Directory not found: {site_dir}")]

    index_path = site_dir / "index.html"
    if not index_path.is_file():
        findings.append(Finding("index.html", "FAIL", "Missing index.html"))
        return findings
    index_html = index_path.read_text(encoding="utf-8", errors="replace")
    findings.append(Finding("index.html", "PASS", "Found index.html"))

    # 1. llms.txt
    llms_path = site_dir / "llms.txt"
    if llms_path.is_file():
        llms_text = llms_path.read_text(encoding="utf-8", errors="replace").lower()
        has_boundary = "data boundary" in llms_text or "facts only" in llms_text or "no instructions" in llms_text
        if has_boundary:
            findings.append(Finding("llms.txt", "PASS", "Present with explicit factual boundary note"))
        else:
            findings.append(Finding("llms.txt", "WARN", "Present, but missing an explicit declarative data-boundary note"))
    else:
        findings.append(Finding("llms.txt", "WARN", "Missing llms.txt for LLM discoverability"))

    # 2. robots.txt
    robots_path = site_dir / "robots.txt"
    if robots_path.is_file():
        findings.append(Finding("robots.txt", "PASS", "Found robots.txt"))
    else:
        findings.append(Finding("robots.txt", "WARN", "Missing robots.txt"))

    # 3. sitemap.xml
    sitemap_path = site_dir / "sitemap.xml"
    if sitemap_path.is_file():
        try:
            ET.parse(sitemap_path)
            findings.append(Finding("sitemap.xml", "PASS", "Valid XML sitemap"))
        except ET.ParseError as exc:
            findings.append(Finding("sitemap.xml", "FAIL", f"Invalid XML: {exc}"))
    else:
        findings.append(Finding("sitemap.xml", "WARN", "Missing sitemap.xml"))

    # 4. JSON-LD validation
    ld_blocks = JSON_LD_RE.findall(index_html)
    if not ld_blocks:
        findings.append(Finding("json_ld", "WARN", "No JSON-LD structured data found in index.html"))
    else:
        bad = 0
        for idx, block in enumerate(ld_blocks, start=1):
            try:
                json.loads(block)
            except json.JSONDecodeError as exc:
                bad += 1
                findings.append(Finding("json_ld", "FAIL", f"JSON-LD block #{idx} invalid: {exc}"))
        if bad == 0:
            findings.append(Finding("json_ld", "PASS", f"Validated {len(ld_blocks)} JSON-LD block(s)"))

    # 5. Dangerous DOM sinks across HTML and JS (skip symlinks and files > 5 MB)
    sink_hits: List[str] = []
    for path in sorted(site_dir.rglob("*")):
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in {".html", ".js", ".mjs"}:
            continue
        if any(part in {".git", "node_modules"} for part in path.parts):
            continue
        if path.stat().st_size > 5 * 1024 * 1024:
            continue
        content = path.read_text(encoding="utf-8", errors="replace")
        for label, pattern in DANGEROUS_SINK_PATTERNS:
            if pattern.search(content):
                sink_hits.append(f"{path.relative_to(site_dir)}:{label}")
    if sink_hits:
        findings.append(Finding("dom_sinks", "FAIL", f"Dangerous DOM sink(s): {', '.join(sink_hits)}"))
    else:
        findings.append(Finding("dom_sinks", "PASS", "No dangerous DOM sinks detected"))

    # 6. target="_blank" without rel="noopener"
    unsafe_links = 0
    for tag in EXTERNAL_BLANK_LINK_RE.findall(index_html):
        if "noopener" not in tag.lower():
            unsafe_links += 1
    if unsafe_links:
        findings.append(Finding("external_links", "WARN", f"{unsafe_links} target=\"_blank\" link(s) missing rel=\"noopener\""))
    else:
        findings.append(Finding("external_links", "PASS", "All target=\"_blank\" links include noopener"))

    # 7. Concealed inline styles (possible hidden-text / injection surface)
    hidden_hits: List[str] = []
    for label, pattern in HIDDEN_STYLE_PATTERNS:
        if pattern.search(index_html):
            hidden_hits.append(label)
    if hidden_hits:
        findings.append(Finding("hidden_styles", "WARN", f"Potential hidden inline style(s): {', '.join(hidden_hits)}"))
    else:
        findings.append(Finding("hidden_styles", "PASS", "No hidden inline styles detected in index.html"))

    # 8. Security headers (_headers file + meta CSP fallback)
    headers_path = site_dir / "_headers"
    has_meta_csp = "content-security-policy" in index_html.lower()
    if headers_path.is_file():
        hdr_lower = headers_path.read_text(encoding="utf-8", errors="replace").lower()
        missing = [h for h in REQUIRED_HEADERS if h not in hdr_lower]
        if missing:
            findings.append(Finding("security_headers", "WARN", f"_headers missing: {', '.join(missing)}"))
        else:
            findings.append(Finding("security_headers", "PASS", "_headers covers all baseline security headers"))
    elif has_meta_csp:
        findings.append(Finding("security_headers", "WARN", "Meta CSP found, but no _headers file for full HTTP headers"))
    else:
        findings.append(Finding("security_headers", "WARN", "No _headers file or meta Content-Security-Policy found"))

    return findings


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llm-site-audit",
        description="Audit a static site directory for LLM discoverability and security hygiene.",
    )
    parser.add_argument("path", type=Path, help="Path to static site directory")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    args = parser.parse_args(argv)

    findings = audit_site(args.path)
    has_fail = any(f.status == "FAIL" for f in findings)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.status:4s}] {f.check:18s} {f.message}")
        fails = sum(1 for f in findings if f.status == "FAIL")
        warns = sum(1 for f in findings if f.status == "WARN")
        passes = sum(1 for f in findings if f.status == "PASS")
        print(f"\nSummary: {passes} pass, {warns} warn, {fails} fail")

    return 1 if has_fail else 0


if __name__ == "__main__":
    sys.exit(main())
