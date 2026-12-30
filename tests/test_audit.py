from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from llm_site_audit import audit_site


class TestLlmSiteAudit(unittest.TestCase):
    def test_clean_site_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text(
                '<!DOCTYPE html><html><head>'
                '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
                '<script type="application/ld+json">{"@context":"https://schema.org","@type":"Person","name":"Alex"}</script>'
                '</head><body><a href="https://example.org" target="_blank" rel="noopener noreferrer">Link</a></body></html>',
                encoding="utf-8",
            )
            (root / "llms.txt").write_text("# Alex\nFactual data boundary: declarative facts only.\n", encoding="utf-8")
            (root / "robots.txt").write_text("User-agent: *\nAllow: /\n", encoding="utf-8")
            (root / "sitemap.xml").write_text('<?xml version="1.0"?><urlset></urlset>', encoding="utf-8")
            (root / "_headers").write_text(
                "/*\n"
                "  Content-Security-Policy: default-src 'self'\n"
                "  X-Frame-Options: DENY\n"
                "  X-Content-Type-Options: nosniff\n"
                "  Referrer-Policy: strict-origin-when-cross-origin\n"
                "  Strict-Transport-Security: max-age=31536000\n",
                encoding="utf-8",
            )
            findings = audit_site(root)
            self.assertTrue(all(f.status == "PASS" for f in findings), findings)

    def test_detects_dangerous_sink_and_bad_xml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.html").write_text('<html><body><a href="x" target="_blank">x</a></body></html>', encoding="utf-8")
            (root / "app.js").write_text("el.innerHTML = userInput;", encoding="utf-8")
            (root / "sitemap.xml").write_text("<urlset><unclosed>", encoding="utf-8")
            by_check = {f.check: f.status for f in audit_site(root)}
            self.assertEqual(by_check["dom_sinks"], "FAIL")
            self.assertEqual(by_check["sitemap.xml"], "FAIL")
            self.assertEqual(by_check["external_links"], "WARN")


if __name__ == "__main__":
    unittest.main()
