# llm-site-audit

Zero-dependency Python CLI that audits static websites for **LLM discoverability** and **security hygiene**.

## Checks
- `llms.txt` presence and explicit factual data-boundary note
- `robots.txt` and XML validity of `sitemap.xml`
- Inline JSON-LD syntax validation
- Dangerous DOM sinks (`innerHTML`, `outerHTML`, `document.write`, `eval`, `new Function`)
- `target="_blank"` links missing `rel="noopener"`
- Hidden inline style patterns (`font-size:0`, `opacity:0`)
- `_headers` coverage (CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`)

## Usage
```bash
python3 llm_site_audit.py ./path-to-site
python3 llm_site_audit.py ./path-to-site --json
```

Exits with code `1` if any `FAIL` finding is detected, making it ready for CI / GitHub Actions.

## Run tests
```bash
python3 -m unittest discover -s tests
```

## License
MIT
