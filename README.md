# Selidik

A safe, scope-locked web vulnerability scanner, plus a practice website to test it on.

*Selidik* is Malay for "investigate". The scanner finds common web flaws without damaging anything, and it refuses to touch a site unless you can show you are allowed to test it. The repo also ships **KedaiKita**, a small shop website with a vulnerable mode and a hardened mode, so you can scan the same site before and after the fixes.

![Scan report for the vulnerable site](docs/report-vulnerable.png)

## Results on the practice site

| Mode | Critical | High | Medium | Low | Info | Grade |
|---|---|---|---|---|---|---|
| Vulnerable | 4 | 5 | 5 | 7 | 1 | F |
| Hardened | 0 | 0 | 0 | 0 | 0 | A |

## Safety rules built into the tool

These are enforced in code (`selidik/scope.py`, `selidik/client.py`), not just written in a README.

1. **Consent flag.** No scan starts without `--confirm-authorized`.
2. **Ownership check.** Local lab addresses (loopback and private ranges) are allowed. Any public site must serve `/.well-known/selidik.txt` containing `selidik-authorization=<token>`, and the same token must be passed with `--token`. Only the site owner can place that file.
3. **Scope lock.** Every request must match the target's exact scheme, host and port. Links to other sites are never followed.
4. **Rate limit and budget.** 10 requests per second and 1500 requests in total by default.
5. **Detect, never damage.** Only GET, POST and OPTIONS are sent. Test values are harmless markers (no script, no data extraction, no file writes). Contents of sensitive files are never copied into the report.
6. **Opt-in login test.** `--default-creds` tries five well known logins and stops. There is no brute force feature.

## What it checks

| Check | Method | Reference |
|---|---|---|
| SQL injection | A single quote and true/false conditions, watching for database errors and page changes | CWE-89, A03 |
| Reflected XSS | A unique marker with a harmless tag, checking if it comes back unescaped | CWE-79, A03 |
| Path traversal | `../` sequences toward a known system file, signature match only | CWE-22, A01 |
| Open redirect | A reserved `.invalid` address in redirect parameters, Location header check | CWE-601, A01 |
| Exposed files | `.env`, `.git/config`, SQL backups, PHP info, with soft 404 detection | CWE-538, A05 |
| Directory listing | Common folders and `robots.txt` entries | CWE-548, A05 |
| CORS | Whether any Origin is trusted with credentials | CWE-942, A05 |
| CSRF | POST forms without a token | CWE-352, A01 |
| Cookies | HttpOnly, SameSite and Secure flags | CWE-1004, A05 |
| Security headers | CSP, clickjacking protection, nosniff, Referrer-Policy, HSTS | CWE-693, A05 |
| Version disclosure and verbose errors | Server headers and error pages | CWE-200, CWE-209, A05 |
| Default credentials (opt in) | Five common logins | CWE-1392, A07 |

Every finding comes with evidence, a plain explanation, a fix, a CWE id and its OWASP Top 10 (2021) category.

## Quick start

```bash
git clone https://github.com/AbdulRasheed03/selidik.git
cd selidik
pip install -r requirements.txt
```

Terminal 1, start the practice site in vulnerable mode:

```bash
python -m lab.app
```

Terminal 2, scan it:

```bash
python -m selidik scan http://127.0.0.1:5000/ --confirm-authorized --default-creds --name vulnerable
```

Open `reports/vulnerable.html` in a browser. Then stop the site, start the fixed version and scan again:

```bash
python -m lab.app --secure
python -m selidik scan http://127.0.0.1:5000/ --confirm-authorized --default-creds --name hardened
```

## Scanning your own public site

1. Pick a random token, for example `python -c "import secrets; print(secrets.token_hex(16))"`.
2. Serve a text file at `https://your-site/.well-known/selidik.txt` containing `selidik-authorization=<token>`.
3. Run `python -m selidik scan https://your-site/ --confirm-authorized --token <token>`.

Start with `--passive-only` on a live site. It only reads normal pages and sends no test values.

## Options

| Option | Meaning |
|---|---|
| `--confirm-authorized` | Required. You state that you own the target or have written permission |
| `--token` | Ownership token for public targets |
| `--passive-only` | Headers, cookies, forms and CORS only |
| `--default-creds` | Also try five well known logins |
| `--rate`, `--max-requests`, `--max-pages` | Speed and size limits |
| `--out`, `--name` | Report folder and file name (HTML, Markdown and JSON are written) |
| `--fail-on <level>` | Exit code 2 if a finding at that level or above exists, for CI pipelines |

## The practice site: KedaiKita

`lab/app.py` is one Flask file. Each flaw is marked with a `# Flaw:` comment next to the vulnerable code, and the fixed code sits in the same function under `if secure:`, so the two versions are easy to compare.

| Flaw in vulnerable mode | Fix in hardened mode |
|---|---|
| SQL built with string formatting (product, search, login) | Parameterized queries and input validation |
| Search text echoed without escaping | HTML escaping and a Content-Security-Policy |
| `/download?file=` reads any path | `send_from_directory` keeps reads inside one folder |
| `/go?next=` redirects anywhere | Only relative paths on the same site |
| `/.env` and `/backup/` reachable | Removed |
| `admin` / `admin123`, plain text password | Random password, hashed storage |
| No CSRF token on login | Per-session token checked on POST |
| Cookie without HttpOnly or SameSite | Both set |
| CORS trusts every origin | No CORS headers |
| Raw database errors shown | Generic error page |
| No security headers, version in Server header | Headers added, version removed |

The vulnerable mode is unsafe on purpose. It listens on `127.0.0.1` only. Do not deploy it.

## Project layout

```
selidik/
  scope.py     authorization and scope rules
  client.py    HTTP client with scope lock, rate limit and request budget
  crawler.py   same-origin crawler, collects forms and parameters
  checks.py    all security checks
  scanner.py   runs the scan
  report.py    HTML, Markdown and JSON reports
  cli.py       command line
lab/app.py     KedaiKita practice site
tests/         pytest suite (runs both site modes and the safety rules)
```

## Tests

```bash
pip install pytest
pytest -q
```

The suite starts both versions of the practice site, checks that every planted flaw is found, that the hardened site scans clean, and that the safety rules hold (no consent, public target without proof, out of scope request, budget, blocked methods).

## Limits

- It finds reflected and error or boolean based issues. It does not test stored XSS, blind time-based SQL injection, business logic or access control between users.
- It does not run JavaScript, so pages built fully in the browser are only partly crawled.
- A clean report means these checks found nothing. It is not proof that a site is secure.

## Legal

Only scan systems you own or have written permission to test. Unauthorized scanning can be an offence under laws such as Malaysia's Computer Crimes Act 1997.

## License

MIT
