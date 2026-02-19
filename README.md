# Cooperative Bank BCBF Portal — Security Assessment

**Composite Risk Rating: CRITICAL | 47 Vulnerabilities | 10 CRITICAL, 16 HIGH**

Full-scope VAPT assessment of a production cooperative banking platform (BCBF portal, mobile banking, corporate website) serving 876,000+ customers across 81 branches. Conducted as an authorized engagement.

---

## Scope

| Target | Stack | Scale |
|--------|-------|-------|
| `bcbf.vulnerable.bank.in` | AngularJS + Play Framework (Java) + nginx 1.8.1 | BCBF agent banking portal |
| `vulnerable.bank.in` | WordPress + WooCommerce + Apache | Corporate website |
| `vulnerablebank.in` | Alternate domain | Same infrastructure |
| `mobilebanking.vulnerable.bank.in` | nginx 1.8.1 (EOL) | Mobile banking HA pair |

## Key Findings (47 vulnerabilities)

### CRITICAL (10)

| # | Finding | CVSS | Category |
|---|---------|------|----------|
| C-01 | Client-side OTP/MFA bypass — `sessionStorage.setItem('otpVerified','1')` | 9.8 | Auth Bypass |
| C-03 | Client-side transaction limit bypass (INR 25K) — no server enforcement | 9.1 | Business Logic |
| C-04 | Hardcoded `requestId=-1` in fund transfers — replay/dedup defeat | 8.7 | Business Logic |
| C-05 | Passwords transmitted with `isEncrypted=0` (plaintext in POST) | 8.5 | Credential Exposure |
| C-06 | Auth token returned in forgot-password response before OTP verification | 8.2 | Auth Bypass |
| C-07 | Client-side geolocation enforcement (20km radius) — GPS spoofable | 8.1 | Business Logic |
| C-08 | IDOR on customer lookup — any agent can iterate all account numbers | 8.1 | IDOR |
| C-09 | Validation disabled via `if(false)` in agent operations | 7.8 | Business Logic |
| C-10 | Spoofable `X-Real-IP: 0.0.0.0` header across all endpoints | 7.5 | Logging Bypass |

### HIGH (16)

| # | Finding | Category |
|---|---------|----------|
| H-01 | Internal network IP disclosure in public source code | Info Leak |
| H-02 | Typo `"lenght"` disables account number validation | Validation Bypass |
| H-03 | No maker-checker workflow for agent registration | Business Logic |
| H-04 | Account number validation commented out | Validation Bypass |
| H-05 | Hardcoded agent ID `'001'` — all admin actions same attribution | Audit Bypass |
| H-06 | Hardcoded reason `"test"` in device resets and agent blocks | Audit Bypass |
| H-07 | Stored XSS via jQuery `.html()` with server-supplied data | XSS |
| H-08 | Session corruption on OTP resend (empty values overwrite) | Session Mgmt |
| H-09 | Hardcoded test RRN enables receipt enumeration | Info Leak |
| H-10–H-13 | Branch list without auth, AEPS OTP misdirection, missing OTP page, public templates | Multiple |
| WP-1 | WordPress user enumeration via REST API | Enumeration |
| WP-2 | WP Console (PsySH PHP REPL) installed in production | RCE Risk |
| WP-3 | Wordfence REST API namespace exposed | WAF Recon |
| WP-4 | Elementor path traversal (CVE-2024-2117) | Path Traversal |

## Proven Attack Chains

```
Chain 1: COMPLETE AUTH BYPASS
  Account Enum -> Login (plaintext pw) -> Skip OTP (sessionStorage) -> Full Dashboard
  Impact: 3-factor auth reduced to single-factor

Chain 2: UNAUTHORIZED FUND TRANSFER
  Auth Bypass -> IMPS transfer > INR 25K (client-only limit) -> requestId=-1 (replay)
  Impact: Unlimited transfers bypassing all controls

Chain 3: MASS CUSTOMER DATA HARVESTING
  Auth Bypass -> Iterate /admin/get_customer_info?accountNo=N -> No authz check
  Impact: Complete customer database exfiltration (876K+ customers)

Chain 4: REMOTE AEPS FRAUD
  Auth Bypass -> Spoof GPS coordinates -> AEPS balance inquiry from any location

Chain 5: ROGUE AGENT CREATION
  Admin Access -> Register agent (no approval) -> Unregister others (if(false))
  Impact: Phantom agents for money laundering, no audit trail
```

## Assessment Methodology

- **Phase 1:** OSINT & passive reconnaissance (DNS, WHOIS, crt.sh, Shodan, breach monitoring)
- **Phase 2:** Infrastructure scanning (nmap full port scan, CVE analysis for nginx 1.8.1 — 17 CVEs)
- **Phase 3:** Application analysis (53 source files downloaded, 54 API endpoints tested, WordPress plugin audit)
- **Phase 4:** Active exploitation (125+ account IDs tested, 496 default credential attempts, endpoint bypass testing)
- OWASP Top 10 (2021) + OWASP API Security Top 10 (2023) + RBI Digital Payment Security Controls

## Deliverables

| File | Description |
|------|-------------|
| [`reports/osint_assessment.md`](reports/osint_assessment.md) | OSINT report — 29 findings across DNS, infrastructure, BCBF portal, WordPress |
| [`reports/penetration_test_report.md`](reports/penetration_test_report.md) | Full VAPT report — 47 findings, attack chains, remediation roadmap |
| [`scripts/escalation_runner.py`](scripts/escalation_runner.py) | Master pentest framework (1,858 lines) — 10 escalation phases |
| [`scripts/vapt_comprehensive.py`](scripts/vapt_comprehensive.py) | 12-phase VAPT automation (606 lines) |
| [`scripts/injection_testing.py`](scripts/injection_testing.py) | SQL/NoSQL/LDAP/command injection testing (510 lines) |
| [`scripts/blind_sqli_exploit.py`](scripts/blind_sqli_exploit.py) | Blind SQL injection exploitation framework (396 lines) |
| [`scripts/wp_exploit_audit.py`](scripts/wp_exploit_audit.py) | WordPress security audit — plugin enum, CVE checks (357 lines) |
| [`scripts/xxe_exploit.py`](scripts/xxe_exploit.py) | XXE injection exploitation (319 lines) |
| [`scripts/bcbf_auth_escalation.py`](scripts/bcbf_auth_escalation.py) | Authentication escalation testing (289 lines) |
| [`scripts/bcbf_agent_brute.py`](scripts/bcbf_agent_brute.py) | Agent credential brute force (194 lines) |
| [`scripts/wp_brute.py`](scripts/wp_brute.py) | WordPress xmlrpc.php brute force (141 lines) |
| [`scripts/account_enum.py`](scripts/account_enum.py) | Account enumeration via error oracle (132 lines) |
| [`scripts/forgot_pw_exploit.py`](scripts/forgot_pw_exploit.py) | Forgot password flow exploitation (120 lines) |
| [`scripts/endpoint_bypass.py`](scripts/endpoint_bypass.py) | Endpoint access control bypass testing (112 lines) |
| [`scripts/bcbf_default_creds.py`](scripts/bcbf_default_creds.py) | Default credential testing (73 lines) |

## Live Test Statistics

- 31+ valid customer IDs enumerated via error oracle
- 4 non-activated "first password not set" accounts discovered
- 22 unminified source code files downloaded (198 KB)
- 54 API endpoints probed unauthenticated
- ~17.5 million audit trail entries indicated by sequential audId values
- 15 WordPress plugins identified, 36 WordPress-specific findings
- nginx 1.8.1 — 17 CVEs, 5 with public exploit code, 2 critical-severity

## Anonymization Notice

The bank name, domain names, and all URLs in this repository have been anonymized. **"Vulnerable Co-Operative Urban Bank" is a placeholder name** — it does not represent a real entity or domain. All URLs (e.g., `vulnerable.bank.in`) are fictitious and will not resolve. The actual target name was disclosed only to the client.

All personally identifiable information (names, emails, addresses, phone numbers), IP addresses, regulatory identifiers, and vendor details have been replaced with placeholders or anonymized values.

---

> **Disclaimer:** This assessment was conducted with explicit written authorization. See [DISCLAIMER.md](DISCLAIMER.md) for full legal notice. Reproducing these techniques against any system without authorization is illegal.
