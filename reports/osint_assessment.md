# Security Assessment Report: Vulnerable Co-Operative Urban Bank Ltd

## Classification: CONFIDENTIAL

| Field | Detail |
|---|---|
| **Report Date** | 2026-02-13 |
| **Assessment Type** | OSINT + Limited Active Testing (Authorized) |
| **Overall Risk Rating** | **CRITICAL** |
| **Evidence Files Analyzed** | 13 |
| **Total Findings** | 6 Critical, 10 High, 8 Medium, 5 Low/Informational |
| **Prepared For** | Authorized Security Assessment Team |
| **Target Entity** | The Vulnerable Co-Operative Urban Bank Ltd. |
| **Primary Domains** | vulnerable.bank.in, vulnerablebank.in |

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Target Overview](#2-target-overview)
3. [Domain & DNS Intelligence](#3-domain--dns-intelligence)
4. [Email Security Assessment](#4-email-security-assessment)
5. [Infrastructure Map](#5-infrastructure-map)
6. [Subdomain & Certificate Analysis](#6-subdomain--certificate-analysis)
7. [Port Scan Results](#7-port-scan-results)
8. [Web Application Analysis](#8-web-application-analysis)
9. [CRITICAL: BCBF Banking Portal Exposure](#9-critical-bcbf-banking-portal-exposure)
10. [Mobile Banking Infrastructure](#10-mobile-banking-infrastructure)
11. [nginx 1.8.1 CVE Analysis](#11-nginx-181-cve-analysis)
12. [OpenSSH Analysis](#12-openssh-analysis)
13. [Breach & Dark Web Intelligence](#13-breach--dark-web-intelligence)
14. [WordPress Plugin Data Leak](#14-wordpress-plugin-data-leak)
15. [Critical Findings Summary](#15-critical-findings-summary)
16. [Recommendations](#16-recommendations)
17. [Methodology & Tools](#17-methodology--tools)

---

## 1. Executive Summary

This report documents the findings of a comprehensive OSINT and limited active security assessment of Vulnerable Co-Operative Urban Bank Ltd., headquartered in [REDACTED]. The assessment covered 13 evidence collection phases spanning DNS/WHOIS intelligence, certificate transparency analysis, web technology fingerprinting, Shodan exposure research, breach/dark web intelligence, organizational OSINT, network scanning, vulnerability analysis, and application-layer source code review.

### Overall Risk Rating: CRITICAL

The assessment identified **29 discrete findings** across all severity levels:

| Severity | Count | Description |
|---|---|---|
| **CRITICAL** | 6 | Immediate risk to confidentiality, integrity, or availability of banking systems |
| **HIGH** | 10 | Significant security weaknesses requiring prompt remediation |
| **MEDIUM** | 8 | Moderate risks that should be addressed in the short term |
| **LOW/INFO** | 5 | Minor issues and informational observations |

### Most Urgent Items Requiring Immediate Action

1. **SSL Certificate Expiring February 15, 2026** -- The SSL certificate for `mobilebanking.vulnerablebank.in` expires in approximately 2 days from the assessment date. Failure to renew will break mobile banking for all customers.

2. **nginx 1.8.1 End-of-Life on Mobile Banking Server** -- The mobile banking server runs a web server version released in January 2016 (over 10 years old) with 17 known CVEs, including 2 critical-severity and 5 with public exploit code available on GitHub.

3. **BCBF Banking Portal Source Code Publicly Accessible** -- All JavaScript source files for the Business Correspondent Banking Facility (BCBF) portal are served unminified and without authentication, exposing 40+ API endpoints, the complete authentication flow, internal IP addresses, biometric authentication details, and the password reset mechanism.

---

## 2. Target Overview

| Attribute | Detail |
|---|---|
| **Full Legal Name** | The Vulnerable Co-Operative Urban Bank Ltd. |
| **Type** | Multi-State Co-Operative Urban Bank |
| **Headquarters** | [REDACTED] |
| **Founded** | Year 2000 (Operations commenced 11-09-2000) |
| **Employees** | 501-1,000 (per LinkedIn) |
| **Primary Domain** | vulnerable.bank.in (RBI-verified .bank.in) |
| **Legacy Domain** | vulnerablebank.in (registered 2008, via GoDaddy/[REDACTED]) |
| **RBI License No.** | [REDACTED] |
| **MSCS Registration** | [REDACTED] (Multi State Cooperative Societies Act, 2002) |
| **CEO** | [REDACTED] |
| **Chairman** | [REDACTED] |
| **Total Branches** | 81 (across [REDACTED]) |
| **Total Customers** | 8.76 lakh (876,000+) |
| **Total Business** | Approximately Rs 3,900 crore |
| **Credit Rating** | "A" Category (from statutory auditors) |
| **IFSC Code** | [REDACTED] (via HDFC Bank settlement) |
| **Mobile App** | VULNERABLE MOBILE BANKING (Android: app.imps.vulnerable, iOS: ID [REDACTED]) |
| **Ranking** | No. 1 UCB in [REDACTED]; 2nd among UCBs in South India |

### Strategic Initiatives

- **[REDACTED] Merger:** Absorbed [REDACTED] Co-operative Urban Bank (6 branches, Rs 170.74 crore business)
- **SFB Conversion:** Pursuing conversion from UCB to Small Finance Bank; awaiting NOC from Central Registrar
- **RBI Domain Migration:** Successfully registered vulnerable.bank.in per RBI mandate (October 2025)

---

## 3. Domain & DNS Intelligence

### 3.1 WHOIS Comparison

| Attribute | vulnerable.bank.in | vulnerablebank.in |
|---|---|---|
| **Registrar** | IDRBT (RBI's tech arm) | Wild West Domains / GoDaddy |
| **Registrant Org** | THE VULNERABLE COOPERATIVE URBAN BANK LTD | [REDACTED] |
| **Created** | 2025-10-29 | 2008-10-31 |
| **Expires** | 2026-10-29 | 2026-10-31 |
| **Domain Age** | ~3.5 months | ~17 years |
| **DNSSEC** | signedDelegation | **unsigned** |
| **Name Servers** | ns01/ns02.vulnerable.bank.in (ClouDNS backend) | sara/darwin.ns.cloudflare.com |
| **Domain Locks** | ok (minimal) | 4x client locks (full) |
| **TLD Trust Level** | High (RBI-verified .bank.in) | Standard (.in) |

Both domains resolve to the **same IP address**: `10.0.0.1` (AWS EC2, ap-south-1 Mumbai). The bank is in active transition from the legacy domain to the new RBI-verified domain.

### 3.2 DNS Records Summary

**vulnerable.bank.in:**

| Record Type | Value | Notes |
|---|---|---|
| A | 10.0.0.1 | AWS EC2 Mumbai, TTL 3600 |
| AAAA | (none) | IPv4 only |
| MX | eprotect-mx.zoho.in (pri 10, 20, 50) | Zoho eProtect gateway |
| NS | ns01/ns02.vulnerable.bank.in | Self-referential, ClouDNS backend |
| SOA | ns71.cloudns.net | Serial 2026012703 |
| TXT (SPF) | `v=spf1 include:one.zoho.in include:spf.protection.outlook.com ~all` | Softfail |
| TXT (MS) | MS=[REDACTED] | Microsoft 365 verification |
| TXT (Zoho) | eProtect-verification=[REDACTED] | Zoho eProtect |
| CAA | (none) | **No CA restriction** |
| CNAME (www) | vulnerable.bank.in | Standard |
| CNAME (autodiscover) | autodiscover.outlook.com | Microsoft 365 |

**vulnerablebank.in:**

| Record Type | Value | Notes |
|---|---|---|
| A | 10.0.0.1 | Same IP as primary, TTL 300 |
| MX | eprotect-mx.zoho.in (pri 10, 20, 50) | Same Zoho gateway |
| NS | sara/darwin.ns.cloudflare.com | Cloudflare DNS |
| TXT (SPF) | `v=spf1 include:spf.protection.outlook.com include:one.zoho.in ~all` | Softfail |
| TXT (MS) | MS=[REDACTED], MS=[REDACTED], MS=[REDACTED]... | 3 Microsoft tokens |
| TXT (Google) | google-site-verification=[REDACTED]... | Legacy Google verification |
| TXT (Unknown) | [REDACTED], [REDACTED]... | Unidentified tokens |
| CAA | (none) | **No CA restriction** |
| DNSSEC | unsigned | **Security gap** |

---

## 4. Email Security Assessment

### 4.1 SPF (Sender Policy Framework)

| Domain | SPF Record | Policy | Rating |
|---|---|---|---|
| vulnerable.bank.in | `v=spf1 include:one.zoho.in include:spf.protection.outlook.com ~all` | **~all (Softfail)** | WEAK |
| vulnerablebank.in | `v=spf1 include:spf.protection.outlook.com include:one.zoho.in ~all` | **~all (Softfail)** | WEAK |

Both domains use softfail (`~all`) instead of hardfail (`-all`). For a financial institution, this leaves the door open for email spoofing attacks where spoofed emails may still be delivered to recipients.

### 4.2 DKIM (DomainKeys Identified Mail)

| Domain | Selector | Status | Key |
|---|---|---|---|
| vulnerable.bank.in | selector1 (MS365) | Active | RSA 2048-bit, tenant: **vulnerablebankk** (double 'k') |
| vulnerable.bank.in | selector2 (MS365) | Active | RSA 2048-bit |
| vulnerable.bank.in | zoho | Active | RSA 2048-bit (direct TXT) |
| vulnerablebank.in | selector1 (MS365) | Active | RSA 2048-bit, tenant: vulnerablebankk.onmicrosoft.com |
| vulnerablebank.in | selector2 (MS365) | Active | RSA 2048-bit |
| vulnerablebank.in | zoho | **INVALID** | Returns Cloudflare wildcard catch-all value |

**Microsoft 365 Tenant Typo:** The tenant name `vulnerablebankk` (with double 'k') is a permanent typo made during initial Azure AD setup. Both domains share this tenant.

### 4.3 DMARC

| Domain | Policy | Subdomain Policy | Percentage | Managed By |
|---|---|---|---|---|
| vulnerable.bank.in | **p=reject** | sp=reject | 100% | expertdmarc.com (hosted CNAME) |
| vulnerablebank.in | **p=reject** | sp=reject | 100% | expertdmarc.com (direct TXT) |

DMARC is **properly configured** on both domains with the strictest enforcement policy (p=reject). This is a positive finding.

**Information Leak:** The vulnerablebank.in DMARC record exposes an employee email address in both RUA and RUF fields:
- `[REDACTED]@vulnerablebank.in` -- visible in public DNS, usable for targeted phishing/social engineering.

### 4.4 MTA-STS & TLS-RPT

| Domain | MTA-STS | TLS-RPT | Rating |
|---|---|---|---|
| vulnerable.bank.in | **NOT CONFIGURED** | **NOT CONFIGURED** | **CRITICAL GAP** |
| vulnerablebank.in | Active (via mta-sts.tech) | Active (reports to expertdmarc.com) | Good |

Email to the **primary banking domain** (vulnerable.bank.in) can be downgraded from TLS to plaintext by a network attacker (STARTTLS stripping). This is a critical gap for a domain handling banking communications.

### 4.5 Email Infrastructure Summary

```
Inbound Mail --> Zoho eProtect MX (filtering) --> Microsoft 365 (mailbox delivery)
Outbound Mail --> Microsoft 365 (SPF authorized) --> Recipient
```

---

## 5. Infrastructure Map

### 5.1 IP Address Inventory

| IP Address | Provider | Subdomains Hosted | Key Services |
|---|---|---|---|
| **10.0.0.1** | AWS EC2 (ap-south-1, Mumbai) | vulnerable.bank.in, www.vulnerable.bank.in, vulnerablebank.in, www.vulnerablebank.in, mail.vulnerablebank.in | WordPress website, Apache, SSH |
| **10.0.0.2** | Indian ISP | mobilebanking.vulnerable.bank.in, bcbf.vulnerable.bank.in | Mobile Banking, BCBF Portal (nginx 1.8.1) |
| **10.0.0.3** | Hosting Provider | mobilebanking.vulnerablebank.in, bcbf.vulnerablebank.in | Mobile Banking HA pair (nginx 1.8.1) |
| **10.0.0.4** | US-based ([REDACTED]) | webmail.vulnerablebank.in, ftp.vulnerablebank.in, cpanel.vulnerablebank.in | cPanel hosting (all filtered) |
| **10.0.0.5** | [REDACTED] | tabbanking.vulnerablebank.in | Tablet Banking (all filtered) |
| **10.0.0.6** | India Hosting | hr.vulnerablebank.in | HR Portal (all filtered, expired cert) |
| **45.83.250.12** | ClouDNS | ns01.vulnerable.bank.in | Nameserver |
| **45.83.251.12** | ClouDNS | ns02.vulnerable.bank.in | Nameserver |

### 5.2 Internal IP Leak

An internal VPC IP address was discovered in the self-signed ServerAvatar SSL certificate on the AWS server:
- **172.16.0.1** (AWS VPC private address, leaked via certificate CN field: `CN=ip-172-16-0-1`)

### 5.3 Port Scan Corrections

**Important Note on Ports 179, 2000, and 5060:**

Initial nmap scans on the mobile banking servers (10.0.0.2 and 10.0.0.3) reported ports 179, 2000, and 5060 as open with service guesses of BGP, Cisco SCCP, and SIP respectively. Subsequent **raw protocol verification** (BGP OPEN message, SIP OPTIONS probe, aggressive version detection) **disproved these service assignments**:

| Port | nmap Guess | Verification Result | Confirmed Service |
|---|---|---|---|
| 179/tcp | BGP | Sent BGP OPEN, received empty response | **UNKNOWN** (tcpwrapped) |
| 2000/tcp | cisco-sccp? | Version probe timed out | **UNKNOWN** |
| 5060/tcp | sip? | Sent SIP OPTIONS, no SIP/2.0 reply | **UNKNOWN** |

These ports are open but do **not** run the guessed protocols. They represent unnecessary attack surface but are **not** confirmed as BGP, SCCP, or SIP services.

---

## 6. Subdomain & Certificate Analysis

### 6.1 Live Subdomains

A total of **16+ live subdomains** were discovered across both domains:

| Subdomain | IP Address | Status |
|---|---|---|
| vulnerable.bank.in | 10.0.0.1 | LIVE (canonical) |
| www.vulnerable.bank.in | 10.0.0.1 | LIVE (CNAME) |
| mobilebanking.vulnerable.bank.in | 10.0.0.2 | LIVE |
| bcbf.vulnerable.bank.in | 10.0.0.2 | LIVE |
| ns01.vulnerable.bank.in | 45.83.250.12 | LIVE (nameserver) |
| ns02.vulnerable.bank.in | 45.83.251.12 | LIVE (nameserver) |
| autodiscover.vulnerable.bank.in | 40.104.77.120 | LIVE (CNAME -> Outlook) |
| vulnerablebank.in | 10.0.0.1 | LIVE |
| www.vulnerablebank.in | 10.0.0.1 | LIVE (CNAME) |
| mail.vulnerablebank.in | 10.0.0.1 | LIVE (CNAME) |
| mobilebanking.vulnerablebank.in | 10.0.0.3 | LIVE |
| bcbf.vulnerablebank.in | 10.0.0.3 | LIVE |
| tabbanking.vulnerablebank.in | 10.0.0.5 | LIVE |
| hr.vulnerablebank.in | 10.0.0.6 | LIVE (expired cert) |
| webmail.vulnerablebank.in | 10.0.0.4 | LIVE |
| ftp.vulnerablebank.in | 10.0.0.4 | LIVE |
| cpanel.vulnerablebank.in | 10.0.0.4 | LIVE |
| mta-sts.vulnerablebank.in | 108.158.61.x | LIVE (CloudFront CDN) |

**Trend Micro Endpoint Security:** Certificate transparency logs revealed subdomains `apexonetrendmicro.vulnerablebank.in` and `edrtrendmicro.vulnerablebank.in`, indicating **Trend Micro Apex One** and **EDR** are deployed as endpoint security solutions. These subdomains do not currently resolve to IP addresses (possibly internal/decommissioned).

### 6.2 Certificate Analysis

**50+ certificates** were discovered across **7 Certificate Authorities**:

| Certificate Authority | Certificate Types | Usage |
|---|---|---|
| Sectigo (DV R36/E36/ECC) | DV, Wildcard | Primary web certificates |
| Let's Encrypt (E5/E6/E7/E8/R3/R10/R11) | DV | Auto-renewal, www |
| Google Trust Services (WE1/GTS CA 1P5) | DV, Wildcard | Cloudflare-managed |
| ZeroSSL | DV | mta-sts only |
| DigiCert/GeoTrust TLS RSA CA G1 | DV, Wildcard | Trend Micro subdomains |
| GlobalSign RSA OV SSL CA 2018 | OV | Production (vulnerablebank.in) |
| ServerAvatar (self-signed) | Self-signed | AWS server default |

**Critical Certificate Expiry Issues:**

| Certificate | Expires | Status |
|---|---|---|
| mobilebanking.vulnerablebank.in (Sectigo) | **2026-02-15** | **EXPIRES IN 2 DAYS** |
| vulnerablebank.in + www (Let's Encrypt E7) | **2026-02-15** | **EXPIRES IN 2 DAYS** |
| hr.vulnerablebank.in (Let's Encrypt R3) | 2024-08-23 | **EXPIRED** |
| Wildcard *.vulnerable.bank.in (Let's Encrypt E7) | 2026-01-31 | **EXPIRED** |

---

## 7. Port Scan Results

### 7.1 All Scan Targets

Five IP addresses were scanned with nmap (-Pn -sV -sC, plus full -p- on mobile banking):

#### Target 1: 10.0.0.1 (AWS Main Website Server)

| Port | State | Service | Version | Notes |
|---|---|---|---|---|
| 22/tcp | Open | SSH | OpenSSH 9.6p1 Ubuntu 3ubuntu13.14 | See Section 12 |
| 80/tcp | Open | HTTP | Apache httpd | Shows "Proudly Managed By ServerAvatar" |
| 443/tcp | Open | HTTPS | Apache httpd | Self-signed cert: CN=ip-172-16-0-1 |

**Filtered ports:** 21, 25, 110, 143, 465, 587, 993, 995, 2082-2087, 2095, 2096, 3306, 8080, 8443

#### Target 2: 10.0.0.2 (Mobile Banking Server - Full Port Scan)

| Port | State | Service | Version | Notes |
|---|---|---|---|---|
| 113/tcp | Closed | ident | -- | -- |
| 179/tcp | Open | tcpwrapped | **UNKNOWN** | NOT BGP (verified) |
| 443/tcp | Open | ssl/http | **nginx 1.8.1** | Cert expires Feb 15 |
| 2000/tcp | Open | unknown | **UNKNOWN** | NOT SCCP (verified) |
| 5060/tcp | Open | unknown | **UNKNOWN** | NOT SIP (verified) |

65,530 ports filtered.

#### Target 3: 10.0.0.3 (Legacy Mobile Banking)

Identical fingerprint to 10.0.0.2 -- same ports (179, 443, 2000, 5060), same nginx 1.8.1, same SSL certificate. This confirms a **high-availability pair** or load-balanced configuration.

#### Target 4: 10.0.0.4 (cPanel/Legacy Hosting)

All 20 probed ports **FILTERED**. Hostname: [REDACTED]. Likely geo-blocked or firewall-restricted.

#### Target 5: 10.0.0.6 (HR Portal)

All 20 probed ports **FILTERED**. Firewall blocking all probed ports.

#### Target 6: 10.0.0.5 (Tab Banking)

All 20 probed ports **FILTERED**. Hostname: [REDACTED].

---

## 8. Web Application Analysis

### 8.1 Technology Stack

| Component | Technology | Evidence |
|---|---|---|
| CMS | WordPress | wp-json API, wp-content paths, wp-sitemap.xml |
| Web Server | Apache | `server: Apache` header |
| Language | PHP | WordPress/ServerAvatar LAMP stack |
| Protocol | HTTP/2 | Confirmed in response headers |
| Management | ServerAvatar | HTTP default page, CT log temporary domains |
| Database | MySQL | Implied by WordPress LAMP stack |
| Hosting | AWS EC2 (ap-south-1) | rDNS: ec2-10-0-0-1.ap-region.compute.amazonaws.com |

### 8.2 WordPress Plugins Discovered

The WP-Optimize data leak (see Section 14) and REST API enumeration revealed the following installed plugins:

| Plugin | Type | Risk Implication |
|---|---|---|
| **Wordfence** | Security WAF | Attacker knows security plugin to bypass |
| **WooCommerce** | E-Commerce | Payment token tables exist (financial data) |
| **Elementor Pro** | Page Builder (Paid) | Known CVE history |
| **Yoast SEO** | SEO | Database table exposure |
| **Rank Math SEO Pro** | SEO (Paid) | ActionScheduler tables exposed |
| **LiteSpeed Cache** | Caching | Optimizer tables exposed |
| **WP-Optimize** | Database Optimization | **Source of the data leak itself** |
| **WP Console** | Dev Tool | Potential code execution endpoint |
| **WP Dark Mode** | UI | Low risk |
| **Templately** | Templates | Low risk |
| **Simply Gallery (pgc)** | Gallery | Low risk |
| **AWL Filter Gallery** | Portfolio Gallery | Low risk |

### 8.3 Security Headers

**Present on 200 OK responses (GOOD):**

| Header | Value | Rating |
|---|---|---|
| strict-transport-security | max-age=31536000; includeSubDomains; preload | Good |
| x-content-type-options | nosniff | Good |
| x-frame-options | SAMEORIGIN | Good |
| referrer-policy | strict-origin-when-cross-origin | Good |
| permissions-policy | geolocation=(self), microphone=() | Partial |
| x-xss-protection | 1; mode=block | Present (deprecated) |

**Missing on 200 OK responses (GAP):**

| Header | Status | Risk |
|---|---|---|
| **Content-Security-Policy** | **MISSING** (only on 301 redirects) | XSS protection gap |
| Cross-Origin-Opener-Policy | Missing on main pages | Isolation gap |
| Cross-Origin-Embedder-Policy | Missing on main pages | Isolation gap |

**CORS Issue:** 301 redirect responses include `access-control-allow-origin: *` (wildcard) combined with `Authorization` in allowed headers. Mitigated by `access-control-allow-credentials: false`.

### 8.4 WordPress REST API

The REST API is **fully exposed** at `https://vulnerable.bank.in/wp-json/` with namespaces including: oembed, pgc_simply_gallery, templately, **wordfence/v1**, wp-dark-mode, **elementor/v1**, **wp-console/v1**, elementor-ai/v1, elementor-pro/v1, wp/v2, wp-site-health/v1.

**Positive Finding:** User enumeration via `/wp-json/wp/v2/users` returns **403 Forbidden** -- Wordfence is actively blocking this vector. Author enumeration (`/?author=1`) is also blocked. XMLRPC (`/xmlrpc.php`) returns 403.

---

## 9. CRITICAL: BCBF Banking Portal Exposure

> **This is the most significant finding of the entire assessment.**

The Business Correspondent Banking Facility (BCBF) portal at `https://bcbf.vulnerable.bank.in/bcbf/` is an AngularJS single-page application that serves **all JavaScript source files publicly without authentication**. This is not minified, obfuscated, or access-controlled code -- it is development-quality source that fully reveals the application's internals.

### 9.1 Publicly Accessible Source Files

| File | Contents |
|---|---|
| `controllers/app.js` | All application routes and controller mappings |
| `services/urlService.js` | **Complete API endpoint map (40+ endpoints)** |
| `controllers/loginControllerbackup.js` | Full authentication flow including biometric |
| `controllers/forgotPasswordController.js` | Password reset logic |
| `services/sharedservice_1.js` | Session token management |
| `services/http.js` | HTTP service layer |
| All `/bcbf/views/*.html` templates | Application UI structure |

### 9.2 API Endpoints Revealed (40+)

**Base URL:** `https://bcbf.vulnerable.bank.in/bcbf_app/bc/`

**Administrative Endpoints** (`/bcbf_app/bc/admin/`):

| Endpoint | Function |
|---|---|
| `register_agent` | Register new banking agent |
| `unregister_agent` | Remove agent |
| `block_agent` / `unblock_agent` | Agent access control |
| `register_user` / `block_user` | User management |
| `force_reset_device` | Reset device binding |
| `reset_limit` | Reset transaction limits |
| `reset_password` | Administrative password reset |
| `agent_list?brCode=` | List agents by branch |
| `agent_details?agentCode=` | Agent details lookup |
| `get_customer_info?accountNo=` | **Customer data by account number** |
| `get_app_configuration` / `update_app_configuration` | App settings |
| `broadcast_message` | Broadcast to all agents |
| `agents_mapped_customers` | Agent-customer mapping |

**Transaction Endpoints:**

| Endpoint | Function |
|---|---|
| `perform-txn` | **Execute financial transactions** |
| `account-details` | View account information |
| `initiate_transaction` / `confirm` / `finalconfirmpay` | Transaction flow |
| `validate-beneficary-details` / `confirm-beneficary` | Beneficiary management |
| `list-beneficiaries` / `list-beneficiaries-bc` | Beneficiary listing |
| `txn-list` | Transaction history |
| `calc-charges` | Fee calculation |

**Report Endpoints** (`/bcbf_app/bc/report/`):

| Endpoint | Function |
|---|---|
| `monthly_custwise_report` | Monthly customer report |
| `agent_summary_report` | Agent summary |
| `cbs_transactions_details` | Core banking transactions |
| `transactions_report_details` | Transaction reports |
| `registered_users` | List all registered users |

**Other Endpoints:**

| Endpoint | Function |
|---|---|
| `/bcbf_app/bc/get-wadh` | **WADH biometric hash (accessible without auth)** |
| `/bcbf_app/aeps/get-txn-list` | AEPS transaction list |
| `/bcbf_app/statement/listAll` | All statements |
| `/bcbf_app/customer/forgot_password_otp` | Password reset OTP |
| `/bcbf_app/customer/logout` | Logout |
| `/bcbf_app/banks/list` | Bank listing |

### 9.3 Internal IP Address Leaked

The `urlService.js` file contains commented-out development URLs that reveal an internal IP:

```
http://10.10.0.1:83/     <-- INTERNAL NETWORK IP LEAKED
http://localhost:10812/dds/  <-- Development service port
```

### 9.4 Authentication Flow

The login requires three factors:

1. **Numeric username** (`customerId`) -- restricted to digits 0-9 only (`onkeypress='return event.charCode >= 48 && event.charCode <= 57'`)
2. **Password** -- sent as `isEncrypted=0` (plaintext, relies solely on TLS)
3. **Aadhaar biometric fingerprint** -- via Mantra MFS110 device, local RD Service on ports 11100-11105

**Login API Call:**
```
POST /bcbf_app/bc/login
Content-Type: application/x-www-form-urlencoded
Headers: X-Real-IP: 0.0.0.0, X-channel: M, X-Mobile-Platform: android
Body: customerId={id}&password={pass}&isEncrypted=0&channel=M&deviceXMLData={base64_fingerprint}
```

### 9.5 WADH Biometric Hash Returned Without Authentication

The `/bcbf_app/bc/get-wadh` endpoint returns the WADH (Well-known Address Hash) for Aadhaar biometric authentication to **any unauthenticated caller**:

```json
{
  "action": "getwadh",
  "response_code": 1,
  "response_message": "Success",
  "results": [{
    "wadh": "CtbFfteJR5nXKr+GVvh78PjlqkxOBcj+9XgPi5p8mbE="
  }]
}
```

This hash is used in the fingerprint capture PID Options. An attacker can use this to construct valid biometric authentication requests.

### 9.6 Account Enumeration via Login and Forgot Password

**Login Endpoint Enumeration:**

Submitting `customerId=test` returns: `"Enter a valid customer Id"` (format error). A numeric ID with invalid credentials would return a different error message. This differential response enables **account enumeration** -- an attacker can determine which customer IDs exist in the system.

**Forgot Password Enumeration:**

```
POST /bcbf_app/customer/forgot_password_otp
Body: mobile={10digits}&customerId={numeric}&panNumber={PAN}&channel=M
```

- Valid customerId + wrong mobile/PAN returns one error
- Invalid customerId returns a different error
- **No CAPTCHA, no rate limiting visible**

### 9.7 Password Reset Flow (Potential OTP Bypass)

The forgot password flow works as follows:

1. User submits `customerId` + `mobile` + `panNumber` to `/bcbf_app/customer/forgot_password_otp`
2. On `response_code == 1`, the server returns `id` and `token`
3. Token is stored in `sessionStorage`
4. User is redirected to `setPassword.html` for direct password reset

**Critical Issue:** The token is returned in the **same response** as the OTP trigger. The flow goes directly from OTP request to password reset page. If the OTP verification is not enforced server-side on the `setPassword` endpoint, this represents a **complete OTP bypass**.

### 9.8 Session Token Management

Session tokens are stored in browser `sessionStorage` (not HttpOnly cookies). Data stored includes:

- Authentication token
- Customer/Agent ID and name
- Account numbers (bcCcAccountNo, bcCaAccountNo)
- Registered mobile number and email
- **Geolocation (latitude/longitude)** -- agents are tracked
- OTP verification status

**XSS Risk:** Because tokens are in `sessionStorage` (accessible via JavaScript), any XSS vulnerability in the application would allow complete session hijacking.

### 9.9 Additional Observations

| Item | Detail |
|---|---|
| **Backend Framework** | Play Framework (Java/Scala) -- identified via error page styling |
| **Software Vendor** | [VENDOR_NAME] (logo at assets/img/vendor_logo.jpg) |
| **Frontend Stack** | AngularJS + Bootstrap 3 + Materialize CSS + jQuery 3.1.1 (2016) |
| **Development Artifacts** | File named `loginControllerbackup.js`; console.log statements throughout |
| **CUG Variant** | `/bcbf_app_cug/customer/logout` endpoint suggests a Closed User Group variant |
| **Geolocation** | `calculateDistance` function (Haversine formula) suggests distance-based agent validation |

---

## 10. Mobile Banking Infrastructure

### 10.1 Server Configuration

Both mobile banking IPs (10.0.0.2 and 10.0.0.3) show **identical fingerprints**, confirming a high-availability pair:

| Attribute | Value |
|---|---|
| Web Server | **nginx 1.8.1** (EOL -- released January 2016) |
| TLS | HTTP/1.1 only (no HTTP/2 support) |
| SSL Certificate | CN=mobilebanking.vulnerablebank.in |
| Certificate Expiry | **2026-02-15 (2 days from assessment)** |
| Open Ports | 179 (unknown), 443 (nginx), 2000 (unknown), 5060 (unknown) |
| Default Page | "Welcome to nginx!" (requires Host header for banking app) |

### 10.2 Virtual Hosts Confirmed

Using Host header probing on port 443:

| Host Header | Response |
|---|---|
| mobilebanking.vulnerablebank.in | 200 OK (default nginx page) |
| mobilebanking.vulnerable.bank.in | 200 OK (default nginx page) |
| **bcbf.vulnerable.bank.in** | **301 -> /bcbf/login_bc.html (LIVE BANKING APPLICATION)** |

The BCBF portal responds with proper security headers:
- X-Frame-Options: SAMEORIGIN
- X-XSS-Protection: 1; mode=block
- X-Content-Type-Options: nosniff
- Strict-Transport-Security: max-age=315360000; includeSubdomains
- Cache-Control: no-store, no-cache, must-revalidate

### 10.3 CVE-2017-7529 Exploitation Test

A direct test of the nginx range filter integer overflow vulnerability was conducted:

```
Range: bytes=-17208,-9223372036854758400
Response: HTTP 301, Content-Length: 178
```

The BCBF application sets `Cache-Control: no-store, no-cache`, preventing cached responses. The exploit requires cached content to leak data. **Not directly exploitable on the BCBF portal** due to no-cache headers, but may be exploitable on other virtual hosts that allow caching.

---

## 11. nginx 1.8.1 CVE Analysis

nginx 1.8.1 was released **January 26, 2016** and has been **End-of-Life for over 10 years**. The current stable is nginx 1.28.2. A total of **17 CVEs** were identified affecting this version.

### 11.1 Complete CVE Table

| CVE ID | CVSS v3 | Severity | Remote | Public Exploit | Module/Feature |
|---|---|---|---|---|---|
| **CVE-2017-20005** | **9.8** | **CRITICAL** | Yes | No (trivial) | Autoindex buffer overflow |
| **CVE-2021-23017** | **7.7** | **HIGH** | Yes | **YES (3 PoCs)** | DNS resolver 1-byte overwrite (RCE) |
| CVE-2017-7529 | 7.5 | HIGH | Yes | **YES (2 PoCs)** | Range filter integer overflow (info leak) |
| CVE-2016-4450 | 7.5 | HIGH | Yes | No | NULL pointer dereference (DoS) |
| CVE-2021-3618 | 7.4 | HIGH | Yes | Research paper | ALPACA TLS confusion attack |
| CVE-2022-41741 | 7.8 | HIGH | Conditional | **YES (evilMP4)** | MP4 module memory corruption |
| CVE-2022-41742 | 7.1 | HIGH | Conditional | Yes (scanner) | MP4 module memory disclosure |
| CVE-2018-16843 | 7.5 | HIGH | Yes | No | HTTP/2 excessive memory |
| CVE-2018-16844 | 7.5 | HIGH | Yes | No | HTTP/2 excessive CPU |
| CVE-2016-1247 | 7.8 | HIGH | No (local) | **YES (ExploitDB)** | Log file privilege escalation |
| CVE-2024-24989 | 7.5 | HIGH | Yes | No | HTTP/3 NULL pointer (N/A) |
| CVE-2019-9511 | 7.5 | HIGH | Yes | No | HTTP/2 data dribble |
| CVE-2019-9513 | 7.5 | HIGH | Yes | No | HTTP/2 resource loop |
| CVE-2018-16845 | 6.1 | MEDIUM | Conditional | No | MP4 module crash/disclosure |
| CVE-2019-9516 | 6.5 | MEDIUM | Yes | No | HTTP/2 zero-length headers |
| CVE-2019-20372 | 5.3 | MEDIUM | Yes | **YES (PoC)** | HTTP request smuggling |
| CVE-2024-7347 | 4.7 | MEDIUM | Conditional | No | MP4 module buffer over-read |

### 11.2 Top Risks for Mobile Banking

| CVE | Risk | Impact |
|---|---|---|
| **CVE-2017-20005** (CVSS 9.8) | Buffer overflow in autoindex module | Potential RCE if autoindex is enabled and file upload is possible |
| **CVE-2021-23017** (CVSS 7.7) | DNS resolver off-by-one | Potential RCE if `resolver` directive is configured (common in reverse proxy setups) |
| **CVE-2017-7529** (CVSS 7.5) | Range filter integer overflow | Leaks backend server IPs from cache headers -- trivial to exploit, public PoC |
| **CVE-2019-20372** (CVSS 5.3) | HTTP request smuggling | Can bypass access controls and hijack sessions behind load balancers |
| **CVE-2016-1247** (CVSS 7.8) | Log file symlink escalation | Local privilege escalation from www-data to root (Debian/Ubuntu) |

**5 out of 17 CVEs have publicly available exploit code.**

### 11.3 Chained Attack Scenario

1. **CVE-2017-7529** -- Discover internal backend IPs via range filter info leak (trivial, no auth)
2. **CVE-2021-23017** -- Achieve code execution via DNS resolver overwrite (if resolver configured)
3. **CVE-2016-1247** -- Escalate to root via log file symlink (if Debian/Ubuntu)
4. Pivot to internal banking systems using discovered backend IPs

---

## 12. OpenSSH Analysis

### 12.1 Version Details

| Attribute | Value |
|---|---|
| Version String | OpenSSH_9.6p1 Ubuntu 3ubuntu13.14 |
| OS | Ubuntu 24.04 LTS (Noble Numbat) |
| Package Date | August 26, 2025 |
| Host Keys | ECDSA, ED25519 |

### 12.2 CVE Assessment

| CVE | CVSS | Description | Status |
|---|---|---|---|
| CVE-2024-6387 (regreSSHion) | 8.1 | Race condition RCE | **PATCHED** (ubuntu13.3+) |
| CVE-2024-39894 | 7.5 | Keystroke timing attack | **PATCHED** (ubuntu13.4+) |
| CVE-2025-26465 | 6.8 | MitM via VerifyHostKeyDNS | **PATCHED** (ubuntu13.8+) |
| CVE-2025-26466 | 5.9 | Pre-auth DoS via PING | **PATCHED** (ubuntu13.8+) |
| CVE-2025-32728 | 4.3 | DisableForwarding bypass | **PATCHED** (ubuntu13.11+) |

### 12.3 Risk Rating: LOW

All critical and high-severity CVEs are **patched** via Ubuntu backports. The package version `3ubuntu13.14` (August 2025) includes fixes for all known major vulnerabilities through mid-2025, including the significant regreSSHion (CVE-2024-6387) vulnerability.

**Residual risks:** Banner disclosure (version string exposed), zero-day exposure, configuration-dependent weaknesses (password auth, root login settings unknown).

---

## 13. Breach & Dark Web Intelligence

### 13.1 Direct Breach Evidence: NONE FOUND

Across **14 targeted search queries** and a **direct HIBP API check** (947 breaches in database), no evidence was found of:

- Data breach affecting Vulnerable Co-Operative Urban Bank
- Credential leaks from vulnerable.bank.in or vulnerablebank.in
- Ransomware attacks on the bank
- Dark web marketplace listings of bank data
- Paste site dumps containing bank credentials
- Social media discussions of security incidents

The bank is **not listed** in the HaveIBeenPwned breach database.

### 13.2 Sector Threat Context

Despite no direct breach evidence, the threat landscape for Indian cooperative banks is **SEVERE**:

| Threat | Details |
|---|---|
| **C-Edge Ransomware (Aug 2024)** | RansomEXX v2.0 attacked C-Edge Technologies (TCS/SBI joint venture), disrupting **300+ cooperative and rural banks**. Exploited CVE-2024-23897 (Jenkins). |
| **Attack Volume** | Indian banks face **2,500+ cyber attacks weekly** (CRN India, 2025) |
| **Fraud Surge** | RBI reported cyber fraud cases jumped ~40% in H1 2025 vs H1 2024 |
| **Cooperative Bank Hacks** | A Mumbai cooperative bank lost Rs 2+ crore through unauthorized NEFT/RTGS access |
| **Credential Compilations** | 184M+ passwords in recent stealer log dumps; HDFC Bank credentials confirmed leaked |

### 13.3 Risk Assessment

- **Confidence in "no publicly reported breach":** HIGH (85%)
- **Confidence in "no actual compromise":** LOW (30%) -- absence of evidence is not evidence of absence; cooperative banks typically lack breach detection capabilities

---

## 14. WordPress Plugin Data Leak

### 14.1 Finding Details

| Attribute | Value |
|---|---|
| **URL** | `https://vulnerable.bank.in/wp-content/uploads/wpo/wpo-plugins-tables-list.json` |
| **Status** | HTTP 200 -- **PUBLICLY ACCESSIBLE** |
| **Size** | ~1 MB JSON file |
| **Source** | WP-Optimize plugin (generates this file) |
| **Protection** | robots.txt Disallow (advisory only, not enforced) |

### 14.2 Data Exposed

The JSON file reveals the **complete inventory** of WordPress plugins and their associated **database table names**:

| Plugin | Database Tables Exposed |
|---|---|
| **WooCommerce** | woocommerce_api_keys, woocommerce_payment_tokenmeta, **woocommerce_payment_tokens**, woocommerce_sessions, wc_customer_lookup, wc_order_stats, + 15 more |
| **Wordfence** | (Security WAF identified -- attacker now knows what to bypass) |
| **Yoast SEO** | yoast_seo_links, yoast_seo_meta, yoast_indexable, yoast_migrations, + 2 more |
| **Elementor / Elementor Pro** | e_events |
| **Rank Math SEO Pro** | actionscheduler_actions, actionscheduler_claims, actionscheduler_groups, actionscheduler_logs |
| **LiteSpeed Cache** | litespeed_optimizer, litespeed_img_optm |
| **WP-Optimize** | (source of this leak) |
| **WP Console** | (dev tool -- potential code execution) |

### 14.3 Impact

- Attacker knows **exactly** which plugins are installed and can search for version-specific CVEs
- **WooCommerce payment token tables** suggest stored payment data exists
- **Wordfence** identified as the WAF -- attacker can research bypass techniques
- Database table names are useful for crafting **SQL injection payloads**
- **WP Console** plugin could provide code execution if its API endpoints are accessible

---

## 15. Critical Findings Summary

### CRITICAL Severity

| ID | Finding | Evidence | Impact |
|---|---|---|---|
| **C-01** | BCBF source code publicly accessible -- 40+ API endpoints, authentication logic, internal IPs exposed | Evidence 12, 13 | Full application reconnaissance without authentication; enables targeted attacks on banking APIs |
| **C-02** | WADH biometric hash returned without authentication | Evidence 13 | Aadhaar biometric auth parameter accessible to any caller; enables construction of valid auth requests |
| **C-03** | Account enumeration via login and forgot password endpoints | Evidence 13 | Differential error responses reveal valid customer IDs; numeric-only IDs reduce brute force keyspace |
| **C-04** | nginx 1.8.1 (EOL, 10+ years) with 17 CVEs on mobile banking server | Evidence 07, 08, 10 | 2 critical + 5 with public exploits; potential RCE, info disclosure, DoS on banking infrastructure |
| **C-05** | SSL certificate for mobilebanking.vulnerablebank.in expires Feb 15, 2026 | Evidence 07, 10 | Mobile banking service will break in 2 days; customer impact on 876,000+ customers |
| **C-06** | Password reset flow potentially bypasses OTP verification | Evidence 13 | Token returned with OTP trigger response; redirect to setPassword.html may skip OTP validation |

### HIGH Severity

| ID | Finding | Evidence | Impact |
|---|---|---|---|
| **H-01** | WP-Optimize plugin/DB table data leak (1 MB JSON publicly accessible) | Evidence 11 | Complete plugin inventory, WooCommerce payment tables, Wordfence WAF identified |
| **H-02** | No MTA-STS on primary banking domain (vulnerable.bank.in) | Evidence 01 | Email to .bank.in domain can be downgraded to plaintext by MITM attacker |
| **H-03** | SPF softfail (~all) on both domains | Evidence 01 | Spoofed bank emails may still be delivered; enables phishing/BEC attacks |
| **H-04** | No DNSSEC on vulnerablebank.in | Evidence 01 | DNS responses can be spoofed (cache poisoning); email/web traffic redirectable |
| **H-05** | No CAA records on either domain | Evidence 01 | Any CA worldwide can issue certificates; enables certificate mis-issuance attacks |
| **H-06** | Session tokens stored in sessionStorage (XSS-stealable) | Evidence 13 | Any XSS vulnerability enables complete session hijacking including account numbers |
| **H-07** | Password sent as isEncrypted=0 | Evidence 12 | Relies solely on TLS; if TLS is compromised (nginx CVEs), passwords are exposed |
| **H-08** | No CAPTCHA on login or forgot password forms | Evidence 12, 13 | Automated brute force and account enumeration with no throttling |
| **H-09** | HR portal (hr.vulnerablebank.in) with expired SSL certificate | Evidence 02 | Certificate expired Aug 2024; employee-facing portal with security gap |
| **H-10** | Content-Security-Policy missing on page responses | Evidence 03 | CSP only on 301 redirects, not on actual 200 OK pages; XSS protection gap |

### MEDIUM Severity

| ID | Finding | Evidence | Impact |
|---|---|---|---|
| **M-01** | Employee email exposed in DMARC records ([REDACTED]@vulnerablebank.in) | Evidence 01 | Publicly queryable via DNS; usable for spear phishing |
| **M-02** | Microsoft 365 tenant typo (vulnerablebankk -- double 'k') | Evidence 01 | Cosmetic but permanent; indicates rushed setup |
| **M-03** | Internal VPC IP leaked in SSL certificate (172.16.0.1) | Evidence 07 | AWS internal addressing revealed |
| **M-04** | Development artifacts in production (loginControllerbackup.js, console.log statements) | Evidence 12 | Indicates poor deployment practices |
| **M-05** | Unnecessary open ports on mobile banking (179, 2000, 5060) | Evidence 10 | Increased attack surface; poor firewall hygiene |
| **M-06** | CORS wildcard on redirect responses | Evidence 03 | `access-control-allow-origin: *` with Authorization header allowed |
| **M-07** | Stale/excessive TXT records on vulnerablebank.in | Evidence 01 | 3 MS tokens, 2 unknown tokens, Google verification -- dangling verification risk |
| **M-08** | [VENDOR_NAME] banking software vendor identified | Evidence 12 | Enables targeted research for vendor-specific vulnerabilities |

### LOW / Informational

| ID | Finding | Evidence | Impact |
|---|---|---|---|
| **L-01** | No IPv6 (AAAA) records on either domain | Evidence 01 | IPv4 only; modern best practice recommends dual-stack |
| **L-02** | No BIMI records on either domain | Evidence 01 | No brand logo in email clients; missed anti-phishing opportunity |
| **L-03** | Cloudflare wildcard DNS on vulnerablebank.in | Evidence 01 | Non-existent subdomains return catch-all TXT instead of NXDOMAIN |
| **L-04** | Self-referential NS records on vulnerable.bank.in | Evidence 01 | Glue record dependency; potential DNS failure mode |
| **L-05** | Third-party APK mirrors hosting mobile app | Evidence 04 | Supply-chain risk from unauthorized app distribution (soft112.com, apps112.com) |

---

## 16. Recommendations

### 16.1 IMMEDIATE (0-48 Hours)

| Priority | Action | Addresses |
|---|---|---|
| **P1** | **Renew SSL certificate** for mobilebanking.vulnerablebank.in -- expires Feb 15, 2026 | C-05 |
| **P2** | **Remove or minify BCBF JavaScript source files** -- all .js files under `/bcbf/controllers/` and `/bcbf/services/` must be minified and stripped of comments; remove `loginControllerbackup.js` entirely | C-01, M-04 |
| **P3** | **Add authentication to WADH endpoint** -- `/bcbf_app/bc/get-wadh` must require valid session token | C-02 |
| **P4** | **Implement CAPTCHA** on BCBF login and forgot password forms | H-08, C-03 |
| **P5** | **Unify error messages** on login and forgot password endpoints -- return identical responses for valid/invalid accounts | C-03 |

### 16.2 SHORT-TERM (1-2 Weeks)

| Priority | Action | Addresses |
|---|---|---|
| **S1** | **Upgrade nginx** from 1.8.1 to current stable (1.28.2) on mobile banking servers (both 10.0.0.2 and 10.0.0.3) | C-04 |
| **S2** | **Fix SPF to hardfail** -- change `~all` to `-all` on both domains after confirming all legitimate senders | H-03 |
| **S3** | **Configure MTA-STS and TLS-RPT** on vulnerable.bank.in (matching vulnerablebank.in configuration) | H-02 |
| **S4** | **Add CAA records** on both domains restricting certificate issuance to authorized CAs only (Sectigo, Let's Encrypt, GlobalSign) | H-05 |
| **S5** | **Add Content-Security-Policy** headers on actual page responses (200 OK), not just redirects | H-10 |
| **S6** | **Close unnecessary ports** (179, 2000, 5060) on mobile banking servers if services are not required | M-05 |
| **S7** | **Restrict WP-Optimize JSON file** -- block public access to `/wp-content/uploads/wpo/wpo-plugins-tables-list.json` via `.htaccess` or server config | H-01 |
| **S8** | **Remove internal IP** from urlService.js comments (10.10.0.1) | M-03 |
| **S9** | **Renew HR portal certificate** (hr.vulnerablebank.in) | H-09 |

### 16.3 LONG-TERM (1-3 Months)

| Priority | Action | Addresses |
|---|---|---|
| **L1** | **Full code audit of BCBF portal** -- engage application security firm to review the Play Framework backend, all API endpoints, and the AngularJS frontend | C-01, C-06 |
| **L2** | **Move session tokens to HttpOnly cookies** -- replace sessionStorage with secure, HttpOnly, SameSite cookies for authentication tokens | H-06 |
| **L3** | **Implement server-side rate limiting** on all authentication endpoints (login, forgot password, OTP) | H-08 |
| **L4** | **Enable DNSSEC on vulnerablebank.in** via Cloudflare settings (one-click enablement available) | H-04 |
| **L5** | **Verify OTP enforcement** on password reset flow -- ensure setPassword.html cannot be accessed without valid OTP verification server-side | C-06 |
| **L6** | **Implement server-side session invalidation** on logout (not just client-side sessionStorage clear) | H-06 |
| **L7** | **Implement automated certificate renewal** via ACME/Let's Encrypt to prevent future expiry incidents | C-05 |
| **L8** | **Audit and clean up stale DNS TXT records** on vulnerablebank.in (unknown tokens, multiple MS verification records) | M-07 |
| **L9** | **Remove employee email from DMARC records** -- replace with role-based address (dmarc@vulnerablebank.in) | M-01 |
| **L10** | **Request takedown of third-party APK mirrors** (soft112.com, apps112.com) | L-05 |

---

## 17. Methodology & Tools

### 17.1 Assessment Phases

| Phase | Evidence File | Scope |
|---|---|---|
| 1 | 01_dns_whois.txt | DNS records, WHOIS, SPF, DKIM, DMARC, MTA-STS |
| 2 | 02_subdomains_certs.txt | Certificate Transparency (crt.sh), subdomain enumeration |
| 3 | 03_web_technology.txt | HTTP header fingerprinting, robots.txt, sitemap analysis |
| 4 | 04_shodan_exposure.txt | Shodan/Censys research, ASN analysis, hosting intelligence |
| 5 | 05_breach_darkweb.txt | HIBP API, dark web search, paste site analysis (14 queries) |
| 6 | 06_organization_osint.txt | Organization profiling, leadership, financials, branches |
| 7 | 07_nmap_scans.txt | Network scanning of 5 target IPs |
| 8 | 08_nginx_cve_analysis.txt | nginx 1.8.1 vulnerability research (17 CVEs) |
| 9 | 09_ssh_analysis.txt | OpenSSH 9.6p1 patch-level analysis |
| 10 | 10_full_port_scans.txt | Full 65535-port scan, protocol verification |
| 11 | 11_escalation_findings.txt | WP-Optimize leak, REST API, BCBF login analysis |
| 12 | 12_bcbf_source_analysis.txt | BCBF JavaScript source code review |
| 13 | 13_bcbf_api_testing.txt | BCBF API endpoint testing, session analysis |

### 17.2 Tools & Techniques

| Tool/Method | Usage |
|---|---|
| **Nmap 7.95** | Port scanning (-Pn -sV -sC, -p-), service version detection, NSE scripts |
| **curl** | HTTP header analysis, API endpoint probing, SSL certificate inspection |
| **Google DNS API** (dns.google/resolve) | DNS record enumeration (A, AAAA, MX, NS, TXT, SOA, CAA, CNAME) |
| **crt.sh** | Certificate Transparency log search |
| **Shodan InternetDB** | IP-based exposure lookup |
| **HIBP API** | Breach database search (947 breaches checked) |
| **WebSearch** | OSINT reconnaissance across 14+ targeted search queries |
| **WebFetch** | Web content retrieval and analysis |
| **Manual Source Code Review** | JavaScript source analysis of BCBF portal |
| **Protocol Verification** | Raw BGP OPEN and SIP OPTIONS probes for port confirmation |
| **WHOIS** | Domain registration intelligence |

### 17.3 Limitations

- Three of five scanned servers (10.0.0.4, 10.0.0.6, 10.0.0.5) showed all ports filtered -- likely geo-restricted to Indian IP addresses
- Shodan InternetDB was queried via API; full Shodan host lookups were limited by tool restrictions
- Dark web monitoring was limited to surface-web-indexable sources; dedicated dark web platforms (Recorded Future, Flashpoint, DarkOwl) were not available
- No authenticated testing was performed on the BCBF portal beyond unauthenticated endpoint probing
- Mobile application (APK/IPA) was not decompiled or analyzed

---

## Appendix A: Infrastructure Diagram

```
                     INTERNET
                        |
          +-------------+----------------+
          |                              |
   [vulnerable.bank.in]           [vulnerablebank.in]
   (ClouDNS NS)                (Cloudflare NS)
          |                              |
          +----------+-------------------+
                     |
         +-----------+-----------+
         |                       |
  +------v--------+    +---------v--------+
  | 10.0.0.1|    | 10.0.0.4  |
  | AWS EC2 Mumbai|    | US Hosting       |
  | SSH(22),HTTP  |    | (ALL FILTERED)   |
  | (80),HTTPS    |    | webmail, ftp,    |
  | (443)         |    | cpanel           |
  | WordPress +   |    +------------------+
  | Apache        |
  +-----------+---+    +------------------+
              |        | 10.0.0.6  |
              |        | HR Portal        |
              |        | (ALL FILTERED)   |
              |        +------------------+
              |
  +-----------+-----------+    +------------------+
  |                       |    | 10.0.0.5     |
  | 10.0.0.2         |    | [REDACTED]  |
  | Mobile Banking        |    | tabbanking        |
  | + BCBF Portal         |    | (ALL FILTERED)    |
  | nginx 1.8.1 (EOL)    |    +------------------+
  | Cert expires 2/15     |
  +----------+------------+
             |
  +----------v------------+
  | 10.0.0.3         |
  | HA Pair / Failover    |
  | Identical fingerprint |
  | nginx 1.8.1 (EOL)    |
  | Same cert, same ports |
  +------------------------+

  EMAIL FLOW:
  Inbound --> Zoho eProtect MX --> Microsoft 365
  Outbound --> Microsoft 365 --> Recipient
  DMARC: expertdmarc.com (hosted monitoring)
```

---

## Appendix B: Exposed Email Addresses

| Email | Source | Risk |
|---|---|---|
| [REDACTED]@vulnerablebank.in | DMARC RUA/RUF records | Spear phishing target |
| dmarc@vulnerablebank.in | DMARC RUA/RUF records | Role account (lower risk) |
| info@vulnerablebank.in | Public contact page | General phishing |
| info@vulnerable.bank.in | Public contact page | General phishing |
| it@vulnerablebank.in | Mobile banking FAQ page | IT department targeting |

---

## Appendix C: Certificate Expiry Timeline

| Certificate | Subject | Expires | Status | Action |
|---|---|---|---|---|
| mobilebanking.vulnerablebank.in | Sectigo DV | **2026-02-15** | **2 DAYS** | **RENEW IMMEDIATELY** |
| vulnerablebank.in (Let's Encrypt E7) | DV | **2026-02-15** | **2 DAYS** | **RENEW IMMEDIATELY** |
| *.vulnerablebank.in (DigiCert/GeoTrust) | Wildcard + Trend Micro SANs | 2026-02-20 | 7 days | Monitor |
| vulnerablebank.in (GlobalSign OV) | OV | 2026-02-25 | 12 days | Monitor |
| *.vulnerablebank.in (Sectigo DV E36) | Wildcard | 2026-03-01 | 16 days | Monitor |
| vulnerablebank.in (Google Trust WE1) | Wildcard | 2026-04-10 | 56 days | Normal |
| vulnerablebank.in (Let's Encrypt E8) | DV | 2026-04-16 | 62 days | Normal |
| mta-sts.vulnerablebank.in (ZeroSSL) | DV | 2026-04-23 | 69 days | Normal |
| *.vulnerablebank.in (Sectigo DV E36) | Wildcard | 2026-04-29 | 75 days | Normal |
| vulnerable.bank.in (Sectigo DV R36) | DV | 2026-12-01 | 291 days | Normal |
| mobilebanking.vulnerable.bank.in (Sectigo) | DV | 2027-01-06 | 327 days | Normal |
| bcbf.vulnerable.bank.in (Sectigo) | DV | 2027-01-06 | 327 days | Normal |

---

*Report generated: 2026-02-13*
*Classification: CONFIDENTIAL -- For Authorized Personnel Only*
*Assessment conducted under written authorization from the client.*
*All findings should be treated as confidential and shared only with authorized personnel.*
