# Web Application Attacks & Bypasses Cheat Sheet

---

## 1. Web Application Security Basics

- **Web Apps**: Browser-based programs (e.g., online stores, forums).

- **Common Attack Vectors**: Input fields, URL parameters, cookies, third-party plugins.

- **Top Vulnerabilities** (OWASP Top 10):

    - SQL Injection (SQLi)

    - Cross-Site Scripting (XSS)

    - CSRF

    - Broken Authentication

    - Security Misconfigurations


---

## 2. Authentication and Session Bypasses

- **Session Hijacking**: Stealing session cookies.

- **Session Fixation**: Forcing a known session ID.

- **Brute Forcing**: Smart password guessing.

- **Password Cracking**:

    - _Dictionary Attack_: Common words list.

    - _Hybrid Attack_: Wordlist + mutations.

    - _Rainbow Tables_: Precomputed hash databases.


**Example**:  
`admin' --` for bypassing login forms via SQL injection.

---

## 3. Input Validation Bypasses

- **SQL Injection**:  
    Payload: `' OR '1'='1`

- **Command Injection**:  
    Payload: `; whoami`

- **XSS (Cross-Site Scripting)**:  
    Payload: `<script>alert(1)</script>`

- **File Inclusion (LFI/RFI)**: Payload: `../../etc/passwd`


---

## 4. WAF Evasion Techniques

- **Basic WAFs**: Filter bad patterns in HTTP traffic.

- **Evasion**:

    - URL encoding payloads.

    - Obfuscating keywords (`UNION` → `UNI/**/ON`).

    - Changing HTTP headers.

- **Misconfiguration Risks**: Poor rules allow payloads through.


---

## 5. CSRF Protection Bypasses

- **CSRF**: Tricks users into unwanted actions while authenticated.

- **Bypassing**:

    - Predictable or weak CSRF tokens.

    - Missing token validation.


**Example**:  
Forged form auto-submitting silently.

---

## 6. Security Header Bypasses

- **Clickjacking**:  
    Using `<iframe>` to hide real buttons.

- **CSP / X-Frame-Options** Bypass:

    - Subdomain takeover.

    - Misconfigured headers.


---

## 7. Misconfiguration Exploits

- **Directory Traversal**:  
    `../../etc/passwd`

- **Missing Security Headers**:  
    No `Content-Security-Policy`, `X-Content-Type-Options`, etc.

- **Verbose Server Errors**: Leak sensitive info like database paths.


---

## 8. Advanced Attack Techniques

- **SSRF** (Server-Side Request Forgery):  
    Trick server to fetch internal resources.

- **Blind SQLi**:  
    Infer database data through timing (e.g., `IF(condition, SLEEP(5), 0)`).

- **Bypassing CAPTCHA / Rate Limits**:

    - IP rotation

    - Browser automation (Selenium, Puppeteer)


---

## 9. Defenses and Hardening

- **Secure Coding**:

    - Always sanitize inputs.

    - Use parameterized queries.

- **Strong Headers**:

    - `Content-Security-Policy`

    - `Strict-Transport-Security`

    - `X-Frame-Options`

- **Continuous Testing**:

    - Penetration tests

    - Code reviews

    - Automated vulnerability scanning

## Related
- [[Cross-Site-Scripting(XSS)]] — client-side injection family
- SQL-Injection — database injection family
- Server-Side-Request-Forgery(SSRF) — server-side request attacks
- [[File-Inclusion-Vulnerability]] — LFI/RFI family
- [[Insecure-Direct-Object-References(IDOR)]] — access-control attacks

---
