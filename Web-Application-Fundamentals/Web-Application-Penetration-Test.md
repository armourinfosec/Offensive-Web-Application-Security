# Web Application Penetration Testing Guide

## The Need for Application Security

- **Prevent Application-Layer Attacks:** The most common attack vector today.

- **Expanding Attack Surface:** Due to cloud adoption, APIs, and mobile access.

- **Complex Code = More Vulnerabilities:** More lines = more opportunities for mistakes.

- **Rise of Automated Attacks:** Bots and scripts exploit vulnerabilities at scale.

- **Security Knowledge Gap:** Developers often lack up-to-date security training.

- **Speed Over Security:** Businesses prioritize releases, neglecting security.


## Map of Contents

> Grouped by sub-topic folder. For the large SQL-Injection PHP labs, the section note plus representative payload files are linked rather than every per-payload variant.

### Fundamentals & Methodology
- [[Methodology/Readme|Methodology]] — WSTG-anchored process spine: engagement scoping, the 12 WSTG categories in testing order, evidence and reporting
- [[Web-Application-Fundamentals/Checklist|Checklist]] — actionable testing checklist
- [[Readme|Course home]] — the course Map-of-Content
- [[Web-Applications-Attacks-and-Bypasses]] — attack families catalog
- [[OWASP–Open-Worldwide-Application-Security-Project]] — OWASP standards overview
- [[HTTP-(HyperText-Transfer-Protocol)]] — HTTP protocol basics
- [[Same-Origin-Policy]] — browser origin model
- [[Cross-Origin-Resource-Sharing-(CORS)]] — CORS misconfiguration
- [[Methods-of-Giving-Input-in-Web-Applications]] — input delivery vectors
- [[Sandbox-in-Web-Application-Security]] — sandboxing concepts
- [[Personally-Identifiable-Information-(PII)]] — PII handling
- [[Misconfiguration-Vulnerabilities]] — security misconfigurations
- [[Informational-Only-Issues]] — informational findings
- [[Login-Logging]] — login logging notes
- [[Rate-limiting]] — rate limiting
- [[CI-CD-Pipelines]] — CI/CD pipeline security

### Recon & Mapping
- [[Identify-Application-Entry-Points]] — mapping entry points
- [[Endpoint]] — endpoint concepts
- [[Web-Application-Endpoints]] — application endpoints
- [[Parameter]] — request parameters
- [[Get-all-urls]] — URL harvesting
- [[Analyzing-JavaScript-Files]] — JavaScript file analysis
- [[API-Keys---KeyHacks]] — API key abuse
- [[Addons-and-Extensions]] — browser addons
- [[Links-and-Tools]] — resources and tooling
- [[Generic-Payloads]] — generic payload list

### Tooling — Burp Suite
- [[Burp-Suite]] — Burp Suite overview
- [[Burp-Suite-Dashboard]] — dashboard tab
- [[Proxy]] — intercepting proxy
- [[Intruder]] — automated fuzzing
- [[Target-Tab-in-Burp-Suite]] — target/site map
- [[Burp-Suite-Extensions]] — extensions/BApps
- [[Settings]] — configuration settings
- [[Logger++-Filter]] — Logger++ filtering
- [[Logger++-Filter-with-jq-(JSON)]] — jq JSON filtering
- [[Logger++-Filter-with-Python]] — Python filtering

### SQL Injection
- [[SQL-Injection(SQLi)]] — SQLi overview
- [[Types-of--SQL-Injections(SQLi)]] — SQLi categories
- [[Different-forms-of-building-SQL-queries]] — query construction forms
- [[Sql-Injection(sqli)-Lab-setup]] — lab setup
- [[Authentication-Bypass-SQL-Injection]] — auth bypass technique
- [[Authentication-Bypass-Payloads-SQL-Injection]] — auth bypass payloads
- [[Dumping-Data-Injection]] — data extraction
- [[Using-information_schema-for-SQL-Injection]] — information_schema enumeration
- [[Second-Order-SQL-Injection]] — stored/second-order SQLi
- [[Out-of-Band-SQL-Injection-(OOB-SQLi)]] — out-of-band SQLi
- [[SQL-Injection-Payload-List]] — payload reference
- [[User-Management-System]] — sample target app
- [[Sqlmap]] — sqlmap automation
- [[Ghauri]] — Ghauri automation
- Blind: [[Blind-SQL-Injection]], [[Boolean-based-Blind-SQL-Injection]], [[Time-based-Blind-SQL-Injection]], [[SQL-Commands-Used-in-Blind-SQL-Injection]], [[Disable-PHP-Error-Display]]
- Error-based: [[Error-based-Basic-Injection]], [[Database-Enumeration]], [[Payloads-for-error-based-SQL-injection-to-extract-information]] (+ per-payload PHP variants: [[error-based-string2.php]] … [[error-based-string-post.php]])
- Double-query: [[Double-Query-Injection(DQI)]] (+ PHP variants [[double-query-injection2.php]] … [[double-query-injection5.php]])

### Cross-Site Scripting (XSS)
- [[Cross-Site-Scripting(XSS)]] — XSS overview
- [[DOM-Based-Cross-Site-Scripting]] — DOM-based XSS
- [[Blind-XSS]] — blind XSS
- [[Content-Security-Policy-Bypass]] — CSP bypass
- [[Generic-XSS-Payloads]] — XSS payload list
- [[XSS-Vulnerable-Code-Analysis]] — vulnerable code analysis
- [[XSSHunter-Express-Setup]] — XSS Hunter setup

### Authentication Testing
- [[Authentication-Testing]] — authentication testing overview
- 2FA: [[2FA-simple-bypass]], [[2FA-broken-logic]], [[2FA-bypass-using-a-brute-force-attack]]
- Brute force: [[Brute-Force-Protection-Rate-Limiting]], [[Broken-Brute-Force-Protection-IP-Block]], [[Broken-brute-force-protection-(multiple-credentials-per-request)]], [[Brute-forcing-a-Stay-Logged-In-Cookie]], [[Testing-for-Weak-Lock-Out-Mechanism]]
- Password reset: [[Authentication-Testing/Password-Reset|Password Reset]], [[Password-Reset-Broken-Logic]], [[Password-Reset-Poisoning]], [[Password-Reset-Poisoning-via-middleware]], [[Password-brute-force-via-password-change]]
- Credentials: [[Authentication-Testing/Offline-Password-Cracking]], [[Testing-for-Default-Credentials]], [[Testing-for-Credentials-Transported-over-an-Encrypted-Channel]], [[Testing-for-Vulnerable-Remember-Password]], [[Testing-for-Weak-Password-Policy]], [[Testing-for-Weak-Security-Question-Answer]], [[Testing-for-Bypassing-Authentication-Schema]]
- Username enumeration: [[Username-User-Email-Enumeration]], [[Username-Enumeration-via-Different-Responses]], [[Username-Enumeration-via-Subtly-Different-Responses]], [[Username-Enumeration-via-Response-Timing]], [[Username-Enumeration-via-Account-Lock]]

### Access Control Testing
- [[Access-Control-Vulnerabilities-in-Web-Applications]] — access control overview
- [[Insecure-Direct-Object-References(IDOR)]] — IDOR
- [[Business-Logic-Vulnerabilities]] — business logic flaws
- [[Unprotected-Admin-Functionality]] — exposed admin functions
- [[Unprotected-Admin-Functionality-with-Unpredictable-URL]] — hidden admin URL
- [[URL-based-access-control-can-be-circumvented]] — URL-based bypass
- [[Method-based-access-control-can-be-circumvented]] — HTTP-method bypass
- [[Referer-based-access-control]] — Referer-based bypass
- [[Multi-step-process-with-no-access-control-on-one-step]] — multi-step gap
- [[User-ID-controlled-by-request-parameter]] — parameter-controlled user ID
- [[User-ID-Controlled-by-Request-Parameter-with-Data-Leakage-in-Redirect]] — redirect data leak
- [[User-ID-controlled-by-request-parameter-with-password-disclosure]] — password disclosure
- [[User-ID-controlled-by-request-parameter-with-unpredictable-user-IDs]] — unpredictable IDs
- [[User-role-controlled-by-request-parameter]] — role via parameter
- [[User-role-can-be-modified-in-user-profile]] — role via profile
- [[Autorize-Burp-Suite-extension]] — Autorize extension

### Session Management
- [[Session-Management/Session-Management|Session Management]] — session management overview
- [[Session-Management-Vulnerabilities]] — session vulnerabilities
- [[Types-of-Session-Hijacking]] — session hijacking types
- [[Cookies]] — cookies basics
- [[Cookie-Attributes]] — cookie attributes
- [[Cookies-vs-Sessions]] — cookies vs sessions

### JSON Web Tokens (JWT)
- [[JSON-Web-Tokens(JWT)]] — JWT overview
- [[Cookies-vs-Sessions-vs-Authentication-Tokens-(JWT)]] — token model comparison
- [[JWT-Authentication-Bypass-via-Unverified-Signature]] — unverified signature
- [[JWT-Authentication-Bypass-via-Flawed-Signature-Verification]] — flawed verification
- [[JWT-Authentication-Bypass-via-Weak-Signing-Key]] — weak signing key
- [[JWT-Authentication-Bypass-via-JWK-Header-Injection]] — jwk header injection
- [[JWT-Authentication-Bypass-via-jku-Header-Injection]] — jku header injection
- [[JWT-Authentication-Bypass-via-kid-Header-Path-Traversal]] — kid path traversal
- [[jwt_tool]] — jwt_tool usage
- [[PHP-JWT-Vulnerability-Lab]] — PHP JWT lab
- [[OAuth-SAML-and-SSO-Attacks]] — OAuth/OIDC & SAML/SSO attacks (redirect_uri, XSW, state CSRF)

### File Inclusion (LFI/RFI)
- [[File-Inclusion-Vulnerability]] — file inclusion overview
- [[Local-File-Inclusion(LFI)]] — LFI concepts
- [[Local-File-Inclusion(LFI)-Example-in-PHP]] — LFI PHP example
- [[Remote-File-Inclusion(RFI)in-PHP]] — RFI concepts
- [[Remote-File-Inclusion(RFI)-Example-in-PHP]] — RFI PHP example
- [[Including-and-Requiring-files]] — PHP include/require
- [[PHP-Wrappers-for-Local-File-Inclusion-Exploitation]] — PHP wrappers
- [[Null-Byte-Injection]] — null-byte truncation
- [[Local-File-Inclusion-to-Remote-Code-Execution-Techniques]] — LFI to RCE
- [[LFISuite]] — LFISuite tool

### Command & Code Injection
- [[OS-Command-Injection]] — OS command injection
- [[OS-Command-Injection-Example]] — command injection example
- [[Blind-OS-Command-Injection-Example]] — blind command injection
- [[Command-Injection-Payload]] — command injection payloads
- [[Code-Injection]] — code injection overview
- [[Code-Injection-Payloads]] — code injection payloads
- [[CRLF-injection]] — CRLF injection
- [[XPath-Injection]] — XPath injection

### Server-Side Attacks (SSRF / SSTI / Host Header)
- [[Server-Side-Request-Forgery]] — SSRF overview
- [[Server-Side-Request-Forgery-(SSRF)-Payloads]] — SSRF payloads
- [[Server-Side-Template-Injection(SSTI)]] — SSTI overview
- [[HTTP-Host-Header-Attacks]] — host header attacks overview
- [[Host-Header-Authentication-Bypass]] — host header auth bypass
- [[Basic-Password-Reset-Poisoning]] — password reset poisoning
- [[Routing-Based-SSRF]] — routing-based SSRF
- [[SSRF-via-Flawed-Request-Parsing]] — flawed request parsing SSRF
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — web cache poisoning
- [[HTTP-Request-Smuggling]] — HTTP desync smuggling (CL.TE/TE.CL/TE.TE, HTTP/2)
- [[hostinject]] — host injection lab
- [[Lab-Host-Validation-Bypass-via-Connection-State-Attack]] — connection-state validation bypass
- [[Lab-Password-Reset-Poisoning-via-Dangling-Markup]] — dangling-markup reset poisoning

### XML External Entity (XXE)
- [[XML-eXternal-entity(XXE)-Injection]] — XXE overview
- [[Lab-Exploiting-XXE-using-External-entities]] — external entities
- [[Lab-Exploiting-XXE-to-perform-SSRF-attacks]] — XXE to SSRF
- [[Lab-Blind-XXE-with-out-of-band-interaction]] — blind out-of-band XXE
- [[Lab-Blind-XXE-with-out-of-band-interaction-via-XML-parameter-entities]] — parameter-entity XXE
- [[Lab-Exploiting-blind-XXE-to-exfiltrate-data-using-a-malicious-external-DTD]] — malicious external DTD
- [[Lab-Exploiting-blind-XXE-to-retrieve-data-via-error-messages]] — error-based exfiltration
- Payloads: [[Serialization-and-Templating/XML-eXternal-entity(xxe)-injection/Payloads/Payloads|Payloads]], [[Billion-Laughs-Attack]]

### HTML Injection
- [[HTML-Injection-Vulnerability]] — HTML injection overview
- [[Html-Injection-Payload]] — HTML injection payloads
- [[Html-Injection-IFrame]] — iframe injection
- [[Read-File]] — file read via injection

### File Upload
- [[File-Upload-Vulnerabilities]] — extension/MIME/magic-byte bypass, polyglots, upload TOCTOU

### CSRF & Other Vulnerabilities
- [[Cross-site-Request-Forgery-(CSRF-XSRF)]] — CSRF overview
- [[WebGoat]] — WebGoat CSRF practice
- [[Serialization-and-Templating/Insecure-Deserialization/Insecure-Deserialization|Insecure Deserialization]] — insecure deserialization overview
- [[Insecure-Deserialization-Chains]] — gadget chains
- [[JNDI-Injection-and-Log4Shell]] — JNDI lookup RCE, Log4Shell (CVE-2021-44228)
- [[ysoserial]] — ysoserial tool
- [[ASP-NET-ViewState-Attacks]] — __VIEWSTATE MAC/encryption, ysoserial.net
- [[Cryptographic-Vulnerabilities]] — cryptographic flaws
- [[Race-Conditions-and-TOCTOU]] — race conditions / TOCTOU
- [[Unvalidated-Redirects-and-Forwards]] — open redirect overview
- [[Unvalidated-Redirects]] — open redirect technique
- [[Open-Redirect-Payload]] — open redirect payloads

### HTTP Security Response Headers
- [[Crypto-and-Configuration/HTTP-Security-Response-Headers/HTTP-Security-Response-Headers|HTTP Security Response Headers]] — security headers overview
- [[Analyse-HTTP-Response-Security-Headers]] — analysing response headers

### Secure Code Review
- [[Source-Code-Review-Methodology]] — code review methodology

### Lab Setup & Vulnerable Apps
- Vulnerable-Web-Applications-for-Penetration-Testing — practice apps list
- DVWA-Lab-Setup — DVWA setup
- Juice Shop: Owasp-Juice-Shop, OWASP-Juice-Shop-Installation, OWASP-Juice-Shop-Solutions
- PHP open-source targets: Employee-Leaves-Management-System(ELMS), Gym-Management-System, Student-Management-System(SMS), User-Registration-and-User-Management


## Software Development Life Cycle (SDLC)

1. **Requirements:** Define functional and security needs.
2. **Design:** Architect with security controls in mind.
3. **Coding:** Apply secure coding standards.
4. **Testing:** Check for bugs and vulnerabilities.
5. **Deployment:** Secure deployment with proper configurations.


## Secure Software Development Life Cycle (SSDLC)

### 1. Requirements
- Define **security requirements**.
- Perform **threat modeling** early.
- Address **compliance goals** (GDPR, HIPAA, PCI-DSS).

### 2. Design
- Conduct **architecture reviews**.
- Plan for **security testing**.
- Use iterative **threat modeling**.

### 3. Coding
- Perform **secure code reviews**.
- Apply **OWASP coding practices**:
  - Input validation
  - Output encoding
  - Authentication & authorization
  - Error handling
  - Encryption

### 4. Testing
- Perform **vulnerability assessments** continuously.
- Use **fuzzing** to uncover hidden bugs.
- Conduct both **static (SAST)** and **dynamic (DAST)** analyses.

### 5. Deployment
- **Server hardening** and secure configuration.
- Secure **network configurations** (firewalls, VPNs, ACLs).
- Implement **patch management** workflows.


## Advantages of SSDLC

- **Security by Design**
- **Lower Long-Term Costs**
- **Stronger Developer Security Culture**
- **Better Risk Management**


## Common Challenges in Web Application Security

- **Security as an Afterthought**
- **Overly Complex Security Solutions**
- **High Costs for In-Depth Testing**


## Types of Application Security Testing

### 1. White Box Testing
- Full code access.
- Advanced analysis and code optimization.
- High cost, deep coverage.

### 2. Black Box Testing
- External attacker perspective.
- No internal knowledge.
- Simulates real-world attacks.

### 3. Grey Box Testing
- Partial insider knowledge.
- Balances depth and realism.
- Combines network and application layer tests.


## OWASP Top 10 vs SSDLC Mapping

| OWASP Top 10                  | SDLC Phase(s)                               |
|-------------------------------|-----------------------------------------------|
| Broken Access Control          | Design, Coding, Testing                      |
| Cryptographic Failures         | Design, Coding                               |
| Injection (SQLi, XSS)          | Coding, Testing                              |
| Insecure Design                | Requirements, Design                         |
| Security Misconfiguration      | Deployment, Testing                          |
| Vulnerable/Outdated Components | Deployment, Testing                          |
| Auth Failures                  | Design, Coding, Testing                      |
| Software/Data Integrity Failures | Coding, Deployment                          |
| Logging/Monitoring Failures    | Deployment, Maintenance                      |
| SSRF                           | Design, Coding, Testing                      |


## Emerging Threats in Web Applications

- **API Vulnerabilities**
- **Client-Side Attacks** (DOM XSS, Magecart)
- **Credential Stuffing**
- **AI-Driven Attacks**
- **Cloud Misconfigurations**


## Modern Security Testing Tools

| Category                      | Tools                                          |
|-------------------------------|------------------------------------------------|
| Static Code Analysis (SAST)    | SonarQube, Checkmarx, Fortify                 |
| Dynamic Testing (DAST)         | OWASP ZAP, Burp Suite, AppScan                |
| Software Composition (SCA)     | Snyk, Dependabot, Black Duck                  |
| Interactive Testing (IAST)     | Contrast Security, Seeker                     |
| API Security                   | Postman + plugins, OWASP crAPI, APIsec        |
| Fuzzing                        | Peach Fuzzer, AFL, Burp Suite Intruder        |
| Container Security             | Docker Bench, Trivy, Aqua Security            |
| Cloud Security                 | Scout Suite, Prowler, CloudSploit             |


## DevSecOps: Security in CI/CD

- **Security as Code:** Integrate into Jenkins, GitLab, GitHub Actions.
- **Automated Scanning:** Run SAST, DAST, SCA during builds.
- **Secrets Detection:** GitLeaks, TruffleHog.
- **IaC Scanning:** Checkov, Terrascan for Terraform, CloudFormation.


## Penetration Testing Methodology

1. **Reconnaissance:** OSINT, subdomain enum.
2. **Mapping:** Understand app structure and endpoints.
3. **Vulnerability Discovery:** Automated + manual testing.
4. **Exploitation:** SQLi, XSS, auth bypass, IDOR.
5. **Post-Exploitation:** Data extraction, privilege escalation.
6. **Reporting:** Document findings, risk levels, recommendations.


## Real-World Case Studies

- **Capital One (2019):** AWS S3 misconfiguration, 100M records breached.
- **Equifax (2017):** Apache Struts RCE, 147M records leaked.


## Compliance Mapping

| Standard  | Security Requirement                            |
|------------|-------------------------------------------------|
| PCI-DSS    | Penetration testing (Requirement 11.3)         |
| HIPAA      | Secure PHI data via testing and monitoring     |
| GDPR       | Protect PII, enforce data minimization         |


## Web Application vs Website

| Feature                    | Website                                | Web Application                         |
|----------------------------|-----------------------------------------|------------------------------------------|
| Interactivity               | Minimal                                | High (forms, tasks, real-time updates)  |
| User Authentication         | Rare                                   | Required                                 |
| Backend Processing          | Minimal                                | Heavy server-side logic                  |
| Purpose                     | Informational                          | Functional, user-driven                  |
| Technologies                | HTML, CSS, basic JS                    | React, Angular, Node, Django, etc.       |
| Examples                    | Blogs, news, portfolios                | Gmail, Amazon, Facebook, Trello          |

### Similarities:
- Browser-based
- Internet-reliant
- Responsive design

## Conclusion

Security is an **ongoing process**, not a one-time event. By embedding security throughout the development lifecycle, businesses can protect their applications, meet compliance obligations, and build customer trust in an increasingly hostile cyber landscape.

## References

- [OWASP Web Security Testing Guide (WSTG)](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP Top 10:2021](https://owasp.org/Top10/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [PTES — Penetration Testing Execution Standard](http://www.pentest-standard.org/index.php/Main_Page)
- [NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)
- [MITRE CWE — Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/)

---

## Related
- [[Methodology/Readme|Methodology]] — the testing process
- [[Web-Application-Fundamentals/Checklist|Checklist]] — actionable test checklist
- [[Web-Applications-Attacks-and-Bypasses]] — attack families catalog
- [[OWASP–Open-Worldwide-Application-Security-Project]] — governing standards
- [[Burp-Suite]] — primary testing toolkit
