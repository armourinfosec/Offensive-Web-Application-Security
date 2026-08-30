# Checklist

## Authentication

### Credential Recovery Security

- Verify that no shared or default accounts (e.g., `admin`, `root`) exist within the environment.

- Ensure that password recovery mechanisms use secure authentication methods such as **TOTP**, **push notifications**, **WebAuthn**, or **passkeys**.

- Prohibit the use of knowledge-based authentication methods (e.g., security questions).

- Ensure that account recovery workflows do **not** disclose whether a specific account exists.

- Notify users of any changes to authentication factors via **encrypted**, **out-of-band** communication channels.

- Require **reauthentication** (MFA or password verification) before allowing users to modify authentication factors.

- Ensure that previously issued recovery secrets (e.g., email OTPs, temporary codes) are **invalidated** and cannot be reused after issuance.


### Authenticator Lifecycle

- Ensure that initial passwords and activation codes are securely generated, **expire quickly**, and are **never reused**.

- Enforce expiration for all temporary credentials (e.g., password reset links, recovery codes) within a short and defined timeframe.

- Require users to verify ownership of a **trusted device**, **email**, or **phone number** before performing a password reset.


### Password Policy

- Require passwords to have a **minimum length of 12 characters**.

- Avoid enforcing **artificial complexity requirements** (e.g., mandatory uppercase letters, numbers, or symbols).

- Provide **real-time password strength feedback** (e.g., entropy calculation) to encourage stronger passwords.

- Block passwords containing **common or predictable patterns** (e.g., `123456`, `password`).

- Encourage users to create **long, memorable passphrases** instead of short, complex passwords.

- Require verification of the **existing password** before allowing users to change it.

- Allow passwords up to **65 characters** in length.

- Prevent passwords from containing **Unicode characters**, including emojis and non-Latin symbols.

- Require **multi-step verification** before resetting a password (e.g., email verification **plus** TOTP).


### MFA Implementation

- Ensure that **Multi-Factor Authentication (MFA)** is enabled and **cannot be bypassed** for sensitive actions.

- Prefer **push notifications** over SMS or email for MFA (use SMS/email only as fallback).

- Enforce that **One-Time Passwords (OTPs)** expire after **10 minutes** and are **single-use**.

- Prioritize the use of **WebAuthn** or **FIDO2** authentication over TOTP, SMS, or email-based methods.

- Mandate MFA for all **privileged accounts**, including **administrators** and **developers**.

- Limit the number of **push notification retries**, and require additional verification after multiple failed attempts.

- Ensure that **backup codes** and **recovery keys** are issued only to **verified users**.

- Implement **rate limiting** and **progressive delay mechanisms** after consecutive failed OTP attempts.

- Verify that MFA is successfully completed on a **registered and trusted device** before granting access.

## Session Management

### Session Timeout & Logout

- Require that user sessions **expire automatically** after a defined maximum period of inactivity or absolute duration.

- Ensure that the **logout process invalidates all active session tokens** across every device and browser to prevent token reuse.


### Session Token Security

- Ensure that all session cookies are configured with the following attributes:

    - `HttpOnly` — to prevent access via client-side scripts

    - `Secure` — to ensure transmission only over HTTPS

    - `SameSite=Strict` — to mitigate CSRF attacks

    - `_Host-` prefix — to restrict the cookie to a specific host and enforce stronger isolation

- Regenerate session tokens upon **authentication**, **privilege escalation**, or **sensitive operations** to prevent session fixation attacks.

- Store session tokens **only** in secure cookies or **HTML5 session storage** — never in local storage or URLs.

- Require **reauthentication** before users perform **high-risk actions** (e.g., password changes, financial operations, or privilege modifications).

- Ensure that session tokens possess **strong entropy** (minimum of 128 bits) to resist guessing or brute-force attempts.

- Implement monitoring to **detect and alert on suspicious session activity**, such as simultaneous logins from multiple locations or devices.

## Access Control & Authorization

### Role-Based Access Control (RBAC)

- Ensure that users have access **only** to the functions and resources explicitly authorized for their role.

- Configure new users and roles to start with **no permissions by default**, following the principle of least privilege.

- Validate all role assignments to ensure they **cannot be altered by lower-privilege users** or untrusted inputs.

- Require **separation of duties** for critical business operations — for example, enforcing distinct roles for a _requester_ and an _approver_.

- Allow **temporary privilege escalation** only for a **limited and approved duration**, ensuring that all such actions are **logged and auditable**.


### Business Logic Access Control

- Implement **object-level authorization checks** to prevent unauthorized access to data or functionality.

- Do **not** rely on **client-side controls** (e.g., hidden fields, JavaScript checks) to enforce access restrictions.

- Validate all user-controlled input to ensure it cannot modify unauthorized or restricted object properties.

- Validate and securely map all object references (e.g., account IDs, order numbers) to the **authorized user or role** before granting access.

- Enforce authorization **dynamically**, taking into account contextual factors such as **user location, device, and behavioral patterns**.

- Prevent users from manually navigating to unauthorized resources via **direct URL or endpoint manipulation**.

## Anti-Automation & Attack Prevention

### Anti-Brute Force

- Implement rate limiting to **block excessive failed login attempts** (recommended maximum: **100 attempts per hour per account**).

- Enforce **CAPTCHA challenges** or apply **progressive delay mechanisms** after repeated failed login attempts to deter brute-force attacks.

- **Dynamically adjust rate limits** based on contextual risk factors such as **IP reputation**, **geolocation**, or **frequency of failed logins**.

- Ensure that **error messages** during authentication do **not disclose** whether a specific username or email address exists.

- Continuously **analyze login behavior**, **device fingerprints**, and **user activity patterns** to identify and mitigate automated or scripted attack attempts.

## Cryptography & Secure Data Storage

### Data Encryption

- Ensure that all **Personally Identifiable Information (PII)**, **passwords**, and other **sensitive data** are encrypted both **at rest** and **in transit**.

- Verify that sensitive data is **never logged**, displayed in **error messages**, or exposed through application responses.

- Use **industry-standard encryption algorithms and protocols**, such as:

    - **AES-256** for encrypting data at rest

    - **TLS 1.2 or higher** for securing data in transit

- Enforce encryption for all **API communications**, including **requests**, **responses**, and **stored API keys**.

## Security Headers & HTTP Configurations

### Secure HTTP Headers

- Implement a strict **Content Security Policy (CSP)** to mitigate **Cross-Site Scripting (XSS)** and content injection attacks.

- Enable **HTTP Strict Transport Security (HSTS)** with the `includeSubDomains` directive to enforce HTTPS across all subdomains.

- Set **`X-Content-Type-Options: nosniff`** to prevent MIME-type sniffing attacks.

- Use **`X-Frame-Options: DENY`** or the CSP directive **`frame-ancestors 'none'`** to protect against clickjacking.

- Set **`Referrer-Policy: no-referrer`** or **`same-origin`** to limit exposure of sensitive data in referrer headers.

- Apply **`Permissions-Policy`** to restrict access to browser features (e.g., camera, microphone, geolocation).

- Ensure that key headers such as **CSP**, **CORS**, and **HSTS** are correctly implemented and returned in **API responses**.

- Use **`Cache-Control: no-store`** for pages and endpoints handling authentication or sensitive data to prevent caching.


### HTTP Security Policies

- Ensure that **`Access-Control-Allow-Origin`** is configured securely and **does not use wildcards (`*`)**.

- Restrict HTTP methods to only those required (e.g., **GET**, **POST**) and block unnecessary methods like **PUT**, **DELETE**, or **TRACE**.

- Set **`SameSite=Strict`** for cookies to mitigate **Cross-Site Request Forgery (CSRF)** risks.

- Validate and sanitize all **redirect URLs** to prevent **open redirect vulnerabilities**.

- Implement **`X-Download-Options: noopen`** to prevent automatic execution of downloaded files in browsers.


## Injection Prevention

### SQL Injection

- Use **parameterized queries** or **Object-Relational Mapping (ORM)** frameworks to prevent direct SQL execution.

- Avoid **string concatenation** or **dynamic SQL** when handling user input.

- Validate and sanitize all input parameters before processing database queries.


### Cross-Site Scripting (XSS) Prevention

- Apply **context-aware output encoding** based on where data is rendered (e.g., HTML, JavaScript, or URL contexts).

- Implement a robust **Content Security Policy (CSP)** to restrict the execution of untrusted scripts.

- Use **Trusted Types** to mitigate DOM-based XSS vulnerabilities.

- Sanitize all user-supplied input before rendering on client-side pages.


### Command Injection

- **Sanitize and validate all input** passed to system commands or shell executables.

- Avoid using functions that directly execute system commands (e.g., `exec`, `system`, `popen`) when possible.

- Use **safe APIs or subprocess libraries** that do not invoke the shell directly.


### XML / XXE Prevention

- Disable **external entity resolution** and **DTD processing** in all XML parsers.

- Use **secure XML libraries** or **JSON-based alternatives** whenever feasible.

- Validate and sanitize XML input before parsing.


## Input Validation & Data Integrity

### Input Sanitization

- Validate all **user input** against an explicit **allow-list** of accepted formats, types, and ranges.

- Ensure proper parsing and validation of **multi-value input fields** to prevent injection or parsing errors.

- Restrict **uploaded file types** to only those explicitly required by the application.

- Implement **file content scanning** for malware or malicious payloads before storage or processing.

- Reject or safely handle any input that does not conform to expected validation rules.

## Business Logic Security

### Logical Workflow Testing

- Ensure that **multi-step workflows** (e.g., registration, checkout, approval processes) **cannot be bypassed** or manipulated through direct requests.

- Implement **server-side enforcement** of workflow order and state transitions to prevent unauthorized sequence changes.

- Prevent **excessive or repeated transactions** such as financial operations, account updates, or coupon redemptions to mitigate abuse and fraud.

- Detect and block **automation or logic abuse** attempts by monitoring abnormal behavioral patterns.

- Ensure that business rules are **enforced server-side**, independent of client-side logic or JavaScript validation.


## Client-Side Security

### Frontend Security

- Avoid the use of **dangerous functions** such as `eval()`, `innerHTML`, and `document.write()` to prevent script injection.

- Enforce a strict **Content Security Policy (CSP)** to control the execution of scripts and loading of external resources.

- Sanitize and validate all **untrusted HTML input** originating from user-generated content before rendering it in the DOM.

- Ensure that client-side frameworks (e.g., React, Angular, Vue) are configured to automatically **escape dynamic content**.

- Prevent exposure of sensitive data or logic (e.g., API keys, tokens, credentials) in client-side source code.


## Cloud & Infrastructure Security

### Cloud Security

- Verify that all **DNS configurations** are properly managed and do not contain **expired**, **dangling**, or **unclaimed records** that could lead to subdomain takeover.

- Prevent **Server-Side Request Forgery (SSRF)** by enforcing **allow-list-based outbound network requests** and restricting access to internal metadata or local services.

- Ensure that all **cloud storage buckets** (e.g., AWS S3, Azure Blob, GCP Storage) are configured with **private access** by default and follow the **principle of least privilege**.

- Regularly audit **IAM roles and policies** to ensure minimal permissions and detect privilege escalation risks.

- Enable **cloud-native security controls** such as encryption at rest, logging (e.g., CloudTrail), and monitoring for suspicious API activity.


## Error Handling & Logging

### Logging Security

- Ensure that **credentials**, **session tokens**, **encryption keys**, or **Personally Identifiable Information (PII)** are **never logged** in plaintext or debug output.

- Store logs in **secure, access-controlled locations** with proper rotation and retention policies.

- Implement **tamper-evident logging** (e.g., cryptographic signing or append-only storage) to maintain log integrity.

- Restrict log access to **authorized personnel only** and monitor for unusual access or modification patterns.

- Sanitize logged data to prevent log injection or malicious payloads.


### Error Handling

- Ensure that **error messages** and **stack traces** do **not expose internal implementation details**, file paths, or database information to users.

- Display **generic user-facing error messages** while logging detailed technical information server-side for debugging.

- Implement a **centralized error-handling mechanism** to maintain consistent responses across all components.

- Validate that **API responses** and **HTTP error codes** are consistent and do not leak sensitive data.


## Malicious Code & Supply Chain Security

### Software Dependencies

- Use **automated dependency scanners** (e.g., OWASP Dependency-Check, Snyk, Trivy) to identify **outdated**, **vulnerable**, or **unmaintained** third-party libraries.

- Regularly review and update all dependencies to their **latest stable and secure versions**.

- Validate the **integrity of external scripts** and libraries using **Subresource Integrity (SRI)** or digital signatures.

- Restrict the use of **untrusted or unverified third-party components** in production environments.

- Maintain an **approved software bill of materials (SBOM)** to track all dependencies and transitive components.


## Other Security Checks

### General Security

- Limit the **rate of high-impact transactions** (e.g., financial operations, account modifications, data exports) to prevent abuse and automated exploitation.

- Implement **transaction monitoring and anomaly detection** to identify unusual or risky activities.

- Require **step-up authentication** (e.g., MFA or reauthentication) for sensitive or high-value operations.

- Enforce **audit logging** for all critical transactions and ensure the logs are immutable and regularly reviewed.

- Apply **rate limiting and throttling** at the API and application layers to mitigate resource exhaustion or abuse.


## External Testing

### Web Fingerprinting

- Identify and inventory exposed technologies (CMS, web frameworks, server software, JavaScript libraries, plugins).

- Detect known-vulnerable versions and unsupported components for targeted remediation.

- Correlate fingerprinting results with vulnerability databases to prioritize fixes.

- Maintain an up-to-date asset inventory and mark externally facing assets for more frequent scanning.


### TLS / SSL Configuration

- Analyze TLS/SSL configuration for weak protocols, insecure cipher suites, and misconfigurations.

- Verify support for modern protocols (TLS 1.2+) and strong cipher suites; disable SSLv3/TLS 1.0/1.1.

- Confirm correct certificate chain, OCSP/CRL behavior, and absence of common server misconfigurations (e.g., missing SNI handling).

- Regularly test for vulnerabilities such as POODLE, BEAST, Heartbleed, and renegotiation issues, and remediate promptly.


### Certificate Security

- Discover and monitor certificates for the organization and related subdomains (including newly issued or expiring certs).

- Track certificate transparency logs and use monitoring to detect unexpected or unauthorized certificate issuance.

- Ensure certificates are issued by trusted CAs, have appropriate key lengths, and are rotated before expiry.

- Enforce automated renewal and use short-lived certificates where feasible to reduce exposure.


### Directory & File Enumeration

- Enumerate and audit accessible directories and files to identify exposed resources (backup files, config files, admin panels).

- Validate that sensitive directories are not indexable and that directory listing is disabled.

- Check for common misconfigurations (e.g., `.env`, backup archives, database dumps) and remove or restrict access.

- Use safe, authenticated scanning where possible and document findings for secure remediation (avoid aggressive crawling on production without approval).

## References

- [OWASP Web Security Testing Guide — Testing Checklist](https://owasp.org/www-project-web-security-testing-guide/stable/6-Appendix/A-Testing_Tools_Resource)
- [OWASP WSTG — 4. Web Application Security Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/)
- [OWASP Top 10:2021](https://owasp.org/Top10/)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [PTES — Penetration Testing Execution Standard](http://www.pentest-standard.org/index.php/Main_Page)
- [NIST SP 800-115 — Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/pubs/sp/800/115/final)

---

## Related
- [[Methodology/Readme|Methodology]] — the methodology this checklist operationalizes
- [[Web-Applications-Attacks-and-Bypasses]] — attack families to cover
- [[OWASP–Open-Worldwide-Application-Security-Project]] — standards behind the checks
- [[Burp-Suite]] — primary tool for executing checks
- [[Web-Application-Penetration-Test]] — category hub
