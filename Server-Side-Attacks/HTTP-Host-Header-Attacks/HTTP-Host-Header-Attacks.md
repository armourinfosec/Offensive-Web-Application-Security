# HTTP Host Header Attacks

- The **HTTP Host header** is a mandatory request header that specifies the domain name or IP address a client (such as a browser) is attempting to access. It allows a web server to determine **which application or website** should handle the incoming request.

- This header is essential because **multiple websites can be hosted on the same IP address**, and the server must distinguish between them to route requests correctly.

## Why the Host Header Matters

### Virtual Hosting

- In **virtual hosting**, a single server hosts multiple websites or applications. Incoming requests are routed to the appropriate site based on the value of the `Host` header.

> Example:

```http
Host: example.com
```


### Intermediary Systems

- Modern architectures often rely on intermediary components such as:

- Reverse proxy servers

- Load balancers

- Content Delivery Networks (CDNs)

- Cloud traffic routing services

- These systems use the `Host` header to determine how requests should be forwarded internally.

- This approach enables:

  - Efficient use of IPv4 addresses

  - Scalability

  - Cost-effective cloud hosting


## Host Header Injection

- **Host Header Injection** is a vulnerability that occurs when an application **trusts and processes the Host header without proper validation**.

- If an attacker can manipulate this header, they may be able to influence how the application generates URLs, performs redirects, or handles sensitive workflows.


## Common Attack Scenarios

- Applications frequently rely on the Host header for:

  - Generating absolute URLs

  - Handling redirects

  - Password reset links

  - Multi-tenant routing logic

  - By injecting a malicious Host value, attackers can exploit these mechanisms.


## Impact of Successful Exploitation

- A successful Host Header Injection attack may lead to:

  -  Web cache poisoning

  - Password reset poisoning

  - Cross-Site Scripting (XSS)

  - Authentication bypass

  - Virtual host brute-forcing

  - Server-Side Request Forgery (SSRF)

  - Phishing and credential theft


## Mitigation & Best Practices

- To prevent Host Header Injection:

  - Validate the `Host` header against an allowlist

  - Avoid using untrusted Host values in security-sensitive logic

  - Use server-side configuration for canonical hostnames

  - Prefer framework-provided utilities for URL generation

  - Implement strict reverse-proxy and CDN rules

## Conclusion

- Host Header Injection is a **high-impact vulnerability** that arises from implicit trust in user-supplied headers. Since many modern web applications rely on the Host header for critical functionality, improper validation can expose users and systems to severe security risks.

- Proper validation, sanitization, and architectural controls are essential to defend against these attacks.

## Related
- [[Server-Side-Request-Forgery]] — sibling notes Routing-Based-SSRF and SSRF-via-Flawed-Request-Parsing live in this folder, triggered via host-header manipulation
- [[Authentication-Testing]] — host-header authentication bypass is a form of authentication-schema bypass (OWASP 4.4.4)
- [[Password-Reset-Poisoning]] — password-reset poisoning is a top host-header attack (sibling Basic-Password-Reset-Poisoning sits in this folder)
- [[Web-Cache-Poisoning-via-Ambiguous-Requests]] — sibling note: web-cache poisoning is another major host-header attack variant
- [[Web-Application-Penetration-Test]] — parent MOC
- [[HTTP-Request-Smuggling]] — sibling parser-differential attack (HTTP desync)
