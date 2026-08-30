# Web-Application-Fundamentals

Foundation layer covering HTTP, HTML/CSS/JS, URL mechanics, request–response lifecycle, and static-vs-dynamic content delivery — prerequisite reading before web application exploitation.

## Core References

- [[Web-Fundamentals]] — HTTP versions, HTML/CSS/JS, URL anatomy, encoding, proxies, robots.txt — anchor
- [[Web-Application]] — client–server model; what constitutes a web application
- [[HTTP-(HyperText-Transfer-Protocol)]] — protocol deep-dive: versions, request/response structure, headers, status codes

## HTTP Methods & API Interaction

- [[HTTP-Methods-API-Endpoint-vs-Server-Level]] — GET/POST/PUT/DELETE scoped to endpoint vs server level
- [[API-HTTP-Methods-Lab]] — lab: issuing HTTP methods against live API targets

## Static vs Dynamic Content

- [[Static-Files-and-Dynamic-Files-on-the-Server]] — how servers classify and serve file types
- [[Static-Websites-vs-Dynamic-Websites]] — rendering models; where attack surface shifts between the two
- [[Understanding-Static-Files-and-Dynamic-Files-on-a-Server-Lab]] — lab: observing server-side content delivery behavior

## Modern vs Legacy Web Apps

- [[Modern-Web-Applications-vs-Legacy-Web-Applications]] — SPAs, microservices, SSR/CSR, REST vs SOAP
- [[Modern-Web-Applications-vs-Legacy-Web-Applications-Lab]] — lab: comparing request patterns across app generations

## Related

- [[Web-Application-Penetration-Test]] — attack techniques built directly on these fundamentals
- Application-Programming-Interface(API) — REST/GraphQL attack surface and OWASP API Top 10
- Network-Reconnaissance-Scanning — host and service discovery before web testing begins
- [[Linux-Administration-and-Server-Hardening/Readme|Linux Administration & Server Hardening]] — the OS underpinning Apache/Nginx deployments
