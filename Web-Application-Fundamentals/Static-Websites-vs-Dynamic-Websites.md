# Static Websites vs Dynamic Websites

Websites can generally be categorized into **static** and **dynamic** websites based on how their content is generated and delivered to users.

|Feature|Static Website|Dynamic Website|
|---|---|---|
|**Content Generation**|Pre-built HTML files served directly to users|Content is generated on demand by the server or client-side application|
|**Database Usage**|Usually does not require a database|Typically connected to one or more databases|
|**Performance**|Faster loading due to pre-rendered content|Slightly slower because content is generated dynamically|
|**Complexity**|Simple architecture and easier maintenance|More complex due to backend logic and database integration|
|**Content Updates**|Manual updates required for content changes|Content can be updated through admin panels or applications|
|**Security Risk**|Lower attack surface|Larger attack surface due to backend components|
|**Hosting Cost**|Generally cheaper|Usually more expensive|
|**Scalability**|Easy to scale using CDNs|Requires scaling of application servers and databases|
|**User Interaction**|Limited interactivity|Supports rich user interactions and personalization|

## Static Website

- A static website consists of fixed files (HTML, CSS, JavaScript) that are delivered exactly as stored on the server.

### Characteristics

- Pre-generated pages

- No server-side processing required

- Fast loading times

- Simple deployment

- Lower maintenance requirements


### Examples

- Portfolio websites

- Documentation sites

- Company landing pages

- Product brochures

- Personal blogs generated with static site generators


### Technologies

- HTML

- CSS

- JavaScript

- Static Site Generators (SSG):

    - Next.js (Static Export)

    - Hugo

    - Jekyll

    - Gatsby

    - Astro


### Architecture

```text
User Browser
      │
      ▼
Web Server/CDN
      │
      ▼
 Static Files
(HTML/CSS/JS)
```

## Dynamic Website

A dynamic website generates content at runtime based on user requests, database data, business logic, or user-specific information.

### Characteristics

- Server-side processing

- Database-driven content

- User authentication and authorization

- Personalized experiences

- Real-time content updates


### Examples

- E-commerce platforms

- Social media sites

- Learning Management Systems (LMS)

- Banking applications

- Student Management Systems


### Technologies

#### Frontend

- React

- Angular

- Vue.js

- Next.js


#### Backend

- Node.js

- Express.js

- Django

- Laravel

- Spring Boot

- ASP.NET


#### Database

- PostgreSQL

- MySQL

- MongoDB

- Redis


### Architecture

```text
User Browser
      │
      ▼
Web Server
      │
      ▼
Application Server
      │
      ▼
Database
```

## Security Considerations

### Static Websites

Common Issues:

- Misconfigured web servers

- Exposed source maps

- Sensitive files exposed in public directories

- Insecure third-party JavaScript


### Dynamic Websites

Common Issues:

- SQL Injection

- Cross-Site Scripting (XSS)

- Cross-Site Request Forgery (CSRF)

- Authentication flaws

- Authorization bypass

- Server-Side Request Forgery (SSRF)

- Remote Code Execution (RCE)


## When to Choose a Static Website

Choose a static website when:

- Content changes infrequently

- High performance is required

- Budget is limited

- Minimal backend functionality is needed

- Security simplicity is important


## When to Choose a Dynamic Website

Choose a dynamic website when:

- Users need to log in

- Content changes frequently

- Database storage is required

- Personalized content is needed

- Complex business workflows exist


## Modern Hybrid Approach

Modern frameworks such as Next.js, Nuxt, and Astro support hybrid rendering models:

- Static Site Generation (SSG)

- Server-Side Rendering (SSR)

- Incremental Static Regeneration (ISR)

- Client-Side Rendering (CSR)


This allows developers to combine the speed of static websites with the flexibility of dynamic applications.

## Quick Summary

|Static Website|Dynamic Website|
|---|---|
|Fast|Feature-rich|
|Secure by design|More functionality|
|Low cost|Higher maintenance|
|No database required|Database-driven|
|Best for informational content|Best for interactive applications|

## References

- [MDN — Server-side website programming](https://developer.mozilla.org/en-US/docs/Learn_web_development/Extensions/Server-side)
- [MDN — Client-side web APIs](https://developer.mozilla.org/en-US/docs/Learn_web_development/Extensions/Client-side_APIs)
- [RFC 9110 §8.3 — the `Content-Type` header field](https://www.rfc-editor.org/rfc/rfc9110.html#name-content-type)
- [Apache HTTP Server — Dynamic Content with CGI](https://httpd.apache.org/docs/current/howto/cgi.html)
- [nginx — Serving Static Content](https://docs.nginx.com/nginx/admin-guide/web-server/serving-static-content/)
- [OWASP WSTG — 4.2 Configuration and Deployment Management Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/)

---

## Related
- [[Static-Files-and-Dynamic-Files-on-the-Server]] — server-side static vs dynamic files
- [[Understanding-Static-Files-and-Dynamic-Files-on-a-Server-Lab]] — hands-on lab
- [[Modern-Web-Applications-vs-Legacy-Web-Applications]] — related app architecture comparison
- [[Web-Application-Fundamentals]] — parent hub for web fundamentals
