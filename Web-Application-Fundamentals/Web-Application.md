# Web Application

A **web application (web app)** is a software application that runs on a web server and is accessed through a web browser over a network, typically the Internet.

## Key Characteristics

- **Browser-based:** Users access it using Chrome, Firefox, Edge, Safari, etc.
- **No local installation required:** Most functionality runs through the browser.
- **Server-side processing:** Business logic, data storage, and authentication are usually handled on the server.
- **Cross-platform:** Works on Windows, Linux, macOS, Android, and iOS as long as a compatible browser is available.

## Examples

- Gmail

- Google Docs

- GitHub

- Jira

## Typical Architecture

```text
User Browser
      |
      v
Web Server / Application Server
      |
      v
   Database
```

## Common Technologies

### Frontend

- HTML
- CSS
- JavaScript
- React
- Angular
- Vue.js

### Backend

- Node.js
- Java Spring Boot
- Python (Django, Flask, FastAPI)
- PHP (Laravel)

### Database

- PostgreSQL
- MySQL
- MongoDB
- Redis

## Security Testing Areas

Common web application vulnerabilities tested during a security assessment include:

- SQL Injection (SQLi)
- Cross-Site Scripting (XSS)
- Cross-Site Request Forgery (CSRF)
- Broken Authentication
- Broken Access Control / IDOR
- Server-Side Request Forgery (SSRF)
- Security Misconfiguration
- File Upload Vulnerabilities
- GraphQL API Vulnerabilities
- Business Logic Flaws

## Web Application vs Website

| Website | Web Application |
|----------|----------------|
| Primarily provides information | Allows users to perform actions |
| Mostly static content | Dynamic and interactive |
| Limited user interaction | Extensive user interaction |
| Examples: Blogs, News Sites, Company Pages | Examples: Email Services, Banking Portals, E-commerce Platforms |

### Examples of User Actions in a Web Application

- Creating an account
- Logging in and managing profiles
- Uploading files
- Making payments
- Managing data
- Collaborating with other users
- Performing business operations

## Conclusion

A web application is an interactive software system accessible through a web browser that enables users to perform tasks, process data, and interact with backend services, unlike traditional websites that mainly provide information.

## Related
- [[Web-Application-Fundamentals]] — parent hub for web fundamentals
- [[Web-Fundamentals]] — core web concepts overview
- [[HTTP-(HyperText-Transfer-Protocol)]] — the protocol web apps run on
- [[Static-Websites-vs-Dynamic-Websites]] — static vs dynamic web app types
- [[Web-Application-Penetration-Test]] — testing web applications
