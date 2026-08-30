# Burp Suite Extensions

Burp Suite’s functionality can be significantly extended using community and custom extensions from the **BApp Store**. Below are some of the most popular and useful extensions for web application penetration testing.

##  Scanning & Automation

### [ActiveScan++](https://portswigger.net/bappstore/3123d5b5f25c4128894d97ea1acc4976)

Enhances Burp's built-in active scanner with additional checks and payloads.

### [Backslash Powered Scanner](https://portswigger.net/bappstore/9cff8c55432a45808432e26dbb2b41d8)

Performs advanced scanning and payload delivery using injection techniques.

### [Param Miner](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943)

Automatically discovers hidden, unlinked, and undocumented parameters in web apps.

##  Authorization & Session Testing

### [Autorize](https://portswigger.net/bappstore/f9bbac8c4acf4aefa4d7dc92a991af2f)

Detects broken access controls and authorization flaws with automated session switching.

### [AuthMatrix](https://portswigger.net/bappstore/30d8ee9f40c041b0bfec67441aad158e)

Streamlines role-based access control testing and session management.

### [AutoRepeater](https://portswigger.net/bappstore/f89f2837c22c4ab4b772f31522647ed8)

Repeats requests with customizable match/replace rules; great for auth testing.

##  Application-Specific

### [J2EEScan](https://portswigger.net/bappstore/7ec6d429fed04cdcb6243d8ba7358880)

Adds tests for Java EE-based vulnerabilities.

### [Software Vulnerability Scanner](https://portswigger.net/bappstore/c9fb79369b56407792a7104e3c4352fb)

Detects CVEs in platforms like WordPress, Joomla, Drupal, etc.

##  Crypto & Token Handling

### [JWT Editor](https://portswigger.net/bappstore/26aaa5ded2f74beea19e2ed8345a93dd)

Full-featured editor and validator for JSON Web Tokens (JWTs).


##  Upload & File-Based Vulnerabilities

### [Upload Scanner](https://portswigger.net/bappstore/b2244cbb6953442cb3c82fa0a0d908fa)

Scans upload forms for issues like weak extension checks, path traversal, etc.


##  Recon & Discovery

### [JS Link Finder](https://portswigger.net/bappstore/0e61c786db0c4ac787a08c4516d52ccf)

Parses JavaScript files for URLs/endpoints—useful for hidden paths and XSS.

### [Retire.js](https://portswigger.net/bappstore/36238b534a78494db9bf2d03f112265c)

Detects vulnerable JavaScript libraries.  
 [Official site](http://retirejs.github.io/retire.js)

### [WSDLer](https://portswigger.net/bappstore/594a49bb233748f2bc80a9eb18a2e08f)

Enumerates and scans SOAP web services via WSDL parsing.


##  HTTP/Protocol Abuse

### [HTTP Request Smuggler](https://portswigger.net/bappstore/aaaa60ef945341e8a450217a54a11646)

Detects request smuggling vulnerabilities like CL.TE and TE.CL.


##  Tools & Utility Extensions

### [Logger++](https://portswigger.net/bappstore/470b7057b86f41c396a97903377f3d81)

Enhanced logging for requests, responses, IPs, headers, and more.  
 [Docs](https://coreyarthur.com/logger-plus-plus/) | [Filters](https://coreyarthur.com/logger-filters/)

### [Hackbar](https://portswigger.net/bappstore/c1c32424fb8a4843a5404aa5ed5d711a)

Manually test inputs, craft payloads, and edit requests from a user-friendly UI.

### [JSON Pretty Print](https://portswigger.net/bappstore) _(no direct link available)_

Formats and beautifies JSON data in Burp views.

### [Broken Link Hijacking](https://portswigger.net/bappstore/fa31e4d97b4c410aa72a8cf4d9a65d6e)

Detects hijackable broken links and open redirect issues.


##  SSL/TLS Testing

### [SSL Scanner](https://portswigger.net/bappstore/474b3c575a1a4584aa44dfefc70f269d)

Audits HTTPS endpoints for SSL/TLS misconfigurations and weak ciphers.

## Related
- [[Burp-Suite]] — the host toolset for these extensions
- [[Settings]] — configure extensions and runtime options
- [[Logger++-Filter]] — Logger++ extension for advanced logging/filtering
- [[Burp-Suite-Dashboard]] — where extension-driven tasks appear
