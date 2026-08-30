# Sandbox in Web Application Security

A **sandbox** is a **controlled, isolated environment** used to run untrusted or potentially harmful code, files, or programs **safely** without affecting the host system.

##  Why Use a Sandbox?

-  **Prevent system compromise**

-  **Test untrusted code** safely

-  **Analyze malware** behavior

-  **Contain exploits** during vulnerability research

-  **Secure application components** (e.g., browser tabs, plugins)


##  Types of Sandboxes

### 1. Browser Sandboxing

- Isolates each browser tab or plugin from system-level access.

- Prevents malicious websites from affecting your OS.


###  2. Operating System Sandboxes

- Tools like:

    - `Firejail` (Linux)

    - Windows Sandbox

    - AppArmor, SELinux

    - Docker containers (lightweight sandboxing)


### 3. Application-Level Sandboxing

- Web apps or mobile apps may sandbox user sessions, scripts, or file uploads to prevent escape or abuse.


### 4. Online Sandbox Tools

- Used for malware analysis or file detonation:

    - [Any.Run](https://any.run/)

    - [Joe Sandbox](https://www.joesandbox.com/)

    - [Hybrid Analysis](https://www.hybrid-analysis.com/)


##  Sandboxing in Penetration Testing

- Pentesters may **bypass or escape** sandboxes to demonstrate privilege escalation.

- Exploiting sandbox escape vulnerabilities (e.g., browser escape, Docker container breakout) is **critical impact**.

## Related
- [[Cross-Site-Scripting(XSS)]] — sandboxing mitigates script execution
- [[Server-Side-Template-Injection(SSTI)]] — template sandbox escapes
- [[Web-Applications-Attacks-and-Bypasses]] — sandbox-escape attack context
- [[Web-Application-Penetration-Test]] — category hub
