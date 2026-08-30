# Burp Suite

**Burp Suite** is a powerful integrated platform used primarily for **web application penetration testing**. It's developed by **PortSwigger** and offers a range of tools to help security professionals identify and exploit vulnerabilities in web applications.


##  What Is Burp Suite?

Burp Suite acts as an **intercepting proxy** that sits between your browser and the target web application. It allows you to:

- Inspect and modify **HTTP(S)** traffic on the fly

- Automate scans for common web vulnerabilities

- Manually test for complex security issues

- Reproduce and refine attacks like SQLi, XSS, CSRF, etc.


##  Core Tools in Burp Suite

|Tool|Functionality|
|---|---|
|**Proxy**|Intercepts traffic between browser and server|
|**Intruder**|Automates customized attacks (fuzzing, brute force, etc.)|
|**Repeater**|Manually modify and resend HTTP requests|
|**Scanner**|Automatically scans for security issues (Pro version)|
|**Decoder**|Encodes/decodes and transforms data (Base64, URL, hex, etc.)|
|**Comparer**|Diffs between requests or responses|
|**Extender**|Adds plugins or extensions (via BApp Store or custom code)|


##  Typical Workflow

1. Set browser proxy to **127.0.0.1:8080**

2. Start **Burp Suite** and **enable the proxy**

3. Intercept requests from the browser (e.g., visiting `http://example.com`)

4. Use **Repeater** to modify and replay interesting requests

5. Use **Intruder** to automate payload testing

6. Review results and look for security issues



##  HTTPS Interception

To intercept HTTPS:

- Install **Burp’s CA certificate** into your browser or system (as in your earlier notes)

- This allows Burp to decrypt and view HTTPS traffic without browser warnings



##  Use Cases

- Testing login forms

- Discovering hidden parameters

- Exploiting IDOR, SSRF, and other logic flaws

- Performing fuzzing and brute-force attacks

- Auditing API endpoints



##  Burp Suite Versions

|Edition|Features|
|---|---|
|**Community**|Free, limited features|
|**Professional**|Paid, includes scanner and automation tools|
|**Enterprise**|Designed for large-scale automated scanning|

##  Burp Suite Versions – Comparison

|Feature/Capability|**Community**|**Professional**|**Enterprise**|
|---|---|---|---|
|**Price**|Free|Paid (per user)|Paid (per site, scalable)|
|**Intercepting Proxy**||||
|**Manual Testing Tools (Repeater, Decoder)**||||
|**Extensibility (BApp Store)**||||
|**Web Vulnerability Scanner**||||
|**Advanced Manual Tools (e.g., Intruder)**|Limited| (full capabilities)||
|**Automation / Scheduling**||| (CI/CD integration, scheduling)|
|**CI/CD Integration**||||
|**Team Collaboration**||| (dashboard, results sharing, etc.)|
|**Support & Updates**|Community only|Premium Support|Premium Support|
|**Use Case**|Learning, hobbyists|Professional pen testers|Enterprises with large app portfolios|

##  Burp Suite Directory

```bash
~/.BurpSuite
```



##  Chrome Browser Setup

Navigate to:

```text
chrome://settings/security
```

- **Always use secure connections** → **Turn OFF**



##  How HTTPS Works

HTTPS relies on **TLS (Transport Layer Security)** using **asymmetric encryption**:

|Key Type|Description|
|---|---|
|**Private Key**|Stored securely on the web server. Decrypts data encrypted with public key.|
|**Public Key**|Shared with clients. Used to encrypt data sent to the server.|



##  Installing Burp CA Certificate on Kali Linux

### Step 1: Intercept in Burp

- Open browser with **Burp proxy enabled**

- Visit: [http://burp](http://burp/)

- Click on **"CA Certificate"** to download `cacert.der`




### Step 2: Use `curl` With Proxy

```bash
curl https://www.google.com --proxy 127.0.0.1:8080
```



### Step 3: Convert DER to CRT

```bash
openssl x509 -in cacert.der -inform DER -out cacert.crt
```



### Step 4: Add to System Store

```bash
cp -v cacert.crt /usr/local/share/ca-certificates/
```

```bash
update-ca-certificates
```



### Step 5: Verify with `curl`

```bash
curl https://www.google.com --proxy 127.0.0.1:8080 --cacert /path/to/cacert.crt
```



### Step 6: Using With Tools (e.g., dirsearch)

```bash
dirsearch -u https://www.google.com --proxy=127.0.0.1:8080
```



### Step 7: Remove Certificate (Cleanup)

```bash
rm -fv /usr/local/share/ca-certificates/cacert.crt
```

```bash
update-ca-certificates --fresh
```



##  Burp Suite Runtime Configuration

### File: `/opt/BurpSuitePro/BurpSuitePro.vmoptions`

```bash
vim /opt/BurpSuitePro/BurpSuitePro.vmoptions
```

```bash
-Xmx16000m
-XX:MaxRAMPercentage=50
-include-options settings.vmoptions
-include-options user.vmoptions
```

- `-Xmx16000m`: Allocates max 16 GB RAM

- `-XX:MaxRAMPercentage=50`: Caps Burp's RAM usage to 50% of total available

- `-include-options`: Merges other config files


##  Additional Resources

- Burp Intruder Positions:  
    [https://portswigger.net/burp/documentation/desktop/tools/intruder/positions](https://portswigger.net/burp/documentation/desktop/tools/intruder/positions)

- Blog:  
    [Adding Burp CA Cert to Kali Linux](https://bestestredteam.com/2019/05/25/adding-burp-suite-ca-certificate-to-kali-linux-ca-store/)

## References

- [PortSwigger — Burp Suite documentation](https://portswigger.net/burp/documentation)
- [PortSwigger — Burp Suite Community Edition](https://portswigger.net/burp/communitydownload)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [PortSwigger — BApp Store](https://portswigger.net/bappstore)
- [OWASP WSTG — Testing Tools Resource](https://owasp.org/www-project-web-security-testing-guide/stable/6-Appendix/A-Testing_Tools_Resource)

---

## Related
- [[Proxy]] — intercept, view, and modify HTTP/S traffic
- [[Target-Tab-in-Burp-Suite]] — site map and scope management
- [[Intruder]] — automated, customized attacks against parameters
- [[Burp-Suite-Dashboard]] — tasks, event log, and scanner overview
- [[Burp-Suite-Extensions]] — extend Burp via the BApp Store
