# Target Tab in Burp Suite

The **Target** tab is a foundational component of Burp Suite used to organize, explore, and define the scope of your web application testing. It provides visibility into all discovered content, allows precise control over which assets are in scope, and helps manage testing boundaries effectively.

##  Site Map

The **Site Map** provides a hierarchical view of all URLs that Burp Suite has interacted with, either through:

- **Manual browsing** with the proxy enabled

- **Passive scanning** or **automated crawling tasks**


###  Features:

- Displays:

    - Hosts, folders, and individual requests

    - Methods (GET, POST, etc.), response codes, and MIME types

- Helps visualize the full application structure

- Useful for:

    - Identifying unlinked endpoints

    - Detecting duplicate paths

    - Navigating quickly to interesting areas


###  Filters:

You can apply filters to display only relevant requests based on:

- **Status code** (e.g., 200, 404, 500)

- **MIME type** (e.g., HTML, JSON, images)

- **Request type** (e.g., GET, POST)

- **Search terms or regex**


Example:

```text
Filter to only show JavaScript files:
MIME type = application/javascript
```

##  Scope

The **Scope** defines the set of URLs and content that Burp considers "in-scope" for scanning and analysis. Burp restricts automated tools like the Scanner or Intruder to operate only on in-scope targets, unless explicitly configured otherwise.

###  Adding Targets to Scope

You can add targets by:

- Exact URLs

    ```text
    https://www.google.com/
    https://www.google.co.in/maps
    ```

- Wildcards

    ```text
    https://*.google.com/
    ```

- Regular expressions

    ```text
    \.google\.com$
    ```

#### Using the GUI (Add to Scope):

|Field|Value|
|---|---|
|Protocol|`https`|
|Hostname|`*.google.com`|
|File path|`/` (or leave blank)|


### Regex Alternative

If you're using **regex scope** (via advanced config), use:

```regex
[^/]*\.google\.com/
```

This matches:

- `https://www.google.com/`

- `https://accounts.google.com/`

- `https://mail.google.com/`


####  Using Wildcards in `Load Project Options`

Burp Suite uses a structured JSON format for importing project options (including scope definitions). While GUI allows hostname wildcards like `*.google.com`, the **project options file requires explicit fields**:

##### Example: Defining a Scope with a Wildcard Host

```bash
vim target-assets-1.json
```

```json
{
  "target": {
    "scope": {
      "include": [
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.com\\.au$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.com\\.au$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.com\\.au$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.co\\.uk$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.co\\.uk$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.co\\.uk$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.de$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.de$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.de$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.es$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.es$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.es$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.fr$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.fr$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.fr$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.it$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.it$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.it$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^srv\\.uk\\.ebayrtm\\.com$",
          "file": "^/$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^srv\\.uk\\.ebayrtm\\.com$",
          "file": "^/.*$"
        }
      ],
      "exclude": [
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.communications\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^communications\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.dailydeal\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^dailydeal\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.com\\.hk$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.com\\.hk$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.ebay\\.com\\.my$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^ebay\\.com\\.my$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.e\\.bullioncenter\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^e\\.bullioncenter\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.e\\.deals\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^e\\.deals\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.emarsys\\.net$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^emarsys\\.net$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.latte\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^latte\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.link\\.events\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^link\\.events\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.link\\.sell-it-now\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^link\\.sell-it-now\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^partner\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^partner\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.s\\.deals\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^s\\.deals\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.sell-it-now\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^sell-it-now\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.www\\.id\\.ebay\\.com$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^www\\.id\\.ebay\\.com$",
          "file": "^/.*$"
        }
      ]
    }
  }
}
```

```bash
vim target-assets-2.json
```

```json
{
  "target": {
    "scope": {
      "include": [
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.servicesuat\\.dubaiairports\\.ae$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^servicesuat\\.dubaiairports\\.ae$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^servicesuat\\.dubaiairports\\.ae$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^servicesuat\\.dubaiairports\\.ae$",
          "port": "^443$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^servicesuat\\.dubaiairports\\.ae$",
          "port": "^80$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^stg-amin\\.dubaiairports\\.ae$",
          "file": "^/FrontOffice/en/Account/LogOn$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^stg-amin\\.dubaiairports\\.ae$",
          "file": "^/FrontOffice/en/Account/LogOn/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^.+\\.stg-dacargo\\.dubaiairports\\.ae$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^stg-dacargo\\.dubaiairports\\.ae$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^stg-dacargo\\.dubaiairports\\.ae$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^stg-dacargo\\.dubaiairports\\.ae$",
          "port": "^443$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^stg-dacargo\\.dubaiairports\\.ae$",
          "port": "^80$",
          "file": "^/.*$"
        }
      ],
      "exclude": []
    }
  }
}
```

```bash
vim target-assets-3.json
```

```json
{
  "target": {
    "scope": {
      "include": [
        {
          "enabled": true,
          "protocol": "any",
          "host": "^test-tms-revamp\\.pantheonsite\\.io$",
          "file": "^/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^test-tms-revamp\\.pantheonsite\\.io$",
          "file": "^/admin/login$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^test-tms-revamp\\.pantheonsite\\.io$",
          "file": "^/admin/login/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^test-tms-revamp\\.pantheonsite\\.io$",
          "file": "^/user/login$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^test-tms-revamp\\.pantheonsite\\.io$",
          "file": "^/user/login/.*$"
        },
        {
          "enabled": true,
          "protocol": "any",
          "host": "^test-tms-revamp\\.pantheonsite\\.io$",
          "file": "^/$"
        }
      ],
      "exclude": []
    }
  }
}
```

#####  Key Fields Explained:

|Field|Purpose|
|---|---|
|`protocol`|Usually `http` or `https`|
|`host`|Hostname — use `*.domain.com` if `useRegex`|
|`file`|Path filter — regex accepted if `useRegex`|
|`useRegex`|Set `true` to allow regex in host and file|



####  Test Case: Match https://mail.google.com/ and similar

Use:

```json
"host": "^.*\\.google\\.com$",
"useRegex": true
```

This matches:

- `www.google.com`

- `mail.google.com`

- `docs.google.com`


####  How to Import

In Burp Suite:

1. Go to `Project options` → `Import project options`

2. Select your custom JSON config

3. Burp will load the defined scope, match patterns, etc.

###  Header Matching Examples

You can match headers using regex or literal patterns. Useful in advanced scope configurations:

```http
^User-Agent.*$
User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 5_1 like Mac OS X)...

^Host: foo.example.org$
Host: bar.example.org
```

###  Scope Management

You can export and import scope settings via:

```text
Project > Project Options > Load Project Options
```

This allows you to reuse or share consistent scope definitions across multiple projects.


##  Issue Definitions

Burp Suite maintains a built-in set of **Issue Definitions** that categorize and explain vulnerabilities detected during scans.

###  Purpose:

- Define the **name**, **description**, and **severity** of known issues

- Help automate reporting by mapping findings to known categories

- Standardize vulnerability labels across team members


###  Example Categories:

- **SQL Injection**

- **Cross-Site Scripting (XSS)**

- **Insecure Direct Object References (IDOR)**

- **Authentication Bypass**

- **Security Misconfiguration**

- **Information Disclosure**

Each definition includes:

- A **description** of the vulnerability

- **Remediation advice**

- **Severity and confidence levels**

- CWE and OWASP mappings (if available)

## References

- [PortSwigger — Burp Suite documentation: Target](https://portswigger.net/burp/documentation/desktop/tools/target)
- [PortSwigger — Target scope](https://portswigger.net/burp/documentation/desktop/tools/target/scope)
- [PortSwigger — Site map](https://portswigger.net/burp/documentation/desktop/tools/target/site-map)
- [PortSwigger — Burp Suite documentation](https://portswigger.net/burp/documentation)
- [OWASP WSTG — 4.1 Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/)

---

## Related
- [[Burp-Suite]] — overview of the Burp Suite toolset
- [[Proxy]] — traffic that populates the site map
- [[Intruder]] — attack in-scope endpoints
- [[Burp-Suite-Dashboard]] — scope drives dashboard scan tasks
