# Proxy

The **Proxy** tab in Burp Suite enables you to **intercept, modify, and inspect** HTTP/S traffic in real time. It is one of the most heavily used features during manual testing, as it displays **live requests**, **responses**, and **WebSocket** communications (in the **Professional** version).


##  Intercept

This is the **default landing tab** of the Proxy section. It allows real-time interception and manipulation of HTTP requests.

### Key Features:

- **Intercept On/Off**

    - When enabled, Burp intercepts **all HTTP requests**, even those **not in scope**.

    - You can choose to **edit**, **forward**, or **drop** intercepted requests.

- **Action**

    - Perform specific actions on the intercepted request, such as:

        - Send to Repeater

        - Send to Intruder

        - Change request method

        - Match and replace rules

- **Open Browser**

    - Launches Burp's built-in **Chromium browser** with the proxy automatically configured.

    -  **Note:** This browser does **not remember extensions**, **logins**, or **stored passwords**—suitable for temporary testing only.



##  HTTP History

This tab keeps a full record of all HTTP requests and responses passed through the proxy.

### Features:

- View detailed **request/response pairs**

- Examine headers, parameters, and body content

- Re-send requests to tools like Repeater or Scanner

- **Filter** by:

    - Method (GET, POST, etc.)

    - Status code

    - MIME type

    - Tool origin (e.g., Proxy, Scanner)


##  Proxy Options

Configure detailed behavior for the proxy engine, including:

- **Intercept rules**

- **Match and Replace** rules

- **Invisible proxying** (for non-browser clients)

- **SSL/TLS settings**

- **WebSocket interception and logging** (Pro only)

## Related
- [[Burp-Suite]] — overview of the Burp Suite toolset
- [[Target-Tab-in-Burp-Suite]] — proxied traffic builds the site map
- [[Intruder]] — forward intercepted requests for fuzzing
- [[Settings]] — proxy listeners and interception rules
