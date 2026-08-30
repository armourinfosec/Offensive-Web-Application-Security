# Unvalidated Redirects

## unvalidated-redirects.php

```bash
vim unvalidated-redirects.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output an HTML paragraph containing a hyperlink to redirect.php with a URL parameter pointing to Armour Infosec website
echo '<p> Please Visit <a href="redirect.php?url=https://www.armourinfosec.com"> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect.php
```

```php
<?php
// Redirect the user to the URL specified in the "url" query parameter without validation (vulnerable to open redirect attacks)
header('Location: '.$_GET["url"]);
// Stop executing the script after sending the redirect header
die();
?>
```

## unvalidated-redirects-2.php

```bash
vim unvalidated-redirects-2.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output an HTML paragraph containing a hyperlink to redirect-2.php
// The URL parameter is URL-encoded for safe inclusion in the link
echo '<p> Please Visit <a href="redirect-2.php?url=https%3A%2F%2Fwww.armourinfosec.com%2F"> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect-2.php
```

```php
<?php
// Perform an HTTP redirect to the URL specified in the "url" query parameter after decoding it from URL encoding
// NOTE: This is still vulnerable to open redirect attacks because there is no validation of the URL
header('Location: '.urldecode($_GET["url"]));
// Terminate script execution after redirect
die();
?>
```


## unvalidated-redirects-3.php

```bash
vim unvalidated-redirects-3.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output an HTML paragraph containing a hyperlink to redirect-3.php
// The URL parameter is base64-encoded ("aHR0cHM6Ly93d3cuYXJtb3VyaW5mb3NlYy5jb20=" is base64 for "https://www.armourinfosec.com")
// This encoding is used for obscuring the URL in the query string
echo '<p> Please Visit <a href="redirect-3.php?url=aHR0cHM6Ly93d3cuYXJtb3VyaW5mb3NlYy5jb20="> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect-3.php
```

```php
<?php
// Redirect the user to the URL after first URL-decoding and then base64-decoding the "url" query parameter
// This is still vulnerable to open redirect attacks because there is no validation of the decoded URL
header('Location: '.base64_decode(urldecode($_GET["url"])));
// Terminate the script after redirecting
die();
?>
```


## unvalidated-redirects-4.php

```bash
vim unvalidated-redirects-4.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output an HTML paragraph with a link to redirect-4.php
// The "url" parameter contains the redirect destination (plain text, not encoded)
// The "hash" parameter contains the MD5 hash of the "url" parameter
echo '<p> Please Visit <a href="redirect-4.php?url=https://www.armourinfosec.com&hash=5089e40f00d4e2dbefeaf5eb2b8d6768"> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect-4.php
```

```php
<?php

// Retrieve and URL-decode the "url" and "hash" parameters from the query string
$url = urldecode($_GET["url"]);
$hash = urldecode($_GET["hash"]);

// Check if the provided hash matches the MD5 hash of the URL parameter
if ($hash == hash("md5", $url)) {

    // If valid, redirect to the URL provided in the "url" parameter (no further validation)
    header('Location: '.$_GET["url"]);
    die();

} else {

    // If the hash does not match, deny the redirect and output an error message
    echo "Invalid Redirect URL";
    die();
}

?>
```

```bash
echo -n 'https://www.google.com' | md5sum
```

## unvalidated-redirects-5.php

```bash
vim unvalidated-redirects-5.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output an HTML paragraph with a link to redirect-5.php
// The "url" parameter contains the redirect destination URL (not encoded)
// The "hash" parameter contains the MD5 hash of the URL concatenated with a salt string "qazwsxedc"
echo '<p> Please Visit <a href="redirect-5.php?url=https://www.armourinfosec.com&hash=c1c099956e5eae1df25b93cd3d6857d1"> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect-5.php
```

```php
<?php

// URL-decode the "url" and "hash" parameters from the query string
$url = urldecode($_GET["url"]);
$hash = urldecode($_GET["hash"]);

// Append a secret salt string to the URL before hashing
$url1 = $url."qazwsxedc";

// Compare the provided hash with the MD5 hash of the salted URL string
if ($hash == hash("md5", $url1)) {
    // If hashes match, perform the redirect to the original URL
    header('Location: '.$_GET["url"]);
    die();

} else {
    // If hashes do not match, reject and output error message
    echo "Invalid Redirect URL";
    die();
}

?>
```


### Key Points:

- The code improves security slightly by adding a salt ("qazwsxedc") before hashing, which makes it harder for attackers to forge valid hashes without knowing the salt.

- This prevents trivial hash forgery compared to the earlier version.

- Still, this does **not fully prevent open redirect vulnerabilities** because:
    - The URL itself is not validated against a whitelist or trusted domains.
    - If the salt leaks or can be guessed, an attacker can again create valid redirect hashes.

- Best practice remains to validate redirect URLs by strict allow-listing rather than relying solely on hash checks.

## unvalidated-redirects-6.php

```bash
vim unvalidated-redirects-6.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output an HTML paragraph with a link to redirect-6.php
// The "url" parameter contains the redirect destination URL (not encoded)
// The "hash" parameter contains the MD5 hash of the MD5 hash of the URL (double MD5 hashing)
echo '<p> Please Visit <a href="redirect-6.php?url=https://www.armourinfosec.com&hash=ab8685b18d233b771e7c7167a3d2d329"> Armour Infosec </a> </p>';
?>

</body>
</html>
```


```bash
vim redirect-6.php
```

```php
<?php

// URL-decode the "url" and "hash" parameters from the query string
$url = urldecode($_GET["url"]);
$hash = urldecode($_GET["hash"]);

// Compare the provided hash with the MD5 hash of the MD5 hash of the URL (double hashing)
if ($hash == hash("md5", hash("md5", $url))) {
    // If hashes match, perform the redirect to the original URL
    header('Location: '.$_GET["url"]);
    die();

} else {
    // If hashes do not match, reject and output error message
    echo "Invalid Redirect URL";
    die();
}

?>
```


### Key Points:

- This code uses double MD5 hashing for the URL parameter to verify the hash.

- Double hashing increases complexity slightly but does not fundamentally improve security against open redirect attacks.

- The actual redirect URL is **still not validated** against any trusted allow-list or domain restrictions.

- Attackers who know the hashing method can compute double MD5 hashes for arbitrary URLs and bypass this check.

- For true security, the application should validate redirect targets against a whitelist of allowed URLs or domains rather than relying on hash integrity checks alone.

## unvalidated-redirects-7.php

```bash
vim unvalidated-redirects-7.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output a paragraph with a link to redirect-7.php
// The "url" parameter points to a URL on armourinfosec.com domain
echo '<p> Please Visit <a href="redirect-7.php?url=https://www.armourinfosec.com"> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect-7.php
```

```php
<?php

// URL-decode the "url" parameter from query string
$url = urldecode($_GET["url"]);

// Check if the URL contains the string ".armourinfosec.com" using regex pattern
// This is an attempt to validate that the redirect is only to armourinfosec.com or its subdomains
if (preg_match('/.armourinfosec.com/', $url)) {
    // If matched, perform safe redirect to the provided URL
    header('Location: '.$_GET["url"]);
    die();
} else {
    // If not matched, reject the redirect and show error message
    echo "Invalid Redirect URL";
    die();
}

?>
```

```url
http://192.0.2.31/web-pentest/redirect-7.php?url=https://www.armourinfosec.com@google.com
```

### Key Points:

- The validation relies on a regex check to ensure the URL contains the domain `armourinfosec.com`.
- This restricts redirection only to URLs within `armourinfosec.com` or any subdomain like `sub.armourinfosec.com`.
- This is a significant improvement over prior examples with no validation as it enforces domain allow-listing.
- However, the regex `/.armourinfosec.com/` should be carefully chosen:
    - It will match any string containing any character followed by `armourinfosec.com`.
    - For better precision, consider anchoring the pattern and escaping the dot:

```php
'/^https?:\/\/([a-z0-9.-]+\.)?armourinfosec\.com/i'
```

- Proper URL parsing (e.g., with `parse_url`) and stricter domain checks help avoid bypasses.
- This approach effectively mitigates open redirect vulnerabilities by validating redirect destinations before redirecting users.

## unvalidated-redirects-8.php

```bash
vim unvalidated-redirects-8.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output a paragraph with a hyperlink to the redirect-8.php script
// The URL parameter points to an armourinfosec.com subdirectory
echo '<p> Please Visit <a href="redirect-8.php?url=https://www.armourinfosec.com/category/ethical-hacking/"> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect-8.php
```

```php
<?php

// Decode the URL parameter from the query string
$url = urldecode($_GET["url"]);

// Use a regex to check if the URL starts with "https://www.armourinfosec.com"
if (preg_match('/^https:\/\/www.armourinfosec.com/', $url)) {
    // If it matches, redirect to the given URL
    header('Location: '.$_GET["url"]);
    die();
} else {
    // If it doesn't match, output an error message
    echo "Invalid Redirect URL";
    die();
}

?>
```

```url
http://192.0.2.31/web-pentest/redirect-8.php?url=https://www.armourinfosec.com@google.com
```

```url
http://192.0.2.31/web-pentest/redirect-8.php?url=https://www.armourinfosec.com.google.com
```

## unvalidated-redirects-9.php

```bash
vim unvalidated-redirects-9.php
```

```php
<!DOCTYPE html>
<html>
<head>
<title>Unvalidated Redirects and Forwards</title>
</head>
<body>

<?php
// Output a paragraph with a hyperlink to the redirect-9.php script
// The URL parameter links to the ethical hacking category on Armour Infosec
echo '<p> Please Visit <a href="redirect-9.php?url=https://www.armourinfosec.com/category/ethical-hacking/"> Armour Infosec </a> </p>';
?>

</body>
</html>
```

```bash
vim redirect-9.php
```

```php
<?php

// Decode the URL parameter from the query string
$url = urldecode($_GET["url"]);

// Use a regex to check if the URL starts with "https://www.armourinfosec.com"
// Also ensure there is no "@" symbol in the URL to prevent user-info domain tricks
if (preg_match('/^https:\/\/www.armourinfosec.com/', $url) && !preg_match('/\@/', $url)) {
    // If both conditions are true, perform the redirect
    header('Location: '.$_GET["url"]);
    die();
} else {
    // If validation fails, output an error message
    echo "Invalid Redirect URL";
    die();
}

?>
```

```url
http://192.0.2.31/web-pentest/redirect-8.php?url=https://www.armourinfosec.com.google.com
```

## References

- [PortSwigger Web Security Academy — DOM-based open redirection](https://portswigger.net/web-security/dom-based/open-redirection)
- [OWASP — Unvalidated Redirects and Forwards Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)
- [OWASP WSTG — 4.11.4 Testing for Client-side URL Redirect (WSTG-CLNT-04)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect)
- [CWE-601 — URL Redirection to Untrusted Site ('Open Redirect')](https://cwe.mitre.org/data/definitions/601.html)
- [RFC 3986 — URI Generic Syntax](https://www.rfc-editor.org/rfc/rfc3986.html)
- [WHATWG — URL Living Standard](https://url.spec.whatwg.org/)
- [RFC 6749 §10.15 — OAuth 2.0 open redirect considerations](https://www.rfc-editor.org/rfc/rfc6749#section-10.15)

---

## Related
- [[Unvalidated-Redirects-and-Forwards]] — concept and remediation overview
- [[Open-Redirect-Payload]] — payloads for bypassing redirect filters
- [[Server-Side-Request-Forgery]] — redirects chained into SSRF filter bypass
