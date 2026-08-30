# Logger++ Filter

## Basic Operators

| Operator | Meaning                          | Notes                     |
|----------|----------------------------------|---------------------------|
| ==       | Equal                            | Compares two values       |
| !=       | Not Equal                        | Compares two values       |
| <        | Less Than                        | Numeric comparisons only  |
| >        | Greater Than                     | Numeric comparisons only  |
| <=       | Less Than or Equal              | Numeric comparisons only  |
| >=       | Greater Than or Equal           | Numeric comparisons only  |

## Host / Domain Filters

```json
Request.Host == "http://192.0.2.23:3000"
```

```json
Request.Host CONTAINS "192.168."
```

```json
Request.Host MATCHES ".*(internal|dev|staging|local).*"
```


## Search Body for Keywords

```json
Response.Body CONTAINS "admin"
```

```json
Response.Body CONTAINS "db"
```

```json
Response.Body CONTAINS "run"
```

```json
Response.Body CONTAINS "sql"
```

```json
Response.Body CONTAINS "api_key"
```

```json
Response.Body CONTAINS "token"
```

```json
Response.Body CONTAINS "password"
```

```json
Response.Body CONTAINS "secret"
```

```json
Request.Body CONTAINS "item" AND Request.Method == "POST"
```


## File Type Detection via Path

- JavaScript

```json
Request.Path MATCHES ".*(\.js)$"
```

```json
Request.Path MATCHES ".*(\.js)$" AND Response.Body CONTAINS "API_KEY"
```

- JSON

```json
Request.Path MATCHES ".*(\.json)$"
```

- XML

```json
Request.Path MATCHES ".*(\.xml)$"
```

- JS, JSON, XML

```json
Request.Path MATCHES ".*(\.js$|\.json$|\.xml$)"
```

- Additional Static File Filters

```json
Request.Path MATCHES ".*(\.css$|\.png$|\.jpg$|\.jpeg$|\.svg$|\.gif$)"
```


## Response Content Type Filters

- Script / JavaScript

```json
Response.InferredType == "script"
```

- JSON

```json
Response.InferredType == "JSON"
```

- XML

```json
Response.InferredType == "XML"
```

- Combined

```json
Response.InferredType IN ["script", "JSON", "XML"]
```


## Paths / Endpoints

- Basic

```json
Request.Path == "/"
```

```json
Request.Path MATCHES "/.*"
```

- Specific Host + Path

```json
Request.Path == "/socket.io/"
```

```json
Request.Host == "http://192.0.2.23:3000" AND Request.Path == "/socket.io/"
```

```json
Request.Host == "http://192.0.2.23:3000" AND Request.Path != "/socket.io/"
```

- API Versioning

```json
Request.Path MATCHES "/v1/.*"
```

```json
Request.Path MATCHES "/v2/.*"
```

- Exclude Static Files

```json
!(Request.Path MATCHES ".*(\.ico$|\.css$|\.png$|\.jpg$|\.jpeg$|\.js$|\.json$|\.xml$|\.gif$)")
```

- Full URL

```json
Request.URL == "http://192.0.2.21:3000/rest/user/reset-password"
```

```json
Request.URL MATCHES "http://.*(/rest|/api)/.*"
```


## API Endpoint Detection

```json
Request.Path CONTAINS "api"
```

```json
Request.Host CONTAINS "api"
```

```json
Request.Path MATCHES "/api/.*"
```

```json
Request.Path MATCHES "/rest/.*"
```


## GraphQL Endpoints

```json
Request.Path CONTAINS "graphql"
```

```json
Request.Body CONTAINS "query"
```

```json
Request.Body CONTAINS "mutation"
```


## HTTP Methods

- GET

```json
Request.Method == "GET"
```

- POST

```json
Request.Method == "POST"
```

- PUT / PATCH

```json
Request.Method == "PUT"
```

```json
Request.Method == "PATCH"
```

- DELETE

```json
Request.Method == "DELETE"
```

- All Methods

```json
Request.Method IN ["GET", "POST", "PATCH", "PUT", "DELETE"]
```


## GraphQL Operations

- Query operations

```json
!(Request.Body CONTAINS "mutation" OR Request.Body CONTAINS "subscription")
```

- Mutations

```json
Request.Body CONTAINS "mutation"
```


## HTTP Status Filters

- Informational 1xx

```json
Response.Status >= 100 AND Response.Status <= 199
```

- Success 2xx

```json
Response.Status >= 200 AND Response.Status <= 299
```

- Redirect 3xx

```json
Response.Status >= 300 AND Response.Status <= 399
```

- Client Errors 4xx

```json
Response.Status >= 400 AND Response.Status <= 499
```

- Server Errors 5xx

```json
Response.Status >= 500 AND Response.Status <= 599
```


## Parameters in Request

- GET Parameters

```json
Request.HasGetParam == true
```

- POST Parameters

```json
Request.HasPostParam == true
```


## XSS Reflection Detection

```json
Response.Reflections > 0
```


## API Key or Credentials Exposure

```json
Response.Body CONTAINS "apiKey"
```

```json
Response.Body CONTAINS "api_key"
```

```json
Response.Body CONTAINS "apikey="
```

```json
Response.Body CONTAINS "secret"
```

```json
Response.Body CONTAINS "password"
```


## CSRF Missing (POST requests)

```json
Request.Method == "POST" AND !(Request.Body CONTAINS "csrf")
```


## SSRF Indicators

```json
Request.Query MATCHES ".*(http%3A%2F%2F|https%3A%2F%2F).*"
```

```json
Request.Body MATCHES ".*(http%3A%2F%2F|https%3A%2F%2F).*"
```


## Open Redirect Detection

```json
(Request.Query MATCHES URL_REGEX OR Request.Body MATCHES URL_REGEX)
AND Response.Status IN [301,302]
```

> Where `URL_REGEX` is:

```json
.*(http%3A%2F%2F|https%3A%2F%2F)?(www.)?[a-z0-9]+([\-\.][a-z0-9]+)*\.[a-z]{2,5}.*
```

## Token-Based Authentication Detection

```json
Request.Headers CONTAINS "Authorization"
```

```json
Request.Headers CONTAINS "Bearer "
```


## Negation Examples

```json
!(Request.Path MATCHES ".*(\.css|\.js|\.png|\.jpg|\.jpeg)$")
```

```json
!(Response.Status >= 200 AND Response.Status <= 299)
```

```json
!(Request.Headers CONTAINS "Authorization")
```


## Sensitive Data Categories

- GitHub Keys

```json
Response.Body CONTAINS "github_token"
```

```json
Response.Body CONTAINS "git_token"
```

```json
Response.Body CONTAINS "github_client_secret"
```

- AWS Keys

```json
Response.Body CONTAINS "AWS_SECRET_ACCESS_KEY"
```

```json
Response.Body CONTAINS "AWS_ACCESS_KEY_ID"
```

```json
Response.Body CONTAINS "aws_secret"
```

- Database Credentials

```json
Response.Body CONTAINS "dbpass"
```

```json
Response.Body CONTAINS "db_password"
```

```json
Response.Body CONTAINS "dbuser"
```

```json
Response.Body CONTAINS "database"
```

```json
Response.Body CONTAINS "mysql"
```

- Firebase Keys

```json
Response.Body CONTAINS "firebase_token"
```

```json
Response.Body CONTAINS "firebase_key"
```

- OAuth

```json
Response.Body CONTAINS "auth_token"
```

```json
Response.Body CONTAINS "oauth"
```

```json
Response.Body CONTAINS "authorization"
```

- Microsoft

```json
Response.Body CONTAINS "microsoft_client_"
```

```json
Response.Body CONTAINS "microsoft_secret_key"
```

- Personal / Financial Data

```json
Response.Body CONTAINS "card_number"
```

```json
Response.Body CONTAINS "bank_account"
```

```json
Response.Body CONTAINS "ssn"
```

```json
Response.Body CONTAINS "PII"
```

- System / Internal

```json
Response.Body CONTAINS "private"
```

```json
Response.Body CONTAINS "internal"
```

```json
Response.Body CONTAINS "master_key"
```

```json
Response.Body CONTAINS "privkey"
```


## Additional Useful Filters

- Detect Debug/Dev Endpoints

```json
Request.Path CONTAINS "debug"`
```

```json
Request.Path CONTAINS "dev"
```

```json
Response.Body CONTAINS "stacktrace"
```

- Detect Backup Files

```json
Request.Path MATCHES ".*(\.bak|\.backup|\.old|\.orig|~)$"
```

- Detect Exposed Source Code

```json
Response.Body CONTAINS "<?php"
```

```json
Response.Body CONTAINS "using System"
```

```json
Response.Body CONTAINS "import "
```

- Detect Unauthenticated Admin Panels

```json
Request.Path MATCHES "/admin.*"
```

```json
Response.Body CONTAINS "Admin Panel"
```

## References

- [Logger++ — project repository (Corey Arthur / NCC Group)](https://github.com/nccgroup/LoggerPlusPlus)
- [PortSwigger — BApp Store: Logger++](https://portswigger.net/bappstore/470b7057b86f41c396a97903377f3d81)
- [PortSwigger — Burp Suite documentation](https://portswigger.net/burp/documentation)
- [jq — command-line JSON processor](https://jqlang.github.io/jq/manual/)

---

## Related
- [[Burp-Suite-Extensions]] — Logger++ installs from the BApp Store
- [[Logger++-Filter-with-jq-(JSON)]] — filter Logger++ JSON exports with jq
- [[Logger++-Filter-with-Python]] — process Logger++ data programmatically
- [[Proxy]] — Logger++ records the same HTTP/S traffic
