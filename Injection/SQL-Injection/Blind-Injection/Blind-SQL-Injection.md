# Blind SQL Injection

Blind SQL Injection is a type of SQL Injection attack where the attacker cannot directly see the results of the database query or error messages. Instead, the attacker asks the database true or false questions through crafted SQL queries and infers data based on the application's response or behavior.

## Types

- There are two main types of Blind SQL Injection:

### Boolean-Based Blind SQL Injection

- The attacker injects SQL queries conditional on true or false expressions.

- Differences in the application's response content or behavior reveal information.

- Example:

  - `http://example.com/item?id=34 AND 1=1` (true condition, normal response)
  
  - `http://example.com/item?id=34 AND 1=2` (false condition, different or empty response)

### Time-Based Blind SQL Injection

- The attacker uses SQL functions to delay the database response if a condition is true.

- By measuring response times, the attacker determines the truth value.

- Common delay functions by database type:

  - MySQL: `SLEEP(5)`
  
  - PostgreSQL: `pg_sleep(5)`

  - SQL Server: `WAITFOR DELAY '0:0:5'`

- Example payload:

```sql
IF(condition, SLEEP(5), SLEEP(0))
```

## How It Works

Since the attacker cannot view direct query results or error messages, they rely on indirect clues such as:

- Changes in web page content

- Differences in HTTP responses

- Time delays in responses

> The attacker sends multiple queries that iteratively infer the value of data, such as characters in a password, through a series of true/false or time-based tests.

## Exploitation Steps

1. Identify a vulnerable input parameter.

2. Send boolean-based payloads to see if the response changes based on logic.

3. Use time delays if responses are uniform but database processes the query.

4. Extract data one character or bit at a time using crafted SQL queries.

## Detection

Blind SQL Injection is detected far more reliably at the database and application layer than in the web access log: the payload is usually URL- or cookie-encoded, and the HTTP response is designed to look ordinary. The two variants differ sharply in how visible they are.

### Time-Based — a Very Distinctive Signature

- **Latency clustering at a round number.** Repeated, near-identical requests to one endpoint whose response times cluster tightly around a fixed value — 5.0 s, 10.0 s — with almost no variance. A genuinely overloaded endpoint produces a long, ragged tail; an injected `SLEEP(5)` produces a needle in the latency histogram at exactly the delay the attacker chose.

- **Bimodal latency on a single route.** The same URL, same status code and same content length, alternating between "instant" and "exactly the delay" as the attacker walks true and false branches. Plotting response time per request for one client makes this unmistakable.

- **Volume that rises with total time-in-request.** Extracting even a short string costs hundreds to thousands of requests, so request count and cumulative request duration for that route climb together — often enough to look like a partial outage on the same worker pool.

- **Concurrency starvation.** Each delayed request holds a worker and a database connection for the full sleep. Saturated connection pools or thread pools with a low request rate are a strong secondary indicator.

### Boolean-Based — no Comparable Signature

Boolean blind produces fast `200` responses that differ only in body content. In a standard access log it is close to indistinguishable from normal browsing. The realistic signals are indirect:

- **Content-length oscillation**: one URL, one status code, two content lengths alternating across hundreds of requests from a single client or session.

- **Parameter-value churn**: one parameter cycling through hundreds of distinct values in minutes, with the rest of the request unchanged and no corresponding navigation (no referer chain, no static-asset fetches between hits).

- **Session behaviour**: a session that only ever touches one endpoint, at machine-regular intervals, never loading CSS, images or any other route.

### Signals Common to Both

- **Database telemetry beats web telemetry.** Statement logging or a statement-digest view (for example PostgreSQL's `pg_stat_statements`) exposes the flood of *structurally identical* queries with one changing literal that inference attacks necessarily generate — the shape survives whatever encoding got the payload past the WAF.

- **Functions the application never calls.** `SLEEP`, `BENCHMARK`, `pg_sleep`, `WAITFOR DELAY`, and character-extraction primitives such as `SUBSTRING`/`SUBSTR`, `ASCII`, `MID` applied to credential or session columns. Build the allow-list from your own ORM's emitted SQL; anything outside it is worth an alert.

- **Caught-exception clusters.** Even blind exploitation produces syntax errors while the attacker fingerprints the backend. A sudden run of database exceptions on one route — swallowed into a generic error page and invisible to users — is often the earliest indicator available.

- **The parameterization invariant.** If the application uses prepared statements everywhere, any statement arriving at the database whose *text* contains a user-controlled literal is by definition a bug. Alerting on that structural property is far more durable than matching payload signatures.

### False-Positive Shape

- Report generators, exports, ETL and cron jobs legitimately produce slow, repetitive, near-identical queries — scope rules to user-facing routes and authenticated end-user sessions.

- A truly slow endpoint under load gives a **broad** latency spread; key time-based rules on low variance around a round number, not on slowness alone.

- Content-length oscillation is completely normal on paginated, personalised or A/B-tested pages, which is why the boolean case needs corroborating volume and session evidence before it is worth paging on.

## Prevention

- Use parameterized queries or prepared statements.

- Employ robust input validation and sanitization.

- Disable detailed error messages to users.

- Use Web Application Firewalls (WAF) and regular vulnerability scanning.

- Employ least privilege principles on database access accounts.

## References

- OWASP: Blind SQL Injection [https://owasp.org/www-community/attacks/Blind_SQL_Injection]

- PortSwigger Web Security Academy: Blind SQL Injection [https://portswigger.net/web-security/sql-injection/blind]

- Acunetix: What Are Blind SQL Injections [https://www.acunetix.com/websitesecurity/blind-sql-injection/]

## Related
- [[Boolean-based-Blind-SQL-Injection]] — boolean inference variant
- [[Time-based-Blind-SQL-Injection]] — timing inference variant
- [[SQL-Commands-Used-in-Blind-SQL-Injection]] — supporting SQL commands
- [[Types-of--SQL-Injections(SQLi)]] — where blind fits among types
- [[Sqlmap]] — automates blind extraction
- [[Ghauri]] — alternative blind exploitation tool
