# Flashcards — Injection

Recall drills for every injection family in this course — SQL injection (union, blind, error-based, out-of-band), OS command injection, code and template injection, and the NoSQL, LDAP and XPath variants — as single-line cards for the Obsidian spaced-repetition plugin.

Cards marked as DVWA facts come from the live DVWA v1.10 run captured in [[Practical-Labs/Lab-DVWA-SQL-Injection|Lab: DVWA SQL Injection]] and [[Practical-Labs/Lab-DVWA-Command-Injection|Lab: DVWA Command Injection]].

## SQL injection fundamentals

What structural property makes a query injectable?::User input is concatenated into the query text, so it can change the query's structure and not merely its data.
Which single defence actually removes SQL injection?::Parameterised queries (prepared statements), because the query structure is fixed and compiled before user data is bound as a value.
Why is escaping quotes an incomplete defence?::It does nothing in numeric contexts, in identifiers such as table and column names, or in an ORDER BY clause, where the input was never quoted to begin with.
What does an unexpected error or changed response after submitting a single apostrophe indicate?::The input is reaching the SQL parser unescaped, so the parameter is a candidate for injection.
How do you determine the column count of the original query?::Increment `ORDER BY n` until the query errors, or add columns to `UNION SELECT NULL,NULL,...` until it succeeds.
Why probe UNION columns with NULL rather than a literal?::NULL is compatible with every data type, so it will not throw a type-mismatch error while you locate the column that accepts strings.
Which DBMS requires every SELECT to have a FROM clause, and what is the workaround?::Oracle — select from the built-in `dual` table, for example `SELECT NULL FROM dual`.
Where does a MySQL, MSSQL or PostgreSQL injection enumerate tables and columns?::`information_schema.tables` and `information_schema.columns`.
Where does an Oracle injection enumerate tables and columns?::`all_tables` and `all_tab_columns`.
Which version expression belongs to which DBMS — MySQL, MSSQL, PostgreSQL, Oracle?::MySQL and MSSQL use `@@version`, PostgreSQL uses `version()`, Oracle selects `banner` from `v$version`.
Why does a trailing space matter after a `--` comment in MySQL?::MySQL only treats `--` as a comment when followed by whitespace or a control character, so `-- ` or `#` is used instead.
What does a second-order SQL injection mean?::The payload is stored safely on one request and then concatenated into a query by a different, later code path that trusts stored data.

## DVWA — verified injection facts

DVWA fact — what does `1' UNION SELECT user, password FROM users#` return at Security Low?::Six rows of first name and surname pairs, where the injected rows carry each DVWA username and its password hash in place of the surname.
DVWA fact — why does a two-column UNION work on that page?::The original query selects exactly two columns, `first_name` and `last_name`, so the UNION must supply two as well.
DVWA fact — which five DVWA usernames does the users table return?::admin, gordonb, 1337, pablo, and smithy.
DVWA fact — what plaintext is `5f4dcc3b5aa765d61d8327deb882cf99`?::`password` — the unsalted MD5 shared by DVWA's admin and smithy accounts.
DVWA fact — what plaintext is `e99a18c428cb38d5f260853678922e03`?::`abc123` — DVWA user gordonb's password.
Why are DVWA's stored hashes cracked instantly?::They are unsalted MD5, which is fast to compute and already present in every rainbow table, so no brute force is needed.
What is the correct storage fix that DVWA's users table illustrates by omission?::A slow, salted password hash such as bcrypt, scrypt, or Argon2id, never a raw general-purpose digest.

## Blind, error-based and out-of-band SQL injection

Define boolean-based blind SQL injection.::No query data is returned, but the response differs measurably between an injected TRUE and FALSE condition, so data is extracted one bit at a time.
Define time-based blind SQL injection.::The response is identical either way, so a conditional delay is injected and the extracted bit is read from the response time.
Which delay primitive belongs to MySQL, PostgreSQL, MSSQL, and Oracle?::MySQL `SLEEP(5)`, PostgreSQL `pg_sleep(5)`, MSSQL `WAITFOR DELAY '0:0:5'`, Oracle `dbms_pipe.receive_message(('a'),5)`.
Define error-based SQL injection.::The DBMS is coerced into placing query results inside an error message that the application then displays.
Why is time-based extraction the slowest technique?::Every extracted character costs at least the injected delay, so a long value can take thousands of sequential requests.
When is out-of-band (OAST) the only viable technique?::When the injection is fully blind, executes asynchronously, or runs in a background job whose response you never see.
What does an out-of-band SQL injection payload actually do?::Triggers a DNS or HTTP lookup from the database host to a domain you control, encoding the stolen data in the subdomain label.
Which SQL-injection tooling is available on this course's authoring host, and which is not?::sqlmap 1.10.6 is installed; Burp Suite is not, so the labs use manual payloads with curl and cite Burp Collaborator as a documented commercial out-of-band service rather than demonstrating it.

## OS command injection

Define OS command injection.::User input reaches a shell invocation, so shell metacharacters cause additional operating-system commands to run alongside the intended one.
DVWA fact — what does `ip=127.0.0.1; id; uname -a` produce on DVWA's exec page?::The ping output completes first, then `uid=33(www-data) gid=33(www-data) groups=33(www-data)` and the `uname -a` banner — the separator appends commands rather than replacing them.
DVWA fact — which OS account runs the injected commands?::`www-data`, uid 33 — the web server account, not root, so escalation is a separate step.
Name the common command separators.::A semicolon, `&&`, `||`, a single `&`, a newline, and command substitution with backticks or `$( )`.
How do you detect blind command injection with no output?::Inject a timing delay such as `sleep 10`, force an out-of-band DNS lookup, or redirect the command output into a file inside the web root and then request it.
What is the correct fix for command injection?::Do not invoke a shell at all — call the binary with an argument array through an exec-style API, and strictly allow-list the value if a shell is unavoidable.
Why is escaping a shell argument not sufficient on its own?::It protects the argument's contents but not its position — a value beginning with a hyphen can still be parsed as a command-line flag and change the program's behaviour.

## Code, template and expression injection

How does code injection differ from command injection?::Code injection executes inside the application's own interpreter, typically through an eval-style construct; command injection spawns a separate operating-system process.
Define server-side template injection.::User input is concatenated into a template that the server then compiles, so template syntax is evaluated server-side rather than treated as text.
Which probe distinguishes SSTI from XSS?::Submit an arithmetic expression in template syntax such as a doubled-brace `7*7`; if the response contains 49 the template evaluated it server-side, whereas literal braces plus executing script indicate XSS.
Why is the polyglot `${{<%[%'"}}%\` used against templates?::It is deliberately invalid in every engine, so each template engine fails with a distinctive error that fingerprints it.
What is the general Jinja2 path from SSTI to command execution?::Walk Python's object graph from a string literal through `__class__` and `__mro__` to a subclass that exposes `os` or `subprocess`, then call it.
What is the correct fix for SSTI?::Never build a template from user input — pass user data in as a template variable, and prefer a logic-less engine where the syntax cannot reach the runtime.

## NoSQL, LDAP and XPath injection

What is MongoDB operator injection?::A JSON body lets the attacker substitute a query operator for an expected string, so a password field sent as a not-equal-null operator matches any stored password.
Which MongoDB clause allows server-side JavaScript evaluation?::`$where`, which evaluates a JavaScript expression against each document.
How does LDAP injection subvert a filter?::Injected parentheses and a wildcard rewrite a conjunctive filter into an always-true expression, so the password half of the filter is never evaluated.
What does injecting a tautology into an XPath predicate achieve?::The predicate matches every node, returning the whole node set rather than the single record the query intended.
Why can XPath injection be worse than SQL injection?::XPath has no privilege model or row-level access control, so controlling the expression exposes the entire document.
What is the shared defence across NoSQL, LDAP and XPath injection?::Bind user data as typed parameters, validate against a strict schema, and reject a structured object where a scalar string was expected.
