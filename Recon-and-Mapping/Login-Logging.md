# Login vs  Logging

|Term|Meaning|Example|Usage Context|
|---|---|---|---|
|Login|The act of signing into a system with credentials (username/password).|_"User login was successful."_|Authentication / Access Control|
|Logging|The process of recording system events, actions, errors, or messages.|_"Error logged in /var/log/syslog."_|Monitoring / Debugging / Auditing|

##  Login

- Noun: "Enter your _login_ to access the system."

- Verb (often written as "log in"): "Please _log in_ using your credentials."


Examples:

```bash
ssh user@192.0.2.10
# You are performing a login here
```


##  Logging

- Refers to recording events like user activity, system errors, or debug info.

- Handled by logging frameworks (e.g., syslog, Log4j, Winston, etc.)


Examples:

```python3
import logging
logging.warning("Login failed for user admin")
```

```bash
tail -f /var/log/auth.log
# Viewing login attempts and system logging info
```


##  Quick Tip to Remember

- "Login" = user action to access a system

- "Logging" = system action to _record_ that or any other event

## Related
- [[Authentication-Testing]] — login flows under test
- [[Session-Management/Session-Management|Session Management]] — sessions established at login
- [[Informational-Only-Issues]] — logging gaps often reported here
- [[Web-Application-Penetration-Test]] — category hub
