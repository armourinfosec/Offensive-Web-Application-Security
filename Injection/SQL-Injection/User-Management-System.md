# User Management System

A small, deliberately vulnerable PHP + MySQL application — register, login, profile, update, logout — built to give the SQL injection module a realistic multi-page target instead of a single `?id=` parameter.

> [!warning] Intentionally vulnerable — isolated lab only
> Every query in this application concatenates user input directly into SQL. Deploy it only on a lab host with no route to anything you care about, never on an internet-facing server, and never alongside real data. Attacking it is practice; attacking anything you do not own is a crime.

---

## Overview

The application is deliberately built the way a rushed junior developer would build it: `password_hash()` is used correctly for passwords, so authentication *looks* modern, while every SQL statement is assembled by string concatenation. That combination is the point — it shows that getting one control right does nothing for a different class of flaw, and it produces a target where the login bypass has to come from the SQL layer rather than from weak hashing.

Five pages, one shared connection file:

| File | Role | Injection sinks |
| --- | --- | --- |
| `connection.php` | Shared `mysqli` connection | — (credentials in source) |
| `register.php` | Create an account | `INSERT` — `username`, `email` |
| `login.php` | Authenticate | `SELECT` — `username` (authentication bypass) |
| `protected_page.php` | Session-gated page + admin-style user update | `UPDATE` — `id`, `username`, `email` |
| `profile.php` | Self-service profile update | `SELECT` and `UPDATE` — `username`, `email` |
| `logout.php` | Destroy the session | — |

It pairs with [[Sql-Injection(sqli)-Lab-setup]], which builds a simpler single-table target; use this one when you want to practise against a flow with authentication, sessions and state-changing writes.

---

## Prerequisites

A LAMP-style lab host with Apache, PHP and MySQL/MariaDB running, and the files placed in the web root (for example `/var/www/html/ums/`). Confirm the pieces are present before starting:

```bash
php -v
mysql --version
systemctl status apache2 --no-pager
```

Decide up front whether you want error-based or blind conditions — see [[Disable-PHP-Error-Display]]. Leave `display_errors = On` for the first pass so you can see what your payloads break, then switch it off and repeat everything blind.

---

## Database setup

- Log in to MySQL:

```bash
mysql -u root -p
```

- Create the database:

```sql
create database ums_db;
```

- Use the database:

```sql
use ums_db;
```

- Create the users table:

```sql
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    enable TINYINT(1) NOT NULL DEFAULT 1
);
```

The `enable` column matters for the login bypass exercise: `login.php` filters on `enable=1`, so a disabled account is a target you can only reach by breaking out of the query.

---

## connection.php

```bash
vim connection.php
```

```php
<?php  
  
$host = "localhost";  
$user = "root";  
$password = "root";  
$dbname = "ums_db";  
  
$connection = mysqli_connect($host, $user, $password, $dbname);  
  
if (!$connection) {  
    die("Connection failed: " . mysqli_connect_error());  
}  
  
?>
```

> [!note] Two lab flaws in nine lines
> The application connects as `root` — so any successful injection inherits full DBMS privileges, including `FILE` where enabled — and the credentials sit in plaintext in a file under the web root. Both are realistic findings; both make the lab more instructive.

---

## register.php

```bash
vim register.php
```

```php
<?php
include("connection.php");

// Registration (Add) user
if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['action']) && $_POST['action'] == 'register') {
    $username = $_POST['username'];
    $email = $_POST['email'];
    $password = $_POST['password'];
    $hashed_password = password_hash($password, PASSWORD_DEFAULT);

    $query = "INSERT INTO users (username, email, password) VALUES ('$username', '$email', '$hashed_password')";

    if (mysqli_query($connection, $query)) {
        echo '<font color="#0000ff">Registration successful! You can now <a href="login.php">login</a>.</font>';
    } else {
        echo '<font color="#ff0000">Error: ' . mysqli_error($connection) . '</font>';
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>User Management</title>
</head>
<body>
    <div style="margin-top:70px; font-size:23px; text-align:center">
        <h1>User Registration</h1>
        <form action="<?php echo $_SERVER['PHP_SELF']; ?>" method="POST">
            <input type="hidden" name="action" value="register" />
            Username: <input type="text" name="username" required /><br />
            Email: <input type="email" name="email" required /><br />
            Password: <input type="password" name="password" required /><br />
            <input type="submit" value="Register" />
        </form>
    </div>
</body>
</html>
```

The `mysqli_error()` call in the `else` branch is the error-based oracle: with `display_errors = On` it prints the DBMS error straight into the response. This is also the page that enables [[Second-Order-SQL-Injection]] — the username you register is stored raw and later concatenated into the `SELECT` in `profile.php`.

---

## login.php

```bash
vim login.php
```

```php
<?php
include("connection.php");
session_start();

// Login user
if ($_SERVER['REQUEST_METHOD'] == 'POST' && !isset($_POST['action'])) {
    // Assuming no action field means login form submit
    $username = $_POST['username'];
    $password = $_POST['password'];

    $login_query = "SELECT * FROM users WHERE username='$username' AND enable=1 LIMIT 1";
    $result = mysqli_query($connection, $login_query);

    if ($result && mysqli_num_rows($result) == 1) {
        $user = mysqli_fetch_assoc($result);
        if (password_verify($password, $user['password'])) {
            $_SESSION['username'] = $user['username'];
            header("Location: protected_page.php");
            exit();
        } else {
            echo '<font color="#ff0000">Invalid password.</font>';
        }
    } else {
        echo '<font color="#ff0000">Invalid username.</font>';
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>User Management System</title>
</head>
<body>
    <div style="margin-top:70px; font-size:23px; text-align:center">

        <h1>User Login</h1>
        <form action="<?php echo $_SERVER['PHP_SELF']; ?>" method="POST">
            Username: <input type="text" name="username" required /><br />
            Password: <input type="password" name="password" required /><br />
            <input type="submit" name="login" value="Login" />
        </form>

    </div>
</body>
</html>
```

This page is the centrepiece of the lab and it is more interesting than the classic `' OR '1'='1` target, because the password is checked with `password_verify()` against the hash the query returned. Injecting into `$username` does **not** hand you a session on its own — you also have to control which hash comes back. Work out why, and the exercise has done its job. Distinct sub-goals worth attempting:

- Return a row for a `username` that does not exist.
- Reach the account whose `enable` column is `0`, which the `AND enable=1` clause is meant to block.
- Make `mysqli_num_rows()` return exactly `1` when the injection would naturally return many rows.
- Use the two distinct error strings — `Invalid username.` versus `Invalid password.` — as a boolean oracle for [[Boolean-based-Blind-SQL-Injection]].

Payload starting points are in [[Authentication-Bypass-Payloads-SQL-Injection]]; the walkthrough is [[Authentication-Bypass-SQL-Injection]].

---

## protected_page.php

```bash
vim protected_page.php
```

```php
<?php
session_start();
require_once 'connection.php';

if (!isset($_SESSION['username'])) {
    header("Location: login.php");
    exit();
}

// Update user
if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_POST['action']) && $_POST['action'] == 'update') {
    $id = $_POST['id'];
    $username = $_POST['username'];
    $email = $_POST['email'];
    $password = $_POST['password'];
    $hashed_password = password_hash($password, PASSWORD_DEFAULT);

    $query = "UPDATE users SET username = '$username', email = '$email', password = '$hashed_password' WHERE id = '$id'";

    if (mysqli_query($connection, $query)) {
        echo '<font color="#0000ff">User updated successfully!</font>';
    } else {
        echo '<font color="#ff0000">Error: ' . mysqli_error($connection) . '</font>';
    }
}

?>

<!DOCTYPE html>
<html>
<head>
    <title>Protected Page</title>
</head>
<body>
    <div style="margin-top:70px; font-size:23px; text-align:center">
        <h1>Welcome, <?php echo $_SESSION['username']; ?>!</h1>
        <p>This is a protected page.</p>
        <a href="logout.php">Logout</a>
        <a href="profile.php">Profile</a>
        <h1>Update User</h1>
        <form action="<?php echo $_SERVER['PHP_SELF']; ?>" method="POST">
            <input type="hidden" name="action" value="update" />
            User ID: <input type="number" name="id" required /><br />
            Username: <input type="text" name="username" required /><br />
            Email: <input type="email" name="email" required /><br />
            Password: <input type="password" name="password" required /><br />
            <input type="submit" value="Update" />
        </form>
    </div>
</body>
</html>
```

Three separate lab-relevant defects here:

1. **Missing `include("connection.php")`.** As written, `$connection` is undefined on this page, so the `UPDATE` will fail rather than execute. Add the include if you want the write path to work — see Troubleshooting below.
2. **No authorization check on `id`.** Any authenticated user can update *any* user's record simply by typing their ID. That is an IDOR sitting next to the injection, and worth exploiting in its own right.
3. **`UPDATE` with injectable `id`.** Injection into an `UPDATE` is different from a `SELECT`: there is no result set to read, so it is a natural place to practise blind and out-of-band techniques ([[Out-of-Band-SQL-Injection-(OOB-SQLi)]]) — and to see how a single quote can silently widen a `WHERE` clause to every row in the table.

The `<?php echo $_SESSION['username']; ?>` in the heading is also an unescaped output of a value that ultimately came from the registration form — a stored XSS path, if you want to combine classes.

---

## profile.php

```bash
vim profile.php
```

```php
<?php
include("connection.php");
session_start();

// Check if the user is logged in; if not, redirect to login page
if (!isset($_SESSION['username'])) {
    header("Location: login.php");
    exit();
}

// Get the current logged-in username from the session
$username = $_SESSION['username'];

// Retrieve user's current profile information from the database
$query = "SELECT * FROM users WHERE username='$username' LIMIT 1";
$result = mysqli_query($connection, $query);
$user = mysqli_fetch_assoc($result);

// Handle profile update form submission
if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    // Collect new profile data from the form
    $new_username = $_POST['username'];
    $new_email = $_POST['email'];
    $new_password = $_POST['password'];

    // Hash the new password securely
    $hashed_password = password_hash($new_password, PASSWORD_DEFAULT);

    // Update user's profile in the database with new data
    $update_query = "UPDATE users SET username='$new_username', email='$new_email', password='$hashed_password' WHERE username='$username'";

    if (mysqli_query($connection, $update_query)) {
        // Update the session username after successful profile update
        $_SESSION['username'] = $new_username;
        echo '<font color="#0000ff">Profile updated successfully!</font>';
    } else {
        // Show error message if update fails
        echo '<font color="#ff0000">Error: ' . mysqli_error($connection) . '</font>';
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>User Profile</title>
</head>
<body>
    <div style="margin-top:70px; font-size:23px; text-align:center">
        <h1>User Profile</h1>
        <!-- Profile update form with current user data filled -->
        <form action="<?php echo $_SERVER['PHP_SELF']; ?>" method="POST">
            Username: <input type="text" name="username" value="<?php echo $user['username']; ?>" required /><br />
            Email: <input type="email" name="email" value="<?php echo $user['email']; ?>" required /><br />
            New Password: <input type="password" name="password" required /><br />
            <input type="submit" value="Update Profile" />
        </form>
        <a href="logout.php">Logout</a>
    </div>
</body>
</html>
```

This is the best second-order target in the application. The `SELECT` at the top concatenates `$_SESSION['username']`, and `$_SESSION['username']` is set from a value the user chose at registration and can rewrite here. Store a payload as your username, come back to this page, and the injection fires from the database rather than from the request — see [[Second-Order-SQL-Injection]].

---

## logout.php

```bash
vim logout.php
```

```php
<?php
// Start or resume the session
session_start();

// Destroy all data registered to the session, logging the user out
session_destroy();

// Redirect the user to the login page after logout
header("Location: login.php");
exit();
?>
```

---

## Suggested lab progression

| # | Goal | Page | Technique note |
| --- | --- | --- | --- |
| 1 | Trigger and read a DBMS error | `register.php` | [[Error-based-Basic-Injection]] |
| 2 | Enumerate database, tables, columns | any error-based sink | [[Using-information_schema-for-SQL-Injection]], [[Database-Enumeration]] |
| 3 | Log in without valid credentials | `login.php` | [[Authentication-Bypass-SQL-Injection]] |
| 4 | Reach the `enable = 0` account | `login.php` | [[Authentication-Bypass-Payloads-SQL-Injection]] |
| 5 | Dump the `users` table | `login.php` / `register.php` | [[Dumping-Data-Injection]] |
| 6 | Turn errors off, redo steps 2–5 blind | all | [[Disable-PHP-Error-Display]], [[Boolean-based-Blind-SQL-Injection]] |
| 7 | Extract with no visible difference at all | `protected_page.php` | [[Time-based-Blind-SQL-Injection]] |
| 8 | Store a payload, fire it from the DB | `register.php` → `profile.php` | [[Second-Order-SQL-Injection]] |
| 9 | Automate what you did by hand | any | [[Sqlmap]], [[Ghauri]] |

Do steps 1–8 manually before reaching for step 9. Automation is faster; doing it by hand is what teaches you why the automation works.

---

## Detection

The lab is a compressed model of a real application, so it is worth asking what a defender monitoring it would see. Each flow leaves a different trace.

- **Registration and login: query-shape anomalies.** The application issues a handful of fixed query templates. Any authentication or lookup query whose parsed shape differs — extra boolean terms, a trailing comment, a `UNION` — is injection reaching the database. Logging the prepared-statement identifier and alerting on statements outside the known set is the highest-value instrumentation for a system shaped like this one.

- **Row-count anomalies on the login query.** It should return zero or one row. Anything more is a tautology succeeding.

- **Credential mismatch on a successful login.** Asynchronously re-verify the submitted password against the stored hash after every successful authentication. A success that fails re-verification is a bypass, deterministically.

- **`information_schema` access from the application's database user.** The application never queries the catalogue at runtime. Any such query is enumeration — see [[Using-information_schema-for-SQL-Injection]].

- **Error-rate on the protected pages.** A rising rate of SQL errors from `profile.php` or `protected_page.php` is either a broken deploy or extraction in progress.

- **Session anomalies.** Sessions established for accounts with no corresponding successful authentication event, and sessions whose account changes without a re-login.

> [!note]
> **Build the logging into the lab.** The most useful exercise here is to enable the MySQL general query log while working through the attacks, then read it back. Seeing your own injected query beside the template it was supposed to match makes the detection rules above concrete in a way a rule list cannot.

---

## Remediation reference

Every injection in this application dies to one change: stop building SQL from strings. Prepared statements send the query structure and the data over separate channels, so a quote in `$username` can never become syntax.

```php
<?php
// Secure replacement for the login.php query
$stmt = mysqli_prepare(
    $connection,
    "SELECT id, username, password FROM users WHERE username = ? AND enable = 1 LIMIT 1"
);
mysqli_stmt_bind_param($stmt, "s", $_POST['username']);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);
$user = mysqli_fetch_assoc($result);

if ($user && password_verify($_POST['password'], $user['password'])) {
    session_regenerate_id(true);
    $_SESSION['username'] = $user['username'];
    header("Location: protected_page.php");
    exit();
}

// One generic message for both failure modes — no username/password oracle
echo 'Invalid credentials.';
```

The rest of the hardening checklist for this app:

1. **Prepared statements everywhere**, including the `UPDATE` queries.
2. **A least-privilege database account** — not `root`. `SELECT`, `INSERT`, `UPDATE` on `ums_db.users` and nothing else.
3. **Move credentials out of the web root** and out of version control.
4. **One generic authentication failure message**, so `Invalid username.` versus `Invalid password.` stops being an oracle.
5. **`session_regenerate_id(true)` on login** to close the session-fixation gap.
6. **Authorize `protected_page.php` by session identity**, not by a user-supplied `id` field.
7. **Escape on output** — `htmlspecialchars()` around every `echo` of stored data — to close the stored-XSS path.
8. **`display_errors = Off` with `log_errors = On`** so DBMS errors never reach the browser.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `Connection failed: Access denied for user 'root'@'localhost'` | Credentials in `connection.php` do not match the local MySQL root password | Correct `$password`, or create a dedicated lab user and grant it on `ums_db` |
| Update on `protected_page.php` does nothing | The file never includes `connection.php`, so `$connection` is undefined | Add `include("connection.php");` above `session_start();` |
| `Warning: session_start(): Session cannot be started after headers` | Output emitted before `session_start()` | Keep `session_start()` at the very top of the file |
| Registration fails with a duplicate-key error | `username` and `email` are `UNIQUE` | Use a new value, or `DELETE FROM users WHERE username='…';` |
| No SQL error text visible when you expect one | `display_errors` is `Off` for the Apache SAPI | See [[Disable-PHP-Error-Display]] |
| Login bypass payload returns `Invalid password.` | The injection returned a row, but `password_verify()` failed against that row's hash | Control *which* hash the query returns, not just whether a row comes back |
| Payload returns `Invalid username.` unexpectedly | `mysqli_num_rows()` returned something other than exactly `1` | Constrain the result set — `LIMIT` and offset are your friends |
| `sqlmap` finds nothing on `login.php` | It is a POST form behind two conditions | Capture the request in Burp, save it, and run `sqlmap -r request.txt` |

---

## References

- OWASP WSTG-INPV-05: Testing for SQL Injection — <https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection>
- OWASP SQL Injection Prevention Cheat Sheet — <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>
- PHP manual, mysqli prepared statements — <https://www.php.net/manual/en/mysqli.quickstart.prepared-statements.php>
- PHP manual, `password_hash()` — <https://www.php.net/manual/en/function.password-hash.php>

---

## Related

- [[Sql-Injection(sqli)-Lab-setup]] — the simpler single-table lab to start with.
- [[Disable-PHP-Error-Display]] — switching this lab between error-based and blind conditions.
- [[Authentication-Bypass-SQL-Injection]] — the `login.php` exercise walked through.
- [[Authentication-Bypass-Payloads-SQL-Injection]] — payload set for that exercise.
- [[SQL-Injection(SQLi)]] — the vulnerability class this application demonstrates.
- [[Database-Enumeration]] — enumerating `ums_db` once you have a working injection.
- [[Using-information_schema-for-SQL-Injection]] — how that enumeration actually works.
- [[Dumping-Data-Injection]] — extracting the `users` table.
- [[Second-Order-SQL-Injection]] — the stored-username path through `profile.php`.
- [[Out-of-Band-SQL-Injection-(OOB-SQLi)]] — options when the `UPDATE` gives no feedback.
- [[Sqlmap]] — automating the exploitation after you have done it by hand.
- [[Different-forms-of-building-SQL-queries]] — why string concatenation is the root cause here.
