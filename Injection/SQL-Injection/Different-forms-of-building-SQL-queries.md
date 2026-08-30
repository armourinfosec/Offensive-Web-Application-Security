# Different forms of building SQL queries in PHP

## Show Different forms of building vulnerable SQL queries in PHP using user input, illustrating various quoting and concatenation styles:

1. Single quotes around user input (common vulnerable style)

```php
$id = $_GET['id'];
$query = "SELECT * FROM users WHERE id='$id' LIMIT 0,1";
```

2. No quotes, used when expecting numeric input (risky)

```php
$id = $_GET['id'];
$query = "SELECT * FROM users WHERE id=$id LIMIT 0,1";
```

3. User input wrapped in parentheses with single quotes

```php
$id = $_GET['id'];
$query = "SELECT * FROM users WHERE id=('$id') LIMIT 0,1";
```

4. User input wrapped in parentheses without quotes

```php
$id = $_GET['id'];
$query = "SELECT * FROM users WHERE id=($id) LIMIT 0,1";
```

5. User input wrapped in double quotes inside parentheses

```php
$id = $_GET['id'];
$id2 = '"' . $id . '"';
$query = "SELECT * FROM users WHERE id=($id2) LIMIT 0,1";
```

6. User input concatenated inside parentheses with double quotes but no surrounding quotes

```php
$id = $_GET['id'];
$id2 = '"' . $id . '"';
$query = "SELECT * FROM users WHERE id=$id2 LIMIT 0,1";
```

7. Using concatenation with single quotes and . operator

```php
$id = $_GET['id'];
$query = 'SELECT * FROM users WHERE id=\'' . $id . '\' LIMIT 0,1';
```

8. Using addslashes to escape quotes (insecure and deprecated method)

```php
$id = addslashes($_GET['id']);
$query = "SELECT * FROM users WHERE id='$id' LIMIT 0,1";
```

9. Input cast to integer (for numeric ids, simple validation)

```php
$id = (int)$_GET['id'];
$query = "SELECT * FROM users WHERE id=$id LIMIT 0,1";
```

10. Using sprintf (but unsafe without validation)

```php
$id = $_GET['id'];
$query = sprintf("SELECT * FROM users WHERE id='%s' LIMIT 0,1", $id);
```

11. Preparing part of query and appending input directly (vulnerable)

```php
$query = "SELECT * FROM users WHERE id=";
$id = $_GET['id'];
$query .= "'$id' LIMIT 0,1";
```

12. Using HEREDOC syntax with embedded input (vulnerable)

```php
$id = $_GET['id'];
$query = <<<SQL
SELECT * FROM users WHERE id='$id' LIMIT 0,1
SQL;
```

## Important:

- All above examples directly use or concatenate raw user input without proper sanitization or parameterization, making them vulnerable to SQL injection.

## Best Practices (avoid these vulnerable styles):

- Use **prepared statements with bound parameters** (PDO or MySQLi).

- Validate and sanitize all external inputs.

- Avoid direct string concatenation or interpolation of user inputs in SQL.

## Related
- [[SQL-Injection(SQLi)]] — why these queries are vulnerable
- [[Error-based-Basic-Injection]] — exploits these query forms
- [[Authentication-Bypass-SQL-Injection]] — vulnerable query example
- [[Second-Order-SQL-Injection]] — unsafe query reuse risk
- [[Sql-Injection(sqli)-Lab-setup]] — lab using these queries
