# error-based-string-post5.php

-  PHP code demonstrating the **usage of `sprintf()` to build a vulnerable SQL query**, with descriptive comments:

```bash
vim error-based-string-post5.php
```

```php
<?php

// Include the database connection file which sets up the $connection variable
include("connection.php");

?>

<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Error Based String - Using sprintf (Vulnerable)</title>
</head>
<body>

<div style="margin-top:70px; font-size:23px; text-align:center;">
  <h1><span class="style4">Error based string - Using sprintf (Vulnerable)</span></h1>
  <font size="3" color="#666666">

    <!-- Form to accept user ID input via POST -->
    <form action="" method="POST">
      User ID Search: <input type="text" name="id" value="" /> <br />
      <input type="submit" value="Search" />
    </form>

    <?php
    // Check if 'id' parameter is passed via POST
    if (isset($_POST['id'])) {
      // Get the 'id' parameter from POST (no validation or sanitization)
      $id = $_POST['id'];

      // Build SQL query using sprintf() - DOES NOT protect against SQL injection by itself
      $query = sprintf("SELECT * FROM users WHERE id='%s' LIMIT 0,1", $id);

      // Debug: uncomment to display the generated query
      echo $query . "<br>";

      // Execute the query via MySQLi connection
      $result = mysqli_query($connection, $query);

      // If query execution fails, output error and stop
      if (!$result) {
        die("Database Query Failed: " . print_r(mysqli_error($connection), true));
      }

      // Fetch and display the query result if present
      while ($row = mysqli_fetch_assoc($result)) {
        echo '<font color="#0000ff">';
        echo 'Your ID: - ' . $row['id'] . "<br>";
        echo 'Your User Name: - ' . $row['name'];
        echo "</font>";
      }
    }
    ?>

  </font>
</div>

</body>
</html>
```

## Important:

- `sprintf()` only formats strings and **does not provide protection against SQL injection**.

- Security depends on how you validate or sanitize the `$id` before passing it here.

- For proper security, use **prepared statements** with parameterized queries instead of building SQL with `sprintf`.

- You can combine `sprintf()` with escaping functions (like `mysqli_real_escape_string()`), but even then prepared statements are the recommended method.

## Related
- [[Error-based-Basic-Injection]] — concept behind this PoC
- [[Different-forms-of-building-SQL-queries]] — sprintf query-building pattern
- [[Payloads-for-error-based-SQL-injection-to-extract-information]] — extraction payloads
- [[Burp-Suite]] — intercept POST parameters
- [[Sqlmap]] — automate exploitation
