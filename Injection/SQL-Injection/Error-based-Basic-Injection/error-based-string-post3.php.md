# error-based-string-post3.php

- PHP code demonstrating **using `addslashes()` to escape quotes** in user input for building a vulnerable SQL query via POST, with descriptive comments included:

```bash
vim error-based-string-post3.php
```

```php
<?php

// Include the database connection file setting up the $connection variable
include("connection.php");

?>

<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Error Based String - Using addslashes (Insecure)</title>
</head>
<body>

<div style="margin-top:70px; font-size:23px; text-align:center;">
  <h1><span class="style4">Error based string - Using addslashes for escaping (Insecure)</span></h1>
  <font size="3" color="#666666">

    <!-- Form to accept user ID input via POST -->
    <form action="" method="POST">
      User ID Search: <input type="text" name="id" value="" /> <br />
      <input type="submit" value="Search" />
    </form>

    <?php
    // Check if 'id' parameter is passed via POST
    if (isset($_POST['id'])) {
      // Retrieve 'id' parameter and add slashes before quotes (basic escaping)
      $id = addslashes($_POST['id']);  // Note: addslashes is not secure enough!

      // Construct SQL query with the escaped id inside single quotes
      $query = "SELECT * FROM users WHERE id='$id' LIMIT 0,1";

      // Debug: Show constructed query (comment out in production)
      echo $query . "<br>";

      // Execute the query via MySQLi connection
      $result = mysqli_query($connection, $query);

      // If the query fails, display the error and exit
      if (!$result) {
        die("Database Query Failed: " . print_r(mysqli_error($connection), true));
      }

      // Fetch and display user data if query returned results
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


***

## Important Notes on `addslashes()`:

- `addslashes()` escapes `'`, `"`, `\`, and NULL bytes by prefixing them with a backslash.
- Though it offers minimal escape protection, **it does NOT provide full protection against SQL injection**.
- Some character encodings (like GBK) can bypass its escaping.
- The recommended secure approach is to use **prepared statements with bound parameters** (e.g., PDO or MySQLi prepared statements).
- Using `addslashes()` is **deprecated and insecure** for production database queries.

## Related
- [[Error-based-Basic-Injection]] — concept behind this PoC
- [[Different-forms-of-building-SQL-queries]] — addslashes still vulnerable
- [[Payloads-for-error-based-SQL-injection-to-extract-information]] — extraction payloads
- [[Burp-Suite]] — intercept POST parameters
- [[Sqlmap]] — automate exploitation
