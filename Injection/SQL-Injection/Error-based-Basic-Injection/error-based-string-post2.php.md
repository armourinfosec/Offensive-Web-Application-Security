# error-based-string-post2.php

```bash
vim error-based-string-post2.php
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
  <title>Error Based String - Concatenation Example Using POST</title>
</head>
<body>

<div style="margin-top:70px; font-size:23px; text-align:center;">
  <h1><span class="style4">Error based string - Concatenation Vulnerable Example (POST)</span></h1>
  <font size="3" color="#666666">

    <!-- Form to accept user ID input via POST -->
    <form action="" method="POST">
      User ID Search: <input type="text" name="id" value="" /> <br />
      <input type="submit" value="Search" />
    </form>

    <?php
    // Check if 'id' parameter is passed via POST
    if (isset($_POST['id'])) {
      // Get the 'id' parameter value without sanitization (unsafe)
      $id = $_POST['id'];

      // Construct the SQL query by concatenating strings and variables
      $query = 'SELECT * FROM users WHERE id=\'' . $id . '\' LIMIT 0,1';

      // Debug: show the generated SQL query on the page
      // echo $query . "<br>";

      // Execute the query using MySQLi connection
      $result = mysqli_query($connection, $query);

      // If query fails, output error and stop execution
      if (!$result) {
        die("Database Query Failed: " . print_r(mysqli_error($connection), true));
      }

      // Fetch and display the resulting user data if any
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

## Notes:

- This script takes the `id` parameter via HTTP GET.
- It builds the SQL query by concatenating the string parts and the raw user input surrounded by single quotes.
- The query is vulnerable to SQL injection because it directly inserts unsanitized user input.
- The MySQL errors are displayed on failure to facilitate error-based injection testing.

## Related
- [[Error-based-Basic-Injection]] — concept behind this PoC
- [[Payloads-for-error-based-SQL-injection-to-extract-information]] — extraction payloads
- [[Different-forms-of-building-SQL-queries]] — vulnerable query patterns
- [[Burp-Suite]] — intercept POST parameters
- [[Sqlmap]] — automate exploitation
