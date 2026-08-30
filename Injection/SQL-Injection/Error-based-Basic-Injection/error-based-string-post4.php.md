# error-based-string-post4.php

-  PHP example demonstrating **input cast to integer for numeric IDs as simple validation** to reduce SQL injection risk. This casts user input to integer, allowing only numeric values, improving safety but still not as secure as prepared statements:

```bash
vim error-based-string-post4.php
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
  <title>Error Based String - Integer Cast Example</title>
</head>
<body>

<div style="margin-top:70px; font-size:23px; text-align:center;">
  <h1><span class="style4">Error based string - Integer Cast Validation</span></h1>
  <font size="3" color="#666666">

    <!-- Form to accept user ID input via POST -->
    <form action="" method="POST">
      User ID Search: <input type="text" name="id" value="" /> <br />
      <input type="submit" value="Search" />
    </form>

    <?php
    // Check if 'id' parameter is set in POST request
    if (isset($_POST['id'])) {
      // Cast the 'id' input to integer, allowing only numeric input
      $id = (int)$_POST['id'];

      // Construct SQL query using numeric $id directly (no quotes)
      $query = "SELECT * FROM users WHERE id=$id LIMIT 0,1";

      // Debug: Uncomment to view generated query
      // echo $query . "<br>";

      // Execute the query through MySQLi
      $result = mysqli_query($connection, $query);

      // If query execution fails, output error and exit
      if (!$result) {
        die("Database Query Failed: " . print_r(mysqli_error($connection), true));
      }

      // Fetch and display the user result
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

- Using `(int)` cast ensures only integers are used in the SQL query.

- This approach mitigates many SQL injection attempts that rely on injecting malicious strings.

- However, it only works safely when the database field is numeric and the query expects numeric input.

- More robust prevention involves **prepared statements** and proper input validation.

## Related
- [[Error-based-Basic-Injection]] — concept behind this PoC
- [[Different-forms-of-building-SQL-queries]] — integer-cast mitigation context
- [[Payloads-for-error-based-SQL-injection-to-extract-information]] — extraction payloads
- [[Burp-Suite]] — intercept POST parameters
- [[Sqlmap]] — automate exploitation
