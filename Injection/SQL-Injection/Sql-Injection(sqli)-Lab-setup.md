# Sql Injection(sqli) Lab setup

- Login into mysql

```bash
mysql -u root -p
```

- Show all databases

```sql
show databases;
```
- Create a new database named 'sqli_db'

```sql
CREATE DATABASE sqli_db;
```

- Switch to use the newly created database 'sqli_db'

```sql
USE sqli_db;
```

- Create a table named 'users' with columns for id, name, email, password, and enable status

```sql
CREATE TABLE users (
    id INT,                -- User ID as an integer
    name VARCHAR(50),      -- User's name, varchar with max length 50
    email VARCHAR(50),     -- User's email, varchar with max length 50
    password VARCHAR(50),  -- User's password, varchar with max length 50
    enable INT(1)          -- Status flag indicating if user is enabled (1) or disabled (0)
);
```

- Insert multiple user records into the 'users' table

```sql
INSERT INTO users(id, name, email, password, enable)
VALUES
    (1,'Krishna','Krishna@armour.com','e49r034',1),       -- Enabled user
    (2,'admin','admin@armour.com','password123',1),       -- Enabled admin user
    (3,'ankit','ankit@armour.com','123456',1),            -- Enabled user
    (4,'rahul','rahul@armour.com','123456',1),            -- Enabled user
    (5,'pooja','pooja@armour.com','123456',1),            -- Enabled user
    (6,'Vishal','Vishal@armour.com','12343221',0);        -- Disabled user
```


- The PHP code for database connection:

```bash
vim connection.php
```

```php
<?php

// Database connection parameters
$dbhost = "localhost";
$dbuser = "root";
$dbpass = "root";
$dbname = "sqli_db";

// Create connection to MySQL database using mysqli
$connection = mysqli_connect($dbhost, $dbuser, $dbpass, $dbname);

// Check if connection failed and terminate with an error message
if (mysqli_connect_error()) {
    die("Database Connection Failed: " . mysqli_connect_error());
}

?>
```

> This script establishes a connection to the MySQL database `sqli_db` on localhost using the username and password "root". It checks for connection errors and stops execution if the connection fails.

## Related
- [[SQL-Injection(SQLi)]] — concept the lab demonstrates
- [[User-Management-System]] — sample vulnerable application
- [[Different-forms-of-building-SQL-queries]] — vulnerable queries to test
- [[Database-Enumeration]] — practice enumeration here
- [[Disable-PHP-Error-Display]] — toggle for blind labs
