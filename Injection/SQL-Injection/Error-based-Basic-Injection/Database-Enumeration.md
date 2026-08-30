# MySQL Basic Commands and Database Enumeration

- Log in to MySQL as the root user

```bash
mysql -u root -p
```

- Show all databases available on the MySQL server

```sql
SHOW DATABASES;
```

- Switch to the "mysql" database (contains user accounts and privilege data)

```sql
USE mysql;
```

- List all tables within the current database

```sql
SHOW TABLES;
```

- Display all records from the "user" table (contains MySQL users and privileges)

```sql
SELECT * FROM user;
```

- Show only usernames and their password hashes

```sql
SELECT user, authentication_string FROM user;
```


## Exploring Information Schema

- Show all databases again

```sql
SHOW DATABASES;
```

- Switch to the "information_schema" database

```sql
USE information_schema;
```

- List all tables across all databases

```sql
SELECT * FROM TABLES;
```

- Display only database names (schemas) for each table

```sql
SELECT TABLE_SCHEMA FROM TABLES;
```

- List unique database names

```sql
SELECT TABLE_SCHEMA FROM TABLES GROUP BY TABLE_SCHEMA;
```

- Fully qualified version (explicitly specifying the schema)

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES;
```

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES GROUP BY TABLE_SCHEMA;
```


## Retrieve database from information_schema

- Retrieve the first database name

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES GROUP BY TABLE_SCHEMA LIMIT 0,1;
```

- Retrieve the second database name

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES GROUP BY TABLE_SCHEMA LIMIT 1,1;
```

- Retrieve the third database name

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES GROUP BY TABLE_SCHEMA LIMIT 2,1;
```

- Retrieve the fourth database name

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES GROUP BY TABLE_SCHEMA LIMIT 3,1;
```

- Retrieve the fifth database name

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES GROUP BY TABLE_SCHEMA LIMIT 4,1;
```

- Retrieve the sixth database name

```sql
SELECT TABLE_SCHEMA FROM information_schema.TABLES GROUP BY TABLE_SCHEMA LIMIT 5,1;
```

## Exploring database, table, and column metadata using the information_schema database.

- list all tables in all databases, showing both database (schema) and table names.

```sql
SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES;
```


- Filtering by a specific database, e.g., enumerates tables only in the "mysql" system database.

```sql
SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA="mysql";
```

- Using `LIMIT`, for example, retrieves just the first table entry for the "mysql" database.

```sql
SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA="mysql" LIMIT 0,1;
```

- Querying columns metadata with, lists all columns of the "columns_priv" table in the "mysql" database.

```sql
SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA="mysql" AND TABLE_NAME="columns_priv";
```

- Similar column metadata queries on the "user" table in the "mysql" database give column details (with possibility to limit results).

```sql
SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA="mysql" AND TABLE_NAME="user";
```

- Direct queries on the `mysql.user` table, for example: show user names and hashed passwords.

```sql
SELECT User, authentication_string FROM mysql.user;
```

- Queries checking tables in other databases, such as: list the table names in those respective user databases ("armour_db", "dvwa").

```sql
SELECT table_name FROM information_schema.TABLES WHERE table_schema="armour_db";
```

```sql
SELECT table_name FROM information_schema.TABLES WHERE table_schema="dvwa";
```

## Related
- [[Using-information_schema-for-SQL-Injection]] — schema-based enumeration
- [[Error-based-Basic-Injection]] — enumerate via errors
- [[SQL-Commands-Used-in-Blind-SQL-Injection]] — blind enumeration commands
- [[Dumping-Data-Injection]] — dump enumerated data
- [[Sqlmap]] — automated enumeration
