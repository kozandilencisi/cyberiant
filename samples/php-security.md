# PHP Database Security

## Insecure database connections
A common insecure pattern is building SQL queries by concatenating user input
directly into the query string. For example:

    $conn = mysqli_connect("localhost", "root", "", "appdb");
    $user = $_GET['user'];
    $result = mysqli_query($conn, "SELECT * FROM users WHERE username = '$user'");

This is vulnerable to SQL injection because $user is not parameterized. An
attacker can supply ' OR '1'='1 to bypass authentication.

Signs of an insecure PHP database connection:
- Credentials hard-coded in source (e.g. root with an empty password).
- mysqli_query / mysql_query with string-interpolated variables.
- No prepared statements or parameter binding.
- mysqli_connect without TLS for a remote database.
- Database errors shown to users (mysqli_error) leaking schema.

## Prepared statements (the fix)
Use parameterized queries with PDO or mysqli prepared statements:

    $pdo = new PDO("mysql:host=localhost;dbname=appdb;charset=utf8mb4", $user, $pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    $stmt = $pdo->prepare("SELECT * FROM users WHERE username = :u");
    $stmt->execute([':u' => $_GET['user']]);

Prepared statements separate code from data, so user input can never alter the
query structure. This is the primary defense against SQL injection (CWE-89).

## Database privileges
The application database account should follow least privilege: only
SELECT/INSERT/UPDATE/DELETE on the application schema, never root, never GRANT or
FILE. A compromised app must not read mysql.user or write files via INTO OUTFILE.

## PHP configuration hardening
- display_errors = Off in production; log errors instead.
- Keep DB credentials outside the web root (environment variables or a config
  file with restricted permissions).
- Use the utf8mb4 charset to avoid encoding-based injection tricks.

## Mapping
SQL injection is CWE-89 and maps to OWASP A03:2021 Injection. Authentication
bypass via SQLi is a frequent consequence of insecure PHP database connections.