# SQL Injection (CWE-89)

SQL injection occurs when untrusted input is concatenated into a SQL query, letting an
attacker alter the query's logic to read, modify or destroy data, bypass authentication, or
in some configurations execute commands.

Typical sink: building a query by string concatenation, e.g. selecting a user WHERE
name equals a value taken directly from the request. A payload such as `' OR '1'='1` or a
UNION-based or boolean/time-based blind payload then changes the result set.

Impact: authentication bypass, data theft, data tampering, and sometimes remote code
execution or lateral movement to the database host.

Primary defences:
- **Parameterised queries / prepared statements** — the only reliable fix; data is bound,
  never parsed as SQL.
- **ORM / safe query builders** used correctly (no raw string interpolation).
- **Least privilege** database accounts; separate read/write roles.
- **Input validation** (allow-list) and **stored-procedure** hygiene as defence in depth.
- **WAF** only as a compensating control, never the primary fix.

Validation note: tools like sqlmap confirm injection in *detection* mode by observing the
back-end's responses; confirmation (DBMS fingerprint, boolean/time differential) is evidence,
not exploitation. Never run data-dumping or OS-shell flags against a target you are only
authorized to assess.
