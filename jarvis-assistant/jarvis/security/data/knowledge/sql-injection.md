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

## Injection points (where to look)

Any place request data reaches a query, not just login forms:
- `WHERE`/`HAVING` filters; `ORDER BY`/`GROUP BY` columns and `LIMIT`/`OFFSET` (often cannot be
  parameterised — use an allow-list of column names/directions); `INSERT`/`UPDATE` values; table
  and column identifiers.
- Headers and cookies (User-Agent, Referer, X-Forwarded-For), JSON/XML/GraphQL fields, search and
  filter parameters, and anything stored then used in a later query (**second-order**).

## Technique classes (for recognition and authorized detection)

**In-band — results come back in the response**
- *Error-based*: a malformed query returns a DB error that leaks data or structure. Defence:
  never show DB errors to users; return a generic error.
- *UNION-based*: append `UNION SELECT …` to merge attacker-chosen rows into the result; requires a
  matching column count/type (testers find the count with `ORDER BY n` or `UNION SELECT NULL,…`).

**Inferential (blind) — nothing is returned; infer true/false bit by bit**
- *Boolean-based*: a true vs false condition changes the page (`… AND 1=1` vs `… AND 1=2`).
- *Time-based*: a conditional delay reveals true/false when the page looks identical
  (`… AND SLEEP(5)` / `pg_sleep(5)` / `WAITFOR DELAY '0:0:5'`). This is a timing *signal*, not
  exploitation.

**Out-of-band (OAST)**: when in-band and blind are impractical, the DB is induced to make a
network callback (DNS/HTTP) to a collaborator host, proving execution without reading the response.

**Second-order**: input is stored safely, then used unsafely in a *later* query — the sink is far
from the source. Review every place stored data re-enters a query.

## Non-destructive detection methodology (authorized scope only)

1. Map every parameter/context that could reach a query (above).
2. Probe for a *differential*: first a syntax-breaking character (`'`, `"`, `)`), then a
   logically-true vs -false pair, then a timing pair — watching for a change in response body,
   error, or latency.
3. Fingerprint the DBMS from error text or function behaviour.
4. Record the evidence (the request, and the true/false or timing delta) as proof, then **stop**.
   Confirmation is evidence; dumping data, reading files or running OS commands is exploitation and
   is out of scope for an assessment.

`sqlmap` in detection mode automates steps 2–3 — keep it to detection flags; never
`--dump`/`--os-shell`/`--file-read` against a target you are only authorized to *assess*.

## Filter / WAF evasion

A "blocked/403" result does **not** prove safety — a weak filter may match only one
representation. Encoding, inline comments (`/**/`), case and whitespace tricks can slip a payload
past a signature that the app later decodes. See `encoding-and-filter-bypass.md`. The fix is always
the sink (parameterised queries), never the filter.

## Prevention (the real fix) and detection engineering

- **Parameterised queries / prepared statements everywhere**; bind every value. For identifiers
  that cannot be bound (column/table names, `ORDER BY`), use a strict allow-list.
- **Least-privilege DB accounts**; the app role should not have `FILE`, `xp_cmdshell` or superuser.
- **Generic error handling**; never leak DB errors to clients.
- **Detection engineering**: alert on DB errors in logs, on query-latency spikes, and on
  `UNION`/`SLEEP`/`information_schema` patterns in input; enforce prepared statements in code review
  and SAST.

---

### References
Curated from public, standard sources (OWASP Testing Guide / Cheat Sheets, PortSwigger Web Security
Academy). The links below were **shared by the user** and are recorded here for manual review; they
could **not** be fetched from the build environment (Medium and X block automated access), so their
specific contents are deliberately **not** reproduced above:
- https://medium.com/@debu8er/the-complete-ato-blacklist-97-ways-accounts-actually-get-taken-over-bc925e9671ab
- https://x.com/zohebxsec/status/2122678527636242638
- https://x.com/brutelogic/status/2122692483754979435
