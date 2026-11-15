# OWASP Top 10 (2021)

The OWASP Top 10 is the industry-standard awareness list of the most critical web
application security risks. Memorise the categories and their primary defences.

- **A01 Broken Access Control** — users act outside their intended permissions (IDOR,
  missing function-level checks, path traversal, forced browsing). Defence: deny by
  default, enforce authorization server-side on every request, use opaque/ownership-checked
  references. (CWE-284, CWE-639, CWE-862)
- **A02 Cryptographic Failures** — sensitive data exposed through weak or missing crypto
  (plaintext transport, weak hashes, hardcoded keys). Defence: TLS everywhere, strong
  algorithms, hash passwords with bcrypt/scrypt/Argon2, manage keys properly. (CWE-327, CWE-311)
- **A03 Injection** — untrusted input changes a command/query (SQLi, OS command, LDAP,
  NoSQL). Defence: parameterised queries, safe APIs, input validation, output encoding.
  (CWE-79, CWE-89, CWE-78)
- **A04 Insecure Design** — missing or flawed security controls by design. Defence: threat
  modelling, secure design patterns, reference architectures, abuse-case testing.
- **A05 Security Misconfiguration** — default accounts, verbose errors, open cloud storage,
  missing hardening. Defence: hardened baselines, least functionality, automated config
  review. (CWE-16)
- **A06 Vulnerable and Outdated Components** — known-vulnerable libraries/frameworks.
  Defence: inventory (SBOM), patch management, dependency scanning (OSV, pip-audit).
- **A07 Identification and Authentication Failures** — weak credentials, session fixation,
  missing MFA. Defence: MFA, strong password policy, secure session management. (CWE-287, CWE-384)
- **A08 Software and Data Integrity Failures** — unsigned updates, insecure deserialization,
  compromised CI/CD. Defence: verify signatures, avoid unsafe deserialization, protect
  pipelines. (CWE-502)
- **A09 Security Logging and Monitoring Failures** — breaches undetected. Defence: log
  security events, centralise and alert, protect log integrity.
- **A10 Server-Side Request Forgery (SSRF)** — server fetches an attacker-chosen URL.
  Defence: allow-list egress, validate and resolve destinations, block link-local/metadata
  endpoints. (CWE-918)
