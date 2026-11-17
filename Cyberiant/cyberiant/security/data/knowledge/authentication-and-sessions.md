# Authentication, Sessions and Password Storage (CWE-287, CWE-384, CWE-522)

Authentication failures (OWASP A07) include weak credentials, credential stuffing, missing
MFA, and broken session management.

Password storage:
- **Never store plaintext or reversibly-encrypted passwords.** Hash with a slow, salted,
  memory-hard algorithm: **Argon2id** (preferred), **scrypt**, or **bcrypt**. Avoid fast
  hashes (MD5, SHA-1, unsalted SHA-256) for passwords. (CWE-916)
- Use a unique per-password salt (built into the above) and a sensible work factor.

Authentication:
- Offer and encourage **MFA**; rate-limit and lock out after repeated failures to resist
  brute force and credential stuffing.
- Check passwords against known-breached lists; enforce length over arbitrary complexity.
- Protect password reset: unpredictable, single-use, time-limited tokens; no user enumeration.

Session management:
- Issue a **new session id on login** (prevents session fixation, CWE-384).
- Cookies: **Secure**, **HttpOnly**, **SameSite**; short idle and absolute timeouts; invalidate
  server-side on logout.
- For tokens/JWT: verify signature and algorithm (reject `alg:none`), check expiry/audience,
  and keep secrets strong.
