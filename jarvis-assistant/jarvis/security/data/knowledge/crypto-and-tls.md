# Cryptography and TLS Configuration (CWE-326, CWE-327)

Cryptographic failures (OWASP A02) come from weak algorithms, bad parameters, poor key
management, or missing encryption.

TLS/transport:
- Serve everything over **TLS 1.2+ (prefer 1.3)**; disable SSLv3, TLS 1.0 and 1.1.
- Use strong cipher suites with forward secrecy (ECDHE); valid, trusted certificates matching
  the hostname; sensible expiry and renewal.
- Enable **HSTS** so browsers refuse to downgrade to HTTP.

Algorithms:
- **Hashing (integrity):** SHA-256 or SHA-3; avoid MD5 and SHA-1 (collision-broken).
- **Passwords:** Argon2id/scrypt/bcrypt (slow, salted) — not general-purpose hashes.
- **Symmetric:** AES-GCM or ChaCha20-Poly1305 (authenticated encryption); never ECB mode.
- **Asymmetric:** RSA 2048+ or ECC (P-256+).

Key management:
- Never hardcode secrets in source or config committed to version control; use a secrets
  manager or environment injection. Rotate keys; separate keys per purpose; limit access.
