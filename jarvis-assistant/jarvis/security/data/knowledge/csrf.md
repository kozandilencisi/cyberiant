# Cross-Site Request Forgery / CSRF (CWE-352)

CSRF makes a logged-in victim's browser send an unwanted state-changing request to a site
where they are authenticated, abusing the browser automatically attaching cookies.

Impact: actions performed as the victim — change email/password, transfer funds, change
settings — without the attacker seeing the response.

Primary defences:
- **Anti-CSRF tokens** — a per-session or per-request unpredictable token the server verifies
  on every state-changing request (synchroniser-token pattern).
- **SameSite cookies** (Lax or Strict) — strong, modern defence that stops cross-site cookie
  attachment for most cases.
- **Verify Origin/Referer** on state-changing requests as defence in depth.
- Require re-authentication or step-up for sensitive actions.
- Note: GET requests must be side-effect free; only use POST/PUT/DELETE for state changes.
