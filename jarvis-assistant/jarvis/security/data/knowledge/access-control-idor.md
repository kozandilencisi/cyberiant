# Broken Access Control and IDOR (CWE-284, CWE-639)

Broken access control is the most common serious web risk (OWASP A01). It means a user can
act outside their intended permissions.

- **IDOR (Insecure Direct Object Reference)** — the app exposes a reference (e.g. an object
  id in a URL or body) and does not check the requester owns/may access it, so changing the
  id reveals another user's data.
- **Missing function-level access control** — a privileged action is reachable by a user who
  should not have it (hidden admin endpoints, forced browsing).
- **Vertical** escalation = gaining higher privileges; **horizontal** = accessing a peer's data.

Primary defences:
- **Enforce authorization server-side on every request**, for every object and function —
  never rely on the UI hiding a control.
- **Deny by default**; centralise access decisions; check ownership, not just authentication.
- Use **unguessable/opaque references** as defence in depth, but ownership checks are the real
  fix (obscurity alone is not access control).
- Log access-control failures and alert on patterns.

Testing: compare behaviour across two accounts; change ids/roles and confirm the server
rejects unauthorized access. Keep tests to accounts and scope you are authorized to use.
