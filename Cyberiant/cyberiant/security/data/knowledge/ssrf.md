# Server-Side Request Forgery / SSRF (CWE-918)

SSRF tricks a server into making requests to a destination the attacker controls or chooses,
often to reach internal services the attacker cannot reach directly — cloud metadata
endpoints (169.254.169.254), internal admin panels, databases, or to scan the internal network.

Impact: theft of cloud credentials from the instance metadata service, internal recon,
access to internal-only APIs, and sometimes remote code execution via internal services.

Primary defences:
- **Egress allow-list** — restrict which hosts/ports the server may call; deny by default.
- **Validate and resolve** the destination, then connect to the *resolved* address; re-check
  after redirects to prevent DNS-rebinding and redirect-based bypass.
- **Block private, loopback and link-local ranges** (RFC1918, 127.0.0.0/8, 169.254.0.0/16)
  and the cloud metadata IP unless explicitly required.
- **Disable unused URL schemes** (file://, gopher://, dict://).
- Prefer a dedicated fetch service with no internal network access.

Note: CYBERIANT's own outbound fetchers (threat feeds, web checks) are SSRF-guarded this way —
https only, no internal addresses — because feed/URL content is untrusted.
