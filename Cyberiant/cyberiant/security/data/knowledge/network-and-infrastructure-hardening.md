# Network and Infrastructure Hardening

Reducing exposed attack surface is the highest-leverage network defence.

Services and ports:
- Expose only required services; close or firewall everything else. Flag high-risk exposed
  services: telnet, FTP, SMB, RDP, VNC, and unauthenticated databases (Redis, MongoDB,
  Elasticsearch, Memcached).
- Keep services patched; change default credentials; bind management interfaces to internal
  networks only.

DNS and email authentication:
- **SPF** (authorised senders), **DKIM** (signed mail) and **DMARC** (policy + reporting;
  avoid leaving `p=none` long-term) reduce spoofing and phishing.
- **CAA** records restrict which CAs may issue certificates; enable **DNSSEC** where feasible.

HTTP security headers (defence in depth):
- **Content-Security-Policy** (limits script/resource origins), **Strict-Transport-Security**
  (HSTS), **X-Content-Type-Options: nosniff**, **X-Frame-Options**/frame-ancestors (clickjacking),
  **Referrer-Policy**. Set cookies **Secure**, **HttpOnly**, **SameSite**.

Recon awareness: open ports/services, subdomains (Certificate Transparency logs), and leaked
config reveal attack surface. Assess only hosts you own or are explicitly authorized to test.
