# Cross-Site Scripting / XSS (CWE-79)

XSS lets an attacker run JavaScript in another user's browser in the context of a trusted
site, enabling session theft, keylogging, defacement and request forgery.

Types:
- **Stored (persistent)** — payload saved server-side (e.g. a comment) and served to victims.
- **Reflected** — payload echoed from the request into the response.
- **DOM-based** — client-side JS writes untrusted data into a dangerous sink (innerHTML,
  document.write, eval) without encoding.

Primary defences:
- **Context-aware output encoding** — HTML, attribute, JS and URL contexts each need the
  right encoding; encode on output, not just input.
- **Framework auto-escaping** (React/Angular/modern templates) — avoid `dangerouslySetInnerHTML`
  and raw HTML sinks.
- **Content Security Policy (CSP)** — a strong defence-in-depth control that limits script
  sources and inline script.
- **HttpOnly** cookies so script cannot read the session token; **input validation** as
  defence in depth.
- Avoid dangerous sinks: innerHTML, outerHTML, document.write, eval, setTimeout(string).
