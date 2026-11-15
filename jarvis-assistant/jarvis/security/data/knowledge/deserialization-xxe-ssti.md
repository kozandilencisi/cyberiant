# Insecure Deserialization (CWE-502), XXE (CWE-611), SSTI

**Insecure deserialization** — deserialising attacker-controlled data with a format that can
instantiate arbitrary objects (Python pickle, Java serialization, some YAML loaders) can lead
to remote code execution. Defence: do not deserialise untrusted data with unsafe formats; use
data-only formats (JSON) with schema validation; if objects are needed, sign the payload and
use safe loaders (e.g. yaml.safe_load).

**XXE (XML External Entity, CWE-611)** — an XML parser that resolves external entities can be
abused to read local files, perform SSRF, or cause denial of service (billion laughs).
Defence: disable DTDs and external entity resolution in the parser; prefer non-XML formats.

**SSTI (Server-Side Template Injection)** — untrusted input rendered as a template expression
(Jinja2, Twig, Freemarker) can execute code on the server. Defence: never render user input as
a template; pass user data strictly as *values* to a pre-defined template; sandbox the engine
and disable dangerous features.
