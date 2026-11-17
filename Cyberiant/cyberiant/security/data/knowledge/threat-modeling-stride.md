# Threat Modelling with STRIDE

Threat modelling finds design-level weaknesses early (OWASP A04, Insecure Design). STRIDE is a
mnemonic for six threat categories, each the violation of a security property:

- **S — Spoofing** (violates Authentication): pretending to be another user/system. Mitigate
  with strong auth, MFA, mutual TLS.
- **T — Tampering** (violates Integrity): unauthorised modification of data/code. Mitigate with
  integrity checks, signing, access control, input validation.
- **R — Repudiation** (violates Non-repudiation): denying an action with no proof. Mitigate with
  secure, tamper-evident logging and audit trails.
- **I — Information Disclosure** (violates Confidentiality): exposing data. Mitigate with
  encryption, access control, minimised data, redaction.
- **D — Denial of Service** (violates Availability): exhausting resources. Mitigate with rate
  limiting, quotas, autoscaling, input size limits.
- **E — Elevation of Privilege** (violates Authorization): gaining higher rights. Mitigate with
  least privilege, server-side authorization, sandboxing.

Method: diagram the system and its trust boundaries (a data-flow diagram), enumerate STRIDE
threats per element and data flow, then map each to a mitigation and a test. Attack trees and
PASTA are complementary approaches for deeper analysis.
