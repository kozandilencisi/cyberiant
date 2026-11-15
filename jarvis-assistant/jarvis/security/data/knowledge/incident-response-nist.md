# Incident Response (NIST SP 800-61 lifecycle)

A repeatable incident-response process limits damage and speeds recovery. The NIST lifecycle
has four phases:

1. **Preparation** — policies, an IR plan, tooling, logging/telemetry, contacts and runbooks,
   and training before anything happens.
2. **Detection and Analysis** — identify and validate incidents from alerts, logs and reports;
   scope affected systems; determine severity; preserve evidence (forensic copies, timelines).
3. **Containment, Eradication and Recovery** — contain (short-term isolate, long-term fix),
   eradicate the root cause (remove malware, close the vector, rotate credentials), then
   recover (restore from known-good, monitor for recurrence).
4. **Post-Incident Activity** — a lessons-learned review: what happened, what worked, what to
   improve; feed fixes back into Preparation.

Evidence handling: work on copies, preserve integrity (hashes), maintain a timeline and chain
of custody, and avoid altering the original system where possible. Containment decisions
(isolating a host, disabling an account) are impactful and should be authorised, logged, and
reversible where feasible.
