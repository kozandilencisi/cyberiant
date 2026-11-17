"""HERMES: the agent-orchestration layer over CYBERIANT.

HERMES runs specialised cybersecurity agents. Each agent is the local model wearing a role
persona with a scoped set of the REAL CYBERIANT tools, so it actually does the work (scans,
lookups, scripts) through the same executor — permissions, approval and audit intact.
A router picks the right agent for a request, and agents can delegate sub-tasks to each
other. There is no new model and no new attack surface: it is orchestration, not a second
assistant.
"""
