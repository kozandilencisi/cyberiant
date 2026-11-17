"""HERMES orchestration: run a specialist role, and route/delegate between them.

A role runs by reusing the agent's own tool-calling loop (``agent._loop``) with two things
swapped in for the duration of the call:

* ``ctx.turn.allowed_tools`` is narrowed to the role's scoped toolset, so the model only
  sees and can only call that specialist's tools (the executor enforces this both when it
  builds the tool list and when it runs a call);
* a persona system message that tells the model which specialist it is.

Nothing else changes: the same executor, the same permission policy, the same audit log.
When the call finishes, the previous tool scope is restored, so delegation nests cleanly.
Depth is capped so agents cannot delegate in circles.
"""
from __future__ import annotations

from . import roles as R


class Hermes:
    """The agent team. One instance per CYBERIANT, created in :func:`cyberiant.app.build`.

    Roles run only inside a turn, and the agent serialises turns (``agent._turn_lock``), so
    the re-entrant ``_depth`` counter is only ever touched by one thread at a time.
    """

    def __init__(self, agent, *, max_depth: int = 2, say=None):
        self.agent = agent
        self.max_depth = max_depth
        self._say = say
        self._depth = 0

    # ------------------------------------------------------------------ roster
    @staticmethod
    def roster() -> list[R.Role]:
        return list(R.ROLES.values())

    @staticmethod
    def resolve(agent_name: str) -> R.Role | None:
        """Map a user/model-supplied agent name to a role (by key, name, or loose match)."""
        q = (agent_name or "").strip().lower()
        if not q:
            return None
        if q in R.ROLES:
            return R.ROLES[q]
        for role in R.ROLES.values():
            if q == role.name.lower() or q == role.name.lower().replace(" ", "_"):
                return role
        # loose contains-match on name words (e.g. "forensics" -> Digital Forensics Analyst)
        for role in R.ROLES.values():
            words = role.name.lower().split()
            if q in words or any(q in w or w in q for w in words if len(w) > 3):
                return role
        return None

    # ------------------------------------------------------------------ run one role
    def run_role(self, role: R.Role, task: str, *, extra_context: str = "") -> str:
        ctx = self.agent.executor.ctx
        if self._depth >= self.max_depth:
            return (f"Delegation limit reached; {role.name} was not started. Do the task with "
                    f"the tools you already have.")
        prev_allowed = ctx.turn.allowed_tools
        prev_security = ctx.security_mode
        scoped = role.tool_set()
        # Never widen beyond an already-restricted turn (e.g. the Apple Watch sandbox); only
        # ever intersect, so a role can hold at most the tools the turn already permitted.
        if prev_allowed is not None:
            scoped = scoped & prev_allowed
        ctx.turn.allowed_tools = scoped
        ctx.security_mode = True            # HERMES is the security layer; expose its toolset
        self._depth += 1
        try:
            if self._say:
                self._say(f"HERMES: engaging the {role.name}.")
            system = role.system_prompt(self._depth, self.max_depth)
            user = (extra_context + "\n\n" if extra_context else "") + task
            messages = [{"role": "system", "content": system},
                        {"role": "user", "content": user}]
            answer = self.agent._loop(messages, max_steps=role.max_steps)
            return answer.strip() or f"The {role.name} finished without a conclusion."
        finally:
            self._depth -= 1
            ctx.turn.allowed_tools = prev_allowed
            ctx.security_mode = prev_security

    # ------------------------------------------------------------------ entry points
    def ask(self, agent_name: str, task: str, *, extra_context: str = "") -> str:
        role = self.resolve(agent_name)
        if role is None:
            names = ", ".join(f"{r.key} ({r.name})" for r in self.roster())
            return f"No HERMES agent called {agent_name!r}. Available agents: {names}."
        return self.run_role(role, task, extra_context=extra_context)

    def dispatch(self, task: str, *, extra_context: str = "") -> str:
        """Auto-route a task to the best specialist and run it."""
        role = R.ROLES[R.route(task)]
        if self._say:
            self._say(f"HERMES routing to the {role.name}.")
        return self.run_role(role, task, extra_context=extra_context)
