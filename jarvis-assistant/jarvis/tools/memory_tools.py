"""Tools that let the model manage its own long-term memory."""
from __future__ import annotations

from .context import ToolContext, ToolError
from .registry import Risk, tool

CATEGORIES = ["profile", "preference", "project", "contact", "other"]


def _mem(ctx: ToolContext):
    if ctx.memory is None:
        raise ToolError("memory is disabled")
    return ctx.memory


@tool("Save a durable fact about the user to long-term memory (name, preferences, people, "
      "projects, routines). Write it as a full sentence in third person, e.g. "
      "'The user's sister is called Ayşe.'", risk=Risk.LOW,
      params={"fact": "the fact as a complete sentence",
              "category": "profile | preference | project | contact | other"}, group="memory")
def remember(ctx: ToolContext, fact: str, category: str = "other") -> str:
    category = category if category in CATEGORIES else "other"
    fid, status = _mem(ctx).add_fact(fact, category, source="assistant")
    return f"Memory {status} (#{fid}): {fact}"


@tool("Search long-term memory and past conversations for something the user told you before.",
      params={"query": "what to look for"}, group="memory", taints=True)
def recall(ctx: ToolContext, query: str) -> dict:
    mem = _mem(ctx)
    facts = mem.search_facts(query, k=6, min_similarity=0.45)
    convo = mem.search_messages(query, k=4)
    if not facts and not convo:
        return {"result": "Nothing relevant in memory."}
    return {"facts": [f"#{f.id} [{f.category}] {f.text}" for f in facts],
            "past_conversation": [f"{m['when']} {m['role']}: {m['content']}" for m in convo]}


@tool("Delete a memory by its id (from recall) when the user asks you to forget it.",
      risk=Risk.MEDIUM, params={"memory_id": "numeric id shown as #id"}, group="memory",
      describe=lambda a: f"Forget memory #{a.get('memory_id')}")
def forget(ctx: ToolContext, memory_id: int) -> str:
    if _mem(ctx).forget(int(memory_id)):
        return f"Forgot memory #{memory_id}."
    raise ToolError(f"no memory #{memory_id}")
