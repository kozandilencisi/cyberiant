"""Timers, reminders and a to-do list (persisted in memory.db)."""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from .context import ToolContext, ToolError
from .registry import Risk, tool


def parse_when(minutes: float | None, at: str | None, now: datetime | None = None) -> datetime:
    now = now or datetime.now()
    if minutes:
        return now + timedelta(minutes=float(minutes))
    if not at:
        raise ToolError("give either minutes from now or a time")
    text = at.strip().lower()
    m = re.fullmatch(r"in\s+(\d+(?:\.\d+)?)\s*(second|sec|minute|min|hour|hr|day)s?", text)
    if m:
        n, unit = float(m.group(1)), m.group(2)
        mult = {"second": 1 / 60, "sec": 1 / 60, "minute": 1, "min": 1, "hour": 60, "hr": 60,
                "day": 1440}[unit]
        return now + timedelta(minutes=n * mult)
    tomorrow = "tomorrow" in text
    text = re.sub(r"\b(tomorrow|today|at)\b", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    m = re.fullmatch(r"(\d{1,2})(?::(\d{2}))?\s*(am|pm)?", text.replace(".", ":"))
    if not m:
        raise ToolError(f"could not understand the time '{at}'; use HH:MM or YYYY-MM-DD HH:MM")
    hour, minute, ampm = int(m.group(1)), int(m.group(2) or 0), m.group(3)
    if ampm == "pm" and hour < 12:
        hour += 12
    if ampm == "am" and hour == 12:
        hour = 0
    if hour > 23 or minute > 59:
        raise ToolError(f"invalid time '{at}'")
    when = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if tomorrow or when <= now:
        when += timedelta(days=1)
    return when


def _mem(ctx: ToolContext):
    if ctx.memory is None:
        raise ToolError("memory is disabled, so reminders are unavailable")
    return ctx.memory


@tool("Set a timer or reminder. Give minutes from now OR a clock time.", risk=Risk.LOW,
      params={"text": "what to remind about, e.g. 'take the pizza out'",
              "minutes": "minutes from now (e.g. 10 for a 10-minute timer)",
              "at": "clock time like '18:30', 'tomorrow 9am' or '2026-12-01 09:00'"},
      group="tasks")
def set_reminder(ctx: ToolContext, text: str, minutes: float = 0, at: str = "") -> str:
    when = parse_when(minutes or None, at or None)
    rid = _mem(ctx).add_reminder(when.timestamp(), text)
    delta = when - datetime.now()
    mins = max(0, round(delta.total_seconds() / 60))
    rel = f"in {mins} minute{'s' if mins != 1 else ''}" if mins < 120 else when.strftime("%a %d %b %H:%M")
    return f"Reminder #{rid} set for {when.strftime('%H:%M')} ({rel}): {text}"


@tool("List upcoming reminders and timers.", group="tasks", taints=True)
def list_reminders(ctx: ToolContext) -> list[str]:
    items = _mem(ctx).pending_reminders()
    return [f"#{r['id']} {datetime.fromtimestamp(r['due']).strftime('%a %d %b %H:%M')}: {r['text']}"
            for r in items] or ["No pending reminders."]


@tool("Cancel a reminder or timer by id.", risk=Risk.LOW, params={"reminder_id": "id number"},
      group="tasks")
def cancel_reminder(ctx: ToolContext, reminder_id: int) -> str:
    if _mem(ctx).finish_reminder(int(reminder_id)):
        return f"Cancelled reminder #{reminder_id}."
    raise ToolError(f"no pending reminder #{reminder_id}")


@tool("Add an item to the to-do list.", risk=Risk.LOW, params={"item": "the task"}, group="tasks")
def add_todo(ctx: ToolContext, item: str) -> str:
    return f"Added to-do #{_mem(ctx).add_todo(item)}: {item}"


@tool("Show the to-do list.", group="tasks", taints=True)
def list_todos(ctx: ToolContext) -> list[str]:
    return [f"#{t['id']} {t['text']}" for t in _mem(ctx).todos()] or ["The to-do list is empty."]


@tool("Mark a to-do item as done.", risk=Risk.LOW, params={"todo_id": "id number"}, group="tasks")
def complete_todo(ctx: ToolContext, todo_id: int) -> str:
    if _mem(ctx).complete_todo(int(todo_id)):
        return f"Marked #{todo_id} done."
    raise ToolError(f"no open to-do #{todo_id}")
