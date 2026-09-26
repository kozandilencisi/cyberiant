# Threat-intel knowledge base

A living reference the security agents read to stay current. It is **not** model training —
Claude's weights don't change — it's a local, searchable corpus of recent bug-bounty
techniques and writeups the agents can draw on (RAG-style), plus a feed the Analyst
Workbench displays in its **Intel** tab.

## Files

- `intel.json` — the structured feed. Each entry has `id`, `date`, `title`, `class`,
  `tags`, `source`, `url`, `summary`, and a practical `takeaway` that points at the
  matching `bug-bounty-methodology` reference file. This is the file the workbench tab loads.
- `entries/` — optional longer dated notes.

## How it's maintained

A recurring **collector Routine** runs every 4 hours (until you stop it). Each run it:

1. Searches reputable sources for recent **bug-bounty writeups & techniques**.
2. Appends new, de-duplicated entries to `intel.json` (kept to the most recent ~200).
3. Commits and pushes to the working branch, and refreshes the workbench Intel tab.

To **stop** it: tell Claude "stop the intel collector" (it deletes the Routine), or remove
the Routine from your Routines list.

## Scope & ethics

Sources are reputable, public security research and disclosed reports. Content is for
**authorized testing and education** only. The collector does not scrape targets, does not
run against any live system, and pulls only from public research/news at a modest cadence.
