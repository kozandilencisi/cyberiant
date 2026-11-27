"""CYBERIANT — a local, persistent cybersecurity intelligence brain.

The underlying LLM may change; the brain (structured SQLite + semantic vectors +
knowledge graph) persists independently of any model or conversation. Fully
local: no cloud database, no external AI API.
"""

__version__ = "1.0.0"

# Install the network egress guard before anything can make an outbound request.
# Policy (enforced, not incidental): the internet is read-only (GET/HEAD, never a
# body) and your documents are only ever sent to the local model/embedding
# endpoints — CYBERIANT never uploads or shares your knowledge. See net.py.
from . import net as _net  # noqa: E402
_net.install()
