"""CYBERIANT — a local, persistent cybersecurity intelligence brain.

The underlying LLM may change; the brain (structured SQLite + semantic vectors +
knowledge graph) persists independently of any model or conversation. Fully
local: no cloud database, no external AI API.
"""

__version__ = "1.0.4"

# Install the network egress guard before anything can make an outbound request.
# Policy (enforced, not incidental): the internet is read-only (GET/HEAD, never a
# body) and your documents are only ever sent to the local model/embedding
# endpoints — CYBERIANT never uploads or shares your knowledge. See net.py.
from . import net as _net  # noqa: E402
_net.install()

# Keep third-party libraries from spilling INFO logs into the interactive console
# — the user should see only the model's responses. flashrank / huggingface_hub
# (pulled in by the reranker) call logging.basicConfig() when the reranker loads,
# which otherwise makes httpx print a line for every HTTP request. Pinning these
# loggers to WARNING stops that regardless of when basicConfig runs.
import logging as _logging  # noqa: E402
for _qn in ("httpx", "httpcore", "urllib3", "flashrank", "huggingface_hub",
            "onnxruntime", "filelock", "sentence_transformers", "transformers"):
    _logging.getLogger(_qn).setLevel(_logging.WARNING)
