"""Example plugin: ask CYBERIANT about your local models.

Plugins are plain Python files in this folder or in %USERPROFILE%\\.cyberiant\\plugins.
Decorate a function with @tool; its first argument is the ToolContext, the rest
become the parameters the model fills in. Pick an honest risk level: anything
above the auto-approve level will ask the user first.
"""
from cyberiant.tools.context import ToolContext, ToolError
from cyberiant.tools.registry import Risk, tool


@tool("List the AI models installed in Ollama and which ones are loaded in GPU memory.",
      group="ollama")
def list_local_models(ctx: ToolContext) -> dict:
    installed = [f"{m['name']} ({m.get('size', 0) / 2**30:.1f} GB)" for m in ctx.llm.list_models()]
    loaded = [f"{m['name']}: {m.get('size_vram', 0) / max(1, m.get('size', 1)) * 100:.0f}% on GPU"
              for m in ctx.llm.running()]
    return {"installed": installed, "loaded": loaded or ["none"], "active_chat_model": ctx.model}


@tool("Free GPU memory by unloading an Ollama model (it reloads automatically when needed).",
      risk=Risk.LOW, params={"model": "model name, e.g. 'gemma4:e2b-it-qat'"}, group="ollama")
def unload_model(ctx: ToolContext, model: str) -> str:
    if model == ctx.model:
        raise ToolError("that is the model I am running on; unloading it would only slow the next reply")
    ctx.llm.unload(model)
    return f"Unloaded {model}."
