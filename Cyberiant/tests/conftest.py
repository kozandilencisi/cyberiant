import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MODELS = Path(os.environ.get("CYBERIANT_TEST_MODELS", "/opt/cyberiant-models"))


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERIANT_HOME", str(tmp_path / "jhome"))
    if MODELS.exists():
        (tmp_path / "jhome").mkdir(parents=True, exist_ok=True)
        os.symlink(MODELS, tmp_path / "jhome" / "models")
    return tmp_path / "jhome"


def ollama_up(model: str | None = None) -> bool:
    try:
        from cyberiant.llm import Ollama
        llm = Ollama()
        llm.version()
        return model is None or llm.has_model(model)
    except Exception:
        return False


def pytest_configure(config):
    config.addinivalue_line("markers", "ollama: needs a running Ollama with the test model")
    config.addinivalue_line("markers", "voice: needs the downloaded voice models")
