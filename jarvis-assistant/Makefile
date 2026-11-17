# Dev shortcuts for the jarvis-assistant app. Uses `>` instead of a tab for recipe lines.
.RECIPEPREFIX = >
.DEFAULT_GOAL := help
PY ?= python3
JARVIS_HOME ?= /tmp/jarvis-dev-home

.PHONY: help install dev lint fmt test smoke serve clean

help:
> @echo "Targets:"
> @echo "  install  core runtime deps (browser app)"
> @echo "  dev      editable install + dev tools (ruff, pytest, fpdf2)"
> @echo "  lint     ruff check"
> @echo "  fmt      ruff check --fix"
> @echo "  test     offline test suite"
> @echo "  smoke    CLI boots without Ollama (hermes/health)"
> @echo "  serve    run the browser app (jarvis serve)"
> @echo "  clean    remove caches/build artifacts"

install:
> $(PY) -m pip install -r requirements.txt

dev:
> $(PY) -m pip install -e ".[dev]"

lint:
> ruff check jarvis tests

fmt:
> ruff check jarvis tests --fix

test:
> JARVIS_HOME=$(JARVIS_HOME) $(PY) -m pytest -q -p no:cacheprovider \
>   --ignore=tests/test_remote.py --ignore=tests/test_voice.py \
>   --ignore=tests/test_automation.py --ignore=tests/test_robustness.py \
>   --ignore=tests/test_lite_browser.py

smoke:
> JARVIS_HOME=$(JARVIS_HOME) $(PY) -m jarvis hermes list
> JARVIS_HOME=$(JARVIS_HOME) $(PY) -m jarvis health --json

serve:
> $(PY) -m jarvis serve

clean:
> rm -rf build dist *.egg-info .pytest_cache
> find . -name __pycache__ -type d -prune -exec rm -rf {} +
