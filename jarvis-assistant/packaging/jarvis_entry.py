"""PyInstaller entry point for JARVIS.exe.

A thin wrapper around the real CLI (`jarvis.__main__:main`). Packaging a wrapper rather than
the module keeps the frozen entry trivial and lets `multiprocessing.freeze_support()` run first
(a safe no-op unless a dependency spawns a child process).
"""
import multiprocessing
import sys


def main() -> int:
    multiprocessing.freeze_support()
    from jarvis.__main__ import main as jarvis_main
    return jarvis_main()


if __name__ == "__main__":
    sys.exit(main())
