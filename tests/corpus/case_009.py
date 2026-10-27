from pathlib import Path


def read_document(name):
    target = Path("documents") / name
    return target.read_text(encoding="utf-8")
