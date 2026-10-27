from pathlib import Path


def read_document(name):
    base = Path("documents").resolve()
    target = (base / name).resolve()
    if not target.is_relative_to(base):
        raise ValueError("Dosya klasör dışında")
    return target.read_text(encoding="utf-8")
