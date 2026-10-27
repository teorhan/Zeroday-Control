from pathlib import Path


def read_configuration():
    return Path("config", "settings.txt").read_text(encoding="utf-8")
