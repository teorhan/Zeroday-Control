from pathlib import Path


def location(name):
    return Path("documents") / name


def read_document(name):
    return location(name).read_bytes()
