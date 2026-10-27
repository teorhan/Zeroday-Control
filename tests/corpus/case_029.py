import tempfile


def temporary_output(data):
    name = tempfile.mktemp()
    with open(name, "w", encoding="utf-8") as stream:
        stream.write(data)
    return name
