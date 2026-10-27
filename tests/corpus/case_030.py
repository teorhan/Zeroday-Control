import tempfile


def temporary_output(data):
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as stream:
        stream.write(data)
        stream.seek(0)
        return stream.read()
