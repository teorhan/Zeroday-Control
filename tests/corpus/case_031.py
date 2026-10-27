import tempfile


def choose_filename():
    return tempfile.mktemp()


def temporary_output(data):
    name = choose_filename()
    with open(name, "w", encoding="utf-8") as stream:
        stream.write(data)
    return name
