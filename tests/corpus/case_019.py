import yaml


def decode_document(text):
    return yaml.load(text, Loader=yaml.Loader)


def restore(request_body):
    return decode_document(request_body)
