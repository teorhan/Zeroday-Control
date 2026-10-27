import os as operating


def wrap(value):
    return "nslookup " + value


def inspect_host(host):
    operating.system(wrap(host))
