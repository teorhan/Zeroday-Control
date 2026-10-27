from subprocess import run as launch


def inspect_host(host):
    launch(f"nslookup {host}", shell=True)
