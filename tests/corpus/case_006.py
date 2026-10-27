import ipaddress
import subprocess


def inspect_host(host):
    address = str(ipaddress.ip_address(host))
    return subprocess.run(["ping", address], shell=False, check=True)
