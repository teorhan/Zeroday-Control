"""Güvensiz eğitim örneği. ÇALIŞTIRMAYIN; yalnızca statik analiz içindir."""

import os


def ping_host(user_supplied_host):
    os.system("ping " + user_supplied_host)
