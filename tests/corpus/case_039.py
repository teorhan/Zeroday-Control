import requests


def request_page(url):
    return requests.get(url, verify=False, timeout=5)


def fetch_status(url):
    return request_page(url).text
