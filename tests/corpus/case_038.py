import requests


def fetch_status():
    return requests.get("https://example.invalid/status", verify=True, timeout=5).text
