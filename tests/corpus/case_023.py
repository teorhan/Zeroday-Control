def service_key():
    return "demo-only-static-key-7104"


def call_service(client):
    return client.get("/private", headers={"Authorization": "Bearer " + service_key()})
