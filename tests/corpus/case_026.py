import secrets


def password_reset_token():
    return secrets.token_urlsafe(32)
