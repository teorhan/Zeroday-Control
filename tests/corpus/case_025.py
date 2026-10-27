import random


def password_reset_code():
    return str(random.randint(100000, 999999))
