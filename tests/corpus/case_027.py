from random import choice


def choose_char():
    return choice("abcdefghijklmnopqrstuvwxyz0123456789")


def password_reset_token():
    return "".join(choose_char() for _ in range(24))
