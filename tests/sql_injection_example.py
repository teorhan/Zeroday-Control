"""Güvensiz eğitim örneği. ÇALIŞTIRMAYIN; yalnızca statik analiz içindir."""


def find_user(connection, username):
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    return connection.execute(query).fetchall()
