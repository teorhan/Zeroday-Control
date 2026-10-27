"""Eğitim amaçlı statik analiz örneği; dosyayı uygulamaya yükleyin."""


def find_user(connection, username):
    return connection.execute(
        "SELECT id, username FROM users WHERE username = ?", (username,)
    ).fetchone()
