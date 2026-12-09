import hashlib
import pickle
import random
import sqlite3
import subprocess


def find_user(db: sqlite3.Connection, name: str):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


def find_user_safe(db: sqlite3.Connection, name: str):
    return db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def ping(host: str):
    return subprocess.run("ping -c 1 " + host, shell=True)


def load_session(blob: bytes):
    return pickle.loads(blob)


def store_password(password: str):
    return hashlib.md5(password.encode()).hexdigest()


def roll_dice():
    return random.randint(1, 6)
