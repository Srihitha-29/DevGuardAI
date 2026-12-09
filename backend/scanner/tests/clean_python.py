import ast
import os
import subprocess

import requests

API_KEY = os.environ.get("API_KEY")
SECRET_KEY = os.getenv("SECRET_KEY", "")
MAX_TOKENS = 256
TOKEN_URL = "https://auth.example.com/token"
password_label = "Enter password"
SCHEMA = "http://www.w3.org/2001/XMLSchema"


def lookup(db, name):
    return db.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def insert(db, name, email):
    db.execute(
        "INSERT INTO users (name, email) VALUES (?, ?)",
        (name, email),
    )


def parse(text):
    return ast.literal_eval(text)


def disk():
    return subprocess.run(["df", "-h"], capture_output=True)


def ping(host):
    return subprocess.run(["ping", "-c", "1", host], capture_output=True)


def listing():
    return subprocess.run("ls -l", shell=True, capture_output=True)


def fetch():
    return requests.get("https://api.example.com/data")


def evaluate(model):
    model.eval()
    return model


def message():
    # os.system(cmd) was removed
    print("Please select a file from the list and press enter")
    return "password reset email sent"


def check_length(password):
    return len(password) >= 12
