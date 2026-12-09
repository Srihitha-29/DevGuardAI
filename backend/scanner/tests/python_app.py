import os
import sqlite3
import subprocess

import requests
from flask import Flask, request

app = Flask(__name__)

API_KEY = "sk_live_FAKE4f8a9c2e7b1d4036"
SECRET_KEY = "mysecretkey123"
AWS_SECRET_ACCESS_KEY = "FAKEwJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

DEFAULT_PASSWORD = "123456"


def get_db():
    return sqlite3.connect("app.db")


def is_valid_password(password):
    return len(password) >= 4


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    if not is_valid_password(password):
        return "Invalid password", 400
    db = get_db()
    db.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        (username, password),
    )
    db.commit()
    return "Registered"


@app.route("/user")
def get_user():
    name = request.args.get("name", "")
    db = get_db()
    query = "SELECT * FROM users WHERE username = '" + name + "'"
    rows = db.execute(query).fetchall()
    return str(rows)


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    db = get_db()
    row = db.execute(
        f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    ).fetchone()
    return "OK" if row else "Denied"


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    os.system("ping -c 1 " + host)
    return "Done"


@app.route("/list")
def list_dir():
    folder = request.args.get("folder", ".")
    output = subprocess.check_output("ls " + folder, shell=True)
    return output


@app.route("/calc")
def calc():
    expression = request.args.get("expr", "0")
    return str(eval(expression))


@app.route("/run", methods=["POST"])
def run_snippet():
    snippet = request.form["code"]
    exec(snippet)
    return "Executed"


@app.route("/weather")
def weather():
    city = request.args.get("city", "London")
    resp = requests.get("http://api.weather-example.com/data?city=" + city)
    return resp.text


def charge_card(amount):
    return requests.post("http://payments.example.com/charge", data={"amount": amount})


if __name__ == "__main__":
    app.run()
