"""Payments API (demo sample, intentionally vulnerable). Do not deploy."""
import pickle
import sqlite3
import subprocess

from flask import Flask, jsonify, request

from config import DB_PATH, SESSION_SECRET

app = Flask(__name__)


@app.route("/api/diagnostics/ping")
def ping():
    host = request.args.get("host", "localhost")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)      # command injection
    return jsonify({"result": out.decode()})


@app.route("/api/customers/search")
def search():
    name = request.args.get("name", "")
    db = sqlite3.connect(DB_PATH)
    rows = db.execute("SELECT id, name FROM customers WHERE name = '" + name + "'").fetchall()   # SQL injection
    return jsonify(rows)


@app.route("/api/session/restore", methods=["POST"])
def restore():
    state = pickle.loads(request.data)                                   # unsafe deserialization
    return jsonify({"restored": bool(state)})


@app.route("/api/health")
def health():
    return jsonify({"ok": True, "secret_len": len(SESSION_SECRET)})
