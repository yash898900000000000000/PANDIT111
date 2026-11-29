
from flask import Flask, request, redirect, session, render_template_string
import sqlite3
import secrets
import os
from datetime import datetime, timedelta

app = Flask(__name__)
app.secret_key = os.environ.get(
    "VIP_SECRET",
    secrets.token_hex(32)
)

DB = "vip_panel.db"

ADMIN_USER = os.environ.get("VIP_ADMIN", "PANDIT__01$")
ADMIN_PASS = os.environ.get("VIP_PASSWORD", "PANDIT00@")

def database():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("""
        CREATE TABLE IF NOT EXISTS keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            app_name TEXT NOT NULL,
            license_key TEXT UNIQUE NOT NULL,
            created TEXT NOT NULL,
            expires TEXT NOT NULL,
            status TEXT DEFAULT 'Active'
        )
    """)
    con.commit()
    return con

PAGE = """
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VIP PANDIT</title>
<style>
*{box-sizing:border-box}
body{
 margin:0;background:#080d18;color:white;
 font-family:Arial,sans-serif;
}
header{
 background:#111b2d;padding:20px;
 text-align:center;border-bottom:2px solid #00e5ff;
}
header h1{color:#00e5ff;margin:0}
.container{max-width:900px;margin:25px auto;padding:15px}
.card{
 background:#111b2d;padding:20px;
 border:1px solid #263b56;
 border-radius:12px;margin-bottom:20px;
}
h2{color:#00e5ff}
input,select{
 width:100%;padding:13px;margin:8px 0;
 background:#080d18;color:white;
 border:1px solid #344b68;border-radius:7px;
}
button{
 background:#00c9e8;color:#00121b;
 border:0;padding:12px 18px;
 border-radius:7px;font-weight:bold;
 cursor:pointer;
}
.logout{background:#e74c3c;color:white}
table{width:100%;border-collapse:collapse}
td,th{
 padding:10px;text-align:left;
 border-bottom:1px solid #344b68;
 font-size:13px;overflow-wrap:anywhere;
}
a{color:#00e5ff}
.status{color:#4dff9a}
.small{color:#9eb2ca;font-size:12px}
</style>
</head>
<body>
<header>
<h1>VIP PANDIT</h1>
<p>KEY MANAGEMENT PANEL</p>
</header>

<div class="container">
{% if not logged %}
<div class="card">
<h2>ADMIN LOGIN</h2>
<form method="POST" action="/login">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button type="submit">LOGIN</button>
</form>
{% if error %}<p style="color:#ff5555">{{error}}</p>{% endif %}
</div>
{% else %}
<div class="card">
<h2>Dashboard</h2>
<p>Welcome, Administrator</p>
<p>Total Keys: {{total}}</p>
<p>Active Keys: {{active}}</p>
<a href="/logout"><button class="logout">LOGOUT</button></a>
</div>

<div class="card">
<h2>GENERATE NEW KEY</h2>
<form method="POST" action="/generate">
<input name="app_name" placeholder="App Name" required>
<select name="days">
<option value="1">1 Day</option>
<option value="7">7 Days</option>
<option value="30">30 Days</option>
<option value="90">90 Days</option>
</select>
<button type="submit">GENERATE KEY</button>
</form>
</div>

<div class="card">
<h2>KEY MANAGEMENT</h2>
<table>
<tr>
<th>App</th><th>Key</th><th>Expiry</th><th>Status</th><th>Action</th>
</tr>
{% for k in keys %}
<tr>
<td>{{k.app_name}}</td>
<td>{{k.license_key}}</td>
<td>{{k.expires}}</td>
<td class="status">{{k.status}}</td>
<td>
{% if k.status == 'Active' %}
<form method="POST" action="/revoke/{{k.id}}">
<button class="logout">Revoke</button>
</form>
{% else %}
Revoked
{% endif %}
</td>
</tr>
{% endfor %}
</table>
</div>
{% endif %}
</div>
</body>
</html>
"""

@app.route("/")
def home():
    if not session.get("admin"):
        return render_template_string(
            PAGE, logged=False, error=""
        )

    con = database()
    keys = con.execute(
        "SELECT * FROM keys ORDER BY id DESC"
    ).fetchall()

    total = len(keys)
    active = sum(
        1 for k in keys
        if k["status"] == "Active"
        and datetime.strptime(
            k["expires"], "%Y-%m-%d %H:%M"
        ) > datetime.now()
    )

    con.close()
    return render_template_string(
        PAGE, logged=True, keys=keys,
        total=total, active=active
    )

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if username == ADMIN_USER and password == ADMIN_PASS:
        session["admin"] = True
        return redirect("/")

    return render_template_string(
        PAGE, logged=False,
        error="Wrong username or password"
    ), 401

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

@app.route("/generate", methods=["POST"])
def generate():
    if not session.get("admin"):
        return redirect("/")

    app_name = request.form.get("app_name", "").strip()[:80]

    try:
        days = int(request.form.get("days", "1"))
    except ValueError:
        return "Invalid duration", 400

    if not app_name or days not in (1, 7, 30, 90):
        return "Invalid input", 400

    key = "VIP-" + secrets.token_hex(12).upper()
    now = datetime.now()
    expiry = now + timedelta(days=days)

    con = database()
    con.execute("""
        INSERT INTO keys
        (app_name, license_key, created, expires)
        VALUES (?, ?, ?, ?)
    """, (
        app_name, key,
        now.strftime("%Y-%m-%d %H:%M"),
        expiry.strftime("%Y-%m-%d %H:%M")
    ))
    con.commit()
    con.close()

    return redirect("/")

@app.route("/revoke/<int:key_id>", methods=["POST"])
def revoke(key_id):
    if not session.get("admin"):
        return redirect("/")

    con = database()
    con.execute(
        "UPDATE keys SET status='Revoked' WHERE id=?",
        (key_id,)
    )
    con.commit()
    con.close()

    return redirect("/")

@app.route("/api/verify", methods=["POST"])
def verify():
    data = request.get_json(silent=True) or {}
    key = data.get("key", "")
    app_name = data.get("app_name", "")

    con = database()
    result = con.execute(
        "SELECT * FROM keys WHERE license_key=? AND app_name=?",
        (key, app_name)
    ).fetchone()
    con.close()

    if not result:
        return {"valid": False, "message": "Invalid key"}

    expiry = datetime.strptime(
        result["expires"], "%Y-%m-%d %H:%M"
    )

    if result["status"] != "Active" or expiry <= datetime.now():
        return {"valid": False, "message": "Expired or revoked"}

    return {"valid": True, "message": "Key verified"}
@app.route("/ping")
def ping():
    return "VIP PANDIT SERVER OK"

if __name__ == "__main__":
    database()
    app.run(host="127.0.0.1", port=5000, debug=False)
