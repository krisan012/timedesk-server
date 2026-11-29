"""TimeDesk device API.

Two listeners, both on localhost only:
- 8080, admin: reached only by Timelapse Admin through the Workers VPC service. Lists devices and queues changes.
- 8081, check-in: the tunnel's public hostname points here. TimeDesk Host PCs collect their queued change, signed with
  the device key the TimeDesk server already holds, so only the PC itself can read it.
"""

import base64
import os
import json
import re
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

PEERS = os.environ.get("TIMEDESK_PEERS", "file:/opt/rustdesk/data/db_v2.sqlite3?mode=ro")
STATE = os.environ.get("TIMEDESK_STATE", "/var/lib/timedesk-api/commands.sqlite3")
CLOCK_WINDOW = 300
ID_RE = re.compile(r"^[a-zA-Z][\w-]{5,15}$")


def password_ok(p):
    return len(p) >= 8 and any(c.isdigit() for c in p) and any(c.isupper() for c in p) and any(c.islower() for c in p)


def peers():
    return sqlite3.connect(PEERS, uri=True)


def state():
    con = sqlite3.connect(STATE)
    con.row_factory = sqlite3.Row
    return con


def init_state():
    with state() as con:
        con.execute(
            """CREATE TABLE IF NOT EXISTS command (
                cmd TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                new_id TEXT,
                password TEXT,
                password_set INTEGER NOT NULL,
                notice INTEGER NOT NULL,
                status TEXT NOT NULL,
                error TEXT,
                created_by TEXT,
                created_at INTEGER NOT NULL,
                done_at INTEGER
            )"""
        )


def latest_commands():
    with state() as con:
        rows = con.execute("SELECT * FROM command ORDER BY created_at").fetchall()
    out = {}
    for r in rows:
        # An applied ID change moved the device to its new ID, so its history goes with it.
        key = r["new_id"] if r["status"] == "applied" and r["new_id"] else r["device_id"]
        out[key] = {
            "cmd": r["cmd"],
            "new_id": r["new_id"],
            "password_set": bool(r["password_set"]),
            "status": r["status"],
            "error": r["error"],
            "created_by": r["created_by"],
            "created_at": r["created_at"],
            "done_at": r["done_at"],
        }
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 4096:
            return None
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None


class Admin(Handler):
    def do_GET(self):
        if self.path != "/devices":
            return self.reply(404, {"error": "not found"})
        con = peers()
        try:
            rows = con.execute("SELECT id, created_at, info FROM peer ORDER BY created_at DESC").fetchall()
        finally:
            con.close()
        commands = latest_commands()
        self.reply(200, [
            {"id": r[0], "created_at": r[1], "ip": json.loads(r[2] or "{}").get("ip"), "command": commands.get(r[0])}
            for r in rows
        ])

    def do_POST(self):
        m = re.fullmatch(r"/devices/([^/]+)/command", self.path)
        data = self.body()
        if not m or data is None:
            return self.reply(404 if not m else 400, {"error": "bad request"})
        device = m.group(1)
        new_id = (data.get("new_id") or "").strip()
        password = data.get("password") or ""
        if not new_id and not password:
            return self.reply(400, {"error": "Nothing to change"})
        if new_id and not ID_RE.match(new_id):
            return self.reply(400, {"error": "The new ID must be 6 to 16 letters, digits, _ or -, starting with a letter"})
        if password and not password_ok(password):
            return self.reply(400, {"error": "The password needs 8+ characters with an uppercase letter, a lowercase letter and a digit"})
        con = peers()
        try:
            if not con.execute("SELECT 1 FROM peer WHERE id = ?", (device,)).fetchone():
                return self.reply(404, {"error": "No such device"})
            if new_id and new_id != device and con.execute("SELECT 1 FROM peer WHERE id = ?", (new_id,)).fetchone():
                return self.reply(409, {"error": "That ID is already taken"})
        finally:
            con.close()
        cmd = secrets.token_hex(8)
        with state() as st:
            st.execute("UPDATE command SET status = 'cancelled', password = NULL WHERE device_id = ? AND status = 'pending'", (device,))
            st.execute(
                "INSERT INTO command VALUES (?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?, NULL)",
                (cmd, device, new_id or None, password or None, 1 if password else 0, 1 if data.get("notice") else 0,
                 str(data.get("by") or "")[:200], int(time.time())),
            )
        self.reply(200, {"cmd": cmd})

    def do_DELETE(self):
        m = re.fullmatch(r"/devices/([^/]+)/command", self.path)
        if not m:
            return self.reply(404, {"error": "not found"})
        with state() as st:
            n = st.execute(
                "UPDATE command SET status = 'cancelled', password = NULL, done_at = ? WHERE device_id = ? AND status = 'pending'",
                (int(time.time()), m.group(1)),
            ).rowcount
        self.reply(200, {"cancelled": n})


def checkin_message(device, timestamp, result_cmd, result_error):
    return f"timedesk-checkin\n{device}\n{timestamp}\n{result_cmd}\n{result_error}".encode()


class Checkin(Handler):
    def do_POST(self):
        data = self.body()
        if self.path != "/checkin" or data is None:
            return self.reply(404, {"error": "not found"})
        device = str(data.get("id") or "")
        timestamp = str(data.get("timestamp") or "")
        result_cmd = str(data.get("result_cmd") or "")
        result_error = str(data.get("result_error") or "")[:300]
        con = peers()
        try:
            row = con.execute("SELECT pk FROM peer WHERE id = ?", (device,)).fetchone()
        finally:
            con.close()
        try:
            VerifyKey(bytes(row[0])).verify(
                checkin_message(device, timestamp, result_cmd, result_error), base64.b64decode(data.get("signature") or "")
            )
        except (TypeError, ValueError, BadSignatureError):
            return self.reply(401, {"error": "unauthorized"})
        now = int(time.time())
        if not timestamp.isdigit() or abs(now - int(timestamp)) > CLOCK_WINDOW:
            return self.reply(401, {"error": "clock", "server_time": now})
        with state() as st:
            if result_cmd:
                st.execute(
                    """UPDATE command SET status = ?, error = ?, password = NULL, done_at = ?
                       WHERE cmd = ? AND status = 'pending' AND (device_id = ? OR new_id = ?)""",
                    ("failed" if result_error else "applied", result_error or None, now, result_cmd, device, device),
                )
            r = st.execute(
                "SELECT * FROM command WHERE status = 'pending' AND (device_id = ? OR new_id = ?) ORDER BY created_at DESC LIMIT 1",
                (device, device),
            ).fetchone()
        command = None
        if r:
            command = {"cmd": r["cmd"], "new_id": r["new_id"] or "", "password": r["password"] or "", "notice": bool(r["notice"])}
        self.reply(200, {"command": command})


if __name__ == "__main__":
    init_state()
    checkin = ThreadingHTTPServer(("127.0.0.1", 8081), Checkin)
    threading.Thread(target=checkin.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", 8080), Admin).serve_forever()
