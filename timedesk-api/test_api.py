"""Tests for timedesk-api: python3 -m unittest discover timedesk-api (needs pynacl)."""

import base64
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from nacl.signing import SigningKey

TMP = tempfile.mkdtemp()
PEERS_FILE = os.path.join(TMP, "peers.sqlite3")
os.environ["TIMEDESK_PEERS"] = PEERS_FILE
os.environ["TIMEDESK_STATE"] = os.path.join(TMP, "state.sqlite3")
os.environ["TIMEDESK_RELEASES_URL"] = "https://updates.example/"

import api  # noqa: E402

SERVER_KEY = SigningKey.generate()
TEST_KEY = SigningKey.generate()


def setUpModule():
    con = sqlite3.connect(PEERS_FILE)
    con.execute("CREATE TABLE peer (id TEXT, created_at TEXT, info TEXT, pk BLOB)")
    con.execute("INSERT INTO peer VALUES ('SERVER1', '2026-11-01', '{}', ?)", (bytes(SERVER_KEY.verify_key),))
    con.execute("INSERT INTO peer VALUES ('TESTPC1', '2026-11-02', '{}', ?)", (bytes(TEST_KEY.verify_key),))
    con.commit()
    con.close()
    api.init_state()
    global ADMIN, CHECKIN
    ADMIN = ThreadingHTTPServer(("127.0.0.1", 0), api.Admin)
    CHECKIN = ThreadingHTTPServer(("127.0.0.1", 0), api.Checkin)
    for s in (ADMIN, CHECKIN):
        threading.Thread(target=s.serve_forever, daemon=True).start()


def tearDownModule():
    ADMIN.shutdown()
    CHECKIN.shutdown()


def call(server, method, path, body=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{server.server_address[1]}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
    )
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def checkin(device, key, **extra):
    ts = str(int(time.time()))
    sig = key.sign(api.checkin_message(device, ts, "", "")).signature
    body = {"id": device, "timestamp": ts, "signature": base64.b64encode(sig).decode(), "result_cmd": "", "result_error": ""}
    body.update(extra)
    return call(CHECKIN, "POST", "/checkin", body)


class UpdateTest(unittest.TestCase):
    def setUp(self):
        with api.state() as con:
            con.execute("DELETE FROM device_version")
            con.execute("UPDATE rollout SET stable = NULL, test = NULL, test_devices = '[]'")

    def test_old_builds_get_no_offer_and_keep_working(self):
        status, body = checkin("SERVER1", SERVER_KEY)
        self.assertEqual(status, 200)
        self.assertEqual(body, {"command": None, "update": None})

    def test_offers_the_rolled_out_release_with_its_manifest(self):
        self.assertEqual(call(ADMIN, "PUT", "/rollout", {"stable": "2026.12.01", "by": "staff"})[0], 200)
        _, body = checkin("SERVER1", SERVER_KEY, release="2026.11.27", flavor="host", auto_update=True)
        self.assertEqual(
            body["update"],
            {"release": "2026.12.01", "manifest_url": "https://updates.example/2026.12.01/manifest.json"},
        )
        # Already on it, or can't update itself: nothing to do.
        self.assertIsNone(checkin("SERVER1", SERVER_KEY, release="2026.12.01", flavor="host", auto_update=True)[1]["update"])
        self.assertIsNone(checkin("SERVER1", SERVER_KEY, release="2026.11.27", flavor="host", auto_update=False)[1]["update"])

    def test_test_pcs_get_the_test_release_first(self):
        call(ADMIN, "PUT", "/rollout", {"stable": "2026.11.27", "test": "2026.12.01", "test_devices": ["TESTPC1"]})
        self.assertEqual(
            checkin("TESTPC1", TEST_KEY, release="2026.11.27", flavor="client", auto_update=True)[1]["update"]["release"],
            "2026.12.01",
        )
        self.assertIsNone(checkin("SERVER1", SERVER_KEY, release="2026.11.27", flavor="host", auto_update=True)[1]["update"])

    def test_admin_sees_each_pcs_release_and_last_update(self):
        checkin(
            "SERVER1", SERVER_KEY, release="2026.11.27", flavor="host", auto_update=True,
            update={"release": "2026.12.01", "status": "rolled_back", "error": "didn't keep running", "at": 1764370000},
        )
        _, devices = call(ADMIN, "GET", "/devices")
        server = next(d for d in devices if d["id"] == "SERVER1")
        self.assertEqual(server["version"]["release"], "2026.11.27")
        self.assertEqual(server["version"]["flavor"], "host")
        self.assertEqual(server["version"]["update"]["status"], "rolled_back")
        self.assertIsNone(next(d for d in devices if d["id"] == "TESTPC1")["version"])

    def test_ignores_junk_version_fields(self):
        checkin("SERVER1", SERVER_KEY, release="x\"; rm", flavor="host", auto_update=True)
        checkin("TESTPC1", TEST_KEY, release="2026.11.27", flavor="other", auto_update=True)
        _, devices = call(ADMIN, "GET", "/devices")
        self.assertTrue(all(d["version"] is None for d in devices))

    def test_rollout_validation(self):
        self.assertEqual(call(ADMIN, "PUT", "/rollout", {"stable": "../evil"})[0], 400)
        self.assertEqual(call(ADMIN, "PUT", "/rollout", {"test_devices": "SERVER1"})[0], 400)
        self.assertEqual(call(ADMIN, "PUT", "/rollout", {})[0], 400)
        status, body = call(ADMIN, "PUT", "/rollout", {"test_devices": ["TESTPC1", "TESTPC1"], "by": "staff"})
        self.assertEqual(status, 200)
        self.assertEqual(body["test_devices"], ["TESTPC1"])
        self.assertEqual(body["releases_url"], "https://updates.example")
        # Clearing the release stops offers.
        call(ADMIN, "PUT", "/rollout", {"stable": "2026.12.01"})
        call(ADMIN, "PUT", "/rollout", {"stable": ""})
        self.assertIsNone(call(ADMIN, "GET", "/rollout")[1]["stable"])

    def test_bad_signature_is_still_refused(self):
        self.assertEqual(checkin("SERVER1", TEST_KEY, release="2026.11.27", flavor="host", auto_update=True)[0], 401)


if __name__ == "__main__":
    unittest.main()
