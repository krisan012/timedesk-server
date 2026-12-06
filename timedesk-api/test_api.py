"""Run with: python3 test_api.py (needs python3-nacl)."""

import json
import os
import sqlite3
import tempfile
import threading
import unittest
import urllib.request

os.environ["TIMEDESK_STATE"] = os.path.join(tempfile.mkdtemp(), "state.sqlite3")

import api  # noqa: E402


def put_rollout(port, body):
    req = urllib.request.Request(f"http://127.0.0.1:{port}/rollout", json.dumps(body).encode(), method="PUT")
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


class HostRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A rollout saved before the Host release existed, as on the live server.
        con = sqlite3.connect(os.environ["TIMEDESK_STATE"])
        con.execute("CREATE TABLE rollout (one INTEGER PRIMARY KEY CHECK (one = 1), stable TEXT, test TEXT, "
                    "test_devices TEXT NOT NULL, updated_by TEXT, updated_at INTEGER)")
        con.execute("INSERT INTO rollout VALUES (1, '0.1.0-beta', NULL, '[]', 'old', 0)")
        con.commit()
        con.close()
        api.init_state()
        cls.server = api.ThreadingHTTPServer(("127.0.0.1", 0), api.Admin)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_hosts_follow_stable_until_a_host_release_is_set(self):
        self.assertEqual(api.read_rollout()["stable"], "0.1.0-beta")
        self.assertEqual(api.target_release("pc1", "host"), "0.1.0-beta")

        put_rollout(self.port, {"stable": "0.2.0-beta", "stable_host": "0.1.0-beta"})
        self.assertEqual(api.target_release("pc1", "client"), "0.2.0-beta")
        self.assertEqual(api.target_release("pc1", "host"), "0.1.0-beta")

        # The admin page from before this change sends no stable_host; it must not reset Host PCs.
        put_rollout(self.port, {"stable": "0.3.0-beta"})
        self.assertEqual(api.target_release("pc1", "host"), "0.1.0-beta")

        put_rollout(self.port, {"stable": "0.3.0-beta", "test": "0.4.0-beta", "test_devices": ["pc1234"]})
        self.assertEqual(api.target_release("pc1234", "host"), "0.4.0-beta")


if __name__ == "__main__":
    unittest.main()
