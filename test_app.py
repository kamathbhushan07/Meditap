"""
End-to-end tests. The ESP32 is simulated with plain HTTP POSTs.
Run from this folder:   python -m unittest -v
"""
import os
import sqlite3
import tempfile
import unittest

_tmp = tempfile.mkdtemp()
os.environ["PHR_DB"] = os.path.join(_tmp, "test.db")
os.environ["PHR_SECRET_KEY"] = "test-secret"
os.environ["PHR_DEVICE_KEY"] = "test-device-key"

import app as phr  # noqa: E402

DEV = {"X-Device-Key": "test-device-key"}
STAFF_CARD = "AABBCCDD"
PATIENT_CARD = "11223344"
STRANGER_CARD = "DEADBEEF"


class Flow(unittest.TestCase):
    def setUp(self):
        if os.path.exists(phr.DB_PATH):
            os.remove(phr.DB_PATH)
        phr.init_db()
        self.c = phr.app.test_client()

    # ---- helpers -----------------------------------------------------------
    def token(self, client=None):
        client = client or self.c
        client.get("/login")
        with client.session_transaction() as s:
            return s["csrf"]

    def post(self, url, data=None, client=None):
        client = client or self.c
        data = dict(data or {})
        data["csrf_token"] = self.token(client)
        return client.post(url, data=data)

    def scan(self, uid, key=DEV):
        return self.c.post("/api/device/scan", json={"uid": uid, "device_id": "esp32-test"}, headers=key)

    def login_pw(self, user="admin", pw="admin123", client=None):
        return self.post("/login", {"username": user, "password": pw}, client)

    def db(self):
        d = sqlite3.connect(phr.DB_PATH)
        d.row_factory = sqlite3.Row
        return d

    def actions(self):
        return [r["action"] for r in self.db().execute("SELECT action FROM audit_log ORDER BY id")]

    # ---- tests -------------------------------------------------------------
    def test_device_key_required(self):
        r = self.scan(STAFF_CARD, key={"X-Device-Key": "wrong"})
        self.assertEqual(r.status_code, 401)
        self.assertIn("DEVICE_AUTH_FAILED", self.actions())

    def test_unknown_card_denied_and_logged(self):
        r = self.scan(STRANGER_CARD)
        self.assertEqual(r.get_json()["status"], "denied")
        self.assertIn("CARD_SCAN_DENIED", self.actions())

    def test_device_reply_is_compact_json_for_the_arduino_parser(self):
        body = self.scan(STRANGER_CARD).get_data(as_text=True)
        self.assertIn('"status":"denied"', body)      # no spaces: firmware searches for this exact text

    def test_password_login_logout_and_failed_login_logged(self):
        self.login_pw(pw="nope")
        self.assertIn("LOGIN_FAILED", self.actions())
        r = self.login_pw()
        self.assertEqual(self.c.get("/dashboard").status_code, 200)
        self.post("/logout")
        self.assertEqual(self.c.get("/dashboard").status_code, 302)
        acts = self.actions()
        self.assertIn("LOGIN_SUCCESS", acts)
        self.assertIn("LOGOUT", acts)

    def test_lockout_after_five_failures(self):
        for _ in range(5):
            self.login_pw(user="drrao", pw="wrong")
        self.login_pw(user="drrao", pw="doctor123")          # correct, but locked
        self.assertEqual(self.c.get("/dashboard").status_code, 302)
        self.assertIn("ACCOUNT_LOCKED", self.actions())

    def test_csrf_blocks_forged_post(self):
        r = self.c.post("/login", data={"username": "admin", "password": "admin123"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/dashboard").status_code, 302)   # still not signed in

    def test_full_card_workflow(self):
        # admin enrols a doctor card from an unknown tap
        self.login_pw()
        self.scan(STAFF_CARD)
        self.assertEqual(self.c.get("/api/last-unknown-card").get_json()["uid"], STAFF_CARD)
        r = self.post("/admin/users", {"username": "drmehta", "full_name": "Dr. Mehta", "role": "doctor",
                                       "password": "longpassword", "pin": "4321", "card_uid": STAFF_CARD})
        self.assertEqual(r.status_code, 302)
        self.post("/logout")

        # doctor signs in with card + PIN (wrong PIN first)
        self.scan(STAFF_CARD)
        self.assertTrue(self.c.get("/api/poll-card-login").get_json()["found"])
        self.post("/login/card", {"pin": "0000"})
        self.assertEqual(self.c.get("/dashboard").status_code, 302)
        self.scan(STAFF_CARD)
        self.c.get("/api/poll-card-login")
        self.post("/login/card", {"pin": "4321"})
        self.assertEqual(self.c.get("/dashboard").status_code, 200)

        # register a patient with a card
        self.scan(PATIENT_CARD)
        r = self.post("/patient/new", {"full_name": "Test Patient", "age": "30", "card_uid": PATIENT_CARD})
        self.assertEqual(r.status_code, 302)
        pid = int(r.headers["Location"].rstrip("/").split("/")[-1])

        # tapping the patient card opens the record in the browser
        self.scan(PATIENT_CARD)
        found = self.c.get("/api/poll-patient-scan").get_json()
        self.assertTrue(found["found"])
        self.assertEqual(found["patient_id"], pid)
        self.assertFalse(self.c.get("/api/poll-patient-scan").get_json()["found"])   # consumed once
        self.assertEqual(self.c.get(f"/patient/{pid}?via=card").status_code, 200)

        # add, then edit a record
        self.post(f"/patient/{pid}/records", {"diagnosis": "Fever", "notes": "Rest", "temperature": "38.5"})
        rid = self.db().execute("SELECT id FROM records").fetchone()["id"]
        self.post(f"/records/{rid}/edit", {"diagnosis": "Viral fever", "notes": "Rest", "temperature": "38.5"})
        row = self.db().execute("SELECT * FROM records WHERE id=?", (rid,)).fetchone()
        self.assertEqual(row["diagnosis"], "Viral fever")
        self.assertEqual(row["updated_by"], "Dr. Mehta")
        self.assertEqual(self.db().execute("SELECT COUNT(*) FROM record_versions").fetchone()[0], 1)
        edit = self.db().execute("SELECT details, actor FROM audit_log WHERE action='RECORD_EDITED'").fetchone()
        self.assertIn("Fever", edit["details"])
        self.assertIn("Viral fever", edit["details"])
        self.assertIn("drmehta", edit["actor"])

        # device vitals attach to the patient
        r = self.c.post("/api/device/vitals", json={"uid": PATIENT_CARD, "temperature": 37.2, "device_id": "esp32-test"},
                        headers=DEV)
        self.assertEqual(r.get_json()["status"], "granted")
        v = self.db().execute("SELECT * FROM records WHERE kind='vitals'").fetchone()
        self.assertEqual(v["temperature"], 37.2)
        r = self.c.post("/api/device/vitals", json={"uid": PATIENT_CARD, "temperature": 99}, headers=DEV)
        self.assertEqual(r.status_code, 400)                 # impossible reading rejected

        # a doctor must not reach admin pages
        self.assertEqual(self.c.get("/admin/logs").status_code, 403)
        self.assertIn("ACCESS_DENIED", self.actions())

        acts = self.actions()
        for a in ("PATIENT_CREATED", "PATIENT_VIEWED", "RECORD_ADDED", "RECORD_EDITED", "VITALS_RECORDED"):
            self.assertIn(a, acts)

    def test_card_cannot_be_registered_twice(self):
        self.login_pw()
        self.post("/patient/new", {"full_name": "A", "card_uid": PATIENT_CARD})
        r = self.post("/patient/new", {"full_name": "B", "card_uid": PATIENT_CARD})
        self.assertEqual(r.status_code, 400)

    def test_hash_chain_detects_tampering(self):
        self.login_pw()
        self.post("/logout")
        ok, _, _ = phr.verify_chain(self.db())
        self.assertTrue(ok)
        d = self.db()
        d.execute("UPDATE audit_log SET actor='someone else' WHERE action='LOGIN_SUCCESS'")
        d.commit()
        ok, bad_id, why = phr.verify_chain(self.db())
        self.assertFalse(ok)
        self.assertIsNotNone(bad_id)
        # deleting a row from the middle is caught too
        if os.path.exists(phr.DB_PATH):
            os.remove(phr.DB_PATH)
        phr.init_db()
        self.login_pw()
        self.post("/logout")
        d = self.db()
        d.execute("DELETE FROM audit_log WHERE id=2")
        d.commit()
        ok, _, why = phr.verify_chain(self.db())
        self.assertFalse(ok)

    def test_admin_pages_render(self):
        self.login_pw()
        for url in ("/dashboard", "/patient/new", "/patient/1", "/admin/users", "/admin/logs",
                    "/admin/logs?verify=1", "/admin/logs.csv", "/admin/logs?action=LOGIN_SUCCESS&q=admin"):
            self.assertEqual(self.c.get(url).status_code, 200, url)
        self.assertEqual(self.c.get("/patient/9999").status_code, 404)
        page = self.c.get("/admin/logs?verify=1").get_data(as_text=True)
        self.assertIn("Chain intact", page)

    def test_session_idle_timeout(self):
        self.login_pw()
        with self.c.session_transaction() as s:
            s["last_active"] = 0
        self.assertEqual(self.c.get("/dashboard").status_code, 302)
        self.assertIn("SESSION_TIMEOUT", self.actions())

    def test_xss_is_escaped(self):
        self.login_pw()
        self.post("/patient/new", {"full_name": "<script>alert(1)</script>"})
        page = self.c.get("/dashboard").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main(verbosity=2)
