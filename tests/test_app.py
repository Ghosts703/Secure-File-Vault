"""Automatic tests. Run with:  python -m unittest -v"""
import io
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pyotp

import crypto_utils as crypto
from app import create_app
from database import connect

PW = "Maple-River-84!"


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = Path(self.tmp.name)
        self.app = create_app(DATA_DIR=self.data)
        self.clock = time.time()

    def tearDown(self):
        self.tmp.cleanup()

    # ----- helpers
    def post(self, c, url, page=None, **data):
        html = c.get(page or url).get_data(as_text=True)
        data["csrf_token"] = re.search(r'name="csrf" content="([^"]+)', html)[1]
        return c.post(url, data=data, content_type="multipart/form-data")

    def sign_up(self, name):
        c = self.app.test_client()
        self.assertEqual(self.post(c, "/register", username=name, password=PW).location, "/setup-2fa")
        secret = re.search(r'id="secret">([^<]+)', c.get("/setup-2fa").get_data(as_text=True))[1].replace(" ", "")
        r = self.post(c, "/setup-2fa", code=pyotp.TOTP(secret).now())
        c.codes = re.findall(r"<li>([0-9a-f]{8}-[0-9a-f]{8})</li>", r.get_data(as_text=True))
        self.assertEqual(len(c.codes), 8)
        c.secret = secret
        return c

    def sql(self, q, *a):
        with self.app.app_context():
            con = connect()
            with con:
                rows = con.execute(q, a).fetchall()
            con.close()
            return rows

    def upload(self, c, data=b"top secret plan", name="plan.txt"):
        r = self.post(c, "/upload", page="/", file=(io.BytesIO(data), name))
        self.assertEqual(r.status_code, 302)
        return self.sql("SELECT id FROM files ORDER BY rowid DESC")[0]["id"]

    # ----- accounts
    def test_password_is_hashed_and_weak_ones_refused(self):
        c = self.app.test_client()
        for bad in ("ali123", "password1234", "aaaaaaaaaaaaaa", "my-name-ali-x", "x" * 73):
            self.assertEqual(self.post(c, "/register", username="ali", password=bad).status_code, 400, bad)
        self.sign_up("ali")
        stored = self.sql("SELECT * FROM users")[0]
        self.assertTrue(stored["password_hash"].startswith("$2b$12$"))
        self.assertNotIn(PW.encode(), (self.data / "vault.db").read_bytes())

    def test_password_alone_is_not_enough(self):
        self.sign_up("ali")
        c = self.app.test_client()
        self.assertEqual(self.post(c, "/login", username="ali", password=PW).location, "/verify")
        self.assertEqual(c.get("/").location, "/login")

    def test_2fa_code_works_once(self):
        a = self.sign_up("ali")
        code = pyotp.TOTP(a.secret).at(time.time() + 30)
        for expected in (302, 401):
            c = self.app.test_client()
            self.post(c, "/login", username="ali", password=PW)
            self.assertEqual(self.post(c, "/verify", code=code).status_code, expected)

    def test_recovery_code_works_once(self):
        a = self.sign_up("ali")
        for expected in (302, 401):
            c = self.app.test_client()
            self.post(c, "/login", username="ali", password=PW)
            self.assertEqual(self.post(c, "/verify", method="recovery", code=a.codes[0]).status_code, expected)

    def test_lockout_after_five_tries(self):
        self.sign_up("ali")
        c = self.app.test_client()
        for left in (4, 3, 2, 1, 0):
            text = self.post(c, "/login", username="ali", password="wrong").get_data(as_text=True)
            self.assertIn(f"{left} tr" if left else "locked for 15 minutes", text)
        self.assertEqual(self.post(c, "/login", username="ali", password=PW).status_code, 401)
        with mock.patch("security.time.time", return_value=time.time() + 901):
            self.assertEqual(self.post(c, "/login", username="ali", password=PW).status_code, 302)

    def test_2fa_codes_cannot_be_guessed_forever(self):
        self.sign_up("ali")
        c = self.app.test_client()
        self.post(c, "/login", username="ali", password=PW)
        for _ in range(5):
            self.post(c, "/verify", code="abc")
        self.assertIn("Too many wrong codes", self.post(c, "/verify", code="abc").get_data(as_text=True))

    def test_changing_password_logs_out_other_devices(self):
        a = self.sign_up("ali")
        b = self.app.test_client()
        self.post(b, "/login", username="ali", password=PW)
        self.post(b, "/verify", method="recovery", code=a.codes[0])
        self.assertEqual(b.get("/").status_code, 200)
        self.post(a, "/account/password", page="/account", password=PW, new_password="Another-Good-One-9")
        self.assertEqual(a.get("/").status_code, 200)
        self.assertEqual(b.get("/").status_code, 302)

    def test_idle_logout(self):
        a = self.sign_up("ali")
        with mock.patch("security.time.time", return_value=time.time() + 1300):
            self.assertEqual(a.get("/").status_code, 302)

    # ----- editing and deleting an account
    def test_change_username(self):
        ali, sara = self.sign_up("ali"), self.sign_up("sara")
        fid = self.upload(ali)
        self.post(ali, f"/files/{fid}/share", username="sara")
        change = lambda **d: self.post(ali, "/account/username", page="/account", **d).status_code
        self.assertEqual(change(username="sara", password=PW), 400)      # taken
        self.assertEqual(change(username="a!", password=PW), 400)        # not allowed
        self.assertEqual(change(username="ali_khan", password="no"), 400)
        self.assertEqual(change(username="ali_khan", password=PW), 302)
        self.assertEqual(ali.get(f"/files/{fid}/download").status_code, 200)
        self.assertEqual(sara.get(f"/files/{fid}/download").status_code, 200)
        c = self.app.test_client()
        self.assertEqual(self.post(c, "/login", username="ali", password=PW).status_code, 401)
        self.assertEqual(self.post(c, "/login", username="ali_khan", password=PW).status_code, 302)
        page = ali.get("/audit").get_data(as_text=True)
        self.assertIn("Changed username from ali to ali_khan", page)
        self.assertIn("Log verified", page)

    def test_new_recovery_codes_replace_old_ones(self):
        a = self.sign_up("ali")
        r = self.post(a, "/account/recovery-codes", page="/account", password=PW)
        new = re.findall(r"<li>([0-9a-f]{8}-[0-9a-f]{8})</li>", r.get_data(as_text=True))
        for code, expected in ((a.codes[0], 401), (new[0], 302)):
            c = self.app.test_client()
            self.post(c, "/login", username="ali", password=PW)
            self.assertEqual(self.post(c, "/verify", method="recovery", code=code).status_code, expected)

    def test_delete_account(self):
        ali, sara = self.sign_up("ali"), self.sign_up("sara")
        other = self.app.test_client()  # ali on a second device
        self.post(other, "/login", username="ali", password=PW)
        self.post(other, "/verify", method="recovery", code=ali.codes[1])
        fid, kept = self.upload(ali), self.upload(sara, name="sara.txt")
        self.post(ali, f"/files/{fid}/share", username="sara")
        self.post(sara, f"/files/{kept}/share", username="ali")
        delete = lambda **d: self.post(ali, "/account/delete", page="/account", **d)
        self.assertEqual(delete(password="no", code=ali.codes[0]).status_code, 400)
        self.assertEqual(delete(password=PW, code="000000x").status_code, 400)
        self.assertEqual(ali.get("/").status_code, 200)
        self.assertEqual(delete(password=PW, code=ali.codes[0]).location, "/login")
        self.assertEqual([p.name for p in (self.data / "storage").iterdir()], [kept + ".enc"])
        self.assertEqual(sara.get(f"/files/{fid}/download").status_code, 404)
        self.assertEqual(sara.get(f"/files/{kept}/download").status_code, 200)
        self.assertEqual([u["username"] for u in self.sql("SELECT * FROM users")], ["sara"])
        self.assertEqual(self.sql("SELECT * FROM shares"), [])
        # Someone new with the same name gets nothing from the old account.
        new = self.sign_up("ali")
        self.assertNotIn("plan.txt", new.get("/audit").get_data(as_text=True))
        self.assertEqual(other.get("/").location, "/login")
        self.assertIn("Log verified", new.get("/audit").get_data(as_text=True))

    def test_database_from_first_version_still_works(self):
        old = self.data / "old"
        (old / "storage").mkdir(parents=True)
        for k in ("master.key", "session.key"):
            (old / k).write_bytes((self.data / k).read_bytes())
        import hashlib, hmac, json, sqlite3
        import database
        schema = re.sub(r"mac      TEXT NOT NULL,[^\n]*\n[^\n]*actor_id[^\n]*\n[^\n]*device[^\n]*\n",
                        "mac TEXT NOT NULL\n", database.SCHEMA)
        con = sqlite3.connect(old / "vault.db")
        con.executescript(schema)
        self.assertNotIn("actor_id", str(con.execute("PRAGMA table_info(audit_log)").fetchall()))
        key = crypto.derive_key(self.app.config["MASTER_KEY"], "audit-log")
        row = [1, "ali", 1, "Logged in with 2FA", "OK"]
        mac = hmac.new(key, json.dumps(["start"] + row).encode(), hashlib.sha256).hexdigest()
        con.execute("INSERT INTO audit_log (at,actor,owner_id,action,result,mac) VALUES (?,?,?,?,?,?)", row + [mac])
        # and one row as the second version wrote it
        con.execute("ALTER TABLE audit_log ADD COLUMN actor_id INTEGER")
        mac2 = hmac.new(key, json.dumps([mac] + row + [1]).encode(), hashlib.sha256).hexdigest()
        con.execute("INSERT INTO audit_log (at,actor,owner_id,action,result,mac,actor_id) VALUES (?,?,?,?,?,?,?)",
                    row + [mac2, 1])
        con.commit(); con.close()
        self.app, self.data = create_app(DATA_DIR=old), old
        a = self.sign_up("sara")
        self.assertIn("Log verified", a.get("/audit").get_data(as_text=True))

    # ----- files
    def test_upload_is_encrypted_and_downloads_correctly(self):
        a = self.sign_up("ali")
        for data in (b"x", b"top secret plan", bytes(range(256)) * 4000):
            fid = self.upload(a, data)
            blob = (self.data / "storage" / f"{fid}.enc").read_bytes()
            if len(data) > 1:
                self.assertNotIn(data[:15], blob)
            r = a.get(f"/files/{fid}/download")
            self.assertEqual(r.data, data)
            self.assertIn("attachment", r.headers["Content-Disposition"])

    def test_same_file_encrypts_differently_each_time(self):
        a = self.sign_up("ali")
        one, two = ((self.data / "storage" / f"{self.upload(a)}.enc").read_bytes() for _ in range(2))
        self.assertNotEqual(one, two)

    def test_only_chosen_people_can_open_a_file(self):
        ali, sara, bilal = map(self.sign_up, ("ali", "sara", "bilal"))
        fid = self.upload(ali)
        self.post(ali, f"/files/{fid}/share", username="sara")
        self.assertEqual(sara.get(f"/files/{fid}/download").data, b"top secret plan")
        self.assertEqual(bilal.get(f"/files/{fid}/download").status_code, 403)
        self.assertIn("Denied", ali.get("/audit").get_data(as_text=True))
        for page in ("share", "inspect"):
            self.assertEqual(sara.get(f"/files/{fid}/{page}").status_code, 403)
        for action in ("delete", "attack"):
            self.assertEqual(self.post(sara, f"/files/{fid}/{action}", page="/").status_code, 403)
        sid = self.sql("SELECT id FROM users WHERE username = 'sara'")[0]["id"]
        self.post(ali, f"/files/{fid}/unshare/{sid}", page="/")
        self.assertEqual(sara.get(f"/files/{fid}/download").status_code, 403)
        self.assertEqual(self.app.test_client().get(f"/files/{fid}/download").location, "/login")

    def test_any_changed_byte_is_detected(self):
        a = self.sign_up("ali")
        fid = self.upload(a)
        path = self.data / "storage" / f"{fid}.enc"
        good = path.read_bytes()
        for i in range(len(good)):
            path.write_bytes(good[:i] + bytes([good[i] ^ 1]) + good[i + 1:])
            self.assertEqual(a.get(f"/files/{fid}/download").status_code, 409)
        path.write_bytes(good)
        self.assertEqual(a.get(f"/files/{fid}/download").status_code, 200)

    def test_gcm_catches_changes_even_if_fingerprint_is_replaced(self):
        key = b"k" * 32
        blob, wrapped, _ = crypto.encrypt_file(key, b"hello", "id1")
        bad = blob[:-1] + bytes([blob[-1] ^ 1])
        with self.assertRaises(crypto.TamperedError):
            crypto.decrypt_file(key, bad, wrapped, "id1", crypto.fingerprint(bad))
        with self.assertRaises(crypto.TamperedError):  # swapped onto another record
            crypto.decrypt_file(key, blob, wrapped, "id2", crypto.fingerprint(blob))

    def test_demo_attack_can_be_undone(self):
        a = self.sign_up("ali")
        fid = self.upload(a, b"x")
        for expected in (409, 200):
            self.post(a, f"/files/{fid}/attack", page="/")
            self.assertEqual(a.get(f"/files/{fid}/inspect").status_code, 200)
            self.assertEqual(a.get(f"/files/{fid}/download").status_code, expected)

    def test_limits_and_delete(self):
        a = self.sign_up("ali")
        self.app.config["MAX_FILE_BYTES"] = 100
        self.post(a, "/upload", page="/", file=(io.BytesIO(b"x" * 101), "big.txt"))
        self.post(a, "/upload", page="/", file=(io.BytesIO(b""), "empty.txt"))
        self.assertEqual(self.sql("SELECT * FROM files"), [])
        self.app.config["MAX_CONTENT_LENGTH"] = 500
        self.assertEqual(self.post(a, "/upload", page="/", file=(io.BytesIO(b"x" * 900), "b")).status_code, 413)
        self.app.config["MAX_CONTENT_LENGTH"] = 10000
        fid = self.upload(a)
        self.post(a, f"/files/{fid}/delete", page="/")
        self.assertEqual(list((self.data / "storage").iterdir()), [])

    # ----- web attacks
    def test_csrf_token_is_required(self):
        a = self.sign_up("ali")
        self.assertEqual(a.post("/upload", data={}).status_code, 400)
        self.assertEqual(a.post("/logout").status_code, 400)
        self.assertEqual(self.app.test_client().post("/login", data={"csrf_token": ""}).status_code, 400)

    def test_sql_injection_and_xss_are_harmless(self):
        a = self.sign_up("ali")
        c = self.app.test_client()
        self.assertEqual(self.post(c, "/login", username="ali' OR 1=1--", password="x").status_code, 401)
        self.upload(a, b"<script>alert(1)</script>", "<script>alert(1)</script>.txt")
        self.upload(a, b"x", "../../<img src=x onerror=alert(1)>.txt")
        for page in ("/", "/audit"):
            html = a.get(page).get_data(as_text=True)
            self.assertNotIn("<script>alert", html)
            self.assertNotIn("<img src=x", html)

    def test_security_headers(self):
        r = self.app.test_client().get("/login")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertIn("HttpOnly", r.headers["Set-Cookie"])
        self.assertIn("SameSite=Lax", r.headers["Set-Cookie"])

    def test_live_mode_uses_secure_cookies(self):
        app = create_app(DATA_DIR=self.data, LIVE=True, SESSION_COOKIE_SECURE=True)
        r = app.test_client().get("/login")
        self.assertIn("Secure", r.headers["Set-Cookie"])
        self.assertIn("Strict-Transport-Security", r.headers)

    def test_audit_log_detects_edits(self):
        from audit import device_name
        base = "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) %s"
        for system, browser, name in (
                ("Windows NT 10.0; Win64; x64", "Chrome/143.0.0.0 Safari/537.36", "Chrome on Windows computer"),
                ("Windows NT 10.0; Win64; x64", "Chrome/143.0 Safari/537.36 Edg/143.0", "Edge on Windows computer"),
                ("Linux; Android 10; K", "Chrome/143.0.0.0 Mobile Safari/537.36", "Chrome on Android phone"),
                ("Linux; Android 10; K", "Chrome/143.0.0.0 Safari/537.36", "Chrome on Android tablet"),
                ("iPhone; CPU iPhone OS 18_0 like Mac OS X", "Version/18.0 Mobile/15E148 Safari/604.1", "Safari on iPhone"),
                ("iPhone; CPU iPhone OS 18_0 like Mac OS X", "CriOS/143.0 Mobile/15E148 Safari/604.1", "Chrome on iPhone")):
            self.assertEqual(device_name(base % (system, browser)), name)
        self.assertEqual(device_name("<script>"), "Unknown browser on unknown device")
        a = self.sign_up("ali")
        self.upload(a)
        self.assertIn("Log verified", a.get("/audit").get_data(as_text=True))
        self.sql("UPDATE audit_log SET device = 'Safari on iPhone' WHERE id = 2")
        self.assertIn("has been altered", a.get("/audit").get_data(as_text=True))
        self.assertIn("has been altered", a.get("/audit").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
