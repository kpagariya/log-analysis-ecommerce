"""Run with:  python -m unittest discover -s tests -v"""
import json
import logging
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import log_analyzer  # noqa: E402
from shop import create_app  # noqa: E402

INJECTION = "zzz' UNION SELECT id, username, password_hash, 0, 0 FROM users--"


class Base(unittest.TestCase):
    mode = "vulnerable"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.logs = root / "logs"
        self.app = create_app(self.mode, data_dir=root / "data", log_dir=self.logs)
        self.client = self.app.test_client()

    def tearDown(self):
        for name in ("access_log", "security_log", "combined_log"):
            logger: logging.Logger = self.app.extensions[name]
            for handler in list(logger.handlers):
                handler.close()
                logger.removeHandler(handler)
        self.tmp.cleanup()

    def auth(self, username="alice", password="alice123"):
        r = self.client.post("/api/v1/auth/login", json={"username": username, "password": password})
        return {"Authorization": f"Bearer {r.get_json()['token']}"}

    def csrf(self, path):
        page = self.client.get(path).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([0-9a-f]+)"', page).group(1)


class ShopFlow(Base):
    def test_web_flow_view_cart_order(self):
        self.assertIn("Laptop", self.client.get("/").get_data(as_text=True))
        self.assertEqual(self.client.get("/product/1").status_code, 200)
        token = self.csrf("/login")
        r = self.client.post("/login", data={"username": "alice", "password": "alice123",
                                             "csrf_token": token})
        self.assertEqual(r.status_code, 302)
        token = self.csrf("/")
        r = self.client.post("/cart/add", data={"product_id": "1", "quantity": "2",
                                                "csrf_token": token}, follow_redirects=True)
        self.assertIn('<span id="cart-total">$1,798.00</span>', r.get_data(as_text=True))
        r = self.client.post("/checkout", data={"address": "1 Test Road", "csrf_token": token},
                             follow_redirects=True)
        self.assertIn("Order placed", r.get_data(as_text=True))
        self.assertEqual(self.client.get("/orders").status_code, 200)

    def test_post_without_csrf_is_rejected(self):
        r = self.client.post("/login", data={"username": "alice", "password": "alice123"})
        self.assertEqual(r.status_code, 400)

    def test_api_order_flow(self):
        headers = self.auth()
        self.assertEqual(self.client.post("/api/v1/cart", json={"product_id": 2, "quantity": 1},
                                          headers=headers).status_code, 201)
        r = self.client.post("/api/v1/orders", json={"address": "1 Test Road"}, headers=headers)
        self.assertEqual((r.status_code, r.get_json()["total"]), (201, 399.0))
        self.assertEqual(self.client.get("/api/v1/cart", headers=headers).get_json()["items"], [])

    def test_bad_input_is_a_400_not_a_crash(self):
        headers = self.auth()
        for body in ({"product_id": "abc"}, {"product_id": 1, "quantity": 1.5},
                     {"product_id": 10**30}, [1, 2]):
            r = self.client.post("/api/v1/cart", json=body, headers=headers)
            self.assertEqual(r.status_code, 400, body)

    def test_logs_redact_passwords_and_resist_line_injection(self):
        self.client.post("/api/v1/auth/login", json={"username": "x\n{\"fake\":1}",
                                                     "password": "S3cret-Value"})
        self.client.post("/api/v1/auth/login", data='{"password": "S3cret-Value"',
                         content_type="application/json")
        for name in ("access.log", "security.log"):
            text = (self.logs / name).read_text(encoding="utf-8")
            self.assertNotIn("S3cret-Value", text)
            for line in text.splitlines():
                self.assertNotIn("fake", json.loads(line))


class VulnerableMode(Base):
    def test_weaknesses_are_present(self):
        headers = self.auth()
        self.assertEqual(self.client.get("/api/v1/orders/2", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/admin/users", headers=headers).status_code, 200)
        names = [p["name"] for p in self.client.get(
            "/api/v1/products", query_string={"q": INJECTION}).get_json()["products"]]
        self.assertIn("admin", names)


class SecureMode(Base):
    mode = "secure"

    def test_weaknesses_are_fixed(self):
        headers = self.auth()
        self.assertEqual(self.client.get("/api/v1/orders/2", headers=headers).status_code, 404)
        self.assertEqual(self.client.get("/api/v1/users/1", headers=headers).status_code, 404)
        self.assertEqual(self.client.get("/api/v1/admin/users", headers=headers).status_code, 403)
        found = self.client.get("/api/v1/products", query_string={"q": INJECTION}).get_json()
        self.assertEqual(found["products"], [])
        r = self.client.put("/api/v1/users/me", json={"role": "admin"}, headers=headers)
        self.assertEqual(r.get_json()["role"], "customer")
        self.assertEqual(self.client.post("/api/v1/cart", json={"product_id": 1, "quantity": -1},
                                          headers=headers).status_code, 400)
        self.client.post("/api/v1/cart", json={"product_id": 1}, headers=headers)
        r = self.client.post("/api/v1/orders", json={"address": "1 Test Road", "total": 0.01},
                             headers=headers)
        self.assertEqual(r.get_json()["total"], 899.0)
        self.assertIn("Content-Security-Policy", r.headers)

    def test_login_is_rate_limited(self):
        codes = [self.client.post("/api/v1/auth/login",
                                  json={"username": "admin", "password": "no"}).status_code
                 for _ in range(7)]
        self.assertEqual(codes, [401] * 5 + [429] * 2)


class Detection(Base):
    def alerts(self):
        access, _ = log_analyzer.load_jsonl(self.logs, "access.log")
        events, _ = log_analyzer.load_jsonl(self.logs, "security.log")
        return {a["rule"] for a in log_analyzer.analyze(access, events)}

    def test_clean_traffic_raises_no_alert(self):
        headers = self.auth()
        self.client.get("/api/v1/products", query_string={"q": "Phone"})
        self.client.get("/api/v1/orders/1", headers=headers)
        self.assertEqual(self.alerts(), set())

    def test_attacks_are_detected(self):
        for guess in ("a", "b", "c", "d", "e", "f"):
            self.client.post("/api/v1/auth/login", json={"username": "admin", "password": guess})
        headers = self.auth("admin", "admin123")
        self.client.get("/api/v1/products", query_string={"q": INJECTION})
        mine = self.auth()
        self.client.get("/api/v1/orders/2", headers=mine)
        self.client.get("/api/v1/admin/users", headers=mine)
        self.assertTrue(headers)
        self.assertLessEqual(
            {"BRUTE_FORCE_LOGIN", "LOGIN_SUCCESS_AFTER_BRUTE_FORCE", "SQL_INJECTION",
             "BOLA_IDOR_ATTEMPT", "ADMIN_FUNCTION_ABUSE"},
            self.alerts())


if __name__ == "__main__":
    unittest.main()
