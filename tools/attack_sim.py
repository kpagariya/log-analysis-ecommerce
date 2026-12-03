#!/usr/bin/env python3
"""Generate normal and hostile traffic against YOUR lab shop and report API test results.

Only loopback and private network targets are accepted.

Usage:
  python3 tools/attack_sim.py
  python3 tools/attack_sim.py --target http://192.168.56.10:5000
"""
import argparse
import ipaddress
import json
import secrets
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect must not take the traffic off the lab host


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def check_target(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        sys.exit("Target must look like http://127.0.0.1:5000")
    for info in socket.getaddrinfo(parsed.hostname, None):
        address = ipaddress.ip_address(info[4][0].split("%")[0])
        if not (address.is_loopback or address.is_private):
            sys.exit(f"Refusing to attack non-private address {address}. Lab targets only.")
    return url.rstrip("/")


class Client:
    def __init__(self, base):
        self.base = base

    def call(self, method, path, body=None, token=None, agent="Mozilla/5.0 (lab-user)"):
        headers = {"User-Agent": agent}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with OPENER.open(request, timeout=15) as response:
                status, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, {}

    def login(self, username, password):
        status, data = self.call("POST", "/api/v1/auth/login",
                                 {"username": username, "password": password})
        return data.get("token") if status == 200 else None


def run(base):
    client = Client(base)
    results = []

    def record(test, owasp, vulnerable):
        results.append((test, owasp, vulnerable))

    print(f"Target: {base}\n[1] Normal user traffic")
    alice = client.login("alice", "alice123")
    if not alice:
        sys.exit("Cannot log in as alice. Is the app running with its seed data?")
    client.call("GET", "/api/v1/products")
    client.call("GET", "/api/v1/products/2")
    client.call("POST", "/api/v1/cart", {"product_id": 5, "quantity": 1}, alice)
    client.call("POST", "/api/v1/orders", {"address": "12 Alice Street (fake)"}, alice)

    # A throwaway attacker account keeps the seed users unchanged between runs.
    name, password = f"mallory_{secrets.token_hex(3)}", "Lab-pass-123"
    client.call("POST", "/api/v1/auth/register",
                {"username": name, "password": password, "email": f"{name}@shop.test"})
    mallory = client.login(name, password)
    if not mallory:
        sys.exit("Could not create the attacker test account.")

    print("[2] BOLA / IDOR: read other users' objects")
    status, data = client.call("GET", "/api/v1/orders/1", token=mallory)
    record("Read another user's order", "API1 BOLA", status == 200)
    for order_id in range(2, 8):
        client.call("GET", f"/api/v1/orders/{order_id}", token=mallory)
    status, data = client.call("GET", "/api/v1/users/1", token=mallory)
    record("Read another user's profile", "API1 BOLA", status == 200)
    record("Password hash exposed in response", "API3 Property authz", "password_hash" in data)

    print("[3] Broken function level authorisation")
    status, _ = client.call("GET", "/api/v1/admin/users", token=mallory)
    record("Customer calls admin endpoint", "API5 BFLA", status == 200)

    print("[4] Mass assignment")
    status, data = client.call("PUT", "/api/v1/users/me", {"role": "admin"}, mallory)
    record("User promotes self to admin", "API3 Mass assignment", data.get("role") == "admin")

    print("[5] Business logic tampering")
    status, _ = client.call("POST", "/api/v1/cart", {"product_id": 1, "quantity": -3}, mallory)
    record("Negative quantity accepted", "API6 Business flow", status == 201)
    client.call("DELETE", "/api/v1/cart/1", token=mallory)
    client.call("POST", "/api/v1/cart", {"product_id": 1, "quantity": 1}, mallory)
    status, data = client.call("POST", "/api/v1/orders",
                               {"address": "1 Mallory Road (fake)", "total": 0.01}, mallory)
    record("Client-chosen price accepted", "API6 Business flow", data.get("total") == 0.01)

    print("[6] SQL injection in product search")
    payload = "zzz' UNION SELECT id, username, password_hash, 0, 0 FROM users--"
    status, data = client.call("GET", "/api/v1/products?q=" + urllib.parse.quote(payload))
    leaked = any(p.get("name") == "admin" for p in data.get("products", []))
    record("UNION injection dumps users table", "Injection", leaked)
    for probe in ("' OR '1'='1", "'", "' ORDER BY 9--"):
        client.call("GET", "/api/v1/products?q=" + urllib.parse.quote(probe), agent="sqlmap/1.8 (sim)")

    print("[7] XSS and path traversal probes")
    client.call("GET", "/api/v1/products?q=" + urllib.parse.quote("<script>alert(1)</script>"))
    client.call("GET", "/static/" + urllib.parse.quote("../../etc/passwd", safe=""))

    print("[8] Endpoint enumeration")
    for word in ("admin", "backup", ".env", ".git/config", "config", "debug", "test", "old",
                 "phpmyadmin", "wp-login.php", "swagger", "actuator", "console", "db",
                 "users", "secret", "private", "api-docs"):
        client.call("GET", f"/{word}", agent="gobuster/3.6 (sim)")

    print("[9] User enumeration and password brute force")
    _, unknown = client.call("POST", "/api/v1/auth/login", {"username": "nobody_x", "password": "x"})
    _, wrong = client.call("POST", "/api/v1/auth/login", {"username": "bob", "password": "x"})
    record("Login reveals whether user exists", "API2 Authentication",
           unknown.get("error") != wrong.get("error"))
    for username in ("root", "test", "guest", "oracle", "support", "demo"):
        client.login(username, "password")
    statuses = []
    for guess in ("123456", "password", "qwerty", "letmein", "welcome", "monkey", "dragon",
                  "admin", "admin123"):
        status, _ = client.call("POST", "/api/v1/auth/login",
                                {"username": "admin", "password": guess}, agent="hydra (sim)")
        statuses.append(status)
    record("Brute force not rate limited", "API4 Resource consumption", 429 not in statuses)

    print("\nAPI SECURITY TEST RESULTS")
    print("-" * 78)
    for test, owasp, vulnerable in results:
        print(f"{'VULNERABLE' if vulnerable else 'blocked':11} {owasp:27} {test}")
    print("-" * 78)
    count = sum(v for *_, v in results)
    print(f"{count} of {len(results)} checks vulnerable.")
    print("Next: python3 tools/log_analyzer.py")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Lab traffic and API test generator")
    parser.add_argument("--target", default="http://127.0.0.1:5000")
    run(check_target(parser.parse_args().target))
