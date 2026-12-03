"""Business logic shared by the web pages and the REST API.

Lines marked VULNERABLE are intentional weaknesses, active only when SHOP_MODE=vulnerable.
"""
import re
import time

from flask import current_app, g
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from .logging_setup import log_event

FAILURE_WINDOW = 60
MAX_FAILURES_PER_ACCOUNT = 5
MAX_FAILURES_PER_IP = 30
MAX_QUANTITY = 10


class ShopError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def secure():
    return current_app.config["SECURE"]


# ---------- users ----------

def _recent_failures(key):
    store = current_app.extensions["login_failures"]
    cutoff = time.time() - FAILURE_WINDOW
    store[key] = [t for t in store.get(key, []) if t > cutoff]
    return store[key]


def authenticate(username, password, ip):
    if not isinstance(username, str) or not isinstance(password, str):
        raise ShopError("username and password must be strings")
    account_key, ip_key = (ip, username.lower()), (ip, None)
    # VULNERABLE: no rate limiting.
    if secure() and (
        len(_recent_failures(account_key)) >= MAX_FAILURES_PER_ACCOUNT
        or len(_recent_failures(ip_key)) >= MAX_FAILURES_PER_IP
    ):
        log_event("login_rate_limited", "high", username=username[:80])
        raise ShopError("too many attempts, try again later", 429)

    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user and check_password_hash(user["password_hash"], password):
        g.user_id = user["id"]
        log_event("login_success", username=username[:80])
        return user

    _recent_failures(account_key).append(time.time())
    _recent_failures(ip_key).append(time.time())
    log_event("login_failed", "medium", username=username[:80],
              reason="bad_password" if user else "unknown_user")
    if secure():
        raise ShopError("invalid credentials", 401)
    # VULNERABLE: different messages let an attacker enumerate usernames.
    raise ShopError("wrong password" if user else "unknown user", 401)


def register(data):
    username, password, email = (data.get(k) for k in ("username", "password", "email"))
    if not all(isinstance(v, str) for v in (username, password, email)):
        raise ShopError("username, password and email are required")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
        raise ShopError("username: 3-30 letters, digits, _ . -")
    if "@" not in email or len(email) > 120:
        raise ShopError("invalid email")
    if len(password) < (8 if secure() else 4) or len(password) > 128:
        raise ShopError("password length is not acceptable")

    role = "customer"
    if "role" in data:
        log_event("privileged_field_submitted", "high", field="role", value=str(data["role"])[:40],
                  accepted=not secure())
        if not secure() and data["role"] in ("customer", "admin"):
            role = data["role"]  # VULNERABLE: mass assignment.

    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        raise ShopError("username not available", 409)
    user_id = db.execute(
        "INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)",
        (username, email, generate_password_hash(password), role),
    ).lastrowid
    db.commit()
    log_event("user_registered", username=username, new_user_id=user_id)
    return user_id


def update_profile(user, data):
    updates = {}
    if "email" in data:
        email = data["email"]
        if not isinstance(email, str) or "@" not in email or len(email) > 120:
            raise ShopError("invalid email")
        updates["email"] = email
    if "role" in data:
        log_event("privileged_field_submitted", "high", field="role", value=str(data["role"])[:40],
                  accepted=not secure())
        if not secure() and data["role"] in ("customer", "admin"):
            updates["role"] = data["role"]  # VULNERABLE: mass assignment.
    db = get_db()
    # Column names come from the fixed set above, never from the request.
    for column, value in updates.items():
        db.execute(f"UPDATE users SET {column} = ? WHERE id = ?", (value, user["id"]))
    db.commit()


def get_user(requester, user_id):
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        raise ShopError("user not found", 404)
    if user_id != requester["id"] and requester["role"] != "admin":
        log_event("object_owner_mismatch", "high", object="user", object_id=user_id,
                  allowed=not secure())
        if secure():
            raise ShopError("user not found", 404)
        # VULNERABLE: broken object level authorisation.
    public = {k: user[k] for k in ("id", "username", "email", "role")}
    if not secure():
        public["password_hash"] = user["password_hash"]  # VULNERABLE: excessive data exposure.
    return public


# ---------- products ----------

def product_dict(row):
    return {"id": row["id"], "name": row["name"], "description": row["description"],
            "price": row["price_cents"] / 100, "stock": row["stock"]}


def search_products(term=""):
    db = get_db()
    columns = "SELECT id, name, description, price_cents, stock FROM products"
    if not term:
        rows = db.execute(columns).fetchall()
    elif secure():
        rows = db.execute(f"{columns} WHERE name LIKE ?", (f"%{term[:80]}%",)).fetchall()
    else:
        # VULNERABLE: SQL injection through string formatting.
        rows = db.execute(f"{columns} WHERE name LIKE '%{term}%'").fetchall()
    return [product_dict(r) for r in rows]


def get_product(product_id):
    row = get_db().execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
    if row is None:
        raise ShopError("product not found", 404)
    return product_dict(row)


# ---------- cart and orders ----------

def _as_int(value, name):
    if isinstance(value, bool):
        raise ShopError(f"{name} must be an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and re.fullmatch(r"-?\d{1,9}", value):
        number = int(value)
    else:
        raise ShopError(f"{name} must be an integer")
    if abs(number) > 1_000_000_000:
        raise ShopError(f"{name} is out of range")
    return number


def add_to_cart(user_id, product_id, quantity):
    product_id = _as_int(product_id, "product_id")
    quantity = _as_int(quantity, "quantity")
    get_product(product_id)
    if quantity < 1 or quantity > MAX_QUANTITY:
        log_event("suspicious_quantity", "high", product_id=product_id, quantity=quantity,
                  accepted=not secure())
        if secure():
            raise ShopError(f"quantity must be between 1 and {MAX_QUANTITY}")
        # VULNERABLE: negative or huge quantities are accepted.
    db = get_db()
    row = db.execute("SELECT quantity FROM cart_items WHERE user_id=? AND product_id=?",
                     (user_id, product_id)).fetchone()
    total = quantity + (row["quantity"] if row else 0)
    if secure() and total > MAX_QUANTITY:
        raise ShopError(f"quantity must be between 1 and {MAX_QUANTITY}")
    db.execute("INSERT OR REPLACE INTO cart_items VALUES (?,?,?)", (user_id, product_id, total))
    db.commit()


def remove_from_cart(user_id, product_id):
    db = get_db()
    db.execute("DELETE FROM cart_items WHERE user_id=? AND product_id=?", (user_id, product_id))
    db.commit()


def get_cart(user_id):
    rows = get_db().execute(
        "SELECT p.id, p.name, p.price_cents, c.quantity FROM cart_items c "
        "JOIN products p ON p.id = c.product_id WHERE c.user_id = ? ORDER BY p.id",
        (user_id,),
    ).fetchall()
    items = [{"product_id": r["id"], "name": r["name"], "price": r["price_cents"] / 100,
              "quantity": r["quantity"]} for r in rows]
    total = sum(r["price_cents"] * r["quantity"] for r in rows)
    return {"items": items, "total": total / 100}


def place_order(user_id, address, client_total=None):
    if not isinstance(address, str) or not 5 <= len(address.strip()) <= 200:
        raise ShopError("address must be 5-200 characters")
    db = get_db()
    # Take the write lock first so two parallel requests cannot order the same cart.
    db.execute("BEGIN IMMEDIATE")
    rows = db.execute(
        "SELECT c.product_id, c.quantity, p.price_cents, p.stock FROM cart_items c "
        "JOIN products p ON p.id = c.product_id WHERE c.user_id = ?",
        (user_id,),
    ).fetchall()
    if not rows:
        raise ShopError("cart is empty")
    if secure() and any(r["quantity"] > r["stock"] for r in rows):
        raise ShopError("not enough stock", 409)

    total = sum(r["price_cents"] * r["quantity"] for r in rows)
    if client_total is not None:
        log_event("client_supplied_total", "high", client_total=str(client_total)[:40],
                  server_total=total / 100, accepted=not secure())
        if not secure():
            # VULNERABLE: the server trusts the price sent by the client.
            if not isinstance(client_total, (int, float)) or not -1e9 < client_total < 1e9:
                raise ShopError("total must be a number")
            total = round(client_total * 100)

    order_id = db.execute(
        "INSERT INTO orders (user_id, address, total_cents) VALUES (?,?,?)",
        (user_id, address.strip(), total),
    ).lastrowid
    for r in rows:
        db.execute("INSERT INTO order_items VALUES (?,?,?,?)",
                   (order_id, r["product_id"], r["quantity"], r["price_cents"]))
        db.execute("UPDATE products SET stock = stock - ? WHERE id = ?",
                   (r["quantity"], r["product_id"]))
    db.execute("DELETE FROM cart_items WHERE user_id = ?", (user_id,))
    db.commit()
    log_event("order_placed", order_id=order_id, total=total / 100)
    return order_id


def list_orders(user_id):
    rows = get_db().execute(
        "SELECT id, total_cents, created_at FROM orders WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    ).fetchall()
    return [{"id": r["id"], "total": r["total_cents"] / 100, "created_at": r["created_at"]}
            for r in rows]


def get_order(requester, order_id):
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if order is None:
        raise ShopError("order not found", 404)
    if order["user_id"] != requester["id"] and requester["role"] != "admin":
        log_event("object_owner_mismatch", "high", object="order", object_id=order_id,
                  allowed=not secure())
        if secure():
            raise ShopError("order not found", 404)
        # VULNERABLE: broken object level authorisation (IDOR).
    items = db.execute(
        "SELECT p.name, i.quantity, i.price_cents FROM order_items i "
        "JOIN products p ON p.id = i.product_id WHERE i.order_id = ?",
        (order_id,),
    ).fetchall()
    return {
        "id": order["id"], "user_id": order["user_id"], "address": order["address"],
        "total": order["total_cents"] / 100, "created_at": order["created_at"],
        "items": [{"name": i["name"], "quantity": i["quantity"], "price": i["price_cents"] / 100}
                  for i in items],
    }
