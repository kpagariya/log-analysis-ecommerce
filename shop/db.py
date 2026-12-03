"""SQLite schema, seed data and per-request connection."""
import sqlite3

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'customer'
);
CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    price_cents INTEGER NOT NULL,
    stock INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cart_items (
    user_id INTEGER NOT NULL REFERENCES users(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL,
    PRIMARY KEY (user_id, product_id)
);
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    address TEXT NOT NULL,
    total_cents INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS order_items (
    order_id INTEGER NOT NULL REFERENCES orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL,
    price_cents INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_tokens (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL
);
"""

# Fake lab accounts. Weak on purpose so brute-force exercises succeed.
SEED_USERS = [
    ("admin", "admin@shop.test", "admin123", "admin"),
    ("alice", "alice@shop.test", "alice123", "customer"),
    ("bob", "bob@shop.test", "bob12345", "customer"),
]
SEED_PRODUCTS = [
    ("Laptop", "14 inch developer laptop", 89900, 20),
    ("Phone", "Mid-range smartphone", 39900, 35),
    ("Headphones", "Noise cancelling headphones", 12900, 50),
    ("Keyboard", "Mechanical keyboard", 6900, 40),
    ("Mouse", "Wireless mouse", 2500, 80),
    ("Monitor", "27 inch monitor", 24900, 15),
]


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        for username, email, password, role in SEED_USERS:
            conn.execute(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?,?,?,?)",
                (username, email, generate_password_hash(password), role),
            )
        conn.executemany(
            "INSERT INTO products (name, description, price_cents, stock) VALUES (?,?,?,?)",
            SEED_PRODUCTS,
        )
        # One order each for alice and bob, so object-level authorisation can be tested.
        for user_id, address, product_id, price in (
            (2, "12 Alice Street (fake)", 1, 89900),
            (3, "34 Bob Avenue (fake)", 2, 39900),
        ):
            order_id = conn.execute(
                "INSERT INTO orders (user_id, address, total_cents) VALUES (?,?,?)",
                (user_id, address, price),
            ).lastrowid
            conn.execute(
                "INSERT INTO order_items VALUES (?,?,?,?)", (order_id, product_id, 1, price)
            )
    conn.commit()


def init_app(app):
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
