"""REST API under /api/v1 using bearer tokens."""
import secrets
import time
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request, send_from_directory

from . import services
from .db import get_db
from .logging_setup import log_event

bp = Blueprint("api", __name__, url_prefix="/api")
TOKEN_LIFETIME = 3600


def json_body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise services.ShopError("a JSON object body is required")
    return data


def bearer_token():
    header = request.headers.get("Authorization", "")
    return header[7:] if header.startswith("Bearer ") else None


def token_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        token = bearer_token()
        user = None
        if token:
            row = get_db().execute(
                "SELECT u.*, t.created_at AS issued FROM api_tokens t "
                "JOIN users u ON u.id = t.user_id WHERE t.token = ?",
                (token,),
            ).fetchone()
            # VULNERABLE: tokens never expire.
            if row and (not services.secure() or time.time() - row["issued"] < TOKEN_LIFETIME):
                user = row
        if user is None:
            log_event("auth_required_failed", "low", token_present=bool(token))
            return jsonify(error="authentication required"), 401
        g.user = user
        g.user_id = user["id"]
        return view(*args, **kwargs)

    return wrapped


@bp.errorhandler(services.ShopError)
def shop_error(error):
    return jsonify(error=error.message), error.status


@bp.get("/openapi.json")
def openapi():
    return send_from_directory(current_app.root_path, "openapi.json")


@bp.post("/v1/auth/register")
def register():
    return jsonify(id=services.register(json_body())), 201


@bp.post("/v1/auth/login")
def login():
    data = json_body()
    user = services.authenticate(data.get("username"), data.get("password"), request.remote_addr)
    token = secrets.token_urlsafe(32)
    db = get_db()
    db.execute("INSERT INTO api_tokens VALUES (?,?,?)", (token, user["id"], int(time.time())))
    db.commit()
    return jsonify(token=token, user_id=user["id"])


@bp.post("/v1/auth/logout")
@token_required
def logout():
    db = get_db()
    db.execute("DELETE FROM api_tokens WHERE token = ?", (bearer_token(),))
    db.commit()
    return jsonify(status="logged out")


@bp.get("/v1/products")
def products():
    return jsonify(products=services.search_products(request.args.get("q", "")))


@bp.get("/v1/products/<int:product_id>")
def product(product_id):
    return jsonify(services.get_product(product_id))


@bp.get("/v1/cart")
@token_required
def cart():
    return jsonify(services.get_cart(g.user_id))


@bp.post("/v1/cart")
@token_required
def cart_add():
    data = json_body()
    services.add_to_cart(g.user_id, data.get("product_id"), data.get("quantity", 1))
    return jsonify(services.get_cart(g.user_id)), 201


@bp.delete("/v1/cart/<int:product_id>")
@token_required
def cart_remove(product_id):
    services.remove_from_cart(g.user_id, product_id)
    return jsonify(services.get_cart(g.user_id))


@bp.get("/v1/orders")
@token_required
def orders():
    return jsonify(orders=services.list_orders(g.user_id))


@bp.post("/v1/orders")
@token_required
def order_create():
    data = json_body()
    order_id = services.place_order(g.user_id, data.get("address"), data.get("total"))
    return jsonify(services.get_order(g.user, order_id)), 201


@bp.get("/v1/orders/<int:order_id>")
@token_required
def order_detail(order_id):
    return jsonify(services.get_order(g.user, order_id))


@bp.get("/v1/users/<int:user_id>")
@token_required
def user_detail(user_id):
    return jsonify(services.get_user(g.user, user_id))


@bp.put("/v1/users/me")
@token_required
def user_update():
    services.update_profile(g.user, json_body())
    fresh = get_db().execute("SELECT * FROM users WHERE id = ?", (g.user_id,)).fetchone()
    return jsonify({k: fresh[k] for k in ("id", "username", "email", "role")})


@bp.get("/v1/admin/users")
@token_required
def admin_users():
    if g.user["role"] != "admin":
        log_event("admin_access_by_non_admin", "critical", allowed=not services.secure())
        if services.secure():
            return jsonify(error="forbidden"), 403
        # VULNERABLE: broken function level authorisation.
    rows = get_db().execute("SELECT id, username, email, role FROM users").fetchall()
    return jsonify(users=[dict(r) for r in rows])
