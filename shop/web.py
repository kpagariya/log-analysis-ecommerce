"""Browser pages: products, cart and orders. All forms are CSRF protected."""
import secrets
from functools import wraps

from flask import (Blueprint, abort, flash, g, redirect, render_template, request, session,
                   url_for)

from . import services
from .db import get_db
from .logging_setup import log_event

bp = Blueprint("web", __name__)


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


@bp.app_context_processor
def inject_globals():
    user = g.get("user")
    cart_count = sum(i["quantity"] for i in services.get_cart(user["id"])["items"]) if user else 0
    return {"csrf_token": csrf_token, "current_user": user, "cart_count": cart_count}


@bp.before_request
def load_user_and_check_csrf():
    user_id = session.get("user_id")
    g.user = None
    if user_id:
        g.user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        g.user_id = user_id if g.user else None
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not secrets.compare_digest(sent.encode(), session.get("csrf_token", "").encode()) or not sent:
            log_event("csrf_failed", "medium")
            abort(400, "invalid CSRF token")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please log in first.")
            return redirect(url_for("web.login"))
        return view(*args, **kwargs)

    return wrapped


@bp.get("/")
def index():
    term = request.args.get("q", "")
    return render_template("products.html", products=services.search_products(term), q=term)


@bp.get("/product/<int:product_id>")
def product(product_id):
    try:
        item = services.get_product(product_id)
    except services.ShopError:
        abort(404)
    return render_template("product.html", p=item)


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        data = {k: request.form.get(k, "") for k in ("username", "email", "password")}
        try:
            services.register(data)
        except services.ShopError as error:
            flash(error.message)
            return render_template("register.html"), error.status
        flash("Account created. Please log in.")
        return redirect(url_for("web.login"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        try:
            user = services.authenticate(request.form.get("username", ""),
                                         request.form.get("password", ""), request.remote_addr)
        except services.ShopError as error:
            flash(error.message)
            return render_template("login.html"), error.status
        session.clear()
        session["user_id"] = user["id"]
        return redirect(url_for("web.index"))
    return render_template("login.html")


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("web.index"))


@bp.get("/cart")
@login_required
def cart():
    return render_template("cart.html", cart=services.get_cart(g.user["id"]))


@bp.post("/cart/add")
@login_required
def cart_add():
    try:
        services.add_to_cart(g.user["id"], request.form.get("product_id"),
                             request.form.get("quantity", "1"))
    except services.ShopError as error:
        flash(error.message)
        return redirect(url_for("web.index"))
    return redirect(url_for("web.cart"))


@bp.post("/cart/remove/<int:product_id>")
@login_required
def cart_remove(product_id):
    services.remove_from_cart(g.user["id"], product_id)
    return redirect(url_for("web.cart"))


@bp.post("/checkout")
@login_required
def checkout():
    try:
        order_id = services.place_order(g.user["id"], request.form.get("address", ""))
    except services.ShopError as error:
        flash(error.message)
        return redirect(url_for("web.cart"))
    flash("Order placed. No payment is taken in this lab.")
    return redirect(url_for("web.order", order_id=order_id))


@bp.get("/orders")
@login_required
def orders():
    return render_template("orders.html", orders=services.list_orders(g.user["id"]))


@bp.get("/orders/<int:order_id>")
@login_required
def order(order_id):
    try:
        found = services.get_order(g.user, order_id)
    except services.ShopError:
        abort(404)
    return render_template("order.html", o=found)
