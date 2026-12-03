# Lab Shop: a Flask shop for security training

Product view, cart and order placement, with no payment. Built to practise:

1. Log analysis, threat detection and suspicious activity identification
2. API security testing

> **Warning:** in `vulnerable` mode (the default) this app is insecure on purpose.
> Run it only on your own machine or an isolated lab network, with fake data.
> Test only systems you own or have written permission to test.

## Quick start

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python run.py
```

Linux / Kali:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 run.py
```

Open http://127.0.0.1:5000. For the fixed version, set `SHOP_MODE=secure`.

Full Kali deployment and scanning steps: [docs/KALI_GUIDE.md](docs/KALI_GUIDE.md).

## Lab accounts (fake)

| User | Password | Role |
|---|---|---|
| alice | alice123 | customer |
| bob | bob12345 | customer |
| admin | admin123 | admin |

## API

Specification: `GET /api/openapi.json`. Authenticated calls send `Authorization: Bearer <token>`.

| Method and path | Auth | Purpose |
|---|---|---|
| POST /api/v1/auth/register, /login, /logout | logout only | Accounts |
| GET /api/v1/products?q= , /products/{id} | no | Product view |
| GET, POST /api/v1/cart ; DELETE /cart/{product_id} | yes | Cart |
| GET, POST /api/v1/orders ; GET /orders/{id} | yes | Orders |
| GET /api/v1/users/{id} ; PUT /users/me | yes | Profile |
| GET /api/v1/admin/users | yes (admin) | Admin |

## Built-in weaknesses (vulnerable mode)

| Weakness | OWASP API 2023 | Where | Detection rule |
|---|---|---|---|
| Read other users' orders and profiles | API1 | `get_order`, `get_user` | BOLA_IDOR_ATTEMPT |
| No login rate limit, username enumeration, tokens never expire | API2, API4 | `authenticate`, `token_required` | BRUTE_FORCE_LOGIN, CREDENTIAL_STUFFING |
| Password hash returned | API3 | `get_user` | (find by testing) |
| Set own `role` | API3 | `register`, `update_profile` | PRIVILEGE_ESCALATION_ATTEMPT |
| Admin endpoint lacks role check | API5 | `admin_users` | ADMIN_FUNCTION_ABUSE |
| Negative quantity, client-chosen price, no stock check | API6 | `add_to_cart`, `place_order` | QUANTITY_TAMPERING, PRICE_TAMPERING |
| Wildcard CORS, no security headers, verbose errors | API8 | `shop/__init__.py` | SERVER_ERROR_SPIKE |
| SQL injection in product search | Injection | `search_products` | SQL_INJECTION |

Search the code for `VULNERABLE` to see each flaw next to its fix.

Web forms are CSRF protected and template output is escaped in both modes, so
cross-site scripting and CSRF scans are expected to come back clean.

## Layout

```
run.py                  start the app
shop/                   application (services.py holds the logic)
tools/attack_sim.py     generates normal and attack traffic, reports API test results
tools/log_analyzer.py   detects threats from the logs
tests/                  python -m unittest discover -s tests -v
logs/                   access.log, security.log, access_combined.log (created at run time)
data/shop.db            SQLite database (created at run time)
```
