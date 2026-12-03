"""Start the lab shop.

Environment variables:
  SHOP_MODE         vulnerable (default) or secure
  SHOP_HOST         bind address, default 127.0.0.1
  SHOP_PORT         default 5000
  LAB_ALLOW_REMOTE  set to 1 to allow vulnerable mode on a non-loopback address
"""
import os
import sys

from shop import create_app


def main():
    mode = os.environ.get("SHOP_MODE", "vulnerable").lower()
    host = os.environ.get("SHOP_HOST", "127.0.0.1")
    port = int(os.environ.get("SHOP_PORT", "5000"))

    if mode not in ("vulnerable", "secure"):
        sys.exit("SHOP_MODE must be 'vulnerable' or 'secure'")

    local = host in ("127.0.0.1", "localhost", "::1")
    if mode == "vulnerable" and not local and os.environ.get("LAB_ALLOW_REMOTE") != "1":
        sys.exit(
            f"Refusing to expose the VULNERABLE app on {host}.\n"
            "Only do this on an isolated lab network (VM host-only adapter), "
            "then set LAB_ALLOW_REMOTE=1."
        )

    app = create_app(mode=mode)
    print(f"Lab shop running in {mode.upper()} mode on http://{host}:{port}")
    # debug stays off: the Werkzeug debugger allows remote code execution.
    app.run(host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
