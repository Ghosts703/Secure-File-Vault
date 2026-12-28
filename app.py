"""Secure File Vault: main program.

Run it with:   python app.py
Then open:     http://127.0.0.1:5000
"""
from datetime import datetime, timezone

from flask import Flask, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import audit
import auth
import database
import files
import security
from config import Config
from crypto_utils import load_or_create_key


def create_app(**overrides):
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(overrides)
    app.config["MAX_CONTENT_LENGTH"] = app.config["MAX_FILE_BYTES"] + 64 * 1024

    data = app.config["DATA_DIR"]
    (data / "storage").mkdir(parents=True, exist_ok=True)
    app.config["MASTER_KEY"] = load_or_create_key(data / "master.key")
    app.config["SECRET_KEY"] = load_or_create_key(data / "session.key")

    if app.config["LIVE"]:  # the host's proxy tells us the real address and https
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    database.init_app(app)
    app.before_request(security.load_user)
    app.before_request(security.check_csrf)
    app.after_request(security.add_headers)
    for part in (auth, files, audit):
        app.register_blueprint(part.bp)

    app.jinja_env.globals.update(csrf_token=security.csrf_token, csrf=security.csrf_field)

    @app.template_filter("size")
    def size(n):
        return f"{n} B" if n < 1024 else f"{n / 1024:.0f} KB" if n < 1024 ** 2 else f"{n / 1024 ** 2:.1f} MB"

    @app.template_filter("utc")
    def utc(ts):
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @app.errorhandler(HTTPException)
    def show_error(e):
        messages = {404: "We couldn't find that page.", 413: "That file is larger than 10 MB.",
                    500: "Something went wrong on our side. Please try again."}
        message = messages.get(e.code, e.description)
        if request.accept_mimetypes.best == "application/json":
            return jsonify(error=message), e.code
        g.setdefault("user", None)
        return render_template("error.html", code=e.code, message=message), e.code

    return app


if __name__ == "__main__":
    print("\n  Secure File Vault is running. Open http://127.0.0.1:5000")
    print("  Press Ctrl + C to stop it.\n")
    create_app().run(host="127.0.0.1", port=5000)
