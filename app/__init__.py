"""ECU LocOTA — Қытай автомобильдерінің басқару блоктарына арналған БЖ-ны
жергіліктендіру және қорғалған қашықтан орнату жүйесі.

Flask қосымшасының фабрикасы.
"""
import os

from flask import Flask

from . import db, security


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("LOCOTA_SECRET_KEY", "dev-change-me"),
        DATABASE=os.path.join(app.instance_path, "locota.sqlite3"),
        PACKAGE_DIR=os.path.join(app.instance_path, "packages"),
        KEY_DIR=os.path.join(app.instance_path, "keys"),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,
        API_TIME_WINDOW=300,  # сұраныс уақыт белгісінің рұқсат етілген ауытқуы, сек
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["PACKAGE_DIR"], exist_ok=True)
    os.makedirs(app.config["KEY_DIR"], exist_ok=True)

    db.init_app(app)

    with app.app_context():
        db.ensure_schema()
        security.ensure_signing_key()

    from .auth import bp as auth_bp
    from .views import bp as views_bp
    from .api import bp as api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp)

    @app.template_filter("short")
    def _short(value, n=16):
        value = value or ""
        return value if len(value) <= n else value[:n] + "…"

    return app
